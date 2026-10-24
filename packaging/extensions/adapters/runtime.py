"""Independent Azrem API adapters for the six audited GpgFrontend module roles.
Not a Qt/Lua ABI loader. No key import, private operation or automatic update.
"""
import base64
import email.parser
import email.policy
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import urllib.request


class AdapterError(Exception):
    pass


def clipped(value, limit=2048):
    return str(value).encode("utf-8")[:limit].decode("utf-8", errors="ignore")


def table(title, columns, rows):
    if len(rows) > 200:
        raise AdapterError("too_many_rows")
    return dict(type="table", title=title, columns=columns,
                rows=[[clipped(cell) for cell in row] for row in rows])


def text(title, value, apply=False):
    if len(value.encode("utf-8")) > 512 * 1024:
        raise AdapterError("result_too_large")
    return dict(type="text", title=title, text=value, apply_input=apply)


def pgp_bytes(source):
    source = source.strip()
    if source.startswith("-----BEGIN PGP "):
        lines = source.splitlines()
        if len(lines) < 3 or lines[-1] != lines[0].replace("BEGIN", "END", 1):
            raise AdapterError("invalid_armor")
        body, headers = [], True
        for line in lines[1:-1]:
            if headers and not line:
                headers = False
                continue
            if headers and ":" in line:
                continue
            headers = False
            if line.startswith("="):
                continue  # Framing inspection does not assert an armor CRC verdict.
            body.append(line.strip())
        return base64.b64decode("".join(body), validate=True)
    return base64.b64decode("".join(source.split()), validate=True)


TAGS = {1:"Public-key encrypted session key", 2:"Signature", 3:"Symmetric session key",
        4:"One-pass signature", 5:"Secret key", 6:"Public key", 7:"Secret subkey",
        8:"Compressed data (not expanded)", 9:"Encrypted data", 10:"Marker", 11:"Literal data",
        12:"Trust", 13:"User ID", 14:"Public subkey", 17:"User attribute",
        18:"Integrity-protected encrypted data", 20:"AEAD data", 21:"Padding"}
ALGORITHMS = {1:"RSA", 2:"RSA encrypt", 3:"RSA sign", 16:"ElGamal", 17:"DSA", 18:"ECDH",
              19:"ECDSA", 22:"EdDSA legacy", 25:"X25519", 26:"X448", 27:"Ed25519", 28:"Ed448",
              30:"ML-DSA-65+Ed25519", 31:"ML-DSA-87+Ed448", 35:"ML-KEM-768+X25519", 36:"ML-KEM-1024+X448"}


def packets(data):
    position, rows = 0, []
    def take(count):
        nonlocal position
        if count < 0 or count > len(data) - position:
            raise AdapterError("truncated_packet")
        value = data[position:position+count]
        position += count
        return value
    def length():
        first = take(1)[0]
        if first < 192:
            return first, False
        if first < 224:
            return ((first-192) << 8) + take(1)[0] + 192, False
        if first == 255:
            return int.from_bytes(take(4), "big"), False
        return 1 << (first & 31), True
    while position < len(data):
        if len(rows) >= 200:
            raise AdapterError("too_many_packets")
        offset = position
        header = take(1)[0]
        if not header & 128:
            raise AdapterError("invalid_packet_header")
        if header & 64:
            tag, pieces = header & 63, []
            count, partial = length()
            pieces.append(take(count))
            while partial:
                count, partial = length()
                pieces.append(take(count))
            body = b"".join(pieces)
        else:
            tag, kind = (header >> 2) & 15, header & 3
            count = int.from_bytes(take(1 << kind), "big") if kind != 3 else len(data)-position
            body = take(count)
        algorithm = None
        if tag in (5, 6, 7, 14) and len(body) >= 6 and body[0] in (4, 5, 6):
            algorithm = body[5]
        elif tag == 2 and len(body) >= 3 and body[0] in (4, 5, 6):
            algorithm = body[2]
        rows.append([str(offset), str(tag), str(len(body)), TAGS.get(tag, "Unknown"),
                     "" if algorithm is None else f"{algorithm}: {ALGORITHMS.get(algorithm, 'Unknown')}"])
    if not rows:
        raise AdapterError("empty_packet_stream")
    return rows


def get_url(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise AdapterError("invalid_network_url")
    request = urllib.request.Request(url, headers={"User-Agent":"Azrem-module-adapters/1.0", "Accept":"application/json, text/plain"})
    with urllib.request.urlopen(request, timeout=15) as response:
        # Redirects remain within the explicit network grant, never file: URLs.
        if urllib.parse.urlsplit(response.geturl()).scheme not in ("https", "http"):
            raise AdapterError("unsupported_redirect")
        data = response.read(1024*1024+1)
    if len(data) > 1024*1024:
        raise AdapterError("network_response_too_large")
    return data


def adapt(role, request):
    context, params = request["context"], request["parameters"]
    if role == "pgp-inspect":
        return [text("Framing only", "Outer packet framing and declared algorithms; no decryption, decompression, signature verification or trust verdict."),
                table("OpenPGP packets", ["Offset", "Tag", "Bytes", "Packet", "Algorithm"], packets(pgp_bytes(context["document"]["text"])))]
    if role == "email":
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(context["document"]["text"].encode("utf-8"))
        rows = [[name, clipped(message.get(name, ""))] for name in ("From", "To", "Cc", "Subject", "Date", "Message-ID")]
        parts = []
        for part in message.walk():
            if len(parts) >= 64:
                raise AdapterError("too_many_mime_parts")
            payload = part.get_payload(decode=True)
            parts.append([part.get_content_type(), part.get_filename() or "", str(len(payload or b""))])
        return [text("MIME metadata only", "Headers and parts are unverified. Use Azrem's native PGP/MIME workflow for cryptographic checks. HTML is not rendered."),
                table("Headers", ["Field", "Value"], rows), table("MIME parts", ["Media type", "Filename", "Decoded bytes"], parts)]
    if role == "gpg-info":
        result = subprocess.run(["/usr/bin/gpg", "--no-options", "--homedir", "/tmp", "--version"], capture_output=True, timeout=10, check=True)
        version = result.stdout.decode("utf-8", errors="replace")
        result = subprocess.run(["/usr/bin/gpg", "--no-options", "--homedir", "/tmp", "--with-colons", "--list-config"], capture_output=True, timeout=10, check=True)
        return [text("System GnuPG", version), text("Engine configuration", result.stdout.decode("utf-8", errors="replace")),
                text("Scope", "System executable and empty isolated home; no access to the Azrem profile's keyring or agent.")]
    if role == "key-server-sync":
        server = params["server"].rstrip("/")
        parsed = urllib.parse.urlsplit(server)
        if parsed.path or parsed.query or not params["query"].strip():
            raise AdapterError("invalid_keyserver_query")
        url = server + "/pks/lookup?" + urllib.parse.urlencode(dict(op="index", options="mr", search=params["query"]))
        rows = []
        for line in get_url(url).decode("utf-8", errors="replace").splitlines():
            fields = line.split(":")
            if fields[0] == "pub" and len(fields) >= 7:
                fingerprint = fields[1].upper()
                if not re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", fingerprint):
                    raise AdapterError("invalid_remote_fingerprint")
                rows.append([fingerprint, fields[2], fields[3], fields[4], fields[6], ""])
            elif fields[0] == "uid" and len(fields) >= 2 and rows:
                rows[-1][-1] = clipped(rows[-1][-1] + " / " + urllib.parse.unquote(fields[1]))
            if len(rows) > 200:
                raise AdapterError("too_many_remote_keys")
        return [text("Read-only lookup", "Remote index metadata is not an authenticated identity. No key import, publication or synchronization is performed by this adapter; use the native keyserver workflow for those operations."),
                table("HKP index", ["Fingerprint", "Algorithm", "Bits", "Created", "Flags", "Identity"], rows)]
    if role == "ver-check":
        release = json.loads(get_url(params["url"]))
        if not isinstance(release, dict) or not isinstance(release.get("tag_name"), str):
            raise AdapterError("invalid_release_metadata")
        tag = clipped(release["tag_name"], 128)
        return [text("Upstream release metadata", "Remote metadata only: no authenticated package update and no automatic download or installation."),
                table("GpgFrontend upstream", ["Field", "Value"], [["Reference", params["reference"]], ["Remote tag", tag],
                      ["Same tag", str(tag.removeprefix("v") == params["reference"].removeprefix("v"))],
                      ["Published", clipped(release.get("published_at", ""))], ["Page", clipped(release.get("html_url", ""))]])]
    if role == "im":
        mode, source = params["operation"], context["document"]["text"]
        payload = dict(operation=mode)
        if mode == "encode":
            data = pgp_bytes(source)
            packets(data)  # Framing, never a signature/authenticity verdict.
            payload["payload_base64"] = base64.b64encode(data).decode("ascii")
        else:
            payload["token"] = source
        result = subprocess.run([str(Path(__file__).with_name("im-codec"))], input=json.dumps(payload).encode(), capture_output=True, timeout=20, check=True)
        result = json.loads(result.stdout)
        if mode == "encode":
            output = result["token"]
        else:
            data = base64.b64decode(result["payload_base64"], validate=True)
            packets(data)
            output = "-----BEGIN PGP MESSAGE-----\n\n" + "\n".join(base64.b64encode(data).decode()[i:i+64] for i in range(0, len(base64.b64encode(data)), 64)) + "\n-----END PGP MESSAGE-----\n"
        return [text("Public-book IM v3 transport — not authentication", output, True),
                text("Scope", "Uses the audited public IM book, without a shared phrase. No signing, decryption or verification; use native IM cryptographic operations for those checks.")]
    raise AdapterError("unknown_adapter")


def main():
    manifest = json.loads(Path(sys.argv[1]).read_text())
    role = manifest["id"].removeprefix("azrem.adapter.")
    hello = json.loads(sys.stdin.readline())
    if hello != dict(type="hello", api_versions=[1], module_id=manifest["id"]):
        return 2
    def emit(**event):
        print(json.dumps(event, ensure_ascii=False), flush=True)
    emit(type="hello", api_version=1, module_id=manifest["id"], version=manifest["version"], actions=[a["id"] for a in manifest["actions"]])
    line = sys.stdin.readline()
    if not line:
        return 0
    request = json.loads(line)
    if request["type"] != "invoke" or request["request_id"] != "invoke" or request["action"] not in [a["id"] for a in manifest["actions"]]:
        return 2
    try:
        emit(type="progress", request_id="invoke", phase="adapter", done=0, total=1)
        panels = adapt(role, request)
        emit(type="progress", request_id="invoke", phase="adapter", done=1, total=1)
        emit(type="result", request_id="invoke", output=dict(panels=panels))
    except AdapterError as error:
        emit(type="error", request_id="invoke", code=str(error))
    except Exception:
        # Never echo document contents, URLs/query data or child diagnostics.
        emit(type="error", request_id="invoke", code="adapter_operation_failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
