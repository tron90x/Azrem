"""Reference Azrem application module API v1 (stdlib only; not SOP)."""
import json
import sys


def emit(**event):
    print(json.dumps(event, ensure_ascii=False), flush=True)


def main():
    hello = json.loads(sys.stdin.readline())
    if hello != {"type": "hello", "api_versions": [1], "module_id": "azrem.example.text-tools"}:
        return 2
    emit(type="hello", api_version=1, module_id="azrem.example.text-tools",
         version="1.0.0", actions=["transform", "keys", "profile"])
    line = sys.stdin.readline()
    if not line:  # Registration/recheck negotiates, never invokes an action.
        return 0
    request = json.loads(line)
    if request["type"] != "invoke" or request["api_version"] != 1:
        return 2
    context, params = request["context"], request["parameters"]
    emit(type="progress", request_id=request["request_id"], phase="processing", done=0, total=1)
    if request["action"] == "transform":
        source = context["document"]["text"]
        source = source.upper() if params["case"] == "upper" else source.lower() if params["case"] == "lower" else source
        lines = source.splitlines(keepends=True)[:params["limit"]]
        transformed = "".join(params["prefix"] + (f"{i}. " if params["numbered"] else "") + line
                              for i, line in enumerate(lines, 1))
        if len(transformed.encode("utf-8")) > 512 * 1024:
            emit(type="error", request_id=request["request_id"], code="result_too_large")
            return 0
        panels = [dict(type="text", title="Transformed text", text=transformed, apply_input=True)]
    elif request["action"] == "keys":
        panels = [dict(type="table", title="Selected public keys", columns=["Fingerprint", "Identity", "Algorithm"],
                       rows=[[key["fingerprint"], " / ".join(key["user_ids"])[:2048], key["algorithm"][:2048]]
                             for key in context["selection"]])]
    elif request["action"] == "profile":
        panels = [dict(type="text", title="Profile", text=context["profile"]["id"], apply_input=False)]
    else:
        emit(type="error", request_id=request["request_id"], code="unknown_action")
        return 0
    emit(type="progress", request_id=request["request_id"], phase="processing", done=1, total=1)
    emit(type="result", request_id=request["request_id"], output=dict(panels=panels))
    return 0


if __name__ == "__main__":
    sys.exit(main())
