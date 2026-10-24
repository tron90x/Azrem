#!/usr/bin/env python3
"""Independent audited-format reference using system libsodium through ctypes.
Run after profile_wire_interop generate DIR, then run its check command.
This is not a claim that a GpgFrontend GUI binary was executed.
"""
import ctypes as c
import ctypes.util
import gzip
import hashlib
import hmac
import io
import json
import os
import pathlib
import struct
import sys
import tarfile

s=c.CDLL(ctypes.util.find_library("sodium"));assert s.sodium_init()>=0
V=c.c_void_p;U=c.c_ulonglong;Z=c.c_size_t
def function(name,args):
    value=getattr(s,name);value.argtypes=args;value.restype=c.c_int;return value
pwhash=function("crypto_pwhash",[V,U,V,U,V,U,Z,c.c_int])
encrypt=function("crypto_aead_xchacha20poly1305_ietf_encrypt",[V,V,V,U,V,U,V,V,V])
decrypt=function("crypto_aead_xchacha20poly1305_ietf_decrypt",[V,V,V,V,U,V,U,V,V])
init_push=function("crypto_secretstream_xchacha20poly1305_init_push",[V,V,V])
push=function("crypto_secretstream_xchacha20poly1305_push",[V,V,V,V,U,V,U,c.c_ubyte])
init_pull=function("crypto_secretstream_xchacha20poly1305_init_pull",[V,V,V])
pull=function("crypto_secretstream_xchacha20poly1305_pull",[V,V,V,V,V,U,V,U])
s.crypto_secretstream_xchacha20poly1305_statebytes.restype=Z
def derive(password,salt):
    out=c.create_string_buffer(32);assert pwhash(out,32,password,len(password),salt,3,65536*1024,2)==0;return out.raw
def lite(raw,salt):return hashlib.blake2b(b"GpgFrontend-Lite-XChaCha20Poly1305-v1"+salt+raw,digest_size=32).digest()
def sealed(raw,data,is_lite=False):
    salt=os.urandom(16);nonce=os.urandom(24);key=lite(raw,salt) if is_lite else derive(raw,salt);out=c.create_string_buffer(len(data)+16);n=U()
    assert encrypt(out,c.byref(n),data,len(data),None,0,None,nonce,key)==0
    return b"GFSEC2"+salt+nonce+out.raw[:n.value]
def opened(raw,data,is_lite=False):
    assert data.startswith(b"GFSEC2") and len(data)>=62
    salt,nonce,cipher=data[6:22],data[22:46],data[46:];key=lite(raw,salt) if is_lite else derive(raw,salt);out=c.create_string_buffer(len(cipher));n=U()
    assert decrypt(out,c.byref(n),None,cipher,len(cipher),None,0,nonce,key)==0
    return out.raw[:n.value]
def stream_seal(password,data):
    salt=os.urandom(16);key=derive(password,salt);state=c.create_string_buffer(s.crypto_secretstream_xchacha20poly1305_statebytes());header=c.create_string_buffer(24);assert init_push(state,header,key)==0
    out=salt+header.raw
    for part,tag in [(data[i:i+1024*1024],0) for i in range(0,len(data),1024*1024)]+[(b"",3)]:
        cipher=c.create_string_buffer(len(part)+17);n=U();assert push(state,cipher,c.byref(n),part,len(part),None,0,tag)==0;out+=struct.pack(">I",n.value)+cipher.raw[:n.value]
    return out
def stream_open(password,data):
    state=c.create_string_buffer(s.crypto_secretstream_xchacha20poly1305_statebytes());assert init_pull(state,data[16:40],derive(password,data[:16]))==0
    cursor=40;out=b"";final=False
    while cursor<len(data):
        n=struct.unpack(">I",data[cursor:cursor+4])[0];cursor+=4;cipher=data[cursor:cursor+n];cursor+=n;plain=c.create_string_buffer(n);size=U();tag=c.c_ubyte();assert pull(state,plain,c.byref(size),c.byref(tag),cipher,n,None,0)==0;out+=plain.raw[:size.value]
        if tag.value==3:final=True;break
    assert final and cursor==len(data);return out
def archive(prefix,version):
    manifest={"manifest_version":1,"format_version":version,"min_reader":version,"protection":"pin","header_digest":hashlib.blake2b(prefix,digest_size=32).hexdigest(),"display_name":"Reference","schema_version":3,"min_reader_version":3}
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w:gz",format=tarfile.GNU_FORMAT) as tar:
        for name,data in [("manifest.json",json.dumps(manifest).encode()),("profile/profile.json",b'{"schema_version":3,"min_reader_version":3}'),("profile/config/config.ini",b"reference config\n")]:
            info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o600;tar.addfile(info,io.BytesIO(data))
    return buf.getvalue()
def object_key(root,name):
    reference=hmac.digest(root,name.encode(),"sha256");norm=root if len(root)==32 else hashlib.blake2b(root,digest_size=32).digest();return hashlib.blake2b(b"GpgFrontend.DataObject.v2"+reference,key=norm,digest_size=32).digest()
def main():
    root=pathlib.Path(sys.argv[1]);password=b"interop profile test phrase"
    phrase=opened(password,(root/"rust.key").read_bytes());assert opened(phrase,(root/"rust.gfpack").read_bytes())==b"OpenPGP wire fixture\0\xff"
    raw=(root/"rust.gfp").read_bytes();n=struct.unpack(">I",raw[8:12])[0];prefix=raw[:12+n];header=json.loads(raw[12:12+n]);assert header["format_version"]==2;body=stream_open(password,raw[12+n:])
    with tarfile.open(fileobj=io.BytesIO(body),mode="r:gz") as tar:
        manifest=json.load(tar.extractfile("manifest.json"));assert manifest["header_digest"]==hashlib.blake2b(prefix,digest_size=32).hexdigest();assert tar.extractfile("profile/config/config.ini").read()==b"reference config\n"
    obj=(root/"rust-object.bin").read_bytes();assert obj[:32]==hmac.digest(b"GpgFrontend",bytes([7])*256,"sha256");assert json.loads(opened(object_key(bytes([7])*256,"key_database_list"),obj[32:],True))=={"key_databases":[]}
    phrase=os.urandom(256);(root/"python.key").write_bytes(sealed(password,phrase));(root/"python.gfpack").write_bytes(sealed(phrase,b"OpenPGP wire fixture\0\xff"))
    for version in [1,2]:
        header={"format":"gfprofile","format_version":version,"min_reader":version,"writer":"independent libsodium reference","protection":"pin","container":"GFSEC2"};j=json.dumps(header,separators=(",",":")).encode();prefix=b"GFPROF1\n"+struct.pack(">I",len(j))+j;payload=archive(prefix,version);(root/f"python-v{version}.gfp").write_bytes(prefix+(sealed(password,payload) if version==1 else stream_seal(password,payload)))
    header={"format":"gfprofile","format_version":2,"min_reader":2,"protection":"none","container":"none"};j=json.dumps(header,separators=(",",":")).encode();prefix=b"GFPROF1\n"+struct.pack(">I",len(j))+j
    raw=gzip.decompress(archive(prefix,2));buf=io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as source,tarfile.open(fileobj=buf,mode="w:gz") as dest:
        for info in source:
            data=source.extractfile(info).read()
            if info.name=="manifest.json": m=json.loads(data);m["protection"]="none";data=json.dumps(m).encode()
            info.size=len(data);dest.addfile(info,io.BytesIO(data))
    (root/"python-plain.gfp").write_bytes(prefix+buf.getvalue())
    key=bytes([7])*256;body=json.dumps({"key_databases":[]}).encode();(root/"python-object.bin").write_bytes(hmac.digest(b"GpgFrontend",key,"sha256")+sealed(object_key(key,"key_database_list"),body,True))
    print("Rust output accepted by libsodium; reference fixtures written",root)
if __name__=="__main__": main()
