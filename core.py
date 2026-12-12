# Created and owned by Shoukhin.
import json,re,math
from pathlib import Path
def ident(x):
    if not isinstance(x,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",x):raise ValueError("invalid identifier")
    return x
def num(x,lo=0,hi=10**12):
    if type(x) is not int or not lo<=x<=hi:raise ValueError("invalid integer")
    return x
def text(x,limit=2000):
    if not isinstance(x,str) or not x.strip() or len(x)>limit or "\x00" in x:raise ValueError("invalid text")
    return x
def rows(x,limit=1000):
    if not isinstance(x,list) or len(x)>limit:raise ValueError("invalid list")
    return x
import hashlib,subprocess,tempfile,os
def run(d):
    release=ident(d["release"]);out=[];seen=set();total=0
    for x in rows(d["artifacts"],256):
        n=ident(x["name"]);size=num(x["bytes"],0,2*1024**3);sha=x["sha256"]
        if n.casefold() in seen or not isinstance(sha,str) or not re.fullmatch(r"[a-f0-9]{64}",sha):raise ValueError("invalid artifact")
        seen.add(n.casefold());total+=size;out.append({"name":n,"bytes":size,"sha256":sha})
    if not out or total>8*1024**3:raise ValueError("artifact budget")
    return {"release":release,"artifacts":sorted(out,key=lambda x:x["name"])}
def canonical(d):return json.dumps(run(d),sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def check(d,root):
    manifest=run(d);p=Path(root).resolve(strict=True)
    for x in manifest["artifacts"]:
        f=p/x["name"]
        if f.is_symlink() or not f.is_file() or f.stat().st_size!=x["bytes"]:raise ValueError("artifact mismatch")
        h=hashlib.sha256();n=0
        with f.open("rb") as s:
            for b in iter(lambda:s.read(1048576),b""):
                n+=len(b)
                if n>x["bytes"]:raise ValueError("artifact grew")
                h.update(b)
        if n!=x["bytes"] or h.hexdigest()!=x["sha256"]:raise ValueError("artifact mismatch")
    return True
def operate(d,root,openssl,key,signature,sign=False):
    check(d,root);exe=Path(openssl).resolve(strict=True);k=Path(key).resolve(strict=True);sig=Path(signature)
    if exe.name.lower() not in ("openssl","openssl.exe") or not exe.is_file() or not k.is_file():raise ValueError("trusted executable and key required")
    with tempfile.TemporaryDirectory(prefix="release-sign-") as td:
        m=Path(td)/"manifest.json";m.write_bytes(canonical(d))
        if sign:
            if sig.exists() or sig.is_symlink():raise ValueError("signature exists")
            out=Path(td)/"signature.bin";subprocess.run([str(exe),"pkeyutl","-sign","-rawin","-inkey",str(k),"-in",str(m),"-out",str(out)],check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            b=out.read_bytes()
            if len(b)!=64:raise ValueError("Ed25519 signature required")
            with sig.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
            return {"signed":True,"artifacts_verified":True}
        if sig.is_symlink() or not sig.is_file() or sig.stat().st_size!=64:raise ValueError("invalid signature")
        r=subprocess.run([str(exe),"pkeyutl","-verify","-rawin","-pubin","-inkey",str(k),"-in",str(m),"-sigfile",str(sig.resolve())],timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return {"signature_verified":r.returncode==0,"artifacts_verified":True}
