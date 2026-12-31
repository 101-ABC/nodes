"""下载最新的 sing-box / mihomo 内核到指定目录（供 Actions 与本地校验用）。

用法：python collector/fetch_cores.py --dir ./.bin --os linux
"""
import argparse
import gzip
import io
import json
import os
import re
import stat
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

UA = "nodarium-collector/1.0"
FALLBACK = {
    "sing-box": {"tag": "v1.14.12", "linux": "sing-box-1.14.12-linux-amd64.tar.gz",
                 "windows": "sing-box-1.14.12-windows-amd64.zip"},
    "mihomo": {"tag": "v1.19.36", "linux": "mihomo-linux-amd64-v1.19.36.gz",
               "windows": "mihomo-windows-amd64-v1.19.36.zip"},
}
REPOS = {"sing-box": "SagerNet/sing-box", "mihomo": "MetaCubeX/mihomo"}


def _get(url, token=None, timeout=120):
    h = {"User-Agent": UA, "Accept": "application/octet-stream"}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def pick_asset(tool, osname, assets):
    names = [a["name"] for a in assets]
    if tool == "sing-box":
        pat = (r"^sing-box-[\d.]+-linux-amd64\.tar\.gz$" if osname == "linux"
               else r"^sing-box-[\d.]+-windows-amd64\.zip$")
    else:
        pat = (r"^mihomo-linux-amd64-v[\d.]+\.gz$" if osname == "linux"
               else r"^mihomo-windows-amd64-v[\d.]+\.zip$")
    for a in assets:
        if re.match(pat, a["name"]):
            return a["name"], a["browser_download_url"]
    raise RuntimeError(f"{tool}: 在 release 里找不到 {osname} 资产，只有 {names[:8]}")


def resolve(tool, osname, token):
    """返回 (version, asset_name, url)。API 不可用时回退固定版本直链。"""
    try:
        h = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(f"https://api.github.com/repos/{REPOS[tool]}/releases/latest", headers=h)
        with urllib.request.urlopen(req, timeout=25) as r:
            j = json.loads(r.read().decode("utf-8", "ignore"))
        tag = j.get("tag_name") or ""
        name, url = pick_asset(tool, osname, j.get("assets") or [])
        return tag, name, url
    except Exception as e:
        fb = FALLBACK[tool]
        name = fb[osname]
        url = f"https://github.com/{REPOS[tool]}/releases/download/{fb['tag']}/{name}"
        print(f"  [WARN] {tool} releases API 失败（{type(e).__name__}），回退固定版本 {fb['tag']}")
        return fb["tag"], name, url


def extract(tool, osname, name, data, outdir: Path):
    exe = "sing-box.exe" if tool == "sing-box" and osname == "windows" else (
        "mihomo.exe" if osname == "windows" else ("sing-box" if tool == "sing-box" else "mihomo"))
    target = outdir / exe
    if name.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            member = None
            for m in tf.getmembers():
                if m.isfile() and m.name.endswith("/sing-box") or (m.isfile() and m.name == "sing-box"):
                    member = m
                    break
            if member is None:
                raise RuntimeError("tar 包里没找到 sing-box")
            target.write_bytes(tf.extractfile(member).read())
    elif name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            cand = [n for n in zf.namelist() if not n.endswith("/") and
                    os.path.basename(n).lower().endswith(".exe") and
                    os.path.basename(n).lower().startswith(("sing-box", "mihomo"))]
            if not cand:
                raise RuntimeError("zip 包里没找到内核文件: " + str(zf.namelist()[:6]))
            target.write_bytes(zf.read(cand[0]))
    elif name.endswith(".gz"):
        target.write_bytes(gzip.decompress(data))
    else:
        target.write_bytes(data)
    if osname != "windows":
        target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return target


def fetch(tool, osname, outdir: Path, token):
    ver, name, url = resolve(tool, osname, token)
    print(f"  下载 {tool} {ver} -> {name}")
    data = _get(url, token)
    p = extract(tool, osname, name, data, outdir)
    print(f"  已就绪 {p}（{p.stat().st_size // 1024} KB）")
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--os", choices=["linux", "windows"], default="linux")
    ap.add_argument("--only", choices=["sing-box", "mihomo"], default="")
    a = ap.parse_args()
    outdir = Path(a.dir)
    outdir.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("GITHUB_TOKEN") or ""
    tools = [a.only] if a.only else ["sing-box", "mihomo"]
    ok = True
    for t in tools:
        try:
            fetch(t, a.os, outdir, token)
        except Exception as e:
            ok = False
            print(f"  [ERR] {t} 下载失败：{type(e).__name__}: {e}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
