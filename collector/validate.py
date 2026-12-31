"""校验生成的订阅：sing-box check 验 JSON，mihomo -t 验 Clash YAML。

缺内核时给出警告并跳过对应检查（不算失败）。
用法：python collector/validate.py
"""
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUB = ROOT / "sub"


def _run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return -1, f"{type(e).__name__}: {e}"


def check_clash(mihomo: str, path: Path):
    text = path.read_text(encoding="utf-8")
    if not text.strip() or text.lstrip().startswith("#") and "proxies:" not in text:
        print(f"  [SKIP] {path.name}: 空订阅（本轮 0 条）")
        return True
    # 去掉 GEOIP 规则，避免校验时联网下载 GeoIP 库
    stripped = re.sub(r"\nrules:\n[\s\S]*$", "\nrules:\n  - MATCH,DIRECT\n", text)
    # 重名检查
    names = re.findall(r"^  - name: (.+)$", text, flags=re.M)
    if len(names) != len(set(names)):
        print(f"  [FAIL] {path.name}: 代理重名 {len(names) - len(set(names))} 个")
        return False
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(stripped)
        tmp = f.name
    try:
        rc, out = _run([mihomo, "-t", "-f", tmp])
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if rc != 0:
        print(f"  [FAIL] {path.name}: mihomo -t 退出 {rc}\n{(out or '').strip()[-800:]}")
        return False
    print(f"  [OK]   {path.name}: mihomo -t 通过（{len(names)} 个代理）")
    return True


def check_singbox(sb: str, path: Path):
    try:
        data = __import__("json").loads(path.read_text(encoding="utf-8"))
        outs = [o for o in data.get("outbounds", []) if o.get("type") not in ("selector", "urltest", "direct", "block")]
        if not outs:
            print(f"  [SKIP] {path.name}: 空订阅（本轮 0 条）")
            return True
    except Exception:
        pass
    rc, out = _run([sb, "check", "-c", str(path)])
    if rc != 0:
        print(f"  [FAIL] {path.name}: sing-box check 退出 {rc}\n{(out or '').strip()[-800:]}")
        return False
    print(f"  [OK]   {path.name}: sing-box check 通过")
    return True


def main():
    global SUB
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    a = ap.parse_args()
    SUB = Path(a.root).resolve() / "sub"
    ok = True
    sb = os.environ.get("SING_BOX_BIN") or shutil.which("sing-box")
    mihomo = os.environ.get("MIHOMO_BIN") or shutil.which("mihomo")

    for p in sorted(SUB.glob("singbox*.json")):
        if not sb:
            print(f"  [WARN] 没有 sing-box 二进制，跳过 {p.name}")
            continue
        ok = check_singbox(sb, p) and ok

    for p in sorted(SUB.glob("clash*.yaml")):
        if not mihomo:
            print(f"  [WARN] 没有 mihomo 二进制，跳过 {p.name}")
            continue
        ok = check_clash(mihomo, p) and ok

    for p in sorted(SUB.glob("base64*.txt")):
        txt = p.read_text(encoding="utf-8").strip()
        n = 0
        if txt:
            dec = base64.b64decode(txt).decode("utf-8", "ignore")
            n = len([x for x in dec.splitlines() if "://" in x])
        print(f"  [OK]   {p.name}: {n} 条链接")

    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
