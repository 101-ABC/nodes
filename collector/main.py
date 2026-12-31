"""NODARIUM 采集器：抓取 -> 解析去重 -> TCP 预筛 -> sing-box 真连测活 -> 生成订阅与页面数据。

用法：
    python collector/main.py               # 正常跑一轮（需要 sing-box 二进制）
    python collector/main.py --dry         # 只抓取解析，不测活、不写文件
    python collector/main.py --limit 200   # 只处理前 200 个去重节点（调试）
    python collector/main.py --skip-real   # 本地调试：跳过真连，用 TCP 结果代替（勿用于上线）
    python collector/main.py --out DIR     # 把产物写到别的目录（调试用）
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import build  # noqa: E402
import parse  # noqa: E402
import probe  # noqa: E402

CST = timezone(timedelta(hours=8))
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

CF_IP = re.compile(
    r"^(104\.(1[6-9]|2[0-7])\.|172\.6[4-9]\.|172\.7[0-1]\.|162\.159\.|188\.114\.|198\.41\.|"
    r"173\.245\.48\.|103\.21\.244\.|103\.22\.200\.|103\.31\.4\.|103\.31\.200\.|131\.0\.72\.|"
    r"141\.101\.64\.|108\.162\.(19[2-9]|2[0-5][0-9])\.)")

ASIA_CODES = {"HK", "TW", "JP", "SG", "KR", "MO", "MY", "TH", "VN", "PH", "ID", "IN",
              "KH", "LA", "MM", "MN", "BN", "AU", "NZ"}
US_CODES = {"US", "CA", "MX"}
EU_CODES = {"GB", "DE", "FR", "NL", "FI", "SE", "NO", "DK", "PL", "CH", "AT", "BE", "IE",
            "IT", "ES", "PT", "CZ", "SK", "HU", "RO", "BG", "GR", "RS", "HR", "SI", "LT",
            "LV", "EE", "IS", "LU", "MT", "CY", "UA", "MD", "AL", "BA", "MK", "ME", "XK",
            "BY", "RU", "TR"}
BUCKETS = ("asia", "us", "eu", "other")


def bucket_of(code: str) -> str:
    c = (code or "").upper()
    if c in ASIA_CODES:
        return "asia"
    if c in US_CODES:
        return "us"
    if c in EU_CODES:
        return "eu"
    return "other"


def load_cn_seeds() -> dict:
    """中国网络实测通过的种子节点（按 fp 索引）。"""
    try:
        raw = json.loads((HERE / "cn_seed.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    items = raw.get("nodes") if isinstance(raw, dict) else raw
    return {x["fp"]: x for x in (items or []) if isinstance(x, dict) and x.get("fp")}


def cn_tier(n) -> int:
    """国内可达性优先级（数字越小越优先）；9=基本不用，8=Cloudflare 共享 IP。

    依据 2026-12-31 中国移动广东网络对 15,810 条候选的真连结果：
    vless+tls+reality/vision 与 vless+ws+tls 的自定义域名节点命中率最高；
    Cloudflare 共享 IP、workers.dev、xhttp/grpc 等传输基本 0 命中。
    """
    t = n.get("type")
    net = (n.get("net") or "tcp").lower()
    tls = bool(n.get("tls"))
    server = (n.get("server") or "").lower()
    sni = (n.get("sni") or "").lower()
    host = (n.get("host") or "").lower()
    if net not in ("tcp", "ws"):
        return 9
    if "workers.dev" in (server + " " + sni + " " + host):
        return 9
    if CF_IP.match(server):
        return 8
    if t == "vless" and tls:
        if net == "tcp" and ((n.get("flow") or "") == "xtls-rprx-vision" or n.get("pbk")):
            return 1
        if n.get("pbk"):
            return 1
        return 2
    if t == "ss":
        return 3
    if t in ("vless", "vmess") and tls:
        return 4
    return 5


def now_str() -> str:
    return datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S")


def format_stars(n) -> str:
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "—"
    if n >= 1000:
        s = f"{n / 1000:.1f}".rstrip("0").rstrip(".")
        return s + "k"
    return str(n)


def infer_ip_type(org: str) -> str:
    o = (org or "").lower()
    if any(k in o for k in ("cloud", "hosting", "host", "vps", "server", "datacenter", "data center",
                            "llc", "ltd", "limited", "s.r.l", "gmbh", "inc", "ovh", "hetzner", "lease",
                            "digitalocean", "amazon", "aws", "google", "microsoft", "azure", "vultr",
                            "contabo", "oracle", "alibaba", "tencent", "linode", "leaseweb", "m247", "cdn")):
        return "机房"
    if any(k in o for k in ("broadband", "cable", "fiber", "telecom", "comcast", "verizon",
                            "chinanet", "china mobile", "china unicom", "internet service")):
        return "宽带"
    return "未知"


def load_sources():
    cfg = json.loads((HERE / "sources.json").read_text(encoding="utf-8"))
    out = []
    for s in cfg["sources"]:
        if not s.get("enable", True):
            continue
        repo = s["repo"]
        br = s.get("branch") or "main"
        path = s.get("path") or ""
        s = dict(s)
        s["_raw"] = f"https://raw.githubusercontent.com/{repo}/{br}/{path}"
        s["_jsd"] = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
        s["_api"] = f"https://api.github.com/repos/{repo}/contents/{path}?ref={br}"
        s["_fastly"] = f"https://fastly.jsdelivr.net/gh/{repo}@{br}/{path}"
        out.append(s)
    return cfg, out


def _http(url, headers, timeout=35):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_one(s, token):
    """按 GitHub API（带 token）→ raw → jsDelivr 的顺序抓；返回 (text, via, errors)。"""
    errs = []
    order = (["api"] if token else []) + ["raw", "fastly", "jsdelivr"]
    for via in order:
        try:
            h = {"User-Agent": UA, "Accept": "*/*"}
            if via == "api":
                u = s["_api"]
                h["Authorization"] = "Bearer " + token
                h["Accept"] = "application/vnd.github.raw+json"
            elif via == "raw":
                u = s["_raw"]
            elif via == "fastly":
                u = s["_fastly"]
            else:
                u = s["_jsd"]
            data = _http(u, h, 25)
            if len(data) < 30:
                raise ValueError("empty")
            return data.decode("utf-8", "ignore"), via, errs
        except Exception as e:
            errs.append(f"{via}:{getattr(e, 'code', type(e).__name__)}")
    return None, None, errs


def fetch_repo_meta(s, token):
    """取真实星数与最近 push 时间；失败返回 None。"""
    if not token:
        return None
    try:
        h = {"User-Agent": UA, "Accept": "application/vnd.github+json",
             "Authorization": "Bearer " + token}
        j = json.loads(_http(f"https://api.github.com/repos/{s['repo']}", h, 20).decode("utf-8", "ignore"))
        return {"stars": int(j.get("stargazers_count") or 0),
                "pushed": (j.get("pushed_at") or "")[:10]}
    except Exception:
        return None


def collect(sources, payloads):
    """解析 + 去重，返回 nodes（含 srcs/cats 集合）与每个源的统计。"""
    by_fp = {}
    stats = []
    for s in sources:
        text = payloads.get(s["id"], {}).get("text")
        lines = parse.split_lines(text) if text else []
        parsed = 0
        for line in lines:
            n = parse.parse_line(line)
            if not n:
                continue
            parsed += 1
            fp = n["fp"]
            if fp in by_fp:
                by_fp[fp]["srcs"].add(s["repo"])
                by_fp[fp]["cats"].add(s.get("cat", "public"))
                continue
            n["srcs"] = {s["repo"]}
            n["cats"] = {s.get("cat", "public")}
            n["country"] = parse.guess_country(n["name"])
            by_fp[fp] = n
        stats.append({"id": s["id"], "repo": s["repo"], "ok": bool(text),
                      "via": payloads.get(s["id"], {}).get("via"),
                      "errors": payloads.get(s["id"], {}).get("errors", []),
                      "lines": len(lines), "parsed": parsed})
    return list(by_fp.values()), stats


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def ip_geo(ips):
    """ip-api 批量查出口 IP 的 ASN/运营方；失败返回空 dict。"""
    out = {}
    uniq = [x for x in dict.fromkeys(ips) if x]
    for i in range(0, len(uniq), 100):
        chunk = uniq[i:i + 100]
        try:
            body = json.dumps([{"query": x} for x in chunk]).encode("utf-8")
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,country,countryCode,city,as,asname,isp,org,query",
                data=body, headers={"Content-Type": "application/json", "User-Agent": UA})
            with urllib.request.urlopen(req, timeout=25) as r:
                arr = json.loads(r.read().decode("utf-8", "ignore"))
            for x in arr:
                if isinstance(x, dict) and x.get("status") == "success":
                    out[x.get("query", "")] = x
        except Exception as e:
            print(f"      [WARN] ip-api 查询失败：{type(e).__name__}")
    return out


def clean_note(n, region, type_, idx):
    raw = n.get("name") or ""
    s = re.sub(r"[\U0001F1E6-\U0001F1FF]{2}", "", raw)
    s = re.sub(r"\s{2,}", " ", s).strip(" |-—·_")
    return (s[:24] or f"{region}-{type_}-{idx:03d}").strip()


def to_frontend(n, r, st, name, geo, stars_map, now):
    exit_ip = r.get("exit_ip") or ""
    code = (r.get("exit_loc") or n.get("country") or "--").upper()
    if code not in parse.COUNTRIES:
        code = n.get("country") if n.get("country") in parse.COUNTRIES else "--"
    region = parse.COUNTRIES.get(code, "未知")
    info = geo.get(exit_ip) or {}
    asn = info.get("as") or "—"
    org = info.get("isp") or info.get("org") or info.get("asname") or "—"
    city = info.get("city") or ""
    rtt = int(r.get("rtt") or 0)
    speed = float(r.get("speed") or 0)
    streak = int(st.get("streak", 1))
    ip_type = infer_ip_type(org) if org != "—" else "未知"
    host_l = (n.get("server") or "").lower()
    sni_l = (n.get("sni") or "").lower()
    is_cf = bool(CF_IP.match(host_l)) or "workers.dev" in (host_l + " " + sni_l) or "pages.dev" in (host_l + " " + sni_l)
    if n["type"] == "ss":
        enc = n.get("cipher") or "—"
    elif n["type"] == "vmess":
        enc = n.get("cipher") or "auto"
    else:
        enc = "tls1.3" if n.get("tls") else "none"
    srcs = [{"repo": rp, "star": stars_map.get(rp, "—")} for rp in sorted(n["srcs"])]
    cat = "free" if len(srcs) <= 1 else "public"
    risks = []
    cn_badge = int(n.get("_cn") or 0)
    if cn_badge == 1:
        risks.append({"lv": "lo", "t": "已在中国移动网络用 sing-box 实测 HTTPS 204 通过"})
    if streak <= 1:
        risks.append({"lv": "md", "t": "本轮首次真连通过，还没经过多轮验证"})
    if 0 < speed < 100:
        risks.append({"lv": "md", "t": f"下载约 {int(speed)} KB/s，偏慢"})
    if len(srcs) == 1:
        risks.append({"lv": "hi", "t": "仅 1 个源收录，随时可能失效"})
    if is_cf:
        risks.append({"lv": "lo", "t": "Cloudflare 共享出口，部分网站风控较严"})
    if not risks:
        risks.append({"lv": "lo", "t": "真连 204 通过，延迟与下载正常"})
    yaml = "\n".join(build.clash_proxy_lines(name, n) or [])
    rtts = st.get("rtts") or [rtt]
    jitter = (max(rtts) - min(rtts)) if len(rtts) > 1 else 0
    compats = []
    if n["type"] in ("vless", "vmess", "ss", "trojan"):
        compats = ["Clash", "v2rayN", "v2rayNG", "NekoBox", "sing-box"]
    else:
        compats = ["Mihomo 内核", "sing-box"]
    return {
        "fp": n["fp"],
        "name": name,
        "region": region,
        "city": city,
        "flag": code,
        "bucket": bucket_of(code),
        "note": clean_note(n, region, n["type"], 0),
        "proto": n["type"],
        "cn": cn_badge,
        "compat": compats,
        "cat": cat,
        "catTxt": {"public": "公益聚合", "free": "公开免费"}.get(cat, cat),
        "host": n["server"],
        "port": n["port"],
        "rtt": rtt,
        "jitter": jitter,
        "score": round(rtt + 0.4 * jitter - min(speed, 3000.0) / 600.0, 2),
        "speed": round(speed, 1),
        "streak": streak,
        "isNew": streak <= 1,
        "tls": bool(n.get("tls")),
        "transport": n.get("net") or "tcp",
        "enc": enc,
        "sni": n.get("sni") or n.get("host") or "—",
        "path": n.get("path") or "—",
        "flow": n.get("flow") or "",
        "reality": bool(n.get("pbk")),
        "asn": asn,
        "org": org,
        "ipType": ip_type,
        "isCF": is_cf,
        "exitIP": exit_ip or "—",
        "exitCountry": code if code != "--" else "",
        "first": st.get("first") or now[:16],
        "lastOk": now[11:16],
        "rtts": st.get("rtts") or [rtt],
        "srcs": srcs,
        "risk": risks[:4],
        "raw": n["raw"],
        "yaml": yaml,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry", action="store_true", help="不测活、不写文件")
    ap.add_argument("--limit", type=int, default=0, help="只处理前 N 个去重节点（调试）")
    ap.add_argument("--skip-real", action="store_true", help="调试：跳过 sing-box 真连，用 TCP 结果代替")
    ap.add_argument("--out", default=str(ROOT), help="产物输出目录（默认仓库根目录）")
    args = ap.parse_args()
    out = Path(args.out).resolve()
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""

    cfg, sources = load_sources()
    pcfg = cfg.get("probe", {})
    oc = cfg.get("output", {})
    print(f"== NODARIUM 采集器 == {now_str()}  源 {len(sources)} 个  token={'yes' if token else 'no'}")

    print("[1/6] 抓取…")
    t0 = time.time()
    payloads = {}
    with ThreadPoolExecutor(max_workers=min(8, len(sources) or 1)) as pool:
        futs = {pool.submit(fetch_one, s, token): s for s in sources}
        for fut, s in futs.items():
            text, via, errs = fut.result()
            payloads[s["id"]] = {"text": text, "via": via, "errors": errs}
    meta = {}
    if token:
        with ThreadPoolExecutor(max_workers=6) as pool:
            mf = {pool.submit(fetch_repo_meta, s, token): s for s in sources}
            for fut, s in mf.items():
                try:
                    meta[s["repo"]] = fut.result()
                except Exception:
                    meta[s["repo"]] = None
    ok_src = sum(1 for v in payloads.values() if v["text"])
    print(f"      完成 {ok_src}/{len(sources)} 个源，用时 {time.time()-t0:.1f}s")

    print("[2/6] 解析去重…")
    nodes, stats = collect(sources, payloads)
    # 国内实测种子即使这轮所有上游都暂时没收录，也从 cn_seed.json 补回候选池，避免被无故清掉
    present_fps = {n["fp"] for n in nodes}
    seed_extra = 0
    for fp, sd in load_cn_seeds().items():
        if fp in present_fps:
            continue
        p = parse.parse_line(sd.get("raw") or "")
        if p and p.get("fp") == fp:
            p["srcs"] = {"cn_seed"}
            p["cats"] = {"public"}
            p["country"] = parse.guess_country(p.get("name") or "")
            nodes.append(p)
            present_fps.add(fp)
            seed_extra += 1
    for s in stats:
        flag = "OK " if s["ok"] else "ERR"
        print(f"      [{flag}] {s['id']:13s} via={str(s['via']):8s} 行 {s['lines']:6d} 解析 {s['parsed']:5d}  {s['repo']}"
              + ("" if s["ok"] else "  " + ",".join(s["errors"])))
    print(f"      去重后 {len(nodes)} 个唯一节点" + (f"（含补回国内种子 {seed_extra} 个）" if seed_extra else ""))
    if args.limit:
        nodes = nodes[: args.limit]
        print(f"      --limit → 只取 {len(nodes)} 个")

    if args.dry:
        print("[dry] 跳过测活与写盘")
        return

    print("[3/6] TCP 预筛…")
    t0 = time.time()
    flags = probe.tcp_prefilter(nodes, float(pcfg.get("tcp_timeout", 1.5)),
                                int(pcfg.get("tcp_concurrency", 800)))
    cand = [n for n, ok in zip(nodes, flags) if ok]
    print(f"      TCP 通 {len(cand)}/{len(nodes)}，用时 {time.time()-t0:.1f}s")

    print("[4/6] sing-box 真连测活（204 + 256KB 下载 + 出口）…")
    if args.skip_real:
        results = [{"rtt": 100 + (i % 400), "speed": 999.0, "exit_ip": "", "exit_loc": n["country"]}
                   for i, n in enumerate(cand)]
        print("      [DEV] --skip-real：未走 sing-box，仅调试产物用")
    else:
        t0 = time.time()
        results = probe.real_test(cand, pcfg)
    min_speed = float(pcfg.get("min_speed_kbps", 30))
    passed = []
    slow = 0
    for n, r in zip(cand, results):
        if not r:
            continue
        if float(r.get("speed") or 0) < min_speed:
            slow += 1
            continue
        passed.append((n, r))
    print(f"      真连通过（含下载 ≥{min_speed:g}KB/s）{len(passed)} 个，能连但太慢剔除 {slow} 个")

    print("[5/6] 更新存活档案 / 出口归属…")
    data_dir_out = out / "data"
    state_path = data_dir_out / "state.json"
    old_state = load_json(state_path, {})
    cn_seeds = load_cn_seeds()
    seed_fps = set(cn_seeds)
    now = now_str()
    fresh = {}
    survivors = 0
    for n, r in passed:
        old = old_state.get(n["fp"], {})
        if old:
            survivors += 1
        rtt = int(r.get("rtt") or 0)
        spread = float(r.get("speed") or 0)
        fresh[n["fp"]] = {
            "first": old.get("first") or now[:16],
            "streak": int(old.get("streak", 0)) + 1 if old else 1,
            "rtts": ((old.get("rtts") or [])[-4:] + [rtt])[-5:],
            "last": now,
            "speed": round(spread, 1),
            "exit": r.get("exit_loc") or "",
            "exit_ip": r.get("exit_ip") or "",
        }
    geo = {}
    if not args.skip_real and passed:
        t0 = time.time()
        geo = ip_geo([r.get("exit_ip") for _, r in passed])
        print(f"      出口归属查询 {len(geo)} 个，用时 {time.time()-t0:.1f}s")

    stars_map = {}
    for s in stats:
        m = meta.get(s["repo"])
        stars_map[s["repo"]] = format_stars(m["stars"]) if m else format_stars(
            next((x.get("stars", 0) for x in sources if x["repo"] == s["repo"]), 0))

    # 只保留两种订阅格式都能正确写出的节点；Cloudflare 共享 IP / workers.dev / 非 tcp/ws 传输
    # 经中国移动实测命中率≈0，直接不进候选池，避免把名额全给"境外能连、国内全红"的节点。
    valid = []
    valid_fps = set()

    def add_valid(n, r, st, seed=False, code_override=""):
        fp = n["fp"]
        if fp in valid_fps:
            return
        if not build.singbox_outbound(n, "x") or not build.clash_proxy_lines("x", n):
            return
        tier = 0 if seed else cn_tier(n)
        if tier >= 8:
            return
        info = geo.get(r.get("exit_ip") or "") or {}
        rtt = int(r.get("rtt") or 0)
        rtts = st.get("rtts") or [rtt]
        jitter = (max(rtts) - min(rtts)) if len(rtts) > 1 else 0
        speed = float(r.get("speed") or 0)
        score = round(rtt + 0.4 * jitter - min(speed, 3000.0) / 600.0, 2)
        code = (code_override or r.get("exit_loc") or n.get("country") or "--").upper()
        if code not in parse.COUNTRIES:
            code = n.get("country") if n.get("country") in parse.COUNTRIES else "--"
        valid.append({"n": n, "r": r, "st": st, "code": code, "bucket": bucket_of(code),
                      "score": score, "jitter": jitter,
                      "host": (n.get("server") or "").lower(),
                      "ip": r.get("exit_ip") or "",
                      "asn": info.get("as") or "—",
                      "proto": n.get("type") or "",
                      "seed": bool(seed), "cn_tier": tier})
        valid_fps.add(fp)

    for n, r in passed:
        co = ""
        if n["fp"] in seed_fps:
            sc = (cn_seeds[n["fp"]].get("exit_loc") or "").upper()
            if sc in parse.COUNTRIES:
                co = sc
        add_valid(n, r, fresh.get(n["fp"], {}), seed=n["fp"] in seed_fps, code_override=co)

    # 中国网络实测通过的种子：即使这轮美国机房测活没通过（比如地域屏蔽美国），只要源里还在就保留
    for n in nodes:
        fp = n["fp"]
        if fp not in seed_fps or fp in valid_fps:
            continue
        sd = cn_seeds[fp]
        old = old_state.get(fp, {})
        code = (sd.get("exit_loc") or n.get("country") or "--").upper()
        if code not in parse.COUNTRIES:
            code = n.get("country") if n.get("country") in parse.COUNTRIES else "--"
        st = {"first": old.get("first") or now[:16],
              "streak": max(int(old.get("streak", 0)) + 1, 7),
              "rtts": old.get("rtts") or [900],
              "last": now, "speed": round(float(old.get("speed") or 100.0), 1),
              "exit": code if code != "--" else "", "exit_ip": old.get("exit_ip") or ""}
        r_fake = {"rtt": st["rtts"][-1], "speed": st["speed"], "exit_loc": code if code != "--" else "", "exit_ip": ""}
        add_valid(n, r_fake, st, seed=True, code_override=code)
        if fp in valid_fps:
            fresh[fp] = st
    dead = max(0, len(old_state) - sum(1 for fp in old_state if fp in fresh))
    valid.sort(key=lambda x: (x["score"], -float(x["r"].get("speed") or 0), x["n"]["fp"]))

    full_limit = int(pcfg.get("full_limit", 250))
    best_limit = int(pcfg.get("best_limit", 50))
    best_min = int(pcfg.get("best_min_streak", 6))
    full_quota = pcfg.get("region_quota") or {"asia": 110, "us": 60, "eu": 40, "other": 40}
    best_quota = pcfg.get("best_region_quota") or {"asia": 24, "us": 14, "eu": 8, "other": 4}
    proto_cap = pcfg.get("proto_cap") or {}
    max_host = int(pcfg.get("max_per_host", 1))
    max_ip = int(pcfg.get("max_per_exit_ip", 3))
    max_asn = int(pcfg.get("max_per_asn", 20))

    cn_quota = int(pcfg.get("cn_quota", 170))

    def pick_balanced(pool, total, quota, preselect=None, cn_pick=0):
        """种子优先 + 国内友好候选配额 + 地区配额，带单域名/单出口 IP/单 ASN/协议占比上限。"""
        from collections import Counter
        chosen, chosen_fp = [], set()
        used_host, used_ip, used_asn, used_proto = Counter(), Counter(), Counter(), Counter()
        caps = {p: max(1, int(total * float(v))) for p, v in proto_cap.items()}

        def mark_add(rec):
            fp = rec["n"]["fp"]
            chosen.append(rec)
            chosen_fp.add(fp)
            used_host[rec["host"]] += 1
            if rec["ip"]:
                used_ip[rec["ip"]] += 1
            if rec["asn"] and rec["asn"] != "—":
                used_asn[rec["asn"]] += 1
            used_proto[rec["proto"]] += 1

        def try_add(rec, strict_proto):
            fp = rec["n"]["fp"]
            if len(chosen) >= total or fp in chosen_fp:
                return False
            if max_host and used_host[rec["host"]] >= max_host:
                return False
            if rec["ip"] and used_ip[rec["ip"]] >= max_ip:
                return False
            if rec["asn"] and rec["asn"] != "—" and used_asn[rec["asn"]] >= max_asn:
                return False
            if strict_proto and rec["proto"] in caps and used_proto[rec["proto"]] >= caps[rec["proto"]]:
                return False
            mark_add(rec)
            return True

        for rec in (preselect or []):
            if len(chosen) >= total:
                break
            if rec["n"]["fp"] not in chosen_fp:
                mark_add(rec)

        if cn_pick > len(chosen):
            cn_pool = sorted([r for r in pool if not r.get("seed") and r.get("cn_tier", 9) <= 3],
                             key=lambda r: (r.get("cn_tier", 9), r["score"], r["n"]["fp"]))
            for rec in cn_pool:
                if len(chosen) >= min(total, cn_pick):
                    break
                try_add(rec, False)

        for b in BUCKETS:
            want = int(quota.get(b, 0))
            if want <= 0:
                continue
            got = 0
            for strict in (True, False):
                for rec in pool:
                    if got >= want or len(chosen) >= total:
                        break
                    if rec["bucket"] != b:
                        continue
                    if try_add(rec, strict):
                        got += 1
        for rec in pool:
            if len(chosen) >= total:
                break
            try_add(rec, False)
        return chosen

    seed_pool = [r for r in valid if r.get("seed")]
    full_recs = pick_balanced(valid, full_limit, full_quota, seed_pool, cn_quota)

    # 稳定且唯一的名字：国旗 + 出口地区 + 协议 + fp 前缀
    used = set()
    front_all, pairs_all = [], []
    for rec in full_recs:
        n, r, st, code = rec["n"], rec["r"], rec["st"], rec["code"]
        region = parse.COUNTRIES.get(code, "未知")
        head = f"{parse.flag_emoji(code)} {region} {n['type']}"
        for ln in (4, 5, 6, 8, 16):
            name = f"{head} {n['fp'][:ln]}"
            if name not in used:
                break
        used.add(name)
        n["_cn"] = 1 if rec.get("seed") else (2 if rec.get("cn_tier", 9) <= 2 else 0)
        fe = to_frontend(n, r, st, name, geo, stars_map, now)
        front_all.append(fe)
        pairs_all.append((name, n))
        rec["name"] = name
    front = front_all
    for i, f in enumerate(front, 1):
        f["id"] = i

    best_pool = [rec for rec in full_recs if rec.get("seed") or int(rec["st"].get("streak", 1)) >= best_min]
    best_seeds = [rec for rec in best_pool if rec.get("seed")]
    best_recs = pick_balanced(best_pool, min(best_limit, len(full_recs)), best_quota, best_seeds, min(best_limit, len(best_seeds) + 17)) if best_pool else []
    if len(best_recs) < 10:
        best_recs = pick_balanced(list(full_recs), min(best_limit, len(full_recs)), best_quota, best_seeds, min(best_limit, len(best_seeds) + 17))
    best_names = {rec["name"] for rec in best_recs}
    for f in front:
        f["isBest"] = f["name"] in best_names
    full_pairs = pairs_all
    best_pairs = [(rec["name"], rec["n"]) for rec in best_recs]

    buckets_front = {b: sum(1 for f in front if f.get("bucket") == b) for b in BUCKETS}
    proto_front = {}
    for f in front:
        proto_front[f["proto"]] = proto_front.get(f["proto"], 0) + 1
    regions_map = {}
    for f in front:
        key = f["flag"] if f["flag"] and f["flag"] != "--" else "??"
        item = regions_map.setdefault(key, {"flag": f["flag"] or "🏳", "region": f["region"] or "未知",
                                            "bucket": f.get("bucket") or "other", "count": 0})
        item["count"] += 1
    regions_list = sorted(regions_map.values(), key=lambda x: -x["count"])

    avg = round(sum(f["rtt"] for f in front) / max(1, len(front)))
    added = sum(1 for f in front if f["isNew"])
    stats_page = {"full": len(front), "best": len(best_pairs), "avg": avg, "added": added,
                  "passed": len(passed), "dedup": len(nodes), "tcp": len(cand), "tested": len(passed) + slow,
                  "sources_ok": ok_src, "sources_total": len(sources),
                  "buckets": buckets_front, "protocols": proto_front, "bestMin": best_min,
                  "cnSeeds": sum(1 for f in front if f.get("cn") == 1),
                  "intervalHours": int(cfg.get("interval_hours", 3))}
    print(f"      全量 {len(front)} / 精选 {len(best_pairs)} / 平均 {avg}ms / 新增 {added} / 剔除旧节点 {dead}")
    print(f"      地区分布 {buckets_front} / 协议 {proto_front}")

    print("[6/6] 生成产物…")
    sub = out / "sub"
    data_dir_out.mkdir(parents=True, exist_ok=True)
    sub.mkdir(parents=True, exist_ok=True)
    build.write_clash(sub / "clash.yaml", full_pairs)
    build.write_clash(sub / "clash-best.yaml", best_pairs)
    build.write_base64(sub / "base64.txt", full_pairs)
    build.write_base64(sub / "base64-best.txt", best_pairs)
    build.write_singbox(sub / "singbox.json", full_pairs)
    build.write_singbox(sub / "singbox-best.json", best_pairs)
    # 分地区订阅（亚/美/欧 × 全量/精选 × 三种格式）
    for b in ("asia", "us", "eu"):
        fb = [pair for rec, pair in zip(full_recs, full_pairs) if rec["bucket"] == b]
        bb = [pair for rec, pair in zip(best_recs, best_pairs) if rec["bucket"] == b]
        build.write_clash(sub / f"clash-{b}.yaml", fb)
        build.write_base64(sub / f"base64-{b}.txt", fb)
        build.write_singbox(sub / f"singbox-{b}.json", fb)
        build.write_clash(sub / f"clash-{b}-best.yaml", bb)
        build.write_base64(sub / f"base64-{b}-best.txt", bb)
        build.write_singbox(sub / f"singbox-{b}-best.json", bb)

    # 日志
    log_path = data_dir_out / "log.json"
    log_hist = load_json(log_path, [])
    if not isinstance(log_hist, list):
        log_hist = []
    log_hist.insert(0, {"t": now[11:], "add": added, "drop": dead, "keep": len(front)})
    log_hist = log_hist[:12]
    log_path.write_text(json.dumps(log_hist, ensure_ascii=False), encoding="utf-8")
    kept_state = {f["fp"]: fresh[f["fp"]] for f in front if f["fp"] in fresh}
    state_path.write_text(json.dumps(kept_state, ensure_ascii=False), encoding="utf-8")

    # 每源贡献（按最终全量节点统计）
    contrib = {}
    for f in front:
        for s in f["srcs"]:
            contrib[s["repo"]] = contrib.get(s["repo"], 0) + 1
    page_sources, page_srcdrop = [], []
    for s in stats:
        m = meta.get(s["repo"]) or {}
        stars = stars_map.get(s["repo"], "—")
        c = contrib.get(s["repo"], 0)
        if s["ok"]:
            kind = "抓取正常"
            desc = f"经 {s['via']} 抓取 · 解析 {s['parsed']} 行 · 全量贡献 {c} 条"
        else:
            kind = "抓取失败"
            desc = "抓取失败：" + ",".join(s["errors"][:3])
        page_sources.append({"repo": s["repo"], "star": stars, "kind": kind, "desc": desc,
                             "contrib": c, "last": m.get("pushed", "")})
        page_srcdrop.append({"repo": s["repo"], "add": c, "drop": max(0, s["parsed"] - c)})
    page_sources.sort(key=lambda x: -x["contrib"])

    payload = {
        "updated": now,
        "stats": stats_page,
        "sources": page_sources,
        "log": log_hist,
        "srcdrop": page_srcdrop,
        "regions": regions_list,
        "funnel": {"dedup": len(nodes), "tcp": len(cand), "tested": len(passed) + slow,
                   "passed": len(passed), "full": len(front)},
    }
    build.write_nodes_json(data_dir_out / "nodes.json", front, payload)
    (data_dir_out / "nodes.js").write_text(
        "window.__NODES__ = " + json.dumps(payload | {"nodes": front}, ensure_ascii=False) + ";",
        encoding="utf-8")

    tpl = ROOT / "web" / "index.html"
    if tpl.exists():
        user = oc.get("user", "USERNAME")
        base = oc.get("base_url", f"https://{user}.github.io/nodes")
        mirror = oc.get("mirror_base", "")
        html = tpl.read_text(encoding="utf-8")
        html = html.replace("https://USERNAME.github.io/nodes", base).replace("USERNAME", user)
        html = html.replace("__MIRROR_BASE__", mirror)
        (out / "index.html").write_text(html, encoding="utf-8")
        print(f"      index.html 已生成（{user}）")

    print(f"完成：全量 {len(front)} 条 / 精选 {len(best_pairs)} 条 / 平均 {avg}ms")


if __name__ == "__main__":
    main()
