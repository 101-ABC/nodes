"""把真连测活通过的节点写成 Clash / base64 / sing-box 三类订阅（全量 + 精选）。

只用标准库。Clash / sing-box 的协议字段在这里一次性补齐：
vless flow / reality、vmess alterId/cipher、ws host/path/early-data、grpc、
httpupgrade、h2、hy2 obfs、tuic 等。
"""
import base64
import json
from pathlib import Path

CLASH_TEST_URL = "http://www.gstatic.com/generate_204"

_VMESS_SECURITY = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}
_FPS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}


def _q(s) -> str:
    return json.dumps(str(s), ensure_ascii=False)


def _fp(n, default="chrome"):
    f = (n.get("fp") or "").strip().lower()
    return f if f in _FPS else default


def _alpn_list(n):
    if not n.get("alpn"):
        return None
    vals = [x.strip() for x in str(n["alpn"]).split(",") if x.strip()]
    return vals or None


# ---------------- sing-box ----------------

def singbox_outbound(n: dict, tag: str):
    """节点 -> sing-box outbound 字典；字段不全或协议不支持时返回 None。"""
    t = n.get("type")
    if t not in ("vless", "vmess", "trojan", "ss", "hysteria2", "tuic"):
        return None
    if not n.get("server") or not n.get("port") or not n.get("secret"):
        return None
    o = {"type": "shadowsocks" if t == "ss" else t, "tag": tag,
         "server": n["server"], "server_port": int(n["port"])}

    if t == "vless":
        o["uuid"] = n["secret"]
        flow = n.get("flow") or ""
        if flow == "xtls-rprx-vision" and n.get("tls") and (n.get("net") or "tcp") == "tcp":
            o["flow"] = flow
    elif t == "vmess":
        o["uuid"] = n["secret"]
        scy = (n.get("cipher") or "auto").lower()
        o["security"] = scy if scy in _VMESS_SECURITY else "auto"
        o["alter_id"] = int(n.get("aid") or 0)
    elif t == "trojan":
        o["password"] = n["secret"]
    elif t == "ss":
        if not n.get("cipher"):
            return None
        o["method"] = n["cipher"]
        o["password"] = n["secret"]
    elif t == "hysteria2":
        o["password"] = n["secret"]
        obfs = (n.get("obfs") or "").lower()
        if obfs:
            if obfs != "salamander" or not n.get("obfs_pwd"):
                return None
            o["obfs"] = {"type": "salamander", "password": n["obfs_pwd"]}
    elif t == "tuic":
        sec = n["secret"]
        if ":" not in sec:
            return None
        uid, _, pwd = sec.partition(":")
        if not uid or not pwd:
            return None
        o["uuid"] = uid
        o["password"] = pwd
        o["congestion_control"] = "bbr"
        o["udp_relay_mode"] = "native"

    # TLS
    need_tls = bool(n.get("tls")) or t in ("trojan", "hysteria2", "tuic")
    if need_tls and t in ("vless", "vmess", "trojan", "hysteria2", "tuic"):
        sni = n.get("sni") or n.get("host") or n["server"]
        tls = {"enabled": True, "server_name": sni, "insecure": bool(n.get("insecure"))}
        alpn = _alpn_list(n)
        if alpn:
            tls["alpn"] = alpn
        elif t in ("hysteria2", "tuic"):
            tls["alpn"] = ["h3"]
        if t == "vless" and n.get("pbk"):
            tls["utls"] = {"enabled": True, "fingerprint": _fp(n)}
            tls["reality"] = {"enabled": True, "public_key": n["pbk"], "short_id": n.get("sid") or ""}
        elif n.get("fp"):
            tls["utls"] = {"enabled": True, "fingerprint": _fp(n)}
        o["tls"] = tls

    # transport（只对 vless/vmess/trojan）
    if t in ("vless", "vmess", "trojan"):
        net = (n.get("net") or "tcp").lower()
        path = n.get("path") or ""
        host = n.get("host") or n.get("sni") or n["server"]
        if net == "ws":
            tr = {"type": "ws", "path": path or "/", "headers": {"Host": host}}
            if int(n.get("ed") or 0) > 0:
                tr["max_early_data"] = int(n["ed"])
                tr["early_data_header_name"] = n.get("eh") or "Sec-WebSocket-Protocol"
            o["transport"] = tr
        elif net == "grpc":
            o["transport"] = {"type": "grpc", "service_name": (path or "").strip("/")}
        elif net == "httpupgrade":
            o["transport"] = {"type": "httpupgrade", "path": path or "/", "host": host}
        elif net in ("http", "h2"):
            o["transport"] = {"type": "http", "path": path or "/", "host": [host]}
    return o


def write_singbox(path: Path, items):
    """items: [(name, node)] 已按优先级排序。"""
    outs = []
    names = []
    for name, n in items:
        ob = singbox_outbound(n, name)
        if ob:
            outs.append(ob)
            names.append(name)
    if not names:
        path.write_text(json.dumps({"outbounds": [{"type": "direct", "tag": "direct"}]}, ensure_ascii=False, indent=1),
                        encoding="utf-8")
        return
    auto = names[:14]
    outbounds = [
        {"type": "selector", "tag": "节点选择", "outbounds": ["自动选择"] + names + ["direct"]},
        {"type": "urltest", "tag": "自动选择", "outbounds": auto,
         "url": CLASH_TEST_URL, "interval": "5m", "tolerance": 60},
    ] + outs + [{"type": "direct", "tag": "direct"}]
    data = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": outbounds,
        "route": {"final": "节点选择"},
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


# ---------------- Clash / Mihomo ----------------

def clash_proxy_lines(name: str, n: dict):
    """节点 -> Clash YAML 代理条目（多行字符串列表）；无法写出时返回 None。"""
    t = n.get("type")
    if t not in ("vless", "vmess", "trojan", "ss", "hysteria2", "tuic"):
        return None
    if not n.get("server") or not n.get("port") or not n.get("secret"):
        return None
    L = [f"  - name: {_q(name)}", f"    type: {t}",
         f"    server: {_q(n['server'])}", f"    port: {int(n['port'])}"]
    net = (n.get("net") or "tcp").lower()
    path = n.get("path") or ""
    host = n.get("host") or n.get("sni") or n["server"]
    sni = n.get("sni") or n.get("host") or n["server"]

    def transport_lines():
        out = []
        if net == "ws":
            out.append("    network: ws")
            out.append("    ws-opts:")
            out.append(f"      path: {_q(path or '/')}")
            out.append("      headers:")
            out.append(f"        Host: {_q(host)}")
            if int(n.get("ed") or 0) > 0:
                out.append(f"      max-early-data: {int(n['ed'])}")
                out.append(f"      early-data-header-name: {_q(n.get('eh') or 'Sec-WebSocket-Protocol')}")
        elif net == "grpc":
            out.append("    network: grpc")
            out.append("    grpc-opts:")
            out.append(f"      grpc-service-name: {_q((path or '').strip('/'))}")
        elif net == "httpupgrade":
            out.append("    network: ws")
            out.append("    ws-opts:")
            out.append(f"      path: {_q(path or '/')}")
            out.append("      headers:")
            out.append(f"        Host: {_q(host)}")
            out.append("      v2ray-http-upgrade: true")
        elif net in ("http", "h2"):
            out.append("    network: h2")
            out.append("    h2-opts:")
            out.append(f"      path: {_q(path or '/')}")
            out.append("      host:")
            out.append(f"        - {_q(host)}")
        return out

    if t == "ss":
        if not n.get("cipher"):
            return None
        L.append(f"    cipher: {_q(n['cipher'])}")
        L.append(f"    password: {_q(n['secret'])}")
        L.append("    udp: true")
    elif t == "trojan":
        L.append(f"    password: {_q(n['secret'])}")
        L.append("    udp: true")
        L.append(f"    sni: {_q(sni)}")
        L.append("    skip-cert-verify: false")
        L += transport_lines()
    elif t == "hysteria2":
        L.append(f"    password: {_q(n['secret'])}")
        L.append(f"    sni: {_q(sni)}")
        L.append("    skip-cert-verify: " + ("true" if n.get("insecure") else "false"))
        obfs = (n.get("obfs") or "").lower()
        if obfs:
            if obfs != "salamander" or not n.get("obfs_pwd"):
                return None
            L.append("    obfs: salamander")
            L.append(f"    obfs-password: {_q(n['obfs_pwd'])}")
        alpn = _alpn_list(n) or ["h3"]
        L.append("    alpn: [" + ", ".join(_q(a) for a in alpn) + "]")
    elif t == "tuic":
        sec = n["secret"]
        if ":" not in sec:
            return None
        uid, _, pwd = sec.partition(":")
        if not uid or not pwd:
            return None
        L.append(f"    uuid: {_q(uid)}")
        L.append(f"    password: {_q(pwd)}")
        L.append(f"    sni: {_q(sni)}")
        L.append("    alpn: [\"h3\"]")
        L.append("    congestion-controller: bbr")
        L.append("    udp-relay-mode: native")
        L.append("    skip-cert-verify: " + ("true" if n.get("insecure") else "false"))
    elif t == "vless":
        L.append(f"    uuid: {_q(n['secret'])}")
        L.append("    udp: true")
        if n.get("tls"):
            L.append("    tls: true")
            L.append(f"    servername: {_q(sni)}")
            if n.get("pbk"):
                L.append(f"    client-fingerprint: {_q(_fp(n))}")
                L.append("    reality-opts:")
                L.append(f"      public-key: {_q(n['pbk'])}")
                L.append(f"      short-id: {_q(n.get('sid') or '')}")
            elif n.get("fp"):
                L.append(f"    client-fingerprint: {_q(_fp(n))}")
            L.append("    skip-cert-verify: false")
        flow = n.get("flow") or ""
        if flow == "xtls-rprx-vision" and n.get("tls") and net == "tcp":
            L.append("    flow: xtls-rprx-vision")
        L += transport_lines()
    elif t == "vmess":
        L.append(f"    uuid: {_q(n['secret'])}")
        L.append(f"    alterId: {int(n.get('aid') or 0)}")
        scy = (n.get("cipher") or "auto").lower()
        L.append(f"    cipher: {_q(scy if scy in _VMESS_SECURITY else 'auto')}")
        L.append("    udp: true")
        if n.get("tls"):
            L.append("    tls: true")
            L.append(f"    servername: {_q(sni)}")
            L.append("    skip-cert-verify: false")
        L += transport_lines()
    return L


def write_clash(path: Path, items, test_url: str = CLASH_TEST_URL):
    """items: [(name, node)]，已按优先级排序。写一份可直接导入的完整 Clash/Mihomo 配置。"""
    body = []
    names = []
    for name, n in items:
        ls = clash_proxy_lines(name, n)
        if ls:
            body.append("\n".join(ls))
            names.append(name)
    if not names:
        path.write_text("# 本轮没有真连通过的节点\n", encoding="utf-8")
        return
    top = names[:14]
    join_top = "\n".join(f"      - {_q(x)}" for x in top)
    join_all = "\n".join(f"      - {_q(x)}" for x in names)
    head = [
        "# NODARIUM 自动生成，请勿手改（真连 204 测活通过）",
        "mixed-port: 7890",
        "allow-lan: false",
        "bind-address: '*'",
        "mode: rule",
        "log-level: warning",
        "ipv6: false",
        "",
        "proxies:",
    ]
    groups = [
        "",
        "proxy-groups:",
        '  - name: "自动选择"',
        "    type: url-test",
        f"    url: {_q(test_url)}",
        "    interval: 300",
        "    tolerance: 60",
        "    proxies:",
        join_top,
        '  - name: "故障转移"',
        "    type: fallback",
        f"    url: {_q(test_url)}",
        "    interval: 300",
        "    proxies:",
        join_top,
        '  - name: "手动选择"',
        "    type: select",
        "    proxies:",
        '      - "自动选择"',
        '      - "故障转移"',
        join_all,
        "",
        "rules:",
        "  - GEOIP,CN,DIRECT",
        "  - MATCH,自动选择",
        "",
    ]
    path.write_text("\n".join(head) + "\n" + "\n".join(body) + "\n" + "\n".join(groups), encoding="utf-8")


def write_base64(path: Path, items):
    links = [n["raw"] for _, n in items if n.get("raw")]
    path.write_text(base64.b64encode("\n".join(links).encode("utf-8")).decode(), encoding="utf-8")


def write_nodes_json(path: Path, nodes, meta: dict):
    path.write_text(json.dumps(meta | {"nodes": nodes}, ensure_ascii=False, indent=1), encoding="utf-8")
