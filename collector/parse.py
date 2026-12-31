"""订阅文本 -> 标准化节点对象。只用标准库。

支持：vless / vmess / trojan / ss / hysteria2(hy2) / tuic。
解析出 Clash/Mihomo、sing-box 订阅和真连测活都够用的完整参数。
"""
import base64
import binascii
import hashlib
import json
import re
import urllib.parse

SUPPORTED = ("vmess", "vless", "trojan", "ss", "hysteria2", "tuic")
ALIAS = {"hy2": "hysteria2"}


def b64d(s: str) -> str:
    s = (s or "").strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "ignore")
    except (binascii.Error, ValueError):
        return ""


def split_lines(payload: str):
    """源内容可能是明文链接，也可能是整段 base64（可能带 # 注释头）。"""
    payload = (payload or "").strip().lstrip("\ufeff")
    if not payload:
        return []
    if "://" not in payload:
        out = b64d(payload)
        if "://" in out:
            return out.splitlines()
    return payload.splitlines()


def _int(v, default=0):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def _mk(type_, server, port, secret, name="", **kw):
    if not server or port is None:
        return None
    server = str(server).strip().strip("[]")
    if not server or any(c.isspace() for c in server):
        return None
    port = _int(port, 0)
    if not (0 < port < 65536):
        return None
    secret = (secret or "").strip()
    if not secret:
        return None
    net = (kw.get("net") or "tcp").lower().strip()
    if net in ("", "none", "raw"):
        net = "tcp"
    if net == "websocket":
        net = "ws"
    n = {
        "type": type_,
        "server": server,
        "port": port,
        "secret": secret,
        "name": (name or "").strip(),
        "net": net,
        "path": kw.get("path") or "",
        "host": kw.get("host") or "",
        "sni": kw.get("sni") or "",
        "tls": bool(kw.get("tls", False)),
        "cipher": kw.get("cipher") or "",
        "flow": kw.get("flow") or "",
        "pbk": kw.get("pbk") or "",
        "sid": kw.get("sid") or "",
        "fp": kw.get("fp") or "",
        "alpn": kw.get("alpn") or "",
        "aid": _int(kw.get("aid"), 0),
        "obfs": kw.get("obfs") or "",
        "obfs_pwd": kw.get("obfs_pwd") or "",
        "insecure": bool(kw.get("insecure", False)),
        "ed": _int(kw.get("ed"), 0),
        "eh": kw.get("eh") or "",
        "extra": kw.get("extra") or {},
    }
    if n["flow"] not in ("", "xtls-rprx-vision"):
        n["flow"] = ""
    return n


def _qs(url) -> dict:
    try:
        return {k: v[-1] for k, v in urllib.parse.parse_qs(url.query, keep_blank_values=True).items()}
    except Exception:
        return {}


def parse_vmess(link: str):
    body = b64d(link[8:].strip())
    if not body:
        return None
    try:
        j = json.loads(body)
    except json.JSONDecodeError:
        return None
    if not isinstance(j, dict):
        return None
    net = (j.get("net") or "tcp").lower()
    vtype = (j.get("type") or "none").lower()
    if net == "tcp" and vtype in ("http", "h2"):
        net = "http" if vtype == "http" else "h2"
    return _mk(
        "vmess", j.get("add"), j.get("port"), j.get("id"), j.get("ps", ""),
        net=net, path=j.get("path", "") or "",
        host=j.get("host", "") or "",
        sni=j.get("sni", "") or j.get("host", "") or "",
        tls=(str(j.get("tls", "")).lower() == "tls"),
        cipher=j.get("scy") or "auto",
        aid=j.get("aid", 0),
        alpn=j.get("alpn", "") or "",
        fp=j.get("fp", "") or "",
        extra={"scy": j.get("scy") or "auto", "type": vtype},
    )


def parse_url(link: str):
    try:
        u = urllib.parse.urlsplit(link)
        scheme = ALIAS.get(u.scheme.lower(), u.scheme.lower())
        if scheme not in SUPPORTED:
            return None
        host, port = u.hostname, u.port
    except ValueError:
        return None
    if scheme not in ("vless", "trojan", "hysteria2", "tuic"):
        return None
    q = _qs(u)
    name = urllib.parse.unquote(u.fragment or "")
    user = urllib.parse.unquote(u.username or "")
    pwd = urllib.parse.unquote(u.password or "")
    if scheme == "tuic":
        secret = f"{user}:{pwd}" if pwd else user
    else:
        secret = user
    net = q.get("type") or q.get("net") or ("udp" if scheme in ("hysteria2", "tuic") else "tcp")
    if net == "tcp" and q.get("headerType", "").lower() in ("http",):
        net = "http"
    path = q.get("path", "")
    if net == "grpc":
        path = q.get("serviceName") or q.get("service_name") or path
    path = urllib.parse.unquote(path) if path else ""
    hosthdr = q.get("host", "") or ""
    sni = q.get("sni") or q.get("peer") or (q.get("host", "") if scheme in ("vless", "vmess") else "") or ""
    security = (q.get("security") or q.get("tls") or "").lower()
    tls = security in ("tls", "reality", "xtls") or scheme in ("trojan", "hysteria2", "tuic")
    if security == "none" and scheme not in ("trojan", "hysteria2", "tuic"):
        tls = False
    insecure = (q.get("insecure", "").lower() in ("1", "true")) or (q.get("allowInsecure", "").lower() in ("1", "true"))
    pbk = q.get("pbk") or q.get("public-key") or q.get("publicKey") or ""
    if security == "reality" and not pbk:
        return None
    flow = q.get("flow", "")
    return _mk(
        scheme, host, port, secret, name,
        net=net, path=path, host=hosthdr, sni=sni,
        tls=tls, cipher=q.get("encryption", "") if scheme == "vless" else "",
        flow=flow if scheme == "vless" else "",
        pbk=pbk, sid=q.get("sid", ""), fp=q.get("fp") or q.get("fingerprint") or "",
        alpn=q.get("alpn", ""),
        obfs=q.get("obfs", ""), obfs_pwd=q.get("obfs-password", "") or q.get("obfs_password", ""),
        insecure=insecure,
        ed=q.get("ed", 0), eh=q.get("eh", ""),
        extra=q,
    )


def _split_hostport(hostpart: str):
    hostpart = hostpart.split("?")[0].split("/")[0].strip()
    if hostpart.startswith("["):
        host, _, port = hostpart[1:].rpartition("]:")
    else:
        host, _, port = hostpart.rpartition(":")
    return host, port


def parse_ss(link: str):
    body = link[5:].strip()
    name = ""
    if "#" in body:
        body, _, frag = body.partition("#")
        name = urllib.parse.unquote(frag)
    if "?" in body:
        body, _, q = body.partition("?")
        if "plugin=" in q:
            return None  # 带插件的 ss 暂不收录，避免配置写错连不上
    if "@" in body:
        cred, _, hostpart = body.rpartition("@")
        cred = urllib.parse.unquote(cred)
        if ":" not in cred:
            cred = b64d(cred)
        cipher, _, pwd = cred.partition(":")
        host, port = _split_hostport(hostpart)
        return _mk("ss", host, port, pwd, name, cipher=cipher, net="tcp")
    plain = b64d(urllib.parse.unquote(body))
    if "@" not in plain:
        return None
    cred, _, hostpart = plain.rpartition("@")
    cipher, _, pwd = cred.partition(":")
    host, port = _split_hostport(hostpart)
    return _mk("ss", host, port, pwd, name, cipher=cipher, net="tcp")


_PRIVATE = re.compile(r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|localhost$|::1$)", re.I)


def parse_line(line: str):
    line = (line or "").strip().lstrip("\ufeff")
    if not line or line.startswith("#") or line.startswith("//"):
        return None
    low = line.lower()
    try:
        if low.startswith("vmess://"):
            n = parse_vmess(line)
        elif low.startswith("ss://"):
            n = parse_ss(line)
        elif low.startswith(("vless://", "trojan://", "hysteria2://", "hy2://", "tuic://")):
            n = parse_url(line)
        else:
            return None
    except Exception:
        return None
    if not n:
        return None
    if _PRIVATE.match(n["server"]):
        return None
    if n["type"] == "tuic" and ":" not in n["secret"]:
        return None
    n["raw"] = line
    n["fp"] = fingerprint(n)
    return n


def fingerprint(n: dict) -> str:
    key = "|".join(str(n.get(k, "")) for k in (
        "type", "server", "port", "secret", "net", "path", "sni", "pbk", "sid", "flow"
    ))
    return hashlib.sha1(key.lower().encode()).hexdigest()[:16]


# ---------- 地区识别 ----------

COUNTRIES = {
    "HK": "香港", "TW": "台湾", "JP": "日本", "SG": "新加坡", "US": "美国", "KR": "韩国",
    "GB": "英国", "UK": "英国", "DE": "德国", "NL": "荷兰", "RU": "俄罗斯", "FR": "法国",
    "CA": "加拿大", "AU": "澳大利亚", "IN": "印度", "TR": "土耳其", "BR": "巴西",
    "VN": "越南", "TH": "泰国", "MY": "马来西亚", "PH": "菲律宾", "ID": "印尼",
    "AE": "阿联酋", "IT": "意大利", "ES": "西班牙", "SE": "瑞典", "CH": "瑞士",
    "PL": "波兰", "UA": "乌克兰", "FI": "芬兰", "NO": "挪威", "IE": "爱尔兰",
    "AT": "奥地利", "BE": "比利时", "DK": "丹麦", "CZ": "捷克", "RO": "罗马尼亚",
    "LT": "立陶宛", "LV": "拉脱维亚", "EE": "爱沙尼亚", "CL": "智利", "AR": "阿根廷",
    "ZA": "南非", "MX": "墨西哥", "KZ": "哈萨克斯坦", "SA": "沙特", "IL": "以色列",
    "NZ": "新西兰", "PT": "葡萄牙", "GR": "希腊", "HU": "匈牙利", "BG": "保加利亚",
    "MO": "澳门", "LU": "卢森堡", "MD": "摩尔多瓦", "IS": "冰岛", "CY": "塞浦路斯",
    "HR": "克罗地亚", "RS": "塞尔维亚", "SK": "斯洛伐克", "SI": "斯洛文尼亚",
    "PK": "巴基斯坦", "BD": "孟加拉国", "LK": "斯里兰卡", "NP": "尼泊尔", "MN": "蒙古",
    "KH": "柬埔寨", "LA": "老挝", "MM": "缅甸", "BN": "文莱", "QA": "卡塔尔",
    "KW": "科威特", "OM": "阿曼", "BH": "巴林", "JO": "约旦", "EG": "埃及",
    "NG": "尼日利亚", "KE": "肯尼亚", "MA": "摩洛哥", "TN": "突尼斯", "DZ": "阿尔及利亚",
    "CO": "哥伦比亚", "PE": "秘鲁", "VE": "委内瑞拉", "EC": "厄瓜多尔", "UY": "乌拉圭",
    "PY": "巴拉圭", "BO": "玻利维亚", "CR": "哥斯达黎加", "PA": "巴拿马", "GT": "危地马拉",
    "PR": "波多黎各", "DO": "多米尼加", "CU": "古巴", "BY": "白俄罗斯", "GE": "格鲁吉亚",
    "AM": "亚美尼亚", "AZ": "阿塞拜疆", "UZ": "乌兹别克斯坦", "KG": "吉尔吉斯斯坦",
    "IR": "伊朗", "IQ": "伊拉克", "SY": "叙利亚", "LB": "黎巴嫩", "AF": "阿富汗",
}

FLAG_EMOJI = {
    "HK": "🇭🇰", "TW": "🇹🇼", "JP": "🇯🇵", "SG": "🇸🇬", "US": "🇺🇸", "KR": "🇰🇷",
    "GB": "🇬🇧", "DE": "🇩🇪", "NL": "🇳🇱", "RU": "🇷🇺", "FR": "🇫🇷", "CA": "🇨🇦",
    "AU": "🇦🇺", "IN": "🇮🇳", "TR": "🇹🇷", "BR": "🇧🇷", "VN": "🇻🇳", "TH": "🇹🇭",
    "MY": "🇲🇾", "PH": "🇵🇭", "ID": "🇮🇩", "AE": "🇦🇪", "IT": "🇮🇹", "ES": "🇪🇸",
    "SE": "🇸🇪", "CH": "🇨🇭", "PL": "🇵🇱", "UA": "🇺🇦", "FI": "🇫🇮", "NO": "🇳🇴",
    "IE": "🇮🇪", "AT": "🇦🇹", "BE": "🇧🇪", "DK": "🇩🇰", "CZ": "🇨🇿", "RO": "🇷🇴",
    "LT": "🇱🇹", "LV": "🇱🇻", "EE": "🇪🇪", "CL": "🇨🇱", "AR": "🇦🇷", "ZA": "🇿🇦",
    "MX": "🇲🇽", "KZ": "🇰🇿", "SA": "🇸🇦", "IL": "🇮🇱", "NZ": "🇳🇿", "PT": "🇵🇹",
    "GR": "🇬🇷", "HU": "🇭🇺", "BG": "🇧🇬", "MO": "🇲🇴", "LU": "🇱🇺", "MD": "🇲🇩",
    "IS": "🇮🇸", "CY": "🇨🇾", "HR": "🇭🇷", "RS": "🇷🇸", "SK": "🇸🇰", "SI": "🇸🇮",
}

CITY_WORDS = {
    "tokyo": "JP", "osaka": "JP", "singapore": "SG", "hongkong": "HK", "hong kong": "HK",
    "taipei": "TW", "seoul": "KR", "los angeles": "US", "san jose": "US", "seattle": "US",
    "new york": "US", "frankfurt": "DE", "london": "GB", "amsterdam": "NL",
    "moscow": "RU", "paris": "FR", "toronto": "CA", "sydney": "AU", "mumbai": "IN",
    "istanbul": "TR", "sao paulo": "BR", "hanoi": "VN", "bangkok": "TH", "jakarta": "ID",
    "dubai": "AE", "milan": "IT", "madrid": "ES", "stockholm": "SE", "zurich": "CH",
    "warsaw": "PL", "kyiv": "UA", "helsinki": "FI", "oslo": "NO", "dublin": "IE",
    "vienna": "AT", "brussels": "BE", "copenhagen": "DK", "prague": "CZ",
}


def guess_country(name: str) -> str:
    if not name:
        return "--"
    for emoji, code in FLAG_EMOJI.items():
        if emoji in name:
            return code
    low = name.lower()
    for word, code in CITY_WORDS.items():
        if word in low:
            return code
    m = re.search(r"(?:^|[^A-Za-z])([A-Z]{2})(?:[^A-Za-z]|$)", name)
    if m and m.group(1) in COUNTRIES:
        return m.group(1)
    for code, cn in COUNTRIES.items():
        if cn in name:
            return code
    return "--"


def flag_emoji(code: str) -> str:
    code = (code or "").upper()
    if len(code) == 2 and code.isalpha():
        return chr(ord(code[0]) + 127397) + chr(ord(code[1]) + 127397)
    return "🏳"
