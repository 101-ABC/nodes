"""TCP 预筛 + sing-box 真连测活（204 / 轻量下载 / 出口识别）。

只用标准库：sing-box 二进制负责把代理协议跑通，curl 负责发一个真实 HTTP 请求。
"""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import build

CURL = shutil.which("curl") or "curl"


async def _tcp_one(host: str, port: int, timeout: float, sem: asyncio.Semaphore):
    async with sem:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            return True
        except Exception:
            return False
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass


def tcp_prefilter(nodes, timeout: float = 1.5, concurrency: int = 800):
    """返回与 nodes 同序的 bool 列表：端口能连上才进入真连测活。"""
    if not nodes:
        return []

    async def run():
        sem = asyncio.Semaphore(concurrency)
        return await asyncio.gather(*[
            _tcp_one(n["server"], int(n["port"]), timeout, sem) for n in nodes
        ])

    return asyncio.run(run())


def _run_curl(args, timeout):
    try:
        r = subprocess.run([CURL, "-sS", "--max-time", str(timeout)] + args,
                           capture_output=True, text=True, timeout=timeout + 4)
        return r.stdout.strip(), r.returncode
    except Exception:
        return "", -1


def _test_one(port: int, cfg: dict):
    """经本地 sing-box 端口实测一个节点：204 成功才算活，再测轻量下载和出口。"""
    proxy = f"127.0.0.1:{port}"
    test_url = cfg.get("test_url") or "http://www.gstatic.com/generate_204"
    timeout = float(cfg.get("test_timeout", 8))
    devnull = os.devnull
    ok = False
    rtt = 0
    for _ in range(2):  # 失败重试一次，减少抖动误杀
        out, rc = _run_curl(["-o", devnull, "-w", "%{http_code} %{time_total}",
                             "--socks5-hostname", proxy, test_url], timeout)
        parts = out.split()
        if rc == 0 and len(parts) >= 2 and parts[0] == "204":
            try:
                rtt = max(1, int(float(parts[1]) * 1000))
            except ValueError:
                rtt = 1
            ok = True
            break
    if not ok:
        return None

    # 轻量下载测速：256KB；cloudflare 不通时换 cachefly
    speed_kbps = 0.0
    size_param = int(cfg.get("speed_bytes", 262144))
    st = float(cfg.get("speed_timeout", 10))
    for url in (f"https://speed.cloudflare.com/__down?bytes={size_param}",
                "http://cachefly.cachefly.net/256kb.test"):
        out, rc = _run_curl(["-o", devnull, "-w", "%{http_code} %{speed_download} %{size_download}",
                             "--socks5-hostname", proxy, url], st)
        parts = out.split()
        if rc == 0 and len(parts) >= 3 and parts[0] == "200":
            try:
                got = float(parts[2])
                sd = float(parts[1])
            except ValueError:
                continue
            if got >= 100 * 1024 and sd > 0:
                speed_kbps = round(sd / 1024, 1)
                break

    # 出口 IP / 国家
    exit_ip = ""
    exit_loc = ""
    out, rc = _run_curl(["--socks5-hostname", proxy, "https://www.cloudflare.com/cdn-cgi/trace"], 8)
    if rc == 0 and "ip=" in out:
        for line in out.splitlines():
            if line.startswith("ip="):
                exit_ip = line[3:].strip()
            elif line.startswith("loc="):
                exit_loc = line[4:].strip().upper()
    if not exit_ip:
        out, rc = _run_curl(["--socks5-hostname", proxy,
                             "http://ip-api.com/json/?fields=status,countryCode,query"], 8)
        try:
            j = json.loads(out)
            if j.get("status") == "success":
                exit_ip = j.get("query", "")
                exit_loc = (j.get("countryCode") or "").upper()
        except Exception:
            pass
    return {"rtt": rtt, "speed": speed_kbps, "exit_ip": exit_ip, "exit_loc": exit_loc}


def _port_open(port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def real_test(nodes, cfg: dict, workdir=None):
    """sing-box 分批真连测活；返回与 nodes 同序的结果列表（None 或 dict）。

    需要的 sing-box 二进制：环境变量 SING_BOX_BIN 或 PATH 里的 sing-box。
    """
    sb = os.environ.get("SING_BOX_BIN") or shutil.which("sing-box")
    if not sb or (not os.path.exists(sb) and not shutil.which(sb)):
        raise RuntimeError("找不到 sing-box 二进制：请设置 SING_BOX_BIN 或在 PATH 里安装")
    n = len(nodes)
    results = [None] * n
    if not n:
        return results
    batch_size = int(cfg.get("batch_size", 150))
    conc = int(cfg.get("test_concurrency", 48))
    tmp = workdir or tempfile.mkdtemp(prefix="nodarium-")
    os.makedirs(tmp, exist_ok=True)
    total_batches = (n + batch_size - 1) // batch_size
    for bno, start in enumerate(range(0, n, batch_size), 1):
        idxs = list(range(start, min(n, start + batch_size)))
        inbounds, outbounds, rules, ports = [], [], [], {}
        for j, i in enumerate(idxs):
            ob = build.singbox_outbound(nodes[i], f"n{j}")
            if not ob:
                continue
            port = 21000 + j
            ports[i] = port
            inbounds.append({"type": "mixed", "tag": f"in{j}", "listen": "127.0.0.1", "listen_port": port})
            outbounds.append(ob)
            rules.append({"inbound": [f"in{j}"], "outbound": f"n{j}"})
        if not inbounds:
            continue
        cfgpath = os.path.join(tmp, f"batch-{start}.json")
        with open(cfgpath, "w", encoding="utf-8") as f:
            json.dump({
                "log": {"level": "error"},
                "inbounds": inbounds,
                "outbounds": outbounds + [{"type": "direct", "tag": "direct"}],
                "route": {"rules": rules, "final": "direct"},
            }, f)
        logpath = os.path.join(tmp, f"batch-{start}.log")
        passed = 0
        ready = False
        with open(logpath, "wb") as lf:
            proc = subprocess.Popen([sb, "run", "-c", cfgpath], stdout=lf, stderr=lf)
            t0 = time.time()
            first_port = next(iter(ports.values()))
            while time.time() - t0 < 10:
                if proc.poll() is not None:
                    break
                if _port_open(first_port):
                    ready = True
                    break
                time.sleep(0.05)
            if ready:
                with ThreadPoolExecutor(max_workers=conc) as ex:
                    futs = {ex.submit(_test_one, port, cfg): i for i, port in ports.items()}
                    for fut in as_completed(futs):
                        i = futs[fut]
                        try:
                            r = fut.result()
                        except Exception:
                            r = None
                        if r:
                            results[i] = r
                            passed += 1
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if not ready:
            try:
                tail = open(logpath, "r", encoding="utf-8", errors="ignore").read()[-600:]
            except OSError:
                tail = ""
            print(f"      [WARN] batch {bno}/{total_batches} sing-box 未就绪：{tail.strip()}")
        print(f"      [{bno}/{total_batches}] 真连 {len(ports)} 个，通过 {passed} 个（用时 {time.time()-t0:.1f}s）", flush=True)
    return results
