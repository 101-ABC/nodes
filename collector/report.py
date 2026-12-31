"""把本轮结果写入 GitHub Actions Step Summary（并打印到日志）。"""
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def main():
    try:
        d = json.loads((DATA / "nodes.json").read_text(encoding="utf-8"))
    except Exception as e:
        print("report: 读取 nodes.json 失败", e)
        return
    st = d.get("stats", {})
    nodes = d.get("nodes", [])
    lines = [
        "## NODARIUM 本轮更新",
        "",
        f"- 更新时间：{d.get('updated', '—')}（北京时间）",
        f"- 全量真连通过：**{st.get('full', 0)}** 条（去重 {st.get('dedup', 0)}，TCP 预筛通 {st.get('tcp', 0)}，"
        f"经 sing-box 真连 204 通过 {st.get('tested', 0)} 个，其中下载 ≥30KB/s 达标 {st.get('full', 0)} 个）",
        f"- 精选（连续真活 ≥6 轮）：**{st.get('best', 0)}** 条；平均真连延迟：**{st.get('avg', 0)} ms**；本轮新增：{st.get('added', 0)}",
        f"- 数据源：{st.get('sources_ok', 0)}/{st.get('sources_total', 0)} 个抓取成功",
        "",
        "| 源仓库 | 星数 | 状态 | 说明 |",
        "|---|---|---|---|",
    ]
    for s in d.get("sources", []):
        lines.append(f"| {s.get('repo', '')} | {s.get('star', '—')} | {s.get('kind', '')} | {s.get('desc', '')} |")
    lines += ["", "### 前 10 条（按真连延迟）", "", "| # | 名称 | 协议 | 延迟 | 下载 KB/s | 连续轮数 | 出口 |", "|---|---|---|---|---|---|---|"]
    for n in nodes[:10]:
        lines.append(f"| {n.get('id')} | {n.get('name', '')} | {n.get('proto', '')} | {n.get('rtt', '')} ms | {n.get('speed', '')} | {n.get('streak', '')} | {n.get('exitIP', '—')} / {n.get('region', '')} |")
    text = "\n".join(lines) + "\n"
    print(text)
    sp = os.environ.get("GITHUB_STEP_SUMMARY")
    if sp:
        with open(sp, "a", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    main()
