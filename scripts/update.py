#!/usr/bin/env python3
"""Automated public scan for the GitHub Pages cybersecurity check page.

Runs in GitHub Actions twice daily. Fetches Google News RSS for the
monitored targets (public web + dark-web-related reporting), classifies
items conservatively, appends one check record to data.json and keeps all
historical findings. No credentials or personal data are used.
"""
import json
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data.json"
TAIPEI = timezone(timedelta(hours=8))

QUERIES = [
    "農田水利署臺中管理處 資安事件",
    '"tch.ia.gov.tw" 資安 駭客 外洩',
    '"iatch.nat.gov.tw" 資安事件 入侵 外洩',
    "臺中管理處 駭客 入侵 勒索 個資外洩",
    "農田水利署臺中管理處 網頁竄改 DDoS 釣魚 監視器外流",
    "農田水利署 臺中 資安通報 遭駭",
    '"iatch.nat.gov.tw" dark web leak ransomware',
    '"tch.ia.gov.tw" dark web data leak credentials',
    "農田水利署臺中管理處 暗網 資料外洩 販售",
    '"iatch.nat.gov.tw" ransomware leak site claimed victim',
    "Taiwan Irrigation Agency Taichung ransomware leak dark web",
    "臺中管理處 勒索軟體 外洩網站 暗網",
]

TARGETS = ["臺中管理處", "台中管理處", "tch.ia.gov.tw", "iatch.nat.gov.tw",
           "臺中農田水利會", "台中農田水利會"]
AGENCY = ["農田水利署", "農水署", "Irrigation Agency"]
INCIDENT = ["資安事件", "駭客", "入侵", "遭駭", "外洩", "勒索", "竄改", "DDoS",
            "釣魚", "帳號被盜", "ransomware", "breach", "leak", "hacked",
            "暗網", "dark web", "darknet", "販售資料", "資料庫外流", "監視器畫面外流"]
ROUTINE = ["重要措施", "演練", "查檢", "教育訓練", "課程", "會議", "DNSSEC",
           "資訊安全政策", "網站導覽", "招標", "採購", "公告"]
STRONG = ["遭駭", "入侵", "勒索", "個資外洩", "資料外洩", "網頁竄改", "ransomware"]


def fetch(query):
    url = "https://news.google.com/rss/search?" + urllib.parse.urlencode(
        {"q": query, "hl": "zh-TW", "gl": "TW", "ceid": "TW:zh-Hant"})
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (iatch-security-check)"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def parse_items(xml_bytes):
    items = []
    root = ET.fromstring(xml_bytes)
    for item in root.iter("item"):
        def text(tag):
            el = item.find(tag)
            return (el.text or "").strip() if el is not None and el.text else ""
        title = re.sub(r"\s*-\s*[^-]+$", "", text("title")).strip()
        link = text("link")
        source_el = item.find("source")
        source = (source_el.text or "").strip() if source_el is not None and source_el.text else ""
        pub = text("pubDate")
        published = None
        if pub:
            try:
                published = parsedate_to_datetime(pub).astimezone(TAIPEI).date().isoformat()
            except Exception:
                published = None
        desc = re.sub(r"<[^>]+>", " ", text("description"))
        if title and link:
            items.append({"title": title, "url": link, "source": source or "news.google.com",
                          "publishedAt": published, "text": title + " " + desc})
    return items


def classify(text):
    has_target = any(t in text for t in TARGETS)
    has_agency = any(a in text for a in AGENCY)
    has_incident = any(k.lower() in text.lower() for k in INCIDENT)
    has_routine = any(k in text for k in ROUTINE)
    has_strong = any(k.lower() in text.lower() for k in STRONG)
    if has_target and has_incident and (has_strong or not has_routine):
        return "direct", "自動掃描判定：內容同時提及監測對象與資安事件關鍵字，列為直接事件候選，尚待人工查證。"
    if has_target and (has_routine or not has_incident):
        return "routine", "自動掃描判定：提及監測對象，但屬例行措施或未顯示實際事件。"
    if has_agency and has_incident:
        return "related", "自動掃描判定：提及農田水利署與資安事件關鍵字，但未直接指向臺中管理處或監測網域。"
    return None, None


def main():
    now = datetime.now(TAIPEI)
    checked_at = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    data = json.loads(DATA.read_text(encoding="utf-8")) if DATA.exists() else {
        "targets": ["農田水利署臺中管理處", "tch.ia.gov.tw", "iatch.nat.gov.tw"],
        "schedule": "每天 07:00 與 12:00（Asia/Taipei）", "checks": []}
    known_urls = {f.get("url") for c in data.get("checks", []) for f in c.get("findings", [])}

    findings, seen, total = [], set(), 0
    for query in QUERIES:
        try:
            items = parse_items(fetch(query))
        except Exception as exc:  # keep going if one query fails
            print(f"query failed: {query}: {exc}", file=sys.stderr)
            continue
        total += len(items)
        for item in items:
            if item["url"] in seen:
                continue
            seen.add(item["url"])
            category, reason = classify(item["text"])
            if not category:
                continue
            if item["url"] in known_urls:
                continue  # already recorded in history
            findings.append({"category": category, "title": item["title"],
                             "source": item["source"], "url": item["url"],
                             "publishedAt": item["publishedAt"], "reason": reason})

    direct = sum(1 for f in findings if f["category"] == "direct")
    related = sum(1 for f in findings if f["category"] == "related")
    routine = sum(1 for f in findings if f["category"] == "routine")
    if direct:
        summary = f"自動掃描發現 {direct} 件直接事件候選（提及監測對象與事件關鍵字），尚待人工查證；另有相關事件 {related} 件、例行紀錄 {routine} 件。"
    else:
        summary = "自動掃描未發現公開報導直接指出農田水利署臺中管理處、tch.ia.gov.tw 或 iatch.nat.gov.tw 發生資安事件。"
    check = {"checkedAt": checked_at, "directCount": direct, "relatedCount": related,
             "routineCount": routine, "resultCount": total, "summary": summary,
             "findings": findings}
    data["checks"] = [check] + data.get("checks", [])
    data["updatedAt"] = checked_at
    DATA.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"checked {checked_at}: results={total} direct={direct} related={related} routine={routine}")


if __name__ == "__main__":
    main()
