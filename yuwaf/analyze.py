"""Nginx/Apache "combined" erişim logunu okur, istekleri imzalarla eşler, IP bazında toplar."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus

from .signatures import match, scanner

_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
# Başarılı yanıt (2xx) alan bu türler saldırının işe yaramış olabileceğini gösterir.
# Log4Shell yok: yük başlıkta gelir, sayfa her durumda 200 döner; sonuç durum kodundan anlaşılmaz.
_DANGEROUS = {"sqli", "lfi", "rce", "traversal"}
_POINTS = {"high": 20, "medium": 8, "low": 3}


@dataclass
class Hit:
    ts: datetime
    ip: str
    method: str
    path: str
    status: int
    category: str
    severity: str
    line_no: int


@dataclass
class IPStat:
    ip: str
    requests: int = 0
    not_found: int = 0
    categories: Counter = field(default_factory=Counter)
    scanners: set = field(default_factory=set)
    successful: int = 0           # tehlikeli kategori + 2xx
    score: int = 0


def _decode(path: str) -> str:
    """Çift/üçlü URL kodlamasını çözer (%252e -> %2e -> .)."""
    for _ in range(3):
        new = unquote_plus(path)
        if new == path:
            break
        path = new
    return path.lower()


def _ts(raw: str) -> datetime:
    try:
        return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return datetime.min


def analyze(lines) -> tuple[list[Hit], dict[str, IPStat], int]:
    hits: list[Hit] = []
    ips: dict[str, IPStat] = {}
    total = 0
    for no, line in enumerate(lines, 1):
        m = _LINE.match(line)
        if not m:
            continue
        total += 1
        ip, status = m["ip"], int(m["status"])
        st = ips.setdefault(ip, IPStat(ip))
        st.requests += 1
        if status == 404:
            st.not_found += 1
        if (tool := scanner(m["ua"] or "")):
            st.scanners.add(tool)
        target = _decode(m["path"]) + " " + _decode(m["ref"] or "")
        found = match(target + " " + (m["ua"] or "").lower())
        if 200 <= status < 300 and any(c in _DANGEROUS for c, _ in found):
            st.successful += 1  # istek başına bir kez
        for cat, sev in found:
            st.categories[cat] += 1
            hits.append(Hit(_ts(m["time"]), ip, m["method"], m["path"], status, cat, sev, no))

    rank = {"low": 0, "medium": 1, "high": 2}
    sev_of: dict[tuple[str, str], str] = {}
    for h in hits:  # kategori başına en yüksek önem sayılır
        key = (h.ip, h.category)
        if key not in sev_of or rank[h.severity] > rank[sev_of[key]]:
            sev_of[key] = h.severity
    for st in ips.values():
        score = sum(_POINTS[sev_of[(st.ip, c)]] for c in st.categories)
        score += 15 if st.scanners else 0
        score += 10 if st.not_found >= 20 else 0       # dizin/dosya kaba kuvveti
        score += 25 if st.successful else 0
        st.score = min(100, score)
    return hits, ips, total
