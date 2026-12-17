"""Komut satırı: yuwaf access.log [--min 30] [--hits] [--json]"""
from __future__ import annotations

import argparse
import json
import sys

from .analyze import analyze

_SEV = {"high": "YUKSEK", "medium": "ORTA", "low": "DUSUK"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="yuwaf", description="Erişim logunda web saldırısı tespiti")
    ap.add_argument("log", help="Nginx/Apache combined erişim logu")
    ap.add_argument("--min", type=int, default=20, help="Gösterilecek en düşük IP skoru")
    ap.add_argument("--hits", action="store_true", help="Her eşleşen isteği de listele")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    with open(args.log, encoding="utf-8", errors="replace") as f:
        hits, ips, total = analyze(f)
    ranked = sorted((s for s in ips.values() if s.score >= args.min), key=lambda s: -s.score)

    if args.json:
        print(json.dumps({
            "requests": total, "hits": len(hits),
            "ips": [{"ip": s.ip, "score": s.score, "requests": s.requests,
                     "not_found": s.not_found, "successful": s.successful,
                     "categories": dict(s.categories), "scanners": sorted(s.scanners)}
                    for s in ranked],
            "events": [{"line": h.line_no, "time": h.ts.isoformat(), "ip": h.ip,
                        "method": h.method, "path": h.path, "status": h.status,
                        "category": h.category, "severity": h.severity} for h in hits],
        }, ensure_ascii=False, indent=2))
        return 0

    print(f"{total} istek, {len(hits)} saldiri eslesmesi, {len(ips)} IP")
    print("=" * 64)
    for s in ranked:
        cats = ", ".join(f"{c}:{n}" for c, n in s.categories.most_common())
        extra = []
        if s.scanners:
            extra.append("arac=" + "/".join(sorted(s.scanners)))
        if s.successful:
            extra.append(f"2xx ile basarili olabilir={s.successful}")
        if s.not_found >= 20:
            extra.append(f"404={s.not_found}")
        print(f"{s.score:3}  {s.ip:<16} {s.requests:>5} istek  {cats}")
        if extra:
            print(f"     {'  '.join(extra)}")
    if args.hits:
        print("-" * 64)
        for h in hits:
            print(f"#{h.line_no:<5} {h.ip:<16} {h.status} {_SEV[h.severity]:6} {h.category:<10} {h.method} {h.path[:90]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
