from pathlib import Path

from yuwaf import analyze, match

LOG = Path(__file__).resolve().parent.parent / "samples" / "access.log"


def _run():
    with open(LOG, encoding="utf-8") as f:
        return analyze(f)


def test_normal_trafik_temiz():
    hits, ips, total = _run()
    assert total == 35  # bozuk satır sayılmaz
    for benign in ("10.0.0.5", "10.0.0.6"):
        assert ips[benign].score == 0, ips[benign].categories


def test_sqlmap():
    _, ips, _ = _run()
    s = ips["45.9.12.8"]
    assert s.categories["sqli"] == 3
    assert "sqlmap" in s.scanners
    assert s.successful == 3  # 200 döndü


def test_cift_kodlanmis_traversal_ve_rce():
    _, ips, _ = _run()
    s = ips["185.220.101.5"]
    assert {"traversal", "lfi", "rce"} <= set(s.categories)
    assert s.successful >= 1
    assert s.score >= 70


def test_xss_ve_log4shell():
    _, ips, _ = _run()
    assert {"xss", "log4shell"} <= set(ips["193.41.12.9"].categories)


def test_dizin_kaba_kuvveti():
    _, ips, _ = _run()
    s = ips["80.70.248.45"]
    assert s.not_found >= 20
    assert "gobuster" in s.scanners
    assert s.successful == 0


def test_yanlis_pozitif_yok():
    for path in ("/urun?kategori=3&id=5", "/ara?q=siyah and beyaz", "/blog/brand-identity",
                 "/docs/union-of-sets", "/hesap?ad=or"):
        assert match(path) == [], path
