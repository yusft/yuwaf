"""Saldırı imzaları. Her imza (kategori, önem, regex). Eşleşme URL çözüldükten
ve küçük harfe çevrildikten sonra yapılır."""
from __future__ import annotations

import re

_RAW = [
    ("sqli", "high", r"union(\s|/\*.*?\*/|\+)+(all(\s|\+)+)?select"),
    ("sqli", "high", r"\b(or|and)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?(\s|--|#|$)"),
    ("sqli", "high", r"'\s*(or|and)\s+'"),
    ("sqli", "high", r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\("),
    ("sqli", "high", r"information_schema|load_file\s*\(|into\s+(out|dump)file"),
    ("sqli", "medium", r";\s*(drop|insert|update|delete|truncate)\s"),
    ("xss", "high", r"<\s*script|javascript:|vbscript:"),
    ("xss", "high", r"<[^>]+\son(error|load|mouseover|focus|click|toggle)\s*="),
    ("xss", "medium", r"document\.(cookie|domain)|alert\s*\(|prompt\s*\("),
    ("traversal", "high", r"\.\.[/\\]"),
    ("lfi", "high", r"/etc/(passwd|shadow|hosts)|/proc/self/|win\.ini|boot\.ini"),
    ("lfi", "high", r"php://(filter|input)|file://|expect://|data://"),
    # "&id=5" gibi normal parametreleri saymamak için & tek başına ayraç değil, = ile biten de değil.
    ("rce", "high", r"(?:[;|`]|&&)\s*(id|whoami|uname|cat|wget|curl|nc|bash|sh|ping)\b(?!=)"),
    ("rce", "high", r"\$\(|/bin/(ba)?sh|cmd\.exe|powershell"),
    ("log4shell", "high", r"\$\{(jndi|\$\{lower:j\})"),
    ("ssrf", "medium", r"(url|uri|path|dest|redirect|next)=(https?://)?(127\.0\.0\.1|localhost|169\.254\.169\.254|0\.0\.0\.0)"),
    ("sensitive", "medium", r"/\.(env|git|svn|aws|ssh|htpasswd|ds_store)\b"),
    ("sensitive", "medium", r"wp-config\.php|config\.php\.(bak|old)|\.(bak|sql|tar\.gz|zip)(?=[\s?]|$)|id_rsa"),
    ("sensitive", "low", r"/(phpmyadmin|adminer|server-status|actuator|wp-login\.php|xmlrpc\.php)"),
]
_SCANNER = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|"
    r"acunetix|nessus|openvas|feroxbuster|hydra|burp|zmeu", re.I)

SIGNATURES = [(c, s, re.compile(p, re.I)) for c, s, p in _RAW]


def match(text: str) -> list[tuple[str, str]]:
    """Metinde eşleşen (kategori, önem) çiftleri; her kategori bir kez."""
    seen, out = set(), []
    for cat, sev, rx in SIGNATURES:
        if cat not in seen and rx.search(text):
            seen.add(cat)
            out.append((cat, sev))
    return out


def scanner(user_agent: str) -> str | None:
    m = _SCANNER.search(user_agent or "")
    return m.group(0).lower() if m else None
