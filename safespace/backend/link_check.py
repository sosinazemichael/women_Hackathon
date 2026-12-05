"""Link detector for SafeSpace.

Finds links inside a message and rates each one (High / Medium / Low) from the
*text of the address only*. It never opens, fetches or resolves a link, so:
  * the sender cannot tell that the user checked it (no "link was visited" ping),
  * a tracking link cannot capture the user's IP address or location.

Only the Python standard library is used.
"""
import ipaddress
import re
from typing import Dict, List
from urllib.parse import urlsplit

# ---------------------------------------------------------------- reasons ---
# Fixed sentences so the frontend can translate them (see the AM dictionary).
R_LOGGER = "Link-tracking tool: it can record your IP address and rough location the moment you open it."
R_IP = "Uses a number address instead of a website name."
R_SHORT = "Shortened link: it hides where it really goes."
R_PUNY = "The web address uses look-alike characters to imitate another site."
R_AT = "The address contains an @ sign, a trick used to hide the real website."
R_BRAND = "The name imitates a well-known service but is not its real website."
R_FILE = "Downloads an app or program file. Apps from links can spy on your phone."
R_TLD = "Ends in a domain type often used in scams."
R_WORDS = "Asks you to log in, verify, or claim something."
R_HTTP = "Not encrypted (http, not https)."
R_ODD = "Unusual, very long or heavily nested web address."
R_PRESSURE = "The message pressures you to act quickly."
R_KNOWN = "A well-known site. The page you land on can still be someone else's content."
R_NONE = "No obvious warning signs, but this does not prove the link is safe."

# ----------------------------------------------------------------- lists ----
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy", "shorturl.at", "ow.ly", "buff.ly",
    "tiny.cc", "goo.gl", "rebrand.ly", "t.ly", "v.gd", "s.id", "shorte.st", "bl.ink", "lnkd.in",
    "adf.ly", "clck.ru", "qr.ae", "soo.gd", "u.to", "urlz.fr", "mcaf.ee", "tr.im", "x.co",
}
# Services whose purpose is to log the IP address / location / device of whoever opens the link.
IP_LOGGERS = {
    "grabify.link", "iplogger.org", "iplogger.com", "iplogger.ru", "2no.co", "yip.su", "ipgrabber.ru",
    "ipgraber.ru", "iplis.ru", "02ip.ru", "blasze.com", "blasze.tk", "leancoding.co", "stopify.co",
    "freegiftcards.co", "joinmy.site", "curiouscat.club", "gaming-at-my.best", "ps3cf.com",
    "lovebird.guru", "trulove.guru", "dateing.club", "shrekis.life", "datasig.io", "bmwforum.co",
    "gyazo.nl", "ezstat.ru", "iptrack.io", "grabify.org",
}
RISKY_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "zip", "mov", "icu", "cam", "rest",
    "monster", "cyou", "sbs", "buzz", "fit", "loan", "win", "bid", "men", "date", "stream", "download",
    "country", "kim", "party", "review", "science", "racing", "accountant", "link", "surf", "quest",
}
BAD_FILE_EXT = (".apk", ".xapk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".jar", ".vbs", ".ps1", ".dmg",
                ".pkg", ".lnk", ".iso", ".apks")
# Real domains of services people commonly use here. Anything *imitating* these is suspicious.
TRUSTED = {
    "facebook.com", "fb.com", "fb.me", "instagram.com", "telegram.org", "t.me", "telegram.me",
    "whatsapp.com", "wa.me", "google.com", "gmail.com", "youtube.com", "youtu.be", "tiktok.com",
    "twitter.com", "x.com", "linkedin.com", "microsoft.com", "outlook.com", "live.com", "apple.com",
    "icloud.com", "paypal.com", "wikipedia.org", "zoom.us", "snapchat.com", "reddit.com",
    "ethiotelecom.et", "telebirr.et", "combanketh.et", "safaricom.et", "ethioembassy.org",
}
BRANDS = [
    "facebook", "instagram", "telegram", "whatsapp", "google", "gmail", "youtube", "tiktok", "twitter",
    "linkedin", "microsoft", "outlook", "icloud", "paypal", "snapchat", "telebirr", "ethiotelecom",
    "safaricom", "combanketh", "commercialbank", "awashbank", "dashenbank", "bankofabyssinia",
]
SECOND_LEVEL = {"com", "co", "org", "net", "gov", "edu", "ac", "or"}  # e.g. com.et, co.uk
WORDS_RE = re.compile(
    r"(login|log-in|signin|sign-in|verify|verification|secure|account|update|password|otp|confirm|"
    r"claim|prize|winner|gift|reward|bonus|wallet|recover|unlock|suspend|giveaway|free)", re.I)
PRESSURE_RE = re.compile(
    r"\b(click|open|tap|urgent|immediately|right now|asap|last chance|or else|you must|hurry|expires?|"
    r"before (?:i|we)|see what|look at this|is this you|check this|watch this)\b", re.I)

# ------------------------------------------------------------- extraction ---
_TLDS = (
    "com|net|org|info|biz|xyz|top|click|link|site|online|live|club|shop|vip|work|icu|cam|app|io|co|me|ly|gl|"
    "gd|to|cc|tk|ml|ga|cf|gq|et|ru|cn|ws|fun|store|tech|page|rest|zip|mov|sbs|cyou|monster|buzz|us|uk|in|"
    "ae|su|pw|so|sh|ai|tv|is|id|ng|ke|za"
)
URL_RE = re.compile(
    r"(?:\b(?:https?://|hxxps?://|ftp://)[^\s<>\"'`]+)"          # with a scheme
    r"|(?:\bwww\.[^\s<>\"'`]+)"                                  # www.something
    r"|(?<![@\w.\-/])(?:[a-z0-9\-]+\.)+(?:" + _TLDS + r")\b(?:[:/?#][^\s<>\"'`]*)?",  # bare domain
    re.I,
)
_TRAIL = ".,;:!?)]}>»›\"'።፣፤፥፦፧"


def extract_links(text: str) -> List[str]:
    seen, out = set(), []
    for m in URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(_TRAIL)
        if u and u.lower() not in seen:
            seen.add(u.lower())
            out.append(u)
    return out[:10]


# ---------------------------------------------------------------- helpers ---
def _registered_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _leet(s: str) -> str:
    return s.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"}))


def _edit1(a: str, b: str) -> bool:
    """True if a and b differ by exactly one insert / delete / substitution."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def _imitates_brand(host: str, reg: str) -> bool:
    if reg in TRUSTED:
        return False
    label = reg.split(".")[0]
    subs = host[: -len(reg)].strip(".").split(".") if host != reg else []
    for b in BRANDS:
        tokens = re.split(r"[-_]", label)
        norm_tokens = [_leet(t) for t in tokens]
        if b in tokens or b in norm_tokens or label == b:          # facebook-login.com, faceb00k-login.com
            return True
        if len(label) >= 7 and (_edit1(_leet(label), b) or _edit1(label, b)):  # faceboook.com
            return True
        if any(_leet(s) == b or b in re.split(r"[-_]", _leet(s)) for s in subs):  # facebook.secure-login.xyz
            return True
    return False


def _risk(score: int) -> str:
    return "High" if score >= 60 else "Medium" if score >= 30 else "Low"


# --------------------------------------------------------------- analysis ---
def analyze_link(raw: str, message: str = "") -> Dict:
    url = re.sub(r"^hxxp", "http", raw, flags=re.I).replace("[.]", ".").replace("(.)", ".")  # un-defang
    has_scheme = bool(re.match(r"^[a-z][a-z0-9+.\-]*://", url, re.I))
    try:
        parts = urlsplit(url if has_scheme else "http://" + url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return {"url": raw[:140], "host": "", "risk_level": "Medium", "reasons": [R_ODD]}

    score, reasons = 0, []

    def add(points: int, reason: str):
        nonlocal score
        score += points
        if reason not in reasons:
            reasons.append(reason)

    reg = _registered_domain(host)
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = bool(re.fullmatch(r"(?:0x[0-9a-f]+|\d{6,})", host))

    if reg in IP_LOGGERS or host in IP_LOGGERS:
        add(100, R_LOGGER)
    if is_ip:
        add(50, R_IP)
    if reg in SHORTENERS or host in SHORTENERS:
        add(35, R_SHORT)
    if "xn--" in host or any(ord(c) > 127 for c in host):
        add(50, R_PUNY)
    if "@" in parts.netloc:
        add(50, R_AT)
    if not is_ip and _imitates_brand(host, reg):
        add(60, R_BRAND)
    if parts.path.lower().endswith(BAD_FILE_EXT):
        add(60, R_FILE)

    trusted = reg in TRUSTED and not score
    if not trusted and not is_ip:
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in RISKY_TLDS:
            add(25, R_TLD)
        file_link = parts.path.lower().endswith(BAD_FILE_EXT)
        if WORDS_RE.search(host) or (not file_link and WORDS_RE.search(parts.path)):
            add(20, R_WORDS)
    if has_scheme and parts.scheme.lower() == "http" and not trusted:
        add(10, R_HTTP)
    odd = host.count(".") >= 4 or host.count("-") >= 3 or len(url) > 120 or (port not in (None, 80, 443))
    if odd and not trusted:
        add(15, R_ODD)
    if score > 0 and PRESSURE_RE.search(message or ""):
        add(15, R_PRESSURE)

    if trusted:
        reasons = [R_KNOWN]
    elif not reasons:
        reasons = [R_NONE]
    shown = url if len(url) <= 140 else url[:137] + "..."
    return {"url": shown, "host": host, "risk_level": _risk(score), "reasons": reasons[:4]}


def analyze_links(text: str) -> List[Dict]:
    """All links in a message, most dangerous first."""
    order = {"High": 0, "Medium": 1, "Low": 2}
    found = [analyze_link(u, text) for u in extract_links(text)]
    return sorted(found, key=lambda f: order[f["risk_level"]])


def worst_risk(findings: List[Dict]) -> str:
    """Highest risk among the findings, or 'None' if there are no links."""
    for level in ("High", "Medium", "Low"):
        if any(f["risk_level"] == level for f in findings):
            return level
    return "None"