"""Custom structural rules: the credential shapes regex-pack tools miss.

Every rule yields (start, end, kind, severity, rule). Values never leave this
module except as spans; callers hash/mask them.
"""
from __future__ import annotations

import base64
import hashlib
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

HIGH, MEDIUM = "HIGH", "MEDIUM"

# Redaction tokens look like [REDACTED:#abcd2345] (older runs: [REDACTED:kind:#abcd2345]);
# never re-flag them. The type is kept out of new tokens because "password:" inside a token
# makes keyword scanners read the rest of the line as a password.
REDACTION_RE = re.compile(r"\[REDACTED:(?:[a-z_]+:)?#[a-z2-7]{8}\]")


def short_hash(value: str, n: int) -> str:
    """sha256 as lowercase base32. Not hex on purpose: hex strings trip the
    hex-entropy detectors in our own report during the final self-scan."""
    return base64.b32encode(hashlib.sha256(value.encode()).digest()).decode().lower()[:n]


@lru_cache(maxsize=1)
def bip39_words() -> dict[str, int]:
    words = (Path(__file__).with_name("bip39_english.txt")).read_text().split()
    return {w: i for i, w in enumerate(words)}


def bip39_checksum_ok(words: list[str]) -> bool:
    idx = bip39_words()
    bits = "".join(format(idx[w], "011b") for w in words)
    cs_len = len(bits) // 33
    ent, cs = bits[: -cs_len], bits[-cs_len:]
    ent_bytes = int(ent, 2).to_bytes(len(ent) // 8, "big")
    return format(hashlib.sha256(ent_bytes).digest()[0], "08b")[:cs_len] == cs


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def card_brand_ok(d: str) -> bool:
    """Issuer prefix + length: Visa, Mastercard, Amex, Discover, JCB, Diners."""
    n, p2, p4 = len(d), int(d[:2]), int(d[:4])
    return ((d[0] == "4" and n in (13, 16, 19))
            or ((51 <= p2 <= 55 or 2221 <= p4 <= 2720) and n == 16)
            or (p2 in (34, 37) and n == 15)
            or ((d.startswith("6011") or d.startswith("65") or 644 <= int(d[:3]) <= 649) and 16 <= n <= 19)
            or (3528 <= p4 <= 3589 and 16 <= n <= 19)
            or ((300 <= int(d[:3]) <= 305 or p2 in (36, 38, 39)) and 14 <= n <= 19))


def iban_ok(s: str) -> bool:
    s = s.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    r = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in r)) % 97 == 1


def aba_ok(d: str) -> bool:
    return len(d) == 9 and (3 * (int(d[0]) + int(d[3]) + int(d[6])) + 7 * (int(d[1]) + int(d[4]) + int(d[7]))
                            + int(d[2]) + int(d[5]) + int(d[8])) % 10 == 0


def shannon(s: str) -> float:
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


# --------------------------------------------------------------------- patterns

_PEM = re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----.*?(?:-----END \1-----|\Z)", re.S)
_OTPAUTH = re.compile(r"otpauth(?:-migration)?://\S+", re.I)
_CONN = re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@\]\[()]+:([^\s@/\]\[()]+)@[^\s/]+", re.I)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_BEARER = re.compile(r"(?i)\b(?:authorization:\s*)?bearer\s+([A-Za-z0-9._~+/=-]{16,})")
_COOKIE = re.compile(r"(?im)^\s*(?:set-)?cookie:\s*(.+)$|\b(?:sessionid|session_id|sid|csrftoken|PHPSESSID|JSESSIONID)=([^\s;&]{8,})")

_KW = (r"pass(?:word|wd|code|phrase)?|pwd|pw|pin|secret|api[ _-]?key|apikey|access[ _-]?key"
       r"|client[ _-]?secret|private[ _-]?key|auth[ _-]?token|access[ _-]?token|refresh[ _-]?token|token")
# "password: value" / "password = value" / "Password - value" -> assignment (HIGH)
_ASSIGN = re.compile(rf"(?i)\b(?:{_KW})\b[^\S\n]*(?:\([^)\n]{{0,20}}\))?[^\S\n]*(?:[:=]|-(?=\s))[^\S\n]*([^\s\n].*?)[^\S\n]*$", re.M)
# "wifi password hunter2" (keyword, then one bare token ending the line) -> MEDIUM
_ADJ = re.compile(r"(?im)\b(?:pass(?:word|wd|code|phrase)|pwd|pw|pin)\b[^\S\n]+([^\s:=]{3,})[^\S\n]*$")
_ADJ_STOP = {"manager", "managers", "reset", "required", "protected", "change", "changed", "again", "here", "below",
             "above", "field", "hint", "list", "policy", "recovery", "stuff", "things", "update", "updated", "app",
             "number", "code", "please", "needed", "login", "screen", "prompt", "sharing", "later", "tomorrow"}
# "my password is hunter2" -> prose (MEDIUM)
_PROSE = re.compile(rf"(?i)\b(?:{_KW})\b(?:\s+(?:for|to|on)\s+[\w.'-]+(?:\s+[\w.'-]+)?)?\s+(?:is|was|=)\s+[\"'“]?([^\s\"'”]+)")
_PROSE_STOP = {
    "a", "an", "the", "not", "required", "needed", "wrong", "incorrect", "correct", "right", "weak", "strong",
    "too", "case", "expired", "saved", "stored", "in", "on", "at", "for", "same", "different", "below", "above",
    "here", "there", "changed", "reset", "set", "missing", "invalid", "valid", "optional", "empty", "blank",
    "sent", "shared", "written", "attached", "unknown", "forgotten", "lost", "long", "short", "easy", "hard",
    "it", "my", "your", "his", "her", "their", "our", "this", "that", "what", "now", "still", "also", "just",
    "being", "going", "very", "so", "probably", "maybe", "always", "never", "only", "usually", "somewhere",
}
# Text read from attachments sits under this heading at the end of a note. There a label and its value are often on two lines
# (a screenshot of a login form), which in typed notes is mostly prose.
ATTACHMENT_HEADING = "## Text read from attachments (by machine, can contain mistakes)"
_LABEL_NEXT = re.compile(rf"(?im)^[^\S\n]*(?:[\w-]+[^\S\n]+)?(?:{_KW})[^\S\n]*:?[^\S\n]*\n+[^\S\n]*(\S{{4,}})[^\S\n]*$")
_ASSIGN_STOP = {"", "none", "n/a", "na", "tbd", "todo", "?", "-", "same", "see above", "see below", "required",
                "optional", "unknown", "forgot", "forgotten", "reset"}

_PWM_HEADER = re.compile(
    r"(?im)^[^\n]*\b(?:login_)?(?:username|user ?name|login|email)\b[^\n]*,[^\n]*\b(?:login_)?password\b[^\n]*$"
    r"|^[^\n]*\b(?:login_)?password\b[^\n]*,[^\n]*\b(?:login_)?(?:username|user ?name|login)\b[^\n]*$"
    r"|<KeePassFile>|\"login\"\s*:\s*\{\s*\"(?:uris|username)\"|\"encrypted\"\s*:\s*false\s*,\s*\"(?:folders|items)\""
)
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
_CVV = re.compile(r"(?i)\b(?:cvv2?|cvc2?|csc|cid|security code|card code)\b\s*[:=#-]?\s*(\d{3,4})\b")
_EXPIRY_NEAR = re.compile(r"(?i)\b(?:exp|expiry|expires|expiration|valid thru)\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
_ROUTING = re.compile(r"(?i)\b(?:routing|aba|rtn|transit)\b[^\n\d]{0,25}(\d{9})\b")
_ACCOUNT = re.compile(r"(?i)\b(?:(?:bank|checking|savings|chequing)\s+)?(?:account|acct|a/c)\s*(?:number|no\.?|num|#)?\s*[:=#-]?\s*(\d[\d -]{4,20}\d)\b")
_BANK_CTX = re.compile(r"(?i)\b(?:bank|checking|savings|chequing|routing|aba|wire|ach|iban|swift|direct deposit|credit union)\b")
_PIN = re.compile(
    r"(?i)\b(?:pin|passcode|door code|gate code|alarm code|safe code|lock code|garage code|lockbox|key ?box"
    r"|combination|combo|entry code|access code|keypad code|code to the [\w ]{1,20}?)\b"
    r"(?:\s*(?:#|no\.?|number|code))?\s*(?:[:=\-]|is)?\s*(\d[\d\- ]{2,10}\d|\d{3,})\b")
# When or where a security-question fact was true: "BFF in 3rd grade", "best teacher I ever had", "family dog growing up".
_SECQ_WHEN = (r"(?:growing up|as a (?:kid|child)|when (?:I|we) (?:was|were) (?:a kid|little|small|young)|I(?:'ve)? ever had"
              r"|(?:in|from) (?:(?:\d(?:st|nd|rd|th)|first|second|third|fourth|fifth|sixth) grade|kindergarten|preschool"
              r"|(?:grade|elementary|primary|middle|high) school))")
# Security-question topics. Shared by the two _SECQ rules and by the model layer's sweep cues.
SECQ_TOPICS = (
    r"security (?:question|answer)s?|secret (?:question|answer)s?|recovery questions?|sec\.? (?:q|answer)s?"
    r"|secret q|(?:mother|mom|mum)'?s maiden(?: name)?|maiden name"
    r"|first (?:pet|dog|cat|car|school|street|concert)(?:'?s name)?"
    r"|street (?:I|you|we) (?:grew up|lived) on(?: as a (?:kid|child))?|street you grew up|grew up on"
    r"|childhood (?:best friend|nickname|hero|street|pet|home town|hometown)|(?:best friend|bff) " + _SECQ_WHEN +
    r"|(?:childhood|family) (?:dog|cat|pet)"
    r"|best teacher " + _SECQ_WHEN +
    r"|favou?rite (?:teacher|childhood \w+)|city (?:where )?(?:my |your |our )?parents met(?: in| at)?|parents met in"
    r"|city (?:you were|were you|I was) born|(?:high|elementary|middle|grade) school mascot"
    r"|(?:father|dad)'?s middle name"
)
# Answer after a separator ("first pet: X", "maiden name? X", "first car -> X"), anything to end of line.
_SECQ = re.compile(
    rf"(?im)^.*\b(?:{SECQ_TOPICS})\b[^\n]*?(?:[:=?]|->|\s-\s)\s*(\S[^\n]*)$")
# Answer stated as a fact, no separator ("first pet was X", "mom's maiden name X", "grew up on X Road",
# "favorite teacher was Mrs. X"): only a capitalised name right after the topic, so prose that merely
# mentions the topic ("my first car was a nightmare", "lunch with my childhood best friend") is not hit.
_SECQ_FACT = re.compile(
    rf"(?i:\b(?:{SECQ_TOPICS}))\b(?:'s)?(?:\s+(?i:{_SECQ_WHEN}))?(?:\s+(?i:was|is|were|=))?"
    r"\s+(?:(?i:a|an|the|Mr\.?|Mrs\.?|Ms\.?|Miss|Dr\.?|Coach)\s+)?"
    r"([A-Z][\w'’-]{2,}(?:[ -][A-Z][\w'’-]+){0,2})")
# The answer first ("X was my first pet's name"): only topics whose answer is a name.
_SECQ_VALUE_FIRST = re.compile(
    r"\b([A-Z][\w'’-]{2,}(?:[ -][A-Z][\w'’-]+){0,2})\s+(?i:was|is)\s+(?i:my|our)\s+"
    r"(?i:first (?:pet|dog|cat|car|school|street)|childhood (?:best friend|nickname|street|pet|dog|cat)"
    r"|(?:mother|mom|mum)'?s maiden|favou?rite teacher)\b")
_SECQ_FACT_STOP = {"The", "And", "But", "When", "Then", "This", "That", "Not", "Was", "She", "His", "Her", "They",
                   "Our", "Its", "Who", "What", "Where", "Which", "Some", "Monday", "Tuesday", "Wednesday",
                   "Thursday", "Friday", "Saturday", "Sunday"}
_SIGNED_URL = re.compile(
    r"https?://\S*?[?&](?:X-Amz-Signature|X-Goog-Signature|Signature|sig|se|token|access_token|id_token|code|"
    r"reset_password_token|reset_token|key|auth)=[^\s&]{6,}\S*"
    r"|https?://\S*/(?:reset[-_]?password|password[-_]?reset|recover(?:y)?|magic[-_]?link)/\S+", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9+/_=.\-]{20,}")
_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
_WORD = re.compile(r"[A-Za-z]+")
_URL = re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://\S+|(?<![\w/])//[\w.-]+\.[a-z]{2,}/\S+", re.I)
_FILE_EXT = re.compile(r"\.(?:png|jpe?g|heic|gif|webp|tiff?|svg|pdf|mov|mp4|m4a|mp3|wav|txt|md|csv|json|html?|docx?|xlsx?|pptx?|key|pages|numbers|zip|py|js|ts|swift)$", re.I)


def _line_spans(text: str):
    pos = 0
    for line in text.splitlines(keepends=True):
        yield pos, line
        pos += len(line)


def scan_text(text: str, cats: dict) -> list[tuple[int, int, str, str, str]]:
    out: list[tuple[int, int, str, str, str]] = []
    # Fill existing redaction tokens (same length, offsets preserved) so the
    # keyword names inside them ("api_key", "password") are not re-flagged, and
    # drop any match that lands on a token.
    tokens = [(m.start(), m.end()) for m in REDACTION_RE.finditer(text)]
    text = REDACTION_RE.sub(lambda m: "\u2591" * len(m.group()), text)

    def add(s, e, kind, sev, rule):
        if not text[s:e].strip() or any(s < te and ts < e for ts, te in tokens if (s, e) != (0, len(text))):
            return
        out.append((s, e, kind, sev, rule))

    for m in _PEM.finditer(text):
        add(m.start(), m.end(), "private_key", HIGH, "pem-private-key")
    for m in _OTPAUTH.finditer(text):
        add(m.start(), m.end(), "totp_seed", HIGH, "otpauth-uri")
    for m in _CONN.finditer(text):
        add(m.start(1), m.end(1), "connection_string", HIGH, "url-userinfo-password")
    for m in _JWT.finditer(text):
        add(m.start(), m.end(), "token", HIGH, "jwt")
    for m in _BEARER.finditer(text):
        add(m.start(1), m.end(1), "token", HIGH, "bearer-token")
    for m in _COOKIE.finditer(text):
        g = 1 if m.group(1) else 2
        add(m.start(g), m.end(g), "cookie", HIGH, "cookie")

    for m in _ASSIGN.finditer(text):
        # stop before a closing quote so redacting a JSON-quoted frontmatter value keeps it valid
        val = m.group(1).rstrip().rstrip("\"'”")
        if REDACTION_RE.fullmatch(val) or val.lower().strip(".") in _ASSIGN_STOP:
            continue
        add(m.start(1), m.start(1) + len(val), "password", HIGH, "keyword-assignment")
    for m in _PROSE.finditer(text):
        val = m.group(1).rstrip(".,;:!?)")
        if val.lower() in _PROSE_STOP or REDACTION_RE.fullmatch(val) or len(val) < 3:
            continue
        add(m.start(1), m.start(1) + len(val), "password", MEDIUM, "prose-password")

    for m in _ADJ.finditer(text):
        val = m.group(1).rstrip(".,;!?)\"'”")
        if val.lower() not in _ADJ_STOP and val.lower() not in _PROSE_STOP and len(val) >= 3:
            add(m.start(1), m.start(1) + len(val), "password", MEDIUM, "keyword-adjacent")
    at = text.find(ATTACHMENT_HEADING)
    for m in _LABEL_NEXT.finditer(text, at) if at >= 0 else ():
        if m.group(1).lower().strip(".,;!?") not in _ADJ_STOP | _PROSE_STOP:
            add(m.start(1), m.end(1), "password", MEDIUM, "label-above-value")
    for m in _PWM_HEADER.finditer(text):
        g = m.group()
        if "," in g and not g.lstrip().startswith(("<", "\"")):
            # A CSV header is a row of short column names ("url,username,password"), not prose
            # that happens to mention both words ("salt, hash password, store with username").
            fields = [f.strip().strip('"') for f in g.split(",")]
            if len(fields) < 3 or any(len(f) > 25 or len(f.split()) > 2 for f in fields):
                continue
        # A password-manager export: the whole note is the secret.
        add(0, len(text), "password_manager_export", HIGH, "password-manager-export")

    _seed_phrases(text, add)

    if cats.get("payment_cards", True):
        for m in _CARD.finditer(text):
            digits = re.sub(r"\D", "", m.group())
            if 13 <= len(digits) <= 19 and card_brand_ok(digits) and luhn_ok(digits) and len(set(digits)) > 2:
                add(m.start(), m.end(), "payment_card", HIGH, "luhn-card")
        for m in _CVV.finditer(text):
            add(m.start(1), m.end(1), "payment_card", HIGH, "cvv")
    if cats.get("bank_accounts", True):
        for m in _IBAN.finditer(text):
            if iban_ok(m.group()):
                add(m.start(), m.end(), "bank_account", HIGH, "iban")
        for m in _ROUTING.finditer(text):
            if aba_ok(m.group(1)):
                add(m.start(1), m.end(1), "bank_account", HIGH, "aba-routing")
        if _BANK_CTX.search(text):
            for m in _ACCOUNT.finditer(text):
                digits = re.sub(r"\D", "", m.group(1))
                if 6 <= len(digits) <= 17:
                    add(m.start(1), m.end(1), "bank_account", HIGH, "bank-account-number")
    if cats.get("pins_and_codes", True):
        for m in _PIN.finditer(text):
            add(m.start(1), m.end(1), "pin_or_code", MEDIUM, "pin-or-code")
    if cats.get("security_answers", True):
        secq = [(m.start(1), m.end(1)) for m in _SECQ.finditer(text)]
        for s_, e_ in secq:
            add(s_, e_, "security_answer", MEDIUM, "security-answer")
        for m in (*_SECQ_FACT.finditer(text), *_SECQ_VALUE_FIRST.finditer(text)):
            if m.group(1).split()[0].split("-")[0] in _SECQ_FACT_STOP:
                continue
            if not any(a <= m.start(1) < b for a, b in secq):
                add(m.start(1), m.end(1), "security_answer", MEDIUM, "security-answer")
    if cats.get("signed_urls", True):
        for m in _SIGNED_URL.finditer(text):
            add(m.start(), m.end(), "signed_url", MEDIUM, "signed-or-reset-url")
    if cats.get("high_entropy", True):
        _entropy(text, add)
    return out


def _seed_phrases(text: str, add) -> None:
    idx = bip39_words()
    run: list[re.Match] = []

    def close():
        if len(run) >= 12:
            words = [m.group().lower() for m in run]
            # flag the run whether or not the checksum validates: a seed copied
            # with a typo is still a seed. Checksum only labels the rule.
            ok = any(bip39_checksum_ok(words[i:i + n]) for n in (24, 21, 18, 15, 12)
                     for i in range(0, len(words) - n + 1))
            add(run[0].start(), run[-1].end(), "seed_phrase", HIGH,
                "bip39-checksum" if ok else "bip39-wordrun")
        run.clear()

    for m in _WORD.finditer(text):
        if m.group().lower() in idx:
            run.append(m)
        else:
            close()
    close()


def _entropy(text: str, add) -> None:
    urls = [(m.start(), m.end()) for m in _URL.finditer(text)]

    def in_url(s):
        return any(a <= s < b for a, b in urls)

    for m in _HEX.finditer(text):
        tok = m.group()
        if _UUID.match(tok) or in_url(m.start()):
            continue
        if shannon(tok) >= 3.0:
            add(m.start(), m.end(), "high_entropy", MEDIUM, "hex-entropy")
    for m in _TOKEN.finditer(text):
        tok = m.group().strip(".-=")
        if in_url(m.start()) or _HEX.fullmatch(tok) or _UUID.match(tok) or len(tok) < 20:
            continue
        if _FILE_EXT.search(tok):
            continue  # filenames
        parts = [p for p in re.split(r"[/\-_.]", tok) if p]
        wordy = [p for p in parts if len(p) <= 15 and (len(p) <= 4 or sum(c.isalpha() for c in p) >= 0.5 * len(p))]
        if len(parts) > 1 and len(wordy) == len(parts):
            continue  # paths, slugs, hyphenated words
        classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
        if classes == 3 and shannon(tok) >= 4.0:
            add(m.start(), m.start() + len(tok), "high_entropy", MEDIUM, "base64-entropy")
