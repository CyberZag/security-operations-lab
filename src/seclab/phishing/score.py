"""Score parsed mail. Weights in this module are the source of truth.

Each indicator class is scored once. Extra examples are listed on the finding
so one message with many links does not bury the rest of the report. The total
stops at 100. Findings are still listed after the cap is reached.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlparse

from seclab.phishing.parse import ParsedMessage, domain_of

AUTH_WEIGHTS: dict[tuple[str, str], int] = {
    ("spf", "fail"): 25,
    ("spf", "softfail"): 10,
    ("spf", "permerror"): 10,
    ("spf", "none"): 5,
    ("spf", "neutral"): 5,
    ("spf", "absent"): 5,
    ("dkim", "fail"): 25,
    ("dkim", "permerror"): 10,
    ("dkim", "none"): 5,
    ("dkim", "absent"): 5,
    ("dmarc", "fail"): 30,
    ("dmarc", "permerror"): 10,
    ("dmarc", "none"): 5,
    ("dmarc", "absent"): 5,
}

DISPLAY_NAME_WEIGHT = 20
REPLY_TO_WEIGHT = 15
RETURN_PATH_WEIGHT = 10
LOOKALIKE_WEIGHT = 30
URL_RAW_IP_WEIGHT = 20
URL_PUNYCODE_WEIGHT = 15
URL_SUSPICIOUS_TLD_WEIGHT = 10
URL_HTTP_LURE_WEIGHT = 10
URL_TEXT_MISMATCH_WEIGHT = 20
ATTACHMENT_EXECUTABLE_WEIGHT = 25
ATTACHMENT_DOUBLE_WEIGHT = 20
ATTACHMENT_MACRO_WEIGHT = 15
ATTACHMENT_DISK_WEIGHT = 15
ATTACHMENT_HTML_WEIGHT = 10
ATTACHMENT_ARCHIVE_WEIGHT = 5
SUBJECT_URGENCY_WEIGHT = 5
SCORE_CAP = 100

SUSPICIOUS_TLDS = frozenset(
    {"zip", "mov", "xyz", "top", "gq", "ml", "cf", "tk", "buzz", "rest", "country"}
)
LURE_WORDS = ("login", "signin", "sign-in", "password", "verify", "account", "update", "webscr")
URGENCY_PHRASES = (
    "action required",
    "verify your account",
    "password expires",
    "account suspended",
    "wire transfer",
    "urgent",
)
EXECUTABLE_EXT = frozenset(
    {
        "exe",
        "dll",
        "scr",
        "com",
        "pif",
        "msi",
        "cpl",
        "msc",
        "hta",
        "lnk",
        "js",
        "jse",
        "vbs",
        "vbe",
        "ps1",
        "bat",
        "cmd",
        "jar",
    }
)
MACRO_EXT = frozenset({"docm", "xlsm", "pptm", "dotm", "xlam", "xltm", "potm"})
DISK_EXT = frozenset({"iso", "img", "vhd", "vhdx"})
HTML_EXT = frozenset({"html", "htm", "svg"})
ARCHIVE_EXT = frozenset({"zip", "rar", "7z", "gz", "bz2"})
DOCUMENT_EXT = frozenset(
    {
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "txt",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "rtf",
        "csv",
    }
)

# Characters that are easy to confuse with ASCII in a quick glance.
_CONFUSABLES = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "@": "a",
        "$": "s",
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0445": "x",
        "\u0443": "y",
        "\u0456": "i",
        "\u0455": "s",
    }
)
_EMAIL_IN_TEXT = re.compile(
    r"[A-Z0-9._%+\-]+@(?P<dom>[A-Z0-9.\-]+\.[A-Z0-9.\-]+)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    id: str
    weight: int
    summary: str
    detail: str


@dataclass
class ScoreResult:
    findings: list[Finding]
    score: int
    band: str
    notes: list[str] = field(default_factory=list)


def band_for(score: int) -> str:
    if score >= 50:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def decode_domain(domain: str) -> str:
    labels: list[str] = []
    for label in domain.strip().lower().rstrip(".").split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
            except UnicodeError:
                labels.append(label)
        else:
            labels.append(label)
    return ".".join(labels)


def _skeleton(label: str) -> str:
    folded = unicodedata.normalize("NFKC", label).lower().translate(_CONFUSABLES)
    return folded.replace("rn", "m")


def _levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            insert = current[j - 1] + 1
            delete = previous[j] + 1
            replace = previous[j - 1] + (left_char != right_char)
            current.append(min(insert, delete, replace))
        previous = current
    return previous[-1]


def is_same_or_child(domain: str, watched: str) -> bool:
    host = decode_domain(domain)
    base = decode_domain(watched)
    return host == base or host.endswith("." + base)


def is_lookalike(domain: str, watched: str) -> bool:
    host = decode_domain(domain)
    base = decode_domain(watched)
    if not host or not base or host == base:
        return False
    if is_same_or_child(host, base):
        return False
    # Trusted name glued to the left of some other domain.
    if host.startswith(base + "."):
        return True
    host_labels = host.split(".")
    base_labels = base.split(".")
    if len(host_labels) < 2 or len(base_labels) < 2:
        return False
    if host_labels[1:] == base_labels[1:]:
        left = host_labels[0]
        watched_left = base_labels[0]
        if _skeleton(left) == _skeleton(watched_left):
            return True
        if min(len(left), len(watched_left)) >= 3 and max(len(left), len(watched_left)) >= 4:
            if _levenshtein(_skeleton(left), _skeleton(watched_left)) <= 1:
                return True
    flat_host = _skeleton(host).replace(".", "").replace("-", "")
    flat_base = _skeleton(base).replace(".", "").replace("-", "")
    if flat_host == flat_base:
        return True
    return False


def _host_of_url(url: str) -> str | None:
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    return parsed.hostname.lower().rstrip(".") if parsed.hostname else None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _tld(host: str) -> str:
    return host.rsplit(".", 1)[-1] if "." in host else ""


def _attachment_classes(name: str) -> set[str]:
    base = name.replace("\\", "/").split("/")[-1].strip().lower()
    parts = [part for part in base.split(".") if part]
    if len(parts) < 2:
        return set()
    ext = parts[-1]
    classes: set[str] = set()
    if ext in EXECUTABLE_EXT:
        classes.add("executable")
    elif ext in MACRO_EXT:
        classes.add("macro")
    elif ext in DISK_EXT:
        classes.add("disk")
    elif ext in HTML_EXT:
        classes.add("html")
    elif ext in ARCHIVE_EXT:
        classes.add("archive")
    if (
        len(parts) >= 3
        and parts[-2] in DOCUMENT_EXT
        and ext in EXECUTABLE_EXT | HTML_EXT | DISK_EXT
    ):
        classes.add("double")
    return classes


def _clean_url(value: str) -> str:
    return value.strip().strip(".,);]>'\"}")


def _examples(values: list[str], limit: int = 8) -> str:
    unique = list(dict.fromkeys(values))
    shown = unique[:limit]
    extra = len(unique) - len(shown)
    text = ", ".join(shown)
    if extra > 0:
        text = f"{text} (+{extra} more)"
    return text


def score_message(parsed: ParsedMessage, watched_domains: list[str]) -> ScoreResult:
    findings: list[Finding] = []
    notes: list[str] = []
    watched = [decode_domain(item) for item in watched_domains if item.strip()]
    if not watched:
        notes.append("No watched domain was supplied, so lookalike comparison was skipped.")

    for method in ("spf", "dkim", "dmarc"):
        result = parsed.authentication.get(method, "absent")
        if result in {"pass", "bestguesspass"}:
            continue
        if result == "temperror":
            notes.append(f"{method.upper()} returned temperror. Not scored; retry later.")
            continue
        weight = AUTH_WEIGHTS.get((method, result))
        if weight is None:
            notes.append(f"{method.upper()} result {result!r} is not in the weight table.")
            continue
        findings.append(
            Finding(
                id=f"{method}_{result}",
                weight=weight,
                summary=f"{method.upper()} result is {result}.",
                detail=(
                    "Authentication describes the sending domain, not whether that "
                    "domain is one your users should trust."
                ),
            )
        )

    from_domain = domain_of(parsed.from_address)
    if parsed.from_display:
        embedded = [
            match.group("dom").lower() for match in _EMAIL_IN_TEXT.finditer(parsed.from_display)
        ]
        if any(domain_of(f"user@{item}") != from_domain for item in embedded):
            findings.append(
                Finding(
                    id="display_name_address_mismatch",
                    weight=DISPLAY_NAME_WEIGHT,
                    summary="The display name contains an address on a different domain.",
                    detail=_examples(embedded),
                )
            )
        impersonated = [
            item
            for item in watched
            if re.search(
                rf"(?<![a-z0-9.-]){re.escape(item)}(?![a-z0-9.-])", parsed.from_display.lower()
            )
            and not (from_domain and is_same_or_child(from_domain, item))
        ]
        if impersonated:
            findings.append(
                Finding(
                    id="display_name_impersonation",
                    weight=DISPLAY_NAME_WEIGHT,
                    summary="Display name mentions a watched domain the From address does not use.",
                    detail=_examples(impersonated),
                )
            )

    reply_domains = [domain for domain in (domain_of(item) for item in parsed.reply_to) if domain]
    if from_domain and any(item != from_domain for item in reply_domains):
        findings.append(
            Finding(
                id="reply_to_mismatch",
                weight=REPLY_TO_WEIGHT,
                summary="Reply-To uses a different domain than From.",
                detail=_examples(reply_domains),
            )
        )

    return_domain = domain_of(parsed.return_path)
    if from_domain and return_domain and return_domain != from_domain:
        findings.append(
            Finding(
                id="return_path_mismatch",
                weight=RETURN_PATH_WEIGHT,
                summary="Return-Path uses a different domain than From.",
                detail=return_domain,
            )
        )

    lookalike_hits: list[str] = []
    domains_to_compare: list[str] = []
    if from_domain:
        domains_to_compare.append(from_domain)
    domains_to_compare.extend(reply_domains)
    if return_domain:
        domains_to_compare.append(return_domain)
    for url in parsed.urls:
        host = _host_of_url(url)
        if host:
            domains_to_compare.append(host)
    for candidate in dict.fromkeys(domains_to_compare):
        for base in watched:
            if is_lookalike(candidate, base):
                lookalike_hits.append(f"{candidate} ~ {base}")
    if lookalike_hits:
        findings.append(
            Finding(
                id="lookalike_domain",
                weight=LOOKALIKE_WEIGHT,
                summary="A domain is a lookalike of a watched domain.",
                detail=_examples(lookalike_hits),
            )
        )

    raw_ips: list[str] = []
    punycode_hosts: list[str] = []
    suspicious_tlds: list[str] = []
    http_lures: list[str] = []
    for url in parsed.urls:
        host = _host_of_url(url)
        if not host:
            continue
        trusted = any(is_same_or_child(host, base) for base in watched)
        if _is_ip(host):
            raw_ips.append(url)
        if host.startswith("xn--") or ".xn--" in host:
            punycode_hosts.append(url)
        if not trusted and _tld(decode_domain(host)) in SUSPICIOUS_TLDS:
            suspicious_tlds.append(url)
        parsed_url = urlparse(url)
        lure_text = f"{parsed_url.path}?{parsed_url.query}".lower()
        if parsed_url.scheme.lower() == "http" and any(word in lure_text for word in LURE_WORDS):
            http_lures.append(url)
    if raw_ips:
        findings.append(
            Finding(
                id="url_raw_ip",
                weight=URL_RAW_IP_WEIGHT,
                summary="A URL uses a raw IP address as the host.",
                detail=_examples(raw_ips),
            )
        )
    if punycode_hosts:
        findings.append(
            Finding(
                id="url_punycode",
                weight=URL_PUNYCODE_WEIGHT,
                summary="A URL host is written in punycode.",
                detail=_examples(punycode_hosts),
            )
        )
    if suspicious_tlds:
        findings.append(
            Finding(
                id="url_suspicious_tld",
                weight=URL_SUSPICIOUS_TLD_WEIGHT,
                summary="A URL uses a TLD on the lab heuristic list.",
                detail=_examples(suspicious_tlds),
            )
        )
    if http_lures:
        findings.append(
            Finding(
                id="url_http_credential_lure",
                weight=URL_HTTP_LURE_WEIGHT,
                summary="An http URL path looks like a credential form.",
                detail=_examples(http_lures),
            )
        )

    mismatches: list[str] = []
    for link in parsed.html_links:
        href_host = _host_of_url(link.href)
        visible_urls = [
            _clean_url(item) for item in re.findall(r"https?://[^\s<>\"']+", link.text, re.I)
        ]
        visible_hosts = [host for host in (_host_of_url(item) for item in visible_urls) if host]
        if href_host and any(item != href_host for item in visible_hosts):
            mismatches.append(f"{link.text} -> {link.href}")
    if mismatches:
        findings.append(
            Finding(
                id="url_text_mismatch",
                weight=URL_TEXT_MISMATCH_WEIGHT,
                summary="Visible link text points at a different host than the href.",
                detail=_examples(mismatches),
            )
        )

    by_class: dict[str, list[str]] = {
        "executable": [],
        "double": [],
        "macro": [],
        "disk": [],
        "html": [],
        "archive": [],
    }
    for name in parsed.attachments:
        for kind in _attachment_classes(name):
            by_class[kind].append(name)
    attachment_findings = [
        (
            "attachment_executable",
            ATTACHMENT_EXECUTABLE_WEIGHT,
            "executable",
            "An attachment has an executable or script extension.",
        ),
        (
            "attachment_double_extension",
            ATTACHMENT_DOUBLE_WEIGHT,
            "double",
            "An attachment hides a dangerous extension behind a document extension.",
        ),
        (
            "attachment_macro",
            ATTACHMENT_MACRO_WEIGHT,
            "macro",
            "An attachment is a macro-enabled Office file.",
        ),
        ("attachment_disk_image", ATTACHMENT_DISK_WEIGHT, "disk", "An attachment is a disk image."),
        ("attachment_html", ATTACHMENT_HTML_WEIGHT, "html", "An attachment is HTML or SVG."),
        (
            "attachment_archive",
            ATTACHMENT_ARCHIVE_WEIGHT,
            "archive",
            "An attachment is an archive.",
        ),
    ]
    for finding_id, weight, key, summary in attachment_findings:
        if by_class[key]:
            findings.append(
                Finding(
                    id=finding_id,
                    weight=weight,
                    summary=summary,
                    detail=_examples(by_class[key]),
                )
            )

    subject = parsed.subject.lower()
    urgency_hits = [phrase for phrase in URGENCY_PHRASES if phrase in subject]
    if urgency_hits:
        findings.append(
            Finding(
                id="subject_urgency",
                weight=SUBJECT_URGENCY_WEIGHT,
                summary="The subject contains urgency wording.",
                detail=_examples(urgency_hits),
            )
        )

    raw_score = sum(item.weight for item in findings)
    score = min(SCORE_CAP, raw_score)
    if raw_score > SCORE_CAP:
        notes.append(
            f"The raw weight sum was {raw_score}. The reported score is capped at {SCORE_CAP}."
        )
    findings.sort(key=lambda item: (-item.weight, item.id))
    return ScoreResult(findings=findings, score=score, band=band_for(score), notes=notes)
