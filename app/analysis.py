from __future__ import annotations

import html as html_lib
import ipaddress
import re
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser, HeaderParser
from email.utils import parseaddr
from typing import Any
from typing import Optional

from .utils import extract_domain_from_email, extract_domain_from_url


_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "buff.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
}

_RISKY_EXTENSIONS = {
    ".exe",
    ".js",
    ".vbs",
    ".vbe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".lnk",
    ".iso",
    ".img",
    ".dll",
    ".jar",
    ".hta",
    ".msi",
    ".docm",
    ".xlsm",
    ".pptm",
    ".zip",
    ".rar",
    ".7z",
}

_URL_RE = re.compile(r"(?i)\b((?:https?://|www\.)[^\s<>'\"]+)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^\s)]+)\)")
_HTML_ANCHOR_RE = re.compile(r"(?is)<a\s+[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>")
_TAG_RE = re.compile(r"(?is)<[^>]+>")
_RECEIVED_RE = re.compile(
    r"(?is)\bfrom\s+(?P<from>.+?)\s+by\s+(?P<by>.+?)(?:\s+with\s+(?P<with>.+?))?(?:\s+id\s+(?P<id>.+?))?(?:\s+for\s+(?P<for><[^>]+>|\S+))?\s*;\s*(?P<date>.+)$"
)


@dataclass
class AnalysisOutput:
    analysis: dict[str, Any]
    risk_score: int
    risk_level: str
    suspicious_domains: set[str]


def analyze_email(*, raw_headers: Optional[str], eml_bytes: Optional[bytes], raw_body: Optional[str]) -> AnalysisOutput:
    msg = None
    parse_errors: list[str] = []

    if eml_bytes:
        try:
            msg = BytesParser(policy=policy.default).parsebytes(eml_bytes)
        except Exception as exc:
            parse_errors.append(f"Failed to parse .eml: {exc}")

    header_map: dict[str, Any] = {}
    if msg is not None:
        for k in [
            "From",
            "Reply-To",
            "Return-Path",
            "Message-ID",
            "Subject",
            "Date",
            "Authentication-Results",
        ]:
            header_map[k] = msg.get(k)
        header_map["Received"] = msg.get_all("Received", [])
    elif raw_headers:
        try:
            headers = HeaderParser(policy=policy.default).parsestr(raw_headers)
            for k in [
                "From",
                "Reply-To",
                "Return-Path",
                "Message-ID",
                "Subject",
                "Date",
                "Authentication-Results",
            ]:
                header_map[k] = headers.get(k)
            header_map["Received"] = headers.get_all("Received", [])
        except Exception as exc:
            parse_errors.append(f"Failed to parse headers: {exc}")

    body_text = (raw_body or "").strip()
    body_html: str = ""
    if msg is not None:
        extracted_text, extracted_html = _extract_body(msg)
        if not body_text:
            body_text = extracted_text
        body_html = extracted_html

    from_name, from_addr = parseaddr(str(header_map.get("From") or ""))
    reply_name, reply_addr = parseaddr(str(header_map.get("Reply-To") or ""))

    from_domain = extract_domain_from_email(from_addr)
    reply_domain = extract_domain_from_email(reply_addr)

    return_path_raw = str(header_map.get("Return-Path") or "").strip("<>")
    _, return_path_addr = parseaddr(return_path_raw)
    return_path_domain = extract_domain_from_email(return_path_addr)

    message_id = str(header_map.get("Message-ID") or "").strip()

    received_chain = [str(v) for v in (header_map.get("Received") or [])]
    received_hops = _parse_received_hops(received_chain)

    findings: list[dict[str, Any]] = []
    suspicious_domains: set[str] = set()

    if parse_errors:
        findings.append(
            {
                "type": "parse",
                "title": "Parsing issues",
                "detail": "; ".join(parse_errors),
                "points": 5,
            }
        )

    if from_domain and reply_domain and from_domain != reply_domain:
        findings.append(
            {
                "type": "mismatch",
                "title": "From vs Reply-To mismatch",
                "detail": f"From domain ({from_domain}) differs from Reply-To domain ({reply_domain}).",
                "points": 20,
            }
        )
        suspicious_domains.add(reply_domain)

    if from_domain and return_path_domain and from_domain != return_path_domain:
        findings.append(
            {
                "type": "mismatch",
                "title": "Return-Path mismatch",
                "detail": f"Return-Path domain ({return_path_domain}) differs from From domain ({from_domain}).",
                "points": 15,
            }
        )
        suspicious_domains.add(return_path_domain)

    msg_id_domain = _message_id_domain(message_id)
    if message_id and not msg_id_domain:
        findings.append(
            {
                "type": "format",
                "title": "Unusual Message-ID format",
                "detail": "Message-ID does not contain an expected domain portion.",
                "points": 8,
            }
        )
    if msg_id_domain and from_domain and msg_id_domain != from_domain:
        findings.append(
            {
                "type": "mismatch",
                "title": "Message-ID domain differs from From domain",
                "detail": f"Message-ID domain ({msg_id_domain}) differs from From domain ({from_domain}).",
                "points": 8,
            }
        )
        suspicious_domains.add(msg_id_domain)

    auth = _parse_authentication_results(str(header_map.get("Authentication-Results") or ""))
    findings.extend(auth["findings"])

    links = _extract_links(body_text, body_html)
    for link in links:
        if link.get("suspicious") and link.get("domain"):
            suspicious_domains.add(link["domain"])

    attachments: list[dict[str, Any]] = []
    if msg is not None:
        attachments = _extract_attachments(msg)
        for a in attachments:
            if a.get("risky"):
                findings.append(
                    {
                        "type": "attachment",
                        "title": "Potentially risky attachment type",
                        "detail": f"Attachment '{a.get('filename')}' uses extension '{a.get('extension')}'.",
                        "points": 15,
                    }
                )

    indicators = _phishing_indicators(body_text)
    for ind in indicators:
        findings.append(
            {
                "type": "language",
                "title": ind["title"],
                "detail": ind["detail"],
                "points": ind["points"],
            }
        )

    risk_score, risk_level, risk_detail = _score(findings, auth)

    analysis: dict[str, Any] = {
        "header_summary": {
            "from": {"name": from_name, "address": from_addr, "domain": from_domain},
            "reply_to": {"name": reply_name, "address": reply_addr, "domain": reply_domain},
            "return_path": {"address": return_path_addr, "domain": return_path_domain},
            "subject": str(header_map.get("Subject") or ""),
            "date": str(header_map.get("Date") or ""),
            "message_id": message_id,
        },
        "received_chain": received_chain,
        "received_hops": received_hops,
        "authentication": {
            "raw": str(header_map.get("Authentication-Results") or ""),
            "spf": auth["spf"],
            "dkim": auth["dkim"],
            "dmarc": auth["dmarc"],
        },
        "links": links,
        "attachments": attachments,
        "indicators": indicators,
        "findings": findings,
        "risk": {"score": risk_score, "level": risk_level, **risk_detail},
    }

    return AnalysisOutput(
        analysis=analysis,
        risk_score=risk_score,
        risk_level=risk_level,
        suspicious_domains=suspicious_domains,
    )


def _extract_body(msg: Any) -> tuple[str, str]:
    plain_parts: list[str] = []
    html_parts: list[str] = []

    try:
        if msg.is_multipart():
            for part in msg.walk():
                ctype = (part.get_content_type() or "").lower()
                disp = (part.get_content_disposition() or "").lower()
                if disp == "attachment":
                    continue
                if ctype == "text/plain":
                    plain_parts.append(_safe_part_text(part))
                elif ctype == "text/html":
                    html_parts.append(_safe_part_text(part))
        else:
            ctype = (msg.get_content_type() or "").lower()
            if ctype == "text/html":
                html_parts.append(_safe_part_text(msg))
            else:
                plain_parts.append(_safe_part_text(msg))
    except Exception:
        return "", ""

    plain_text = "\n".join(p for p in plain_parts if p).strip()
    html_text = "\n".join(h for h in html_parts if h).strip()

    if plain_text:
        return plain_text, html_text

    if html_text:
        return _strip_html(html_text), html_text

    return "", ""


def _safe_part_text(part: Any) -> str:
    try:
        return str(part.get_content() or "")
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode(errors="replace")


def _strip_html(html: str) -> str:
    s = html or ""
    s = re.sub(r"(?is)<(script|style)\b.*?>.*?</\1>", " ", s)
    s = _TAG_RE.sub(" ", s)
    s = html_lib.unescape(s)
    s = re.sub(r"\s+", " ", s)
    return s.strip()


def _parse_received_hops(received_chain: list[str]) -> list[dict[str, Any]]:
    hops: list[dict[str, Any]] = []

    for raw in received_chain[:30]:
        s = " ".join((raw or "").split())
        if not s:
            continue

        m = _RECEIVED_RE.search(s)
        if not m:
            hops.append({"raw": s})
            continue

        hop = {
            "from": (m.group("from") or "").strip(),
            "by": (m.group("by") or "").strip(),
            "with": (m.group("with") or "").strip() or None,
            "id": (m.group("id") or "").strip() or None,
            "for": (m.group("for") or "").strip() or None,
            "date": (m.group("date") or "").strip() or None,
            "raw": s,
        }
        hops.append(hop)

    return hops


def _message_id_domain(message_id: str) -> Optional[str]:
    if not message_id:
        return None
    m = re.search(r"@([^>]+)", message_id)
    if not m:
        return None
    dom = m.group(1).strip().lower()
    dom = dom.strip(">")
    if "/" in dom or " " in dom:
        return None
    if "." not in dom:
        return None
    return dom


def _parse_authentication_results(raw: str) -> dict[str, Any]:
    raw = (raw or "").strip()

    spf = _extract_auth_token(raw, "spf")
    dkim = _extract_auth_token(raw, "dkim")
    dmarc = _extract_auth_token(raw, "dmarc")

    def explain(name: str, value: Optional[str]) -> dict[str, Any]:
        if not value:
            return {"result": "unknown", "explanation": f"No {name.upper()} result was found in Authentication-Results."}
        v = value.lower()
        if v == "pass":
            return {"result": "pass", "explanation": f"{name.upper()} validation passed per the received Authentication-Results header."}
        if v in {"fail", "softfail"}:
            return {"result": "fail", "explanation": f"{name.upper()} indicates a failure. This can be a risk indicator, but it is not definitive proof of spoofing."}
        if v in {"none", "neutral", "temperror", "permerror"}:
            return {"result": v, "explanation": f"{name.upper()} returned '{v}'. This may reduce confidence in sender authentication."}
        return {"result": v, "explanation": f"{name.upper()} returned '{v}'."}

    findings: list[dict[str, Any]] = []
    for name, value, pts in [("spf", spf, 10), ("dkim", dkim, 10), ("dmarc", dmarc, 10)]:
        if value and value.lower() in {"fail", "softfail", "permerror"}:
            findings.append(
                {
                    "type": "auth",
                    "title": f"{name.upper()} did not pass",
                    "detail": f"Authentication-Results reports {name}={value}.",
                    "points": pts,
                }
            )

    return {
        "raw": raw,
        "spf": explain("spf", spf),
        "dkim": explain("dkim", dkim),
        "dmarc": explain("dmarc", dmarc),
        "findings": findings,
    }


def _extract_auth_token(raw: str, token: str) -> Optional[str]:
    if not raw:
        return None
    m = re.search(rf"(?i)\b{re.escape(token)}=([a-zA-Z]+)", raw)
    if not m:
        return None
    return m.group(1)


def _extract_links(text: str, html: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []

    for m in _URL_RE.finditer(text or ""):
        u = m.group(1).rstrip(".,;:)]}\"'")
        candidates.append({"href": u, "display": None, "source": "text"})

    for m in _MD_LINK_RE.finditer(text or ""):
        display = (m.group(1) or "").strip()
        href = (m.group(2) or "").strip()
        candidates.append({"href": href, "display": display, "source": "markdown"})

    for m in _HTML_ANCHOR_RE.finditer(html or ""):
        href = (m.group(1) or "").strip()
        display_html = (m.group(2) or "").strip()
        display = _strip_html(display_html)
        candidates.append({"href": href, "display": display, "source": "html"})

    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    for c in candidates:
        href = _normalize_url(str(c.get("href") or ""))
        if not href:
            continue
        if href in seen:
            continue
        seen.add(href)

        href_domain = extract_domain_from_url(href)
        display = (c.get("display") or "")
        display_domain = _domain_from_display_text(display)

        suspicious = False
        reasons: list[str] = []

        if href_domain:
            if _is_ip_literal(href_domain):
                suspicious = True
                reasons.append("Link host is an IP address")
            if href_domain in _SHORTENERS:
                suspicious = True
                reasons.append("Known URL shortener")
            if href_domain.startswith("xn--"):
                suspicious = True
                reasons.append("Punycode domain")
        else:
            suspicious = True
            reasons.append("Could not parse link domain")

        if display_domain and href_domain and display_domain != href_domain:
            suspicious = True
            reasons.append("Displayed domain differs from link target")

        results.append(
            {
                "url": href,
                "domain": href_domain,
                "suspicious": suspicious,
                "reasons": reasons,
                "display": display or None,
                "display_domain": display_domain,
                "source": c.get("source"),
            }
        )

    return results


def _normalize_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return ""
    if u.startswith("www."):
        u = "http://" + u
    u = u.rstrip(".,;:)]}\"'")
    return u


def _domain_from_display_text(display: str) -> Optional[str]:
    s = (display or "").strip()
    if not s:
        return None
    for m in _URL_RE.finditer(s):
        d = extract_domain_from_url(m.group(1))
        if d:
            return d
    m2 = re.search(r"(?i)\b([a-z0-9-]+\.)+[a-z]{2,}\b", s)
    if not m2:
        return None
    return m2.group(0).lower()


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def _extract_attachments(msg: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    try:
        for part in msg.iter_attachments():
            filename = part.get_filename() or ""
            filename = str(filename)
            ext = ""
            if "." in filename:
                ext = "." + filename.rsplit(".", 1)[-1].lower()

            risky = ext in _RISKY_EXTENSIONS
            ctype = (part.get_content_type() or "").lower()
            out.append({"filename": filename, "extension": ext, "content_type": ctype, "risky": risky})
    except Exception:
        return []

    return out


def _phishing_indicators(text: str) -> list[dict[str, Any]]:
    t = (text or "").lower()
    indicators: list[dict[str, Any]] = []

    def hit(title: str, detail: str, patterns: list[str], points: int) -> None:
        matches = []
        for p in patterns:
            if re.search(p, t):
                matches.append(p)
        if matches:
            indicators.append({"title": title, "detail": detail, "points": points})

    hit(
        "Urgency language",
        "Message contains urgency cues (e.g., immediate action, short deadlines).",
        [r"\burgent\b", r"\bimmediately\b", r"\basap\b", r"within\s+24\s+hours", r"final\s+notice", r"act\s+now"],
        10,
    )
    hit(
        "Account warning language",
        "Message references account problems, access restrictions, or security alerts.",
        [
            r"security\s+alert",
            r"unusual\s+sign-?in",
            r"verify\s+your\s+account",
            r"account\s+will\s+be\s+(?:suspended|locked|disabled)",
            r"access\s+may\s+be\s+restricted",
        ],
        12,
    )
    hit(
        "Payment / invoice bait",
        "Message references invoices, payments, or financial transactions.",
        [r"\binvoice\b", r"\bpayment\b", r"\boverdue\b", r"\bwire\b", r"\bremit\b"],
        8,
    )
    hit(
        "Credential capture wording",
        "Message suggests entering credentials or re-authenticating.",
        [
            r"sign\s*in\s+to\s+continue",
            r"re-?authenticate",
            r"verify\s+your\s+(?:identity|password|account)",
            r"enter\s+your\s+password",
            r"update\s+your\s+password",
        ],
        18,
    )
    hit(
        "Impersonation hints",
        "Message uses organizational authority cues.",
        [r"\bit\s+department\b", r"\bhelpdesk\b", r"\bhr\b", r"\bpayroll\b", r"\badministrator\b", r"\bcompliance\b"],
        8,
    )
    hit(
        "Macro / protected document prompt",
        "Message suggests enabling macros or editing a protected document.",
        [r"enable\s+(?:macros|content)", r"protected\s+view", r"enable\s+editing"],
        10,
    )
    hit(
        "Gift card / unusual payment request",
        "Message references gift cards or unusual payment methods.",
        [r"gift\s*card", r"\bcrypto\b", r"\bbitcoin\b"],
        12,
    )
    hit(
        "Remote access / tooling request",
        "Message references remote access tools that are sometimes used in scams.",
        [r"anydesk", r"teamviewer", r"remote\s+support"],
        12,
    )

    return indicators


def _score(findings: list[dict[str, Any]], auth: dict[str, Any]) -> tuple[int, str, dict[str, Any]]:
    points = 0
    rationale: list[str] = []
    components: dict[str, int] = {}

    for f in findings:
        p = int(f.get("points") or 0)
        if p <= 0:
            continue
        points += p
        rationale.append(f"{f.get('title')}: +{p}")
        t = str(f.get("type") or "other")
        components[t] = components.get(t, 0) + p

    if auth.get("spf", {}).get("result") == "pass" and auth.get("dkim", {}).get("result") == "pass":
        points = max(0, points - 5)
        rationale.append("SPF and DKIM both passed: -5")
        components["auth_bonus"] = components.get("auth_bonus", 0) - 5

    score = min(100, max(0, points))
    if score >= 70:
        level = "high"
    elif score >= 35:
        level = "medium"
    else:
        level = "low"

    explanation = (
        "Score is based on a sum of independent risk indicators (capped at 100). "
        "Severity bands: Low < 35, Medium 35–69, High ≥ 70. "
        "This is a triage aid, not a determination of malicious intent."
    )

    return score, level, {"rationale": rationale, "components": components, "explanation": explanation}
