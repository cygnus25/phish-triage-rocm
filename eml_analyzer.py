#!/usr/bin/env python3
"""Deterministic Tier-1 SOC .eml header, URL, and attachment analyzer (stdlib only).

Usage:
  python eml_analyzer.py data/emls/p01.eml
"""
from __future__ import annotations

import argparse
import email
import email.utils
import json
import re
from email import policy
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

RISKY_EXTENSIONS = {".html", ".htm", ".iso", ".img", ".lnk", ".js", ".jse", ".vbs", ".ps1", ".exe", ".scr", ".bat", ".xlsm", ".docm", ".hta"}
DOUBLE_EXT_RE = re.compile(r"\.(?:pdf|docx?|xlsx?|png|jpe?g|txt)\.(?:html?|exe|js|vbs|lnk|iso|zip|scr|bat|ps1)$", re.I)
URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
URGENT_RE = re.compile(
    r"\b(?:urgent|immediately|expires in \d+|locked|suspended|final notice|gift cards?|verify your (?:account|password|identity|otp)|direct deposit|wire instructions|late fees|deleted tonight|overdue)\b",
    re.I,
)
CRED_BRAND_HINTS = ("microsoft", "m365", "google", "paypal", "bank", "bnz", "helpdesk", "it ", "payroll", "security", "ceo", "dean")
TYPOSQUAT_RE = re.compile(r"(?:micr0soft|paypa1|g00gle|xn--|[a-z0-9]+-(?:verify|secure|login|portal|update|check|fee|hold|alert|quota|receipts))", re.I)


def _domain_of(addr_or_hdr: str) -> str:
    _, addr = email.utils.parseaddr(addr_or_hdr or "")
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower().strip(">")


def _display_name_of(hdr: str) -> str:
    name, _ = email.utils.parseaddr(hdr or "")
    return name.strip()


def _base_domain(dom: str) -> str:
    parts = [p for p in dom.lower().split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else dom.lower()


def _parse_auth(auth_hdr: str) -> dict[str, str]:
    out = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    low = (auth_hdr or "").lower()
    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{proto}=(pass|fail|softfail|none|neutral|temperror|permerror)", low)
        if m:
            out[proto] = m.group(1)
    return out


def analyze_eml(path: Path) -> dict[str, Any]:
    raw_bytes = path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_hdr = str(msg.get("From", ""))
    reply_to_hdr = str(msg.get("Reply-To", ""))
    return_path_hdr = str(msg.get("Return-Path", ""))
    subject = str(msg.get("Subject", ""))
    auth_hdr = str(msg.get("Authentication-Results", ""))
    received_hdrs = [str(r) for r in msg.get_all("Received", [])]

    from_dom = _domain_of(from_hdr)
    from_base = _base_domain(from_dom)
    from_name = _display_name_of(from_hdr)
    reply_dom = _domain_of(reply_to_hdr) if reply_to_hdr else ""
    reply_base = _base_domain(reply_dom) if reply_dom else ""
    ret_dom = _domain_of(return_path_hdr) if return_path_hdr else ""
    ret_base = _base_domain(ret_dom) if ret_dom else ""
    auth = _parse_auth(auth_hdr)

    body_parts: list[str] = []
    attachments: list[str] = []
    for part in msg.walk():
        disp = part.get_content_disposition()
        fname = part.get_filename()
        if fname:
            attachments.append(fname)
        if disp != "attachment" and part.get_content_type() in ("text/plain", "text/html"):
            try:
                body_parts.append(part.get_content())
            except Exception:
                pass
    body_text = "\n".join(body_parts)

    urls = sorted(set(URL_RE.findall(body_text)))
    indicators: list[str] = []
    score = 0

    # 1. Authentication checks (SPF / DKIM / DMARC)
    if auth["dmarc"] == "fail":
        score += 35
        indicators.append("dmarc_fail")
    if auth["spf"] in ("fail", "softfail"):
        score += 25 if auth["spf"] == "fail" else 15
        indicators.append(f"spf_{auth['spf']}")
    elif auth["spf"] == "none":
        score += 10
        indicators.append("spf_none")
    if auth["dkim"] in ("fail",):
        score += 25
        indicators.append("dkim_fail")
    elif auth["dkim"] == "none":
        score += 10
        indicators.append("dkim_none")

    # 2. Header alignment checks
    if reply_base and from_base and reply_base != from_base:
        score += 25
        indicators.append(f"reply_to_mismatch:{from_base}->{reply_base}")
    if ret_base and from_base and ret_base != from_base and auth["dmarc"] != "pass":
        score += 15
        indicators.append(f"return_path_mismatch:{from_base}->{ret_base}")

    # 3. Punycode / typosquat / display-name impersonation
    if "xn--" in from_dom or any("xn--" in urlparse(u).netloc.lower() for u in urls):
        score += 30
        indicators.append("punycode_homoglyph")
    if TYPOSQUAT_RE.search(from_dom):
        score += 20
        indicators.append(f"suspicious_sender_domain:{from_dom}")
    if from_name and any(h in from_name.lower() for h in CRED_BRAND_HINTS):
        if auth["dmarc"] != "pass" or TYPOSQUAT_RE.search(from_dom):
            score += 15
            indicators.append(f"brand_impersonation_risk:{from_name}")

    # 4. URL checks
    for u in urls:
        host = urlparse(u).netloc.split(":")[0].lower()
        if IP_HOST_RE.match(host):
            score += 35
            indicators.append(f"ip_literal_url:{host}")
        elif TYPOSQUAT_RE.search(host) and _base_domain(host) != from_base:
            score += 15
            indicators.append(f"suspicious_link_domain:{host}")

    # 5. Attachment checks
    for att in attachments:
        low_att = att.lower()
        if DOUBLE_EXT_RE.search(low_att):
            score += 45
            indicators.append(f"double_extension_attachment:{att}")
        elif Path(low_att).suffix in RISKY_EXTENSIONS:
            score += 35
            indicators.append(f"risky_attachment:{att}")

    # 6. Social-engineering wording (low weight alone — prevents FPs on legit alerts!)
    combined_text = f"{subject}\n{body_text}"
    if URGENT_RE.search(combined_text) and auth["dmarc"] != "pass":
        score += 15
        indicators.append("urgent_or_credential_lure")

    score = min(100, score)
    verdict = "phishing" if score >= 50 else ("suspicious" if score >= 25 else "benign")

    return {
        "file": path.name,
        "from": from_hdr,
        "reply_to": reply_to_hdr,
        "return_path": return_path_hdr,
        "subject": subject,
        "auth": auth,
        "received_count": len(received_hdrs),
        "urls": urls,
        "attachments": attachments,
        "indicators": indicators,
        "risk_score": score,
        "verdict": verdict,
        "body_excerpt": body_text.strip()[:1200],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Analyze a .eml file deterministically for phishing indicators.")
    ap.add_argument("eml_path", type=Path)
    args = ap.parse_args()
    print(json.dumps(analyze_eml(args.eml_path), indent=2))


if __name__ == "__main__":
    main()
