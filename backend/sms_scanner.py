"""
CyberGhost AI — Rule-Based Spam & Phishing SMS Scanner (Backend)
Performs local, offline heuristic analysis of SMS sender metadata, scam phrases,
embedded URL strings (NEVER fetched or opened), and suspicious message patterns.

Note: Keyword-based detection highlights risk indicators only and cannot prove
with certainty that a message is fraudulent or safe.
"""

from __future__ import annotations

import re
import time
from typing import Literal
from urllib.parse import urlparse

from phishing_scanner import (
    SUSPICIOUS_TLDS,
    is_ip_literal,
    score_to_risk,
)

SmsVerdict = Literal["Safe", "Spam", "Phishing"]
SmsCategory = Literal[
    "Financial Scam",
    "Delivery Fraud",
    "Prize / Crypto Lure",
    "Impersonation",
    "Legitimate",
]
RiskLevel = Literal["safe", "low", "medium", "high", "critical"]

# Shortened URL domains commonly abused in SMS phishing (checked as strings only)
SHORTENER_DOMAINS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "shorturl.at",
    "ow.ly",
    "rebrand.ly",
)

# Weighted phrase rules mapped to the frontend's existing SmsCategory values.
# Phrases match case-insensitively and are returned in triggers so the UI can highlight them.
SMS_PHRASE_RULES: tuple[tuple[str, int, SmsCategory], ...] = (
    # OTP & banking scams / financial fraud
    ("otp", 22, "Financial Scam"),
    ("one-time password", 22, "Financial Scam"),
    ("one time password", 22, "Financial Scam"),
    ("pin", 15, "Financial Scam"),
    ("cvv", 24, "Financial Scam"),
    ("bank account", 18, "Financial Scam"),
    ("account blocked", 20, "Financial Scam"),
    ("account suspended", 22, "Financial Scam"),
    ("card lock", 20, "Financial Scam"),
    ("card blocked", 20, "Financial Scam"),
    ("kyc", 18, "Financial Scam"),
    ("kyc update", 24, "Financial Scam"),
    ("unauthorized transaction", 18, "Financial Scam"),
    ("refund failed", 18, "Financial Scam"),
    ("verify immediately", 24, "Financial Scam"),
    ("wire transfer", 20, "Financial Scam"),
    ("loan approved", 16, "Financial Scam"),
    ("tax refund", 18, "Financial Scam"),
    # Delivery fee scams
    ("parcel", 14, "Delivery Fraud"),
    ("package held", 20, "Delivery Fraud"),
    ("delivery failed", 22, "Delivery Fraud"),
    ("customs fee", 24, "Delivery Fraud"),
    ("redelivery", 18, "Delivery Fraud"),
    ("shipping fee", 18, "Delivery Fraud"),
    ("incomplete address", 18, "Delivery Fraud"),
    ("track package", 12, "Delivery Fraud"),
    # Prize, lottery & crypto scams
    ("won", 14, "Prize / Crypto Lure"),
    ("winner", 16, "Prize / Crypto Lure"),
    ("lottery", 24, "Prize / Crypto Lure"),
    ("claim prize", 26, "Prize / Crypto Lure"),
    ("claim your reward", 22, "Prize / Crypto Lure"),
    ("free gift", 20, "Prize / Crypto Lure"),
    ("cash prize", 22, "Prize / Crypto Lure"),
    ("crypto", 14, "Prize / Crypto Lure"),
    ("bitcoin", 16, "Prize / Crypto Lure"),
    ("btc", 14, "Prize / Crypto Lure"),
    ("airdrop", 20, "Prize / Crypto Lure"),
    ("double your money", 26, "Prize / Crypto Lure"),
    ("guaranteed return", 24, "Prize / Crypto Lure"),
    ("investment opportunity", 16, "Prize / Crypto Lure"),
    ("wallet connect", 22, "Prize / Crypto Lure"),
    # Impersonation, urgency & account takeover tactics
    ("urgent", 14, "Impersonation"),
    ("suspended", 16, "Impersonation"),
    ("act now", 16, "Impersonation"),
    ("click here", 16, "Impersonation"),
    ("tap here", 16, "Impersonation"),
    ("24 hours", 14, "Impersonation"),
    ("immediately", 10, "Impersonation"),
    ("final notice", 18, "Impersonation"),
    ("last chance", 16, "Impersonation"),
    ("login now", 18, "Impersonation"),
    ("reset password", 18, "Impersonation"),
    ("unusual sign-in", 18, "Impersonation"),
    ("verify your account", 20, "Impersonation"),
    ("confirm your identity", 20, "Impersonation"),
    ("expires today", 16, "Impersonation"),
    ("account will be closed", 20, "Impersonation"),
)

# Phrases that commonly indicate routine, benign appointment/delivery reminders
SAFE_CONTEXT_HINTS = (
    "appointment",
    "reminder",
    "reply yes to confirm",
    "see you soon",
    "friendly reminder",
)

# Sender words commonly used in spoofed alphanumeric IDs
SUSPICIOUS_SENDER_TERMS = (
    "bank",
    "alert",
    "otp",
    "verify",
    "secure",
    "support",
    "post",
    "parcel",
    "customs",
    "prize",
    "reward",
    "crypto",
    "gov",
    "tax",
    "irs",
    "helpdesk",
)

URL_EXTRACT_PATTERN = re.compile(
    r"(?:https?://[^\s<>\"']+)|(?:www\.[^\s<>\"']+)|"
    r"\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly|is\.gd|shorturl\.at|ow\.ly|rebrand\.ly)/[^\s<>\"']+",
    re.IGNORECASE,
)

# Also catch bare domain URLs using known high-abuse TLDs (e.g. "login-help.xyz/verify")
BARE_SUSPICIOUS_DOMAIN_PATTERN = re.compile(
    r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)*"
    r"(?:\.xyz|\.top|\.click|\.tk|\.gq|\.zip|\.support|\.live|\.work|\.cfd|\.rest)"
    r"(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)

CURRENCY_AMOUNT_PATTERN = re.compile(
    r"(?:[$€£₹]\s?\d+(?:[.,]\d{1,2})?|\b(?:rs\.?|inr|usd|eur|gbp)\s?\d+(?:[.,]\d{1,2})?)",
    re.IGNORECASE,
)

PHONE_CALLBACK_PATTERN = re.compile(
    r"\b(?:call|dial|whatsapp|text)\s+(?:us\s+(?:at|on)\s+)?(?:\+?\d[\d\s\-]{7,15}\d)",
    re.IGNORECASE,
)

URL_PHISHING_WORDS = ("login", "verify", "secure", "account", "update", "bank", "otp", "wallet", "reset", "confirm")


def _extract_urls_safely(message: str) -> list[str]:
    """Extract URL-like strings from text purely with regex. Never opens or fetches them."""
    found: list[str] = []
    for match in URL_EXTRACT_PATTERN.findall(message):
        cleaned = match.rstrip(".,);!?]")
        if cleaned not in found:
            found.append(cleaned)
    for match in BARE_SUSPICIOUS_DOMAIN_PATTERN.findall(message):
        cleaned = match.rstrip(".,);!?]")
        if not any(cleaned.lower() in existing.lower() for existing in found):
            found.append(cleaned)
    return found


def _analyze_extracted_urls(urls: list[str]) -> tuple[int, list[str], dict[SmsCategory, int]]:
    """Inspect extracted URL strings lexically without making any network requests."""
    if not urls:
        return 0, [], {}

    score = 0
    triggers: list[str] = []
    cat_scores: dict[SmsCategory, int] = {}

    for raw_url in urls[:5]:  # Cap inspection to first 5 URLs for predictable performance
        normalized = raw_url if "://" in raw_url else f"https://{raw_url}"
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower().rstrip(".")
        path_query = f"{parsed.path}{parsed.query}".lower()

        if any(host == d or host.endswith(f".{d}") for d in SHORTENER_DOMAINS):
            score += 18
            triggers.append("shortened link")
            cat_scores["Impersonation"] = cat_scores.get("Impersonation", 0) + 12
        elif raw_url.lower().startswith("http://"):
            score += 14
            triggers.append("unencrypted http link")
            cat_scores["Impersonation"] = cat_scores.get("Impersonation", 0) + 8
        else:
            score += 10
            triggers.append("embedded link")

        if host and is_ip_literal(host):
            score += 22
            triggers.append("raw ip link")
            cat_scores["Financial Scam"] = cat_scores.get("Financial Scam", 0) + 14

        matched_tld = next((tld for tld in SUSPICIOUS_TLDS if host.endswith(tld)), None)
        if matched_tld:
            score += 16
            triggers.append(f"suspicious link TLD ({matched_tld})")
            cat_scores["Impersonation"] = cat_scores.get("Impersonation", 0) + 10

        url_hits = [w for w in URL_PHISHING_WORDS if w in f"{host}{path_query}"]
        if url_hits:
            score += 10
            if "verify" in url_hits or "otp" in url_hits or "bank" in url_hits:
                cat_scores["Financial Scam"] = cat_scores.get("Financial Scam", 0) + 10

    # Prevent multiple URLs alone from inflating score unrealistically
    return min(40, score), triggers, cat_scores


def _analyze_sender(sender: str) -> tuple[int, list[str]]:
    """
    Evaluate sender metadata as a supporting indicator only.
    Never treats sender format alone as proof of fraud.
    """
    cleaned = sender.strip()
    if not cleaned or cleaned.lower() in ("unknown", "unknown sender"):
        return 6, ["unknown sender"]

    score = 0
    triggers: list[str] = []
    lower = cleaned.lower()

    has_alpha = any(ch.isalpha() for ch in cleaned)
    has_digits = any(ch.isdigit() for ch in cleaned)

    # Alphanumeric sender IDs using bank/support/delivery terms can be spoofed easily
    if has_alpha and not has_digits:
        matched_term = next((t for t in SUSPICIOUS_SENDER_TERMS if t in lower), None)
        if matched_term:
            score += 10
            triggers.append("sensitive sender label")

    # Mixed lookalike digits/letters (e.g., "B4NK-OTP", "PAYP4L")
    if has_alpha and has_digits and re.search(r"[a-z]\d[a-z]|\d[a-z]\d", lower):
        score += 10
        triggers.append("obfuscated sender ID")

    # Unusually long numeric ID or suspicious repeated digits
    digits_only = re.sub(r"\D", "", cleaned)
    if digits_only and (len(digits_only) > 15 or re.search(r"(\d)\1{5,}", digits_only)):
        score += 8
        triggers.append("unusual sender number")

    # Toll-free prefixes are frequently used in bulk/spoofed outreach (mild signal only)
    if re.match(r"^\+?1?[-.\s]?(800|833|844|855|866|877|888)\b", cleaned):
        score += 4

    return min(18, score), triggers


def _analyze_patterns(message: str) -> tuple[int, list[str]]:
    """Detect urgency formatting, money demands, callback lures, and obfuscation."""
    score = 0
    triggers: list[str] = []

    # 1. Excessive ALL-CAPS ratio (only for messages with enough letters)
    letters = [ch for ch in message if ch.isalpha()]
    if len(letters) >= 20:
        upper_ratio = sum(1 for ch in letters if ch.isupper()) / len(letters)
        if upper_ratio >= 0.5:
            score += 8
            triggers.append("excessive caps")

    # 2. Excessive exclamation / pressure punctuation
    if re.search(r"!{2,}|\?!|!\?", message) or message.count("!") >= 3:
        score += 6
        triggers.append("excessive punctuation")

    # 3. Money / currency amount mentioned (mild supporting signal)
    if CURRENCY_AMOUNT_PATTERN.search(message):
        score += 6
        triggers.append("payment amount")

    # 4. Callback / WhatsApp redirect lure
    if PHONE_CALLBACK_PATTERN.search(message):
        score += 10
        triggers.append("callback number lure")

    # 5. Zero-width or non-ASCII suspicious control/obfuscation characters
    if re.search(r"[\u200b-\u200f\u202a-\u202e\ufeff]", message):
        score += 14
        triggers.append("hidden unicode characters")

    # 6. Mixed Cyrillic/Greek homoglyph letters alongside ASCII Latin letters
    has_latin = bool(re.search(r"[A-Za-z]", message))
    has_confusable_script = bool(re.search(r"[\u0400-\u04FF\u0370-\u03FF]", message))
    if has_latin and has_confusable_script:
        score += 16
        triggers.append("mixed lookalike alphabet")

    # 7. Credential sharing request pattern
    if re.search(r"\b(share|send|enter|confirm|verify)\b.{0,24}\b(otp|pin|cvv|password|passcode)\b", message, re.IGNORECASE):
        score += 16
        triggers.append("credential request pattern")

    return min(30, score), triggers


def _build_advice(verdict: SmsVerdict, has_urls: bool) -> str:
    if verdict == "Phishing":
        link_note = " Do not open the embedded link." if has_urls else ""
        return (
            f"Multiple high-risk indicators were detected.{link_note} "
            "Never share OTPs, PINs, or passwords by SMS. These signals are automated "
            "risk indicators—verify directly through the official app or website before acting."
        )
    if verdict == "Spam":
        return (
            "Several suspicious patterns were found, though keyword checks alone cannot "
            "confirm fraud. Avoid clicking unexpected links or replying, and verify the "
            "sender independently if the message mentions an account or delivery."
        )
    return (
        "Few or no common scam indicators were detected by automated rules. "
        "Because novel scams can evade keyword checks, still confirm unexpected requests "
        "through trusted official channels."
    )


def analyze_sms_message(sender: str, message: str) -> dict:
    """
    Analyze an SMS sender and message using offline rule-based heuristics.
    Returns a dictionary matching the frontend's SmsScanResult interface.
    """
    cleaned_message = message.strip()
    cleaned_sender = sender.strip() or "Unknown Sender"

    if not cleaned_message:
        raise ValueError("Message content cannot be empty.")
    if len(cleaned_message) > 2000:
        raise ValueError("Message content must be 2000 characters or fewer.")
    if len(cleaned_sender) > 100:
        raise ValueError("Sender ID must be 100 characters or fewer.")

    lower_msg = cleaned_message.lower()
    triggers: list[str] = []
    category_scores: dict[SmsCategory, int] = {
        "Financial Scam": 0,
        "Delivery Fraud": 0,
        "Prize / Crypto Lure": 0,
        "Impersonation": 0,
        "Legitimate": 0,
    }

    score = 4  # Low baseline uncertainty floor

    # 1. Weighted phrase rules (avoid substring false positives on short words like "pin" or "won")
    for phrase, weight, category in SMS_PHRASE_RULES:
        pattern = rf"\b{re.escape(phrase)}\b" if " " not in phrase and len(phrase) <= 4 else re.escape(phrase)
        if re.search(pattern, lower_msg):
            triggers.append(phrase)
            score += weight
            category_scores[category] += weight

    # 2. Safe-context adjustment (only slightly lowers score when NO links or credential asks exist)
    extracted_urls = _extract_urls_safely(cleaned_message)
    url_score, url_triggers, url_cat_scores = _analyze_extracted_urls(extracted_urls)
    score += url_score
    triggers.extend(url_triggers)
    for cat, pts in url_cat_scores.items():
        category_scores[cat] += pts

    # 3. Sender metadata check (supporting indicator only)
    sender_score, sender_triggers = _analyze_sender(cleaned_sender)
    score += sender_score
    triggers.extend(sender_triggers)

    # 4. Message structure / pattern checks
    pattern_score, pattern_triggers = _analyze_patterns(cleaned_message)
    score += pattern_score
    triggers.extend(pattern_triggers)

    if not extracted_urls and pattern_score == 0 and any(hint in lower_msg for hint in SAFE_CONTEXT_HINTS):
        score = max(4, score - 6)

    confidence = min(100, max(0, score))

    # Verdict thresholds strictly as specified:
    # Below 36: Safe | 36-67: Spam | 68-100: Phishing
    if confidence >= 68:
        verdict: SmsVerdict = "Phishing"
    elif confidence >= 36:
        verdict = "Spam"
    else:
        verdict = "Safe"

    # Determine dominant fraud category (or Legitimate when Safe)
    if verdict == "Safe":
        top_category: SmsCategory = "Legitimate"
    else:
        top_category = max(
            ("Financial Scam", "Delivery Fraud", "Prize / Crypto Lure", "Impersonation"),
            key=lambda cat: category_scores[cat],
        )
        if category_scores[top_category] == 0:
            top_category = "Impersonation"

    # Deduplicate triggers while preserving detection order
    unique_triggers = list(dict.fromkeys(triggers))

    return {
        "id": f"sms-{int(time.time() * 1000)}",
        "sender": cleaned_sender,
        "message": cleaned_message,
        "verdict": verdict,
        "risk": score_to_risk(confidence),
        "confidence": confidence,
        "category": top_category,
        "triggers": unique_triggers,
        "advice": _build_advice(verdict, has_urls=bool(extracted_urls)),
        "scannedAt": "Just now",
    }
