"""
CyberGhost AI — Fake Profile Similarity & Impersonation Analyzer (Backend)
Performs offline, explainable similarity analysis between an official reference
profile and a suspect profile.

Note: This analyzer evaluates user-submitted profile metadata only. It does not
scrape social platforms or verify account ownership, and its score reflects
impersonation risk indicators rather than definite proof.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from phishing_scanner import score_to_risk

ProfileVerdict = Literal[
    "Likely Authentic",
    "Needs Review",
    "High Impersonation Risk",
]
RiskLevel = Literal["safe", "low", "medium", "high", "critical"]

# Common ASCII leetspeak substitutions used in lookalike handles
LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)

# Common Cyrillic / Greek homoglyph characters that visually mimic ASCII Latin letters
HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0455": "s",  # Cyrillic ѕ
        "\u04bb": "h",  # Cyrillic һ
        "\u043c": "m",  # Cyrillic м
        "\u0442": "t",  # Cyrillic т
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03b9": "i",  # Greek ι
    }
)

IMPERSONATION_SUFFIXES = (
    "help",
    "support",
    "helpdesk",
    "care",
    "official",
    "verify",
    "verified",
    "giveaway",
    "reward",
    "rewards",
    "promo",
    "bonus",
    "refund",
    "claims",
    "airdrop",
    "recovery",
)

# Bio lure phrases often seen in impersonation/scam clone accounts
BIO_LURE_KEYWORDS = (
    "send us a dm",
    "dm for",
    "instant otp",
    "otp verification",
    "claim free",
    "crypto bonus",
    "giveaway",
    "airdrop",
    "refund",
    "guaranteed",
    "double your",
    "verify immediately",
    "whatsapp",
    "telegram",
    "click link",
)

# Benign disclaimer phrases indicating the profile is warning AGAINST scams
BIO_DISCLAIMER_HINTS = (
    "never ask for",
    "never ask you",
    "do not share",
    "don't share",
    "will never dm",
)


def _strip_handle(handle: str) -> str:
    return handle.strip().lstrip("@").lower()


def _normalize_lookalikes(text: str) -> str:
    """Normalize leetspeak digits/symbols and Unicode homoglyphs to lowercase ASCII."""
    lowered = text.lower().translate(HOMOGLYPH_MAP).translate(LEET_MAP)
    return lowered.strip()


def _has_homoglyph(text: str) -> bool:
    return any(ord(ch) in HOMOGLYPH_MAP for ch in text.lower())


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def levenshtein_similarity(a: str, b: str, *, normalize: bool = False) -> int:
    """Return 0-100 similarity derived from Levenshtein edit distance."""
    s1 = _normalize_lookalikes(a) if normalize else a.lower().strip()
    s2 = _normalize_lookalikes(b) if normalize else b.lower().strip()
    if not s1 and not s2:
        return 0
    if s1 == s2:
        return 100
    max_len = max(len(s1), len(s2))
    dist = _levenshtein_distance(s1, s2)
    return round(((max_len - dist) / max_len) * 100)


def _tokenize(text: str) -> set[str]:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", _normalize_lookalikes(text))
    return {word for word in cleaned.split() if len(word) > 2}


def token_overlap_similarity(a: str, b: str) -> int:
    """Return 0-100 Jaccard word overlap similarity between two bios."""
    set_a = _tokenize(a)
    set_b = _tokenize(b)
    if not set_a or not set_b:
        return 0
    shared = len(set_a & set_b)
    union = len(set_a | set_b)
    return round((shared / union) * 100)


def _find_bio_lures(bio: str) -> list[str]:
    lower = bio.lower()
    if any(hint in lower for hint in BIO_DISCLAIMER_HINTS):
        return []
    return [kw for kw in BIO_LURE_KEYWORDS if kw in lower]


def _has_lookalike_suffix(official_handle: str, suspect_handle: str) -> str | None:
    off_parts = set(re.split(r"[._\-]+", official_handle))
    sus_parts = re.split(r"[._\-]+", suspect_handle)
    for part in sus_parts:
        if part in IMPERSONATION_SUFFIXES and part not in off_parts:
            return part
    return None


def compare_profiles(
    official: dict[str, Any],
    suspect: dict[str, Any],
    avatar_similarity: int | None = None,
) -> dict[str, Any]:
    """
    Compare an official reference profile against a suspect profile.
    If avatar_similarity is None, it is excluded from the weighted score calculation.
    """
    off_handle_raw = _strip_handle(official["handle"])
    sus_handle_raw = _strip_handle(suspect["handle"])

    if not off_handle_raw or not sus_handle_raw:
        raise ValueError("Both official and suspect handles must be non-empty.")

    if avatar_similarity is not None and not (0 <= avatar_similarity <= 100):
        raise ValueError("avatarSimilarity must be between 0 and 100.")

    # 1. Handle similarity (max of raw & leetspeak/homoglyph-normalized)
    raw_handle_sim = levenshtein_similarity(off_handle_raw, sus_handle_raw)
    norm_handle_sim = levenshtein_similarity(
        off_handle_raw, sus_handle_raw, normalize=True
    )
    handle_similarity = max(raw_handle_sim, norm_handle_sim)

    notes: list[str] = []
    leetspeak_detected = norm_handle_sim > raw_handle_sim and off_handle_raw != sus_handle_raw
    homoglyph_detected = _has_homoglyph(sus_handle_raw)

    if homoglyph_detected:
        notes.append(
            "Suspect handle contains non-Latin lookalike (homoglyph) characters."
        )
    elif leetspeak_detected:
        notes.append(
            f"Leetspeak substitution detected in suspect handle "
            f"(raw match {raw_handle_sim}% vs. normalized match {norm_handle_sim}%)."
        )

    added_suffix = _has_lookalike_suffix(off_handle_raw, sus_handle_raw)
    if added_suffix:
        notes.append(
            f"Suspect handle adds impersonation-style term '{added_suffix}' not in the official handle."
        )

    # 2. Display name similarity (normalized to catch lookalikes)
    name_similarity = levenshtein_similarity(
        official["displayName"], suspect["displayName"], normalize=True
    )

    # 3. Bio overlap + impersonation lure keyword check
    bio_similarity = token_overlap_similarity(official["bio"], suspect["bio"])
    bio_lures = _find_bio_lures(suspect["bio"])

    if bio_similarity >= 45:
        notes.append(
            f"Bio text shares {bio_similarity}% keyword overlap with the official profile."
        )
    if bio_lures:
        notes.append(
            f"Suspect bio contains scam/impersonation lure phrases: {', '.join(bio_lures[:4])}."
        )

    # 4. Platform mismatch check
    off_platform = official["platform"].strip().lower()
    sus_platform = suspect["platform"].strip().lower()
    platform_mismatch = bool(off_platform and sus_platform and off_platform != sus_platform)
    if platform_mismatch:
        notes.append(
            f"Platform mismatch detected ({official['platform']} vs. {suspect['platform']}); "
            "verify cross-platform ownership manually."
        )

    # 5. Behavioral anomaly risk (age gap, following/follower ratio, audience gap, lures)
    behavior_risk = 10

    off_age = int(official["accountAgeDays"])
    sus_age = int(suspect["accountAgeDays"])
    off_followers = int(official["followers"])
    sus_followers = int(suspect["followers"])
    sus_following = int(suspect["following"])

    if sus_age < 45 and off_age > 365:
        behavior_risk += 34
        notes.append(
            f"Suspect account is only {sus_age} days old compared to {off_age} days for the official profile."
        )
    elif sus_age < 90 and off_age > 365:
        behavior_risk += 16
        notes.append(
            f"Suspect account is relatively new ({sus_age} days vs. {off_age} days official)."
        )

    suspect_ratio = sus_following / max(1, sus_followers)
    if suspect_ratio > 2.5:
        behavior_risk += 24
        notes.append(
            f"High following-to-follower ratio ({suspect_ratio:.1f}x) can indicate automated outreach or impersonation."
        )

    if off_followers > 0 and sus_followers < off_followers * 0.05 and handle_similarity >= 70:
        behavior_risk += 16
        notes.append(
            "Significantly smaller audience paired with a near-identical handle suggests a possible lookalike clone."
        )

    if leetspeak_detected or homoglyph_detected:
        behavior_risk += 18
    if added_suffix:
        behavior_risk += 10
    if bio_lures:
        behavior_risk += min(20, 8 * len(bio_lures))

    behavior_risk = min(100, behavior_risk)

    # 6. Weighted overall score (exclude avatar similarity when unavailable)
    if avatar_similarity is not None:
        weighted_sum = (
            handle_similarity * 0.30
            + name_similarity * 0.20
            + bio_similarity * 0.15
            + avatar_similarity * 0.20
            + behavior_risk * 0.15
        )
        overall_score = min(99, max(0, round(weighted_sum)))
        if avatar_similarity >= 75:
            notes.append(
                f"User-supplied avatar visual similarity is high ({avatar_similarity}%)."
            )
    else:
        # Re-normalize remaining weights (0.30 + 0.20 + 0.15 + 0.15 = 0.80)
        weighted_sum = (
            handle_similarity * 0.30
            + name_similarity * 0.20
            + bio_similarity * 0.15
            + behavior_risk * 0.15
        ) / 0.80
        overall_score = min(99, max(0, round(weighted_sum)))
        notes.append(
            "Avatar visual similarity was not provided and was excluded from the weighted score."
        )

    risk = score_to_risk(overall_score)
    if overall_score >= 65:
        verdict: ProfileVerdict = "High Impersonation Risk"
    elif overall_score >= 38:
        verdict = "Needs Review"
    else:
        verdict = "Likely Authentic"

    if not notes:
        notes.append(
            "Submitted metadata and behavioral patterns differ substantially from the official account."
        )

    notes.append(
        "Assessment note: Automated similarity scores indicate risk signals only and cannot definitively verify account ownership."
    )

    return {
        "overallScore": overall_score,
        "risk": risk,
        "verdict": verdict,
        "handleSimilarity": handle_similarity,
        "nameSimilarity": name_similarity,
        "bioSimilarity": bio_similarity,
        "avatarSimilarity": avatar_similarity,
        "behaviorRisk": behavior_risk,
        "platformMismatch": platform_mismatch,
        "notes": notes,
    }
