from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse


CREDENTIAL_TERMS = {
    "account",
    "bank",
    "billing",
    "card",
    "confirm",
    "credential",
    "login",
    "password",
    "payment",
    "restore",
    "secure",
    "security",
    "session",
    "suspend",
    "unlock",
    "update",
    "urgent",
    "verify",
}

SHORTENERS = {
    "bit.ly",
    "cutt.ly",
    "goo.gl",
    "is.gd",
    "rebrand.ly",
    "t.co",
    "tinyurl.com",
}

TRUSTED_DOMAINS = {
    "apple.com",
    "cloudflare.com",
    "github.com",
    "google.com",
    "microsoft.com",
    "paypal.com",
}


@dataclass(frozen=True)
class Signal:
    name: str
    weight: int
    description: str


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def tokenize(text: str) -> list[str]:
    normalized = normalize_text(text)
    words = re.findall(r"[a-z0-9]+", normalized)
    char_grams = [
        normalized[index : index + 4]
        for index in range(max(0, len(normalized) - 3))
        if " " not in normalized[index : index + 4]
    ]
    return words + char_grams


def find_urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s\"'<>]+", text, flags=re.IGNORECASE)


def registered_domain(hostname: str) -> str:
    parts = hostname.lower().strip(".").split(".")
    if len(parts) < 2:
        return hostname.lower()
    return ".".join(parts[-2:])


def is_ip_hostname(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def extract_signals(text: str) -> list[Signal]:
    normalized = normalize_text(text)
    urls = find_urls(normalized)
    signals: list[Signal] = []

    terms = set(re.findall(r"[a-z]+", normalized))
    credential_hits = sorted(terms.intersection(CREDENTIAL_TERMS))
    if len(credential_hits) >= 2:
        signals.append(
            Signal(
                "credential_lure",
                22,
                "Contains credential, payment, account, or urgency terms",
            )
        )

    if any(word in terms for word in {"urgent", "immediately", "suspend", "locked"}):
        signals.append(
            Signal("urgency_pressure", 16, "Uses urgency or account-loss pressure")
        )

    for url in urls:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        domain = registered_domain(hostname)
        subdomain_count = max(0, len(hostname.split(".")) - 2)

        if parsed.scheme == "http":
            signals.append(Signal("plain_http", 14, "Uses plain HTTP instead of HTTPS"))

        if hostname in SHORTENERS or domain in SHORTENERS:
            signals.append(Signal("shortened_url", 20, "Uses a public URL shortener"))

        if hostname and is_ip_hostname(hostname):
            signals.append(Signal("ip_address_url", 28, "URL host is an IP address"))

        if subdomain_count >= 3:
            signals.append(
                Signal("deep_subdomains", 18, "Suspicious number of subdomains")
            )

        for trusted in TRUSTED_DOMAINS:
            if trusted in hostname and domain != trusted:
                signals.append(
                    Signal(
                        "brand_impersonation",
                        30,
                        f"Mentions trusted brand domain '{trusted}' inside another domain",
                    )
                )

        if "@" in url:
            signals.append(Signal("url_at_symbol", 18, "URL contains an @ symbol"))

        if len(url) > 90:
            signals.append(Signal("long_url", 10, "URL is unusually long"))

    if not urls and len(credential_hits) >= 3:
        signals.append(
            Signal(
                "message_only_lure",
                15,
                "Message requests sensitive action without a visible trusted URL",
            )
        )

    return dedupe_signals(signals)


def dedupe_signals(signals: Iterable[Signal]) -> list[Signal]:
    deduped: dict[str, Signal] = {}
    for signal in signals:
        deduped.setdefault(signal.name, signal)
    return list(deduped.values())
