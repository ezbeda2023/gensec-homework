"""Validate investigation inputs locally without network requests."""

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

IndicatorKind = Literal["ip", "domain", "url", "hash"]
MAX_INDICATOR_LENGTH = 4096
MAX_LOG_BYTES = 256 * 1024
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
_LOCAL_DOMAIN_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".invalid",
    ".test",
    ".example",
    ".onion",
)


@dataclass(frozen=True)
class Indicator:
    """Canonical value, type, and metadata used to select reputation lookups."""

    value: str
    kind: IndicatorKind
    public_ip: bool | None = None
    hash_algorithm: str | None = None


def _ip(value: str) -> Indicator:
    """Normalize an IPv4 or IPv6 address and classify its public lookup eligibility."""
    if "%" in value:
        raise ValueError("Enter an IP address without a zone identifier.")
    address = ipaddress.ip_address(value)
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    target = mapped if mapped is not None else address
    public = target.is_global and not target.is_multicast and not target.is_reserved
    canonical = f"::ffff:{mapped}" if mapped is not None else str(address)
    return Indicator(canonical, "ip", public_ip=public)


def _domain(value: str) -> str:
    """Normalize a fully qualified DNS name to ASCII IDNA form."""
    try:
        name = value.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        raise ValueError("Enter a valid domain name.") from None
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or not any(char.isalpha() for char in labels[-1])
        or not all(_DOMAIN_LABEL.fullmatch(label) for label in labels)
    ):
        raise ValueError("Enter a valid domain name such as example.com.")
    return name


def _url(value: str) -> Indicator:
    """Normalize the URL authority and preserve the path and query for lookup."""
    if "\\" in value or re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise ValueError("Enter a URL with valid percent escapes and no backslashes.")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        host = parsed.hostname
    except ValueError:
        raise ValueError("Enter a URL with a valid host and port.") from None
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError("Enter an HTTP or HTTPS URL with a host.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Remove embedded credentials from the URL.")
    if port == 0 or parsed.netloc.endswith(":"):
        raise ValueError("Enter a URL with a port between 1 and 65535.")
    if parsed.netloc.startswith("["):
        end = parsed.netloc.index("]")
        if parsed.netloc[end + 1 :] and not parsed.netloc[end + 1 :].startswith(":"):
            raise ValueError("Enter a valid bracketed IPv6 host.")
        address = _ip(host)
        if ":" not in address.value:
            raise ValueError("Use brackets only around an IPv6 host.")
        authority = f"[{address.value}]"
    else:
        try:
            address = _ip(host)
        except ValueError:
            address = None
        authority = address.value if address else _domain(host)
    default_port = 443 if parsed.scheme == "https" else 80
    if port is not None and port != default_port:
        authority += f":{port}"
    query = f"?{parsed.query}" if "?" in value.partition("#")[0] else ""
    return Indicator(
        f"{parsed.scheme}://{authority}{parsed.path or '/'}{query}",
        "url",
        public_ip=address.public_ip if address else None,
    )


def validate_indicator(
    value: str, kind: IndicatorKind | Literal["auto"] = "auto"
) -> Indicator:
    """Validate an explicit indicator type or detect it from unambiguous syntax."""
    if (
        not value
        or len(value) > MAX_INDICATOR_LENGTH
        or re.search(r"[\x00-\x1f\x7f]", value)
    ):
        raise ValueError(
            "Enter an indicator of at most 4096 characters without control characters."
        )
    value = value.strip()
    if not value or any(char.isspace() for char in value):
        raise ValueError("Enter one indicator without internal whitespace.")

    if kind == "auto":
        if "://" in value:
            kind = "url"
        elif ":" in value or re.fullmatch(r"[0-9.]+", value) and "." in value:
            kind = "ip"
        elif "." in value:
            kind = "domain"
        else:
            kind = "hash"
    if kind == "ip":
        try:
            return _ip(value)
        except ValueError:
            raise ValueError(
                "Enter a valid IPv4 or IPv6 address without a zone identifier."
            ) from None
    if kind == "domain":
        return Indicator(_domain(value), "domain")
    if kind == "url":
        return _url(value)
    if kind == "hash":
        algorithm = _HASH_LENGTHS.get(len(value))
        if algorithm and re.fullmatch(r"[a-fA-F0-9]+", value):
            return Indicator(value.lower(), "hash", hash_algorithm=algorithm)
        raise ValueError("Enter a hexadecimal MD5, SHA-1, or SHA-256 hash.")
    raise ValueError("Select IP address, domain, URL, or file hash.")


def live_lookup_limitation(indicator: Indicator) -> str | None:
    """Identify targets that must stay local before any reputation request."""
    if indicator.public_ip is False:
        return "The IP address is private or reserved."
    if indicator.kind == "url" and "?" in indicator.value:
        return "Live URL lookups exclude URLs with query parameters."
    if indicator.kind in ("domain", "url"):
        host = (
            urlsplit(indicator.value).hostname
            if indicator.kind == "url"
            else indicator.value
        )
        if host and host.endswith(_LOCAL_DOMAIN_SUFFIXES):
            return "Live lookups exclude local and special-use names."
    return None


def validate_log_text(value: str | bytes) -> str:
    """Accept bounded UTF-8 text and normalize line endings for local analysis."""
    if len(value) > MAX_LOG_BYTES:
        raise ValueError("Use a log of at most 256 KiB.")
    try:
        raw = value if isinstance(value, bytes) else value.encode("utf-8")
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("Use a UTF-8 text log.") from None
    if len(raw) > MAX_LOG_BYTES:
        raise ValueError("Use a log of at most 256 KiB.")
    if not text.strip() or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        raise ValueError("Use a nonempty text log without binary control characters.")
    return text.replace("\r\n", "\n").replace("\r", "\n")
