"""Verify the input and configuration boundaries without external services."""

import pytest

from config import load_settings
from validation import MAX_LOG_BYTES, validate_indicator, validate_log_text


@pytest.mark.parametrize(
    ("raw", "expected", "public"),
    [
        ("8.8.8.8", "8.8.8.8", True),
        ("2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888", True),
        ("192.168.1.1", "192.168.1.1", False),
        ("192.0.2.1", "192.0.2.1", False),
        ("2001:db8::1", "2001:db8::1", False),
        ("100.64.0.1", "100.64.0.1", False),
        ("224.0.0.1", "224.0.0.1", False),
        ("::ffff:127.0.0.1", "::ffff:127.0.0.1", False),
    ],
)
def test_ip(raw, expected, public):
    """Normalize supported addresses and identify nonpublic lookup targets."""
    result = validate_indicator(raw)
    assert (result.kind, result.value, result.public_ip) == ("ip", expected, public)


@pytest.mark.parametrize("raw", ["999.2.3.4", "010.1.1.1", "fe80::1%eth0"])
def test_invalid_ip(raw):
    """Reject malformed or interface-scoped addresses."""
    with pytest.raises(ValueError, match="IPv4 or IPv6"):
        validate_indicator(raw)


def test_domain():
    """Normalize DNS case, a trailing root dot, and international labels."""
    assert validate_indicator(" ExAmPle.COM. ").value == "example.com"
    assert validate_indicator("b\u00fccher.example").value == "xn--bcher-kva.example"


@pytest.mark.parametrize("raw", ["-bad.example", "a..example", "123.456", "localhost"])
def test_invalid_domain(raw):
    """Reject invalid labels and single-label hostnames."""
    with pytest.raises(ValueError, match="valid domain"):
        validate_indicator(raw, "domain")


def test_url():
    """Preserve path and query while canonicalizing host, port, and fragment."""
    result = validate_indicator("HTTPS://Example.COM:443/A%2fb?Key=Value#section")
    assert (result.kind, result.value) == ("url", "https://example.com/A%2fb?Key=Value")
    assert validate_indicator("http://[::1]:8080?").value == "http://[::1]:8080/?"
    assert validate_indicator("http://[::1]:8080?").public_ip is False


@pytest.mark.parametrize(
    "raw",
    [
        "ftp://example.com",
        "https://user:pass@example.com",
        "https://example.com:0",
        "https://example.com:",
        "https://example.com:65536",
        "https://example.com/%ZZ",
        "https://[::1]bad/",
        "https://example.com\\path",
        "https://example.com/\n",
    ],
)
def test_invalid_url(raw):
    """Reject unsupported schemes and malformed or credential-bearing URLs."""
    with pytest.raises(ValueError):
        validate_indicator(raw, "url")


@pytest.mark.parametrize(
    ("length", "algorithm"), [(32, "md5"), (40, "sha1"), (64, "sha256")]
)
def test_file_hash(length, algorithm):
    """Detect each supported hash format and normalize hexadecimal case."""
    result = validate_indicator("A" * length)
    assert (result.kind, result.value, result.hash_algorithm) == (
        "hash",
        "a" * length,
        algorithm,
    )


@pytest.mark.parametrize("raw", ["z" * 64, "a" * 63])
def test_invalid_hash(raw):
    """Reject nonhexadecimal characters and invalid digest lengths."""
    with pytest.raises(ValueError, match="hexadecimal"):
        validate_indicator(raw, "hash")


def test_log_text():
    """Normalize uploaded UTF-8 text and pasted line endings."""
    assert validate_log_text(b"\xef\xbb\xbffirst\r\nsecond\r") == "first\nsecond\n"
    assert validate_log_text("first\tentry") == "first\tentry"


@pytest.mark.parametrize(
    "raw",
    [b"\xff", " ", "event\x00", b"a" * (MAX_LOG_BYTES + 1), "\u00e9" * MAX_LOG_BYTES],
    ids=["invalid-utf8", "blank", "control", "oversized-upload", "oversized-paste"],
)
def test_invalid_logs(raw):
    """Reject empty text, binary data, and oversized content by UTF-8 byte count."""
    with pytest.raises(ValueError):
        validate_log_text(raw)


def test_configuration(tmp_path, monkeypatch):
    """Load settings from an explicit file and keep credentials out of repr."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "OPENAI_API_KEY=fixture-key\nOPENAI_MODEL=file-model\n", encoding="utf-8"
    )
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_MODEL", " process-model ")
    settings = load_settings(env_file)
    assert settings.openai_api_key == "fixture-key"
    assert settings.openai_model == "process-model"
    assert not settings.missing_llm_settings
    assert "fixture-key" not in repr(settings)
    monkeypatch.setenv("OPENAI_API_KEY", "")
    assert load_settings(env_file).missing_llm_settings == ("OPENAI_API_KEY",)
