# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz ``project_url``.

Its contract is "The project page URL, without credentials, and any Basic
credentials."
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import cast

import check_index as ci

PROJECT = "fuzz-project"
PLANTED_MARKER = "FUZZ-PLACEHOLDER"
FIXED_URL_DIAGNOSTICS = (
    "the index URL is not a valid URL",
    "the index URL must be an http or https URL with a host",
    "the index URL contains text that cannot be encoded",
)
URL_SEEDS = (
    b"https://packages.example/simple",
    b"https://[fe80::1%25eth0]/simple",
    b"https://bad_host/simple",
    b"https://user:PLACEHOLDER@packages.example/simple/",
    b"http://u%40ser:PLACE%48OLDER@packages.example/repo",
    b"https://u:the index@bad_host/",
    b"file:///tmp/simple",
    b"https://user:FUZZ-PLACEHOLDER@host.example:99999/simple",
    b"https://u\xff:PLACEHOLDER@h.example/",
    b"https://packages.example/\xff",
    b"https://user:PLACEHOLDER@host\xef\xbc\x9aexample/simple",
    b"https://u\x00HIGH-SURROGATE\x00:PLACEHOLDER@h.example/",
)


def _password_from_input(index_url: str) -> str:
    """Extract a password for the redaction assertion without trusting output."""
    try:
        parts = urllib.parse.urlsplit(index_url.strip())
    except ValueError:
        authority = index_url.partition("://")[2]
        authority = authority.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        userinfo = authority.rpartition("@")[0]
        if ":" not in userinfo:
            return ""
        return urllib.parse.unquote(userinfo.split(":", 1)[1])
    return urllib.parse.unquote(parts.password or "")


def _has_valid_host_characters(host: str) -> bool:
    """Check host characters independently of the parser's host expression."""
    allowed = (
        "0123456789abcdef:."
        if ":" in host
        else "abcdefghijklmnopqrstuvwxyz0123456789-."
    )
    return bool(host) and all(character in allowed for character in host)


def _is_valid_index_url(index_url: str) -> bool:
    """Recognize ordinary HTTP(S) index URLs that must be accepted."""
    try:
        parts = urllib.parse.urlsplit(index_url.strip())
        host = parts.hostname or ""
        _ = parts.port
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not host or not host.isascii():
        return False
    if "%" in host:
        return False
    if ":" in host:
        try:
            _ = ipaddress.IPv6Address(host)
        except ipaddress.AddressValueError:
            return False
    else:
        domain = host[:-1] if host.endswith(".") else host
        labels = domain.split(".")
        if not domain or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or any(
                char
                not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
                for char in label
            )
            for label in labels
        ):
            return False
    try:
        _ = urllib.parse.quote(parts.path.rstrip("/"), safe="/%~")
        if parts.username is not None:
            _ = (
                urllib.parse.unquote(parts.username)
                + ":"
                + urllib.parse.unquote(parts.password or "")
            ).encode()
    except UnicodeError:
        return False
    return True


def assert_query_error_result(index_url: str, error: ci.QueryError) -> None:
    """Check refused URLs are validly rejected and do not leak passwords."""
    if _is_valid_index_url(index_url):
        raise AssertionError("a valid index URL must not be refused")
    password = _password_from_input(index_url)
    message = str(error)
    if (
        message not in FIXED_URL_DIAGNOSTICS
        and len(password) >= 8
        and password in message
    ):
        raise AssertionError("a QueryError disclosed the URL password")
    if PLANTED_MARKER in index_url and any(
        fragment in message for fragment in ("FUZZ", "PLACE", "HOLDER")
    ):
        raise AssertionError("a QueryError disclosed part of the planted password")


def assert_project_url_result(index_url: str, actual: object) -> None:
    """Check the documented URL and credential result."""
    if type(actual) is not tuple:
        raise AssertionError("project_url must return a URL and credentials")
    pair = cast("tuple[object, ...]", actual)
    if len(pair) != 2:
        raise AssertionError("project_url must return a URL and credentials")
    url, credentials = cast("tuple[str, str | None]", pair)
    if type(url) is not str or (
        credentials is not None and type(credentials) is not str
    ):
        raise AssertionError("project_url returned an invalid result type")
    result = urllib.parse.urlsplit(url)
    if (
        result.scheme not in ("http", "https")
        or not result.hostname
        or result.username is not None
        or result.password is not None
        or result.query
        or result.fragment
        or not result.path.endswith(f"/{PROJECT}/")
    ):
        raise AssertionError("the returned project URL violates the contract")

    try:
        source = urllib.parse.urlsplit(index_url.strip())
        source_host, source_port = source.hostname, source.port
    except ValueError:
        raise AssertionError("an invalid URL must not produce a result") from None
    if source_host is None or not _has_valid_host_characters(source_host):
        raise AssertionError("an invalid host must not produce a result")
    expected_path = (
        urllib.parse.quote(source.path.rstrip("/"), safe="/%~") + f"/{PROJECT}/"
    )
    if (
        result.scheme != source.scheme
        or result.hostname != source_host
        or result.port != source_port
        or result.path != expected_path
    ):
        raise AssertionError(
            "the returned project URL changed its source origin or path"
        )
    if source.username is None:
        if credentials is not None:
            raise AssertionError("credentials must be absent without a username")
        return
    if credentials is None:
        raise AssertionError("Basic credentials are required for a username")
    try:
        expected = (
            urllib.parse.unquote(source.username)
            + ":"
            + urllib.parse.unquote(source.password or "")
        ).encode()
    except UnicodeError:
        raise AssertionError("unencodable credentials must be refused") from None
    try:
        decoded = base64.b64decode(credentials, validate=True)
    except (ValueError, binascii.Error):
        raise AssertionError("credentials must be valid Base64") from None
    if decoded != expected:
        raise AssertionError("Basic credentials differ from the URL userinfo")


def check_input(data: bytes) -> None:
    """Check a single fuzz input without hiding parser exceptions."""
    index_url = data.decode("utf-8", errors="surrogateescape")
    index_url = index_url.replace("\x00HIGH-SURROGATE\x00", "\ud800")
    try:
        result = ci.project_url(index_url, PROJECT)
    except ci.QueryError as error:
        assert_query_error_result(index_url, error)
        return
    assert_project_url_result(index_url, result)


def test_one_input(data: bytes) -> None:
    """Atheris callback."""
    check_input(data)


def main() -> None:
    """Start libFuzzer, supplying literal seeds when none are named."""
    import atheris  # type: ignore[import-not-found]  # pyright: ignore[reportMissingModuleSource]

    atheris.instrument_all()  # pyright: ignore[reportUnknownMemberType, reportAttributeAccessIssue]
    with tempfile.TemporaryDirectory() as seed_dir:
        for index, seed in enumerate(URL_SEEDS):
            _ = Path(seed_dir, str(index)).write_bytes(seed)
        arguments = sys.argv[1:]
        if not any(Path(argument).is_file() for argument in arguments):
            arguments.append(seed_dir)
        _ = atheris.Setup([sys.argv[0], *arguments], test_one_input)
        _ = atheris.Fuzz()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
