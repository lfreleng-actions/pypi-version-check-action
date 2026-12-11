# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz ``filenames_from_page`` and ``available_versions``.

The contracts are "The distribution filenames a project page lists" and
"The distinct versions the filenames carry, pre-releases only when asked."
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path
from typing import cast, override

import check_index as ci
from packaging.version import InvalidVersion
from packaging.version import Version as PackagingVersion

PROJECT = "demo"
JSON_TYPE = "application/vnd.pypi.simple.v1+json"
HTML_TYPES = ("text/html", "application/vnd.pypi.simple.v1+html")
SDIST_SUFFIXES = (
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz",
    ".tar.xz",
    ".txz",
    ".tar.lz",
    ".tlz",
    ".tar.lzma",
    ".tar",
    ".zip",
)
PAGE_SEEDS = (
    (
        b'\x00\x00{"meta":{"api-version":"1.1"},"files":['
        + b'{"filename":"demo-1.0.tar.gz"},'
        + b'{"filename":"demo-1.0-1.tar.gz"},'
        + b'{"filename":"demo-4.0c-1pyr3-none-any.whl"},'
        + b'{"filename":"demo-2.0rc1-py3-none-any.whl"}]}'
    ),
    (
        b'\x04\x00{"meta":{"api-version":"1.1"},"files":['
        + b'{"filename":"demo-1.0.tar.gz"},{"filename":"demo-2.0rc1-py3-none-any.whl"}]}'
    ),
    b'\x01\x00<html><a href="/files/demo-1.0.tar.gz">file</a></html>',
    b'\x02\x00<html><a href="/files/demo-1.0.tar.gz">file</a></html>',
    b'\x01\x01<html><a href="/files/demo-1.0.tar.gz">' + b"\xe9" + b"</a></html>",
    b'\x01\x02<html><a href="/files/demo-1.0.tar.gz">file</a></html>',
    b'\x00\x00{"meta":{"api-version":"1.1"},"files":[null]}',
    b"\x00\x00" + b"[" * 1100,
    b"\x03\x00unsupported",
    (
        b'\x00\x00{"meta":{"api-version":"1.1"},"files":['
        b'{"filename":"demo-1.1.tar.gz"},'
        b'{"filename":"demo-1.2.tgz"},'
        b'{"filename":"demo-1.3.tar.bz2"},'
        b'{"filename":"demo-1.4.tbz"},'
        b'{"filename":"demo-1.5.tar.xz"},'
        b'{"filename":"demo-1.6.txz"},'
        b'{"filename":"demo-1.7.tar.lz"},'
        b'{"filename":"demo-1.8.tlz"},'
        b'{"filename":"demo-1.9.tar.lzma"},'
        b'{"filename":"demo-1.10.tar"},'
        b'{"filename":"demo-1.11.zip"},'
        b'{"filename":"demo-1.12.TAR.BZ2"}]}'
    ),
    (
        b'\x00\x00{"meta":{"api-version":"1.1"},"files":['
        b'{"filename":"demo-1.0-1.tar.-none-any.whl"}]}'
    ),
)


class _ReferenceHTML(HTMLParser):
    """Independently collect the filenames named by anchor hrefs."""

    def __init__(self) -> None:
        super().__init__()
        self.names: list[str] = []

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                path = urllib.parse.urlsplit(href).path
                self.names.append(urllib.parse.unquote(path.rsplit("/", 1)[-1]))


def _expected_filenames(
    body: bytes, content_type: str, charset: str
) -> list[str] | None:
    """Return parsed names, or None when the page violates its documented format."""
    media = content_type.split(";", 1)[0].strip().lower()
    if media == JSON_TYPE:
        try:
            page = cast("object", json.loads(body))
        except (ValueError, RecursionError):
            return None
        if not isinstance(page, dict):
            return None
        fields = cast("dict[str, object]", page)
        meta, files = fields.get("meta"), fields.get("files")
        if not isinstance(meta, dict) or not isinstance(files, list):
            return None
        meta_fields = cast("dict[str, object]", meta)
        api = meta_fields.get("api-version")
        if not isinstance(api, str) or not api.startswith("1."):
            return None
        names: list[str] = []
        for item in cast("list[object]", files):
            name = (
                cast("dict[str, object]", item).get("filename")
                if isinstance(item, dict)
                else None
            )
            if not isinstance(name, str) or not name:
                return None
            names.append(name)
        return names
    if media not in HTML_TYPES:
        return None
    try:
        text = body.decode(charset, errors="replace")
        parser = _ReferenceHTML()
        parser.feed(text)
    except (LookupError, ValueError):
        return None
    if parser.rawdata.strip():
        return None
    return parser.names


def _expected_key(version: PackagingVersion) -> str:
    """Build the comparison key from packaging's parsed version fields."""
    text = str(version)
    public = text.split("+", 1)[0]
    prefix = f"{version.epoch}!" if version.epoch else ""
    release = list(version.release)
    while len(release) > 1 and release[-1] == 0:
        _ = release.pop()
    suffix = public[len(f"{version.epoch}!" if version.epoch else "") :]
    release_text = ".".join(str(part) for part in version.release)
    suffix = suffix[len(release_text) :]
    local = f"+{version.local}" if version.local else ""
    return prefix + ".".join(str(part) for part in release) + suffix + local


def _wheel_version(filename: str) -> str | None:
    """Return a version only when the independent wheel fields are valid."""
    fields = filename[:-4].split("-")
    if (
        len(fields) not in (5, 6)
        or not all(fields)
        or "__" in fields[0]
        or re.fullmatch(r"[\w.]+", fields[0]) is None
        or re.sub(r"[-_.]+", "-", fields[0]).lower() != PROJECT
    ):
        return None
    build = fields[2] if len(fields) == 6 else None
    python_tag, abi_tag, platform_tag = fields[-3:]
    tags = (python_tag, abi_tag, platform_tag)
    if build is not None and re.match(r"[0-9]+", build) is None:
        return None
    if not all(all(tag.split(".")) for tag in tags):
        return None
    if not all(component.isidentifier() for component in python_tag.split(".")):
        return None
    return fields[1]


def _known_versions(names: list[str], pre_release: bool) -> list[PackagingVersion]:
    """Parse wheel and sdist versions independently of the production parser."""
    known: dict[str, PackagingVersion] = {}
    for filename in names:
        try:
            if filename.endswith(".whl"):
                raw_version = _wheel_version(filename)
                if raw_version is None:
                    continue
                version = PackagingVersion(raw_version)
            else:
                suffix = next(
                    (
                        item
                        for item in SDIST_SUFFIXES
                        if filename.lower().endswith(item)
                    ),
                    None,
                )
                if suffix is None:
                    continue
                stem = filename[: -len(suffix)]
                name, separator, raw_version = stem.partition("-")
                if not separator or re.sub(r"[-_.]+", "-", name).lower() != PROJECT:
                    continue
                version = PackagingVersion(raw_version)
        except (
            InvalidVersion,
            ValueError,
        ):
            continue
        if pre_release or not version.is_prerelease:
            _ = known.setdefault(str(version), version)
    return list(known.values())


def assert_available_versions(
    names: list[str], pre_release: bool, actual: object
) -> None:
    """Check available-version ordering, uniqueness and PEP 440 semantics."""
    if not isinstance(actual, list):
        raise AssertionError("available versions must be a list of Version values")
    versions = cast("list[ci.Version]", actual)
    if any(type(item) is not ci.Version for item in versions):
        raise AssertionError("available versions must be a list of Version values")
    texts = [item.text for item in versions]
    if len(texts) != len(set(texts)):
        raise AssertionError("available versions must be distinct")
    if not pre_release and any(item.is_prerelease for item in versions):
        raise AssertionError("pre-releases must be excluded when not requested")
    expected_versions = _known_versions(names, pre_release)
    expected_texts = {str(version) for version in expected_versions}
    actual_by_text = {item.text: item for item in versions}
    for expected in expected_versions:
        actual_version = actual_by_text.get(str(expected))
        if actual_version is None:
            raise AssertionError("a recognized distribution version was omitted")
        if (
            actual_version.key != _expected_key(expected)
            or actual_version.is_prerelease != expected.is_prerelease
        ):
            raise AssertionError("a distribution version differs from PEP 440")
    for item in versions:
        if item.text not in expected_texts:
            raise AssertionError("an available version is absent from page filenames")
        parsed = PackagingVersion(item.text)
        if (
            item.text != str(parsed)
            or item.key != _expected_key(parsed)
            or item.is_prerelease != parsed.is_prerelease
        ):
            raise AssertionError("an available version is not canonical PEP 440")


def assert_filename_result(
    body: bytes,
    content_type: str,
    charset: str,
    pre_release: bool,
    actual: object,
) -> None:
    """Check page results and the available-version properties."""
    expected_names = _expected_filenames(body, content_type, charset)
    if isinstance(actual, ci.QueryError):
        if expected_names is not None:
            raise AssertionError("a valid project page must not be refused")
        return
    if expected_names is None:
        raise AssertionError("an invalid project page must raise QueryError")
    if not isinstance(actual, list):
        raise AssertionError("page filenames must be a list of strings")
    filenames = cast("list[str]", actual)
    if any(type(name) is not str for name in filenames):
        raise AssertionError("page filenames must be a list of strings")
    if filenames != expected_names:
        raise AssertionError("page filenames differ from the page contents")

    versions = ci.available_versions(filenames, PROJECT, pre_release)
    assert_available_versions(expected_names, pre_release, versions)


def check_input(data: bytes) -> None:
    """Check page parsing for a fuzz input."""
    selector = data[0] if data else 0
    charset_selector = data[1] % 3 if len(data) > 1 else 0
    body = data[2:] if len(data) > 2 else b""
    content_types = (JSON_TYPE, *HTML_TYPES, "application/octet-stream")
    charsets = ("utf-8", "latin-1", "unknown-fuzz-charset")
    content_type = content_types[selector % len(content_types)]
    charset = charsets[charset_selector]
    pre_release = bool(selector & 4)
    try:
        result = ci.filenames_from_page(body, content_type, charset)
    except ci.QueryError as error:
        assert_filename_result(body, content_type, charset, pre_release, error)
        return
    assert_filename_result(body, content_type, charset, pre_release, result)


def test_one_input(data: bytes) -> None:
    """Atheris callback."""
    check_input(data)


def main() -> None:
    """Start libFuzzer, supplying literal seeds when none are named."""
    import atheris  # type: ignore[import-not-found]  # pyright: ignore[reportMissingModuleSource]

    atheris.instrument_all()  # pyright: ignore[reportUnknownMemberType, reportAttributeAccessIssue]
    with tempfile.TemporaryDirectory() as seed_dir:
        for index, seed in enumerate(PAGE_SEEDS):
            _ = Path(seed_dir, str(index)).write_bytes(seed)
        arguments = sys.argv[1:]
        if not any(Path(argument).is_file() for argument in arguments):
            arguments.append(seed_dir)
        _ = atheris.Setup([sys.argv[0], *arguments], test_one_input)
        _ = atheris.Fuzz()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
