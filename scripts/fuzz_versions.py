# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz ``parse_version`` and ``version_from_filename``.

The contracts are "Parse a PEP 440 version, or return None when it is not one"
and "The version a wheel or sdist filename carries, or None for other files."
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

import check_index as ci
from packaging.version import InvalidVersion
from packaging.version import Version as PackagingVersion

VERSION_SEEDS = (
    b"1.0",
    b"v01.002",
    b"1.0rc1",
    b"1.0.post1",
    b"1.0.dev1",
    b"1.0+local.01",
    b"1." + b"9" * 5000,
    b"1.0+\xc5\xbf",
    b"1.0prev\xc4\xb0ew1",
    b"\xff",
    b"\xc2\xa01.0",
    b"1.0\xc2\xa0",
    b"demo-1.0.tar.gz",
    b"demo-1.0-py3-none-any.whl",
    b"demo----.whl",
    b"demo-invalid.tar.gz",
    b"demo-1.0-py3-none-.whl",
    b"demo-1.0-build-py3-none-any.whl",
    b"other-1.0.tar.gz",
    b"demo-1.0.egg",
)

EXPECTED_SDIST_SUFFIXES = (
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


def _expected_key(version: PackagingVersion) -> str:
    """Build the comparison key independently from the production parser."""
    text = str(version)
    public = text.split("+", 1)[0]
    match = re.fullmatch(
        r"(?P<epoch>[0-9]+!)?(?P<release>[0-9]+(?:\.[0-9]+)*)(?P<suffix>.*)",
        public,
    )
    if match is None:
        raise AssertionError("packaging produced an unexpected version form") from None
    release = match["release"].split(".")
    while len(release) > 1 and release[-1] == "0":
        _ = release.pop()
    return (
        (match["epoch"] or "")
        + ".".join(release)
        + match["suffix"]
        + (("+" + text.split("+", 1)[1]) if "+" in text else "")
    )


def assert_version_result(raw: str, actual: object) -> None:
    """Check that the result matches the documented PEP 440 parser contract."""
    try:
        expected = PackagingVersion(raw)
    except (InvalidVersion, ValueError):
        if actual is not None:
            raise AssertionError("invalid versions must return None") from None
        return
    if type(actual) is not ci.Version:
        raise AssertionError("valid versions must return a Version")
    if (
        actual.text != str(expected)
        or actual.key != _expected_key(expected)
        or actual.is_prerelease != expected.is_prerelease
    ):
        raise AssertionError("the returned version differs from PEP 440")


def assert_filename_version(filename: str, project: str, actual: object) -> None:
    """Compare extraction with an independent wheel and sdist parser."""
    expected: str | None = None
    if filename.endswith(".whl"):
        fields = filename[:-4].split("-")
        if (
            len(fields) in (5, 6)
            and all(fields)
            and "__" not in fields[0]
            and re.fullmatch(r"[\w.]+", fields[0])
            and re.sub(r"[-_.]+", "-", fields[0]).lower() == project
        ):
            build = fields[2] if len(fields) == 6 else None
            python_tag, abi_tag, platform_tag = fields[-3:]
            tags = (python_tag, abi_tag, platform_tag)
            valid_tags = all(all(tag.split(".")) for tag in tags) and all(
                component.isidentifier() for component in python_tag.split(".")
            )
            if (build is None or re.match(r"[0-9]+", build)) and valid_tags:
                expected = fields[1]
    else:
        lowered = filename.lower()
        suffix = next(
            (item for item in EXPECTED_SDIST_SUFFIXES if lowered.endswith(item)),
            None,
        )
        if suffix is not None:
            stem = filename[: -len(suffix)]
            normalized_length = 0
            matches_project = True
            previous_separator = False
            for index, character in enumerate(stem):
                if (
                    character == "-"
                    and matches_project
                    and normalized_length == len(project)
                ):
                    expected = stem[index + 1 :] or None
                    break
                if character in "-_.":
                    if not previous_separator:
                        matches_project = (
                            matches_project
                            and normalized_length < len(project)
                            and project[normalized_length] == "-"
                        )
                        normalized_length += 1
                    previous_separator = True
                    continue
                for normalized_character in character.lower():
                    matches_project = (
                        matches_project
                        and normalized_length < len(project)
                        and project[normalized_length] == normalized_character
                    )
                    normalized_length += 1
                previous_separator = False
    if type(actual) is not str and actual is not None:
        raise AssertionError("a filename version must be a string or None")
    if actual != expected:
        raise AssertionError("the extracted version differs from the filename")


def check_input(data: bytes) -> None:
    """Check a single fuzz input without hiding parser exceptions."""
    raw = data.decode("utf-8", errors="surrogateescape")
    parsed = ci.parse_version(raw)
    assert_version_result(raw, parsed)
    extracted = ci.version_from_filename(raw, "demo")
    assert_filename_version(raw, "demo", extracted)


def test_one_input(data: bytes) -> None:
    """Atheris callback."""
    check_input(data)


def main() -> None:
    """Start libFuzzer, supplying literal seeds when none are named."""
    import atheris  # type: ignore[import-not-found]  # pyright: ignore[reportMissingModuleSource]

    atheris.instrument_all()  # pyright: ignore[reportUnknownMemberType, reportAttributeAccessIssue]
    script_dir = Path(__file__).resolve().parent
    sys.path.insert(0, str(script_dir))
    with tempfile.TemporaryDirectory() as seed_dir:
        for index, seed in enumerate(VERSION_SEEDS):
            _ = Path(seed_dir, str(index)).write_bytes(seed)
        arguments = sys.argv[1:]
        if not any(Path(argument).is_file() for argument in arguments):
            arguments.append(seed_dir)
        _ = atheris.Setup([sys.argv[0], *arguments], test_one_input)
        _ = atheris.Fuzz()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
