#!/usr/bin/env python3
"""Extract Base64 PHP source from an XXE response and redact its flag assignment."""

from __future__ import annotations

import argparse
import base64
import re
import sys
from pathlib import Path

BASE64_PATTERN = re.compile(rb"[A-Za-z0-9+/]{100,}={0,2}")
FLAG_ASSIGNMENT = re.compile(
    rb"(?m)^(\s*\$flag\s*=\s*)(?:'[^']*'|\"[^\"]*\")(\s*;)"
)


def decode_php_source(response_path: Path) -> bytes:
    """Find the first Base64 candidate that decodes to PHP source."""
    try:
        response = response_path.read_bytes()
    except OSError as exc:
        raise RuntimeError(f"Could not read {response_path}: {exc}") from exc

    for candidate in BASE64_PATTERN.findall(response):
        try:
            decoded = base64.b64decode(candidate, validate=True)
        except (ValueError, base64.binascii.Error):
            continue
        if decoded.lstrip().startswith(b"<?php"):
            return decoded

    raise RuntimeError(
        "No Base64 value decoding to PHP source was found. "
        "Check that the saved response contains the XXE output."
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Decode PHP source from an XXE response and redact the flag assignment."
    )
    parser.add_argument("response", type=Path, help="Saved response, e.g. xxe_response.html")
    parser.add_argument(
        "-o", "--output", type=Path, default=Path("index.php.redacted"),
        help="Output path (default: index.php.redacted)",
    )
    args = parser.parse_args()

    try:
        source = decode_php_source(args.response)
        redacted_source, replacements = FLAG_ASSIGNMENT.subn(
            rb"\1'[REDACTED]'\2", source, count=1
        )
        if replacements == 0:
            print("Warning: no '$flag = ...;' assignment was found to redact.", file=sys.stderr)
        args.output.write_bytes(redacted_source)
    except (OSError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Decoded {len(source)} bytes of source code.")
    print(f"Saved redacted source to: {args.output}")
    if replacements:
        print("The $flag assignment was redacted in the output.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
