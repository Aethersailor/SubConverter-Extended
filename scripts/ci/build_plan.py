#!/usr/bin/env python3
"""Emit the Linux matrix and image tags used by GitHub Actions."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

if __package__:
    from .build_metadata import DEVELOPMENT_CHANNELS, RELEASE_RE
else:
    from build_metadata import DEVELOPMENT_CHANNELS, RELEASE_RE


AMD64 = {
    "arch": "amd64",
    "runner": "ubuntu-latest",
    "dockerfile": "./Dockerfile",
    "image_platform": "linux/amd64",
    "threads": "6",
    "extract_mode": "shared",
    "extract_generated": "true",
}
ARM64 = {
    "arch": "arm64",
    "runner": "ubuntu-24.04-arm",
    "dockerfile": "./Dockerfile",
    "image_platform": "linux/arm64",
    "threads": "4",
    "extract_mode": "shared",
    "extract_generated": "false",
}
ARMV7 = {
    "arch": "armv7",
    "runner": "ubuntu-latest",
    "dockerfile": "./docker/Dockerfile.armv7-cross",
    "image_platform": "linux/arm/v7",
    "threads": "4",
    "extract_mode": "root",
    "extract_generated": "false",
}
MODES = {"dev", "pr", "master", "release", "package"}


def linux_matrix(mode: str) -> dict[str, list[dict[str, str]]]:
    if mode not in MODES:
        raise ValueError(f"unsupported build mode: {mode}")
    include = [AMD64]
    if mode in {"master", "release", "package"}:
        include.extend((ARM64, ARMV7))
    return {"include": include}


def image_tags(mode: str, version: str) -> list[str]:
    if mode not in MODES:
        raise ValueError(f"unsupported build mode: {mode}")
    if mode == "release":
        if not RELEASE_RE.fullmatch(version):
            raise ValueError(f"invalid release version: {version}")
        tag = version
    elif mode == "dev":
        if version not in DEVELOPMENT_CHANNELS:
            raise ValueError(f"invalid development channel: {version}")
        tag = version
    else:
        return []
    return [
        f"aethersailor/subconverter-extended:{tag}",
        f"ghcr.io/aethersailor/subconverter-extended:{tag}",
    ]


def append_multiline(path: Path, key: str, value: str) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"{key}<<EOF\n")
        if value:
            handle.write(f"{value}\n")
        handle.write("EOF\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    matrix_parser = subparsers.add_parser("matrix")
    matrix_parser.add_argument("--mode", required=True, choices=sorted(MODES))
    matrix_parser.add_argument("--github-output", type=Path, required=True)

    tags_parser = subparsers.add_parser("tags")
    tags_parser.add_argument("--mode", required=True, choices=sorted(MODES))
    tags_parser.add_argument("--version", required=True)
    tags_parser.add_argument("--github-output", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "matrix":
        value = json.dumps(linux_matrix(args.mode), separators=(",", ":"))
        append_multiline(args.github_output, "matrix", value)
    else:
        append_multiline(
            args.github_output,
            "tags",
            "\n".join(image_tags(args.mode, args.version)),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
