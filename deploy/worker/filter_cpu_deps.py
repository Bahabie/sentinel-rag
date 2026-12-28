#!/usr/bin/env python3
"""Filter locked sentinel-worker requirements for CPU-only Linux container builds."""

from __future__ import annotations

import pathlib
import re
import sys


def main() -> int:
    all_path = pathlib.Path(sys.argv[1])
    deps_path = pathlib.Path(sys.argv[2])
    torch_path = pathlib.Path(sys.argv[3])

    kept: list[str] = []
    torch_ver: str | None = None
    tv_minor: str | None = None

    for raw in all_path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        pkg = re.split(r"[\s;=<>!~@\[]", stripped, maxsplit=1)[0].lower().replace("_", "-")
        if pkg == "torch":
            match = re.search(r"==([0-9]+\.[0-9]+\.[0-9]+)", stripped)
            if match:
                torch_ver = match.group(1)
            continue
        if pkg == "torchvision":
            match = re.search(r"==([0-9]+\.[0-9]+)\.[0-9]+", stripped)
            if match:
                tv_minor = match.group(1)
            continue
        if pkg == "triton" or pkg.startswith("nvidia-") or pkg.startswith("cuda-"):
            continue
        kept.append(raw)

    if not torch_ver or not tv_minor:
        print(f"ERROR: Missing locked torch/torchvision versions ({torch_ver}, {tv_minor}).")
        return 1

    major_s, minor_s = tv_minor.split(".")
    next_minor = f"{major_s}.{int(minor_s) + 1}.0"
    deps_path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    torch_path.write_text(
        f"torch=={torch_ver}+cpu\ntorchvision>={tv_minor}.0,<{next_minor}\n",
        encoding="utf-8",
    )
    print(
        f"Prepared CPU PyTorch substitution: torch=={torch_ver}+cpu "
        f"torchvision>={tv_minor}.0,<{next_minor} ({len(kept)} non-CUDA deps)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
