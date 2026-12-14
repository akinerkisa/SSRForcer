from __future__ import annotations

from pathlib import Path


ALLOWLIST_PATTERNS = [
    "*.json",
    "*.log",
]


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    outputs = root / "outputs"
    if not outputs.exists():
        print("outputs directory not found")
        return 0

    removed = 0
    for pattern in ALLOWLIST_PATTERNS:
        for path in outputs.glob(pattern):
            if path.is_file():
                path.unlink(missing_ok=True)
                removed += 1
    print(f"removed {removed} file(s) from outputs/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
