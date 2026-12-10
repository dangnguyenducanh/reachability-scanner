"""Counts words in a file.  The lockfile still pins jinja2 (a leftover), but nothing imports it."""
import sys


def count_words(path: str) -> int:
    with open(path, encoding="utf-8") as f:
        return len(f.read().split())


def main() -> int:
    print(count_words(sys.argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
