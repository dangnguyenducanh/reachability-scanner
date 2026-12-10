import sys

from .render import render_report


def main() -> int:
    text = "Hello {{ user|attr('name') }}"
    print(render_report(text, {"name": "world"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
