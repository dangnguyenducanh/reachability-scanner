import sys

from .render import render_report


def main() -> int:
    print(render_report("Hello {{ user|attr('name') }}", {"name": "world"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
