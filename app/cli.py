"""Command line helpers: python -m app.cli generate [--length 24] | check"""

import argparse
import getpass
import json

from app.passwords import check_password, generate_password


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Password tools (offline).")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--length", type=int, default=20)
    gen.add_argument("--no-symbols", action="store_true")
    sub.add_parser("check")
    args = parser.parse_args(argv)
    if args.command == "generate":
        try:
            print(generate_password(args.length, symbols=not args.no_symbols))
        except ValueError as error:
            print(f"Error: {error}")
            return 1
        return 0
    print(json.dumps(check_password(getpass.getpass("Password to check (hidden): ")), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
