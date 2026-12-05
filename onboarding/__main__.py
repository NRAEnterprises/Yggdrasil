"""Command-line entry point for first-run setup."""
import argparse
from pathlib import Path

from onboarding.state import SetupRequired
from onboarding.wizard import print_status, run_setup


def main():
    parser = argparse.ArgumentParser(description='Set up user-owned Yggdrasil services.')
    parser.add_argument('--repo-root', type=Path, default=Path.cwd())
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--status', action='store_true', help='Show local readiness without network calls or credentials.')
    modes.add_argument('--edit', action='store_true', help='Approve a new selection of optional or custom services.')
    modes.add_argument('--reverify', action='store_true', help='Invalidate and redo all required service checks.')
    args = parser.parse_args()
    try:
        if args.status:
            return print_status(args.repo_root)
        run_setup(args.repo_root, edit=args.edit, reverify=args.reverify)
    except (OSError, SetupRequired) as exc:
        parser.exit(2, f'{exc}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
