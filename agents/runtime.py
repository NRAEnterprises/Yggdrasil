"""First-run gate for future agent runners. This module does not execute agent work."""
import argparse
from pathlib import Path

from onboarding.state import SetupRequired
from onboarding.wizard import ensure_ready


def main():
    parser = argparse.ArgumentParser(description='Check agent runtime prerequisites or start guided setup.')
    parser.add_argument('--repo-root', type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        ensure_ready(args.repo_root, interactive=True)
    except (OSError, SetupRequired) as exc:
        parser.exit(2, f'{exc}\n')
    print('Agent runtime prerequisites verified. No agent work was started.')


if __name__ == '__main__':
    main()
