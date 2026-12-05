"""Private, checkout-specific onboarding state (never stores credentials)."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from onboarding.catalog import REQUIRED, OPTIONAL
from ygg_common import _atomic

SCHEMA = 1
CUSTOM_ID = re.compile(r'custom:[a-z][a-z0-9-]{1,39}')


class SetupRequired(ValueError):
    pass


def profile_path(repo_root, *, create=False):
    root = Path(repo_root).resolve()
    raw_base = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state').expanduser()
    if not raw_base.is_absolute():
        raise SetupRequired('XDG_STATE_HOME must be an absolute path outside the checkout.')
    directory = raw_base.resolve() / 'yggdrasil'
    if directory.resolve().is_relative_to(root):
        raise SetupRequired('Onboarding state must live outside the checkout.')
    if create:
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    if directory.exists() or directory.is_symlink():
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise SetupRequired('Yggdrasil state directory must be owned by you and have mode 0700.')
    return directory / (sha256(os.fsencode(root)).hexdigest() + '.json')


def read_profile(repo_root):
    path = profile_path(repo_root)
    if not (path.exists() or path.is_symlink()):
        return None
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 100_000:
        raise SetupRequired('The onboarding profile must be a private regular file owned by you.')
    try:
        state = json.loads(path.read_text())
        if (not isinstance(state, dict) or state.get('schema') != SCHEMA
                or state.get('approved') is not True or not isinstance(state.get('services'), dict)):
            raise ValueError
        for key, row in state['services'].items():
            if key not in REQUIRED and key not in OPTIONAL and not CUSTOM_ID.fullmatch(key):
                raise ValueError
            allowed = {'pending', 'verified'} if key in REQUIRED else {'pending', 'operator_confirmed'}
            if (not isinstance(row, dict) or set(row) - {'status', 'resource'} or row.get('status') not in allowed
                    or not isinstance(row.get('resource', ''), str)):
                raise ValueError
            if row['status'] == 'verified' and REQUIRED[key].field and not row.get('resource'):
                raise ValueError
    except (ValueError, TypeError, OSError) as exc:
        raise SetupRequired('Local onboarding profile is invalid; review or reset it locally.') from exc
    return state


def write_profile(repo_root, state):
    path = profile_path(repo_root, create=True)
    _atomic(path, (json.dumps(state, sort_keys=True, indent=2) + '\n').encode())


def ready(state):
    return bool(state and state.get('approved') is True
                and all(state['services'].get(key, {}).get('status') == 'verified' for key in REQUIRED))
