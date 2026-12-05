"""Local repository primitives. The caller must authorize operators externally."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import tempfile
import yaml

PROJECT = re.compile(r'[a-z0-9][a-z0-9_-]{2,48}')
AGENT = re.compile(r'[a-z0-9][a-z0-9_-]{2,39}')
BRIDGE = re.compile(r'BRG-[0-9]{8}-[0-9]{3}')
POINTER = re.compile(r'PTR-[0-9]{8}-[0-9]{4,}')
SHA256 = re.compile(r'[0-9a-f]{64}')
RESERVED = {'system-core', 'default', 'shared', 'global'}
DENY = 'DENY_ALL_CROSS_PROJECT'


def repo_path(root, *parts):
    root = Path(root).resolve(strict=True)
    p = root
    for part in parts:
        for item in Path(part).parts:
            if item in ('/', '..'):
                raise ValueError('Expected a repository-relative path without traversal')
            p = p / item
            if p.is_symlink():
                raise ValueError(f'Symlink not allowed: {p.relative_to(root)}')
    return p


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError('Expected a mapping')
    return value


def rows(value):
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ValueError('Expected a list of mappings')
    return value


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        result = {}
        for k, v in node.value:
            key = self.construct_object(k, deep=deep)
            if not isinstance(key, (str, int, float, bool, type(None))) or key in result:
                raise ValueError('Invalid or duplicate YAML mapping key')
            result[key] = self.construct_object(v, deep=deep)
        return result


def read_yaml(path):
    return mapping(yaml.load(path.read_text(encoding='utf-8'), Loader=UniqueLoader))


def now_utc():
    return datetime.now(timezone.utc)


def stamp(now):
    return now.isoformat(timespec='seconds').replace('+00:00', 'Z')


def identifier(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def project_ok(value, policy):
    return identifier(value, PROJECT) and value not in RESERVED.union(
        mapping(policy.get('workspace_rules', {})).get('reserved_ids', [])
    )


def active_bridge(policy, bridge_id, source, target=None):
    if not identifier(bridge_id, BRIDGE):
        raise ValueError('Malformed bridge ID')
    matches = [r for r in rows(policy.get('approved_bridges', [])) if r.get('bridge_id') == bridge_id]
    if len(matches) != 1 or matches[0].get('status') != 'ACTIVE':
        raise ValueError(f'Bridge {bridge_id} is missing, ambiguous or not ACTIVE (expected \'ACTIVE\')')
    endpoints = {matches[0].get('source_project'), matches[0].get('target_project')}
    if len(endpoints) != 2 or not all(project_ok(p, policy) for p in endpoints) or source not in endpoints or (target is not None and target not in endpoints):
        raise ValueError(f'Bridge {bridge_id} does not cover the requested project scope')
    return matches[0]


@contextmanager
def locked(root):
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        yield
    finally:
        os.close(directory)


def _atomic(path, data):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


class Transaction:
    """Undo successful changes on exceptions; not a crash-recovery journal."""
    def __enter__(self):
        self.undo = []
        return self

    def __exit__(self, kind, error, trace):
        if error is not None:
            failures = []
            for undo in reversed(self.undo):
                try:
                    undo()
                except OSError as exc:
                    failures.append(exc)
            if failures:
                raise ExceptionGroup('Operation failed and undo was incomplete', [error, *failures])

    def mkdir(self, path):
        if not path.parent.exists():
            self.mkdir(path.parent)
        path.mkdir()
        self.undo.append(path.rmdir)

    def write(self, path, data, *, fresh=False):
        if not path.parent.exists():
            self.mkdir(path.parent)
        original = path.read_bytes() if path.exists() else None
        if fresh and original is not None:
            raise FileExistsError(path)
        _atomic(path, data)
        self.undo.append(lambda: path.unlink() if original is None else _atomic(path, original))

    def yaml(self, path, data, *, fresh=False):
        self.write(path, yaml.safe_dump(data, sort_keys=False).encode(), fresh=fresh)

    def move(self, source, target):
        if not target.parent.exists():
            self.mkdir(target.parent)
        if target.exists():
            raise FileExistsError(target)
        source.rename(target)
        self.undo.append(lambda: target.rename(source))


def next_audit_event_path(audit_dir, now):
    prefix = f'AE-{now:%Y%m%d}-'
    numbers = [int(p.stem[len(prefix):]) for p in audit_dir.glob(f'{prefix}*.yml') if p.stem[len(prefix):].isdigit()]
    event_id = f'{prefix}{max(numbers, default=0) + 1:06d}'
    return event_id, audit_dir / f'{event_id}.yml'


def audit_event(tx, path, event_id, event_type, project_id, actor, now, **details):
    tx.yaml(path, dict(event_id=event_id, event_type=event_type, timestamp_utc=stamp(now),
                       project_id=project_id, actor=actor, **details), fresh=True)


def command(func, fields, *options):
    import argparse
    p = argparse.ArgumentParser(description=func.__doc__)
    p.add_argument('--repo-root', type=Path, default=Path.cwd())
    for field in fields:
        p.add_argument('--' + field.replace('_', '-'), required=True)
    for name, settings in options:
        p.add_argument(name, **settings)
    try:
        print(func(**vars(p.parse_args())))
    except (ValueError, OSError, yaml.YAMLError) as exc:
        p.exit(2, f'Error: {exc}\n')
