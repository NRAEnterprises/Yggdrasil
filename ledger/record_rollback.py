"""Record snapshot anchors and operator-reported rollback outcomes."""
from hashlib import file_digest
from pathlib import Path
import re

from ygg_common import (POINTER, SHA256, Transaction, audit_event, command, identifier, locked,
                        next_audit_event_path, now_utc, project_ok, read_yaml, repo_path, rows, stamp)


class RollbackError(ValueError):
    pass


def record_rollback(mode, project_id, pointer_id, reason, actor, repo_root, commit_ref=None,
                    status=None, dry_run=False):
    """Record, but never execute, a rollback; verify the project-scoped snapshot first."""
    root = Path(repo_root).resolve()
    with locked(root):
        if mode not in ('anchor', 'execute') or not reason.strip() or not actor.strip() or not identifier(pointer_id, POINTER):
            raise RollbackError('Invalid mode, pointer, reason, or actor')
        iso = read_yaml(repo_path(root, 'projects/isolation_policy.yml'))
        if not project_ok(project_id, iso):
            raise RollbackError('Invalid project ID')
        pointers = read_yaml(repo_path(root, 'connectors/warehouse_partitions/data_manifests.yml'))
        matches = [row for row in rows(pointers['pointers']) if row.get('pointer_id') == pointer_id]
        if len(matches) != 1:
            raise RollbackError('Missing or ambiguous snapshot pointer')
        ptr = matches[0]
        if ptr.get('project_id') != project_id:
            raise RollbackError('Project isolation mismatch for snapshot pointer')
        if not repo_path(root, 'projects/workspaces', project_id, 'project_manifest.yml').is_file():
            raise RollbackError('Project is not provisioned')
        digest = ptr.get('sha256')
        if ptr.get('status') != 'VERIFIED' or ptr.get('partition_key') != 'snapshots' or not identifier(digest, SHA256):
            raise RollbackError('Snapshot pointer is not verified or its digest is invalid')
        store = repo_path(root, 'artifacts')
        if ptr.get('artifact_path'):
            artifact_path = repo_path(root, ptr['artifact_path'])
            if store not in artifact_path.parents:
                raise RollbackError('Snapshot path must be inside artifacts/')
            artifacts = [artifact_path]
        else:
            artifacts = [p for p in store.glob('*') if not p.is_symlink()]
        for artifact in artifacts:
            if artifact.is_file():
                with artifact.open('rb') as stream:
                    if file_digest(stream, 'sha256').hexdigest() == digest:
                        break
        else:
            raise RollbackError('No snapshot bytes match the recorded SHA-256')
        detail_dir = repo_path(root, 'ledger/rollback_details')
        if mode == 'execute':
            if status not in ('VERIFIED', 'FAILED') or not identifier(commit_ref, re.compile(r'[0-9a-fA-F]{7,64}')):
                raise RollbackError('Execution records require a commit hash and VERIFIED or FAILED status')
            if not any(all(read_yaml(p).get(k) == v for k, v in dict(status='ANCHORED', project_id=project_id,
                           pointer_id=pointer_id, snapshot_sha256=digest).items())
                       for p in detail_dir.glob('RB-*.yml') if p.is_file() and not p.is_symlink()):
                raise RollbackError('Execution requires a prior anchor for this exact snapshot')
        else:
            status = 'ANCHORED'
        now = now_utc()
        event_id, event_path = next_audit_event_path(repo_path(root, 'ledger/audit_events'), now)
        rollback_id = 'RB-' + event_id.removeprefix('AE-')
        detail = detail_dir / f'{rollback_id}.yml'
        result = dict(rollback_id=rollback_id, project_id=project_id, status=status, mode=mode, actor=actor,
                      timestamp_utc=stamp(now), reason=reason, pointer_id=pointer_id, commit_ref=commit_ref,
                      snapshot_sha256=digest, detail_path='/' + detail.relative_to(root).as_posix())
        if dry_run:
            return result
        register = repo_path(root, 'ledger/ROLLBACKS.md')
        cols = (rollback_id, stamp(now), project_id, reason, commit_ref or pointer_id, actor, status, result['detail_path'])
        safe = [str(c).replace('|', '&#124;').replace('\r', ' ').replace('\n', ' ') for c in cols]
        old = register.read_bytes()
        row = ('| ' + ' | '.join(safe) + ' |\n').encode()
        with Transaction() as tx:
            tx.yaml(detail, result, fresh=True)
            tx.write(register, old + (b'\n' if not old.endswith(b'\n') else b'') + row)
            audit_event(tx, event_path, event_id, 'ROLLBACK_ANCHORED' if mode == 'anchor' else 'ROLLBACK_EXECUTED',
                        project_id, actor, now, rollback_id=rollback_id, snapshot_sha256=digest)
        return result


if __name__ == '__main__':
    command(record_rollback, ['mode', 'project_id', 'pointer_id', 'reason', 'actor'],
            ('--commit-ref', {}), ('--status', {}), ('--dry-run', {'action': 'store_true'}))
