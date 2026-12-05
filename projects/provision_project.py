"""Provision a standalone project and audit the operation."""
from pathlib import Path

from ygg_common import (DENY, Transaction, active_bridge, audit_event, command, locked,
                        next_audit_event_path, now_utc, project_ok, read_yaml, repo_path)


class ProvisioningError(ValueError):
    pass


def provision_project(project_id, actor, repo_root, display_name=None, domain='general',
                      summary='', bridge_ids=None, dry_run=False):
    """Create a project workspace and scratchpad; opt into individual active bridges."""
    root = Path(repo_root).resolve()
    with locked(root):
        iso = read_yaml(repo_path(root, 'projects/isolation_policy.yml'))
        if not project_ok(project_id, iso) or not actor.strip() or iso.get('default_posture') != DENY:
            raise ProvisioningError('Invalid project ID, operator, or isolation posture')
        bridges = list(dict.fromkeys(bridge_ids or []))
        for bridge in bridges:
            try:
                active_bridge(iso, bridge, project_id)
            except ValueError as exc:
                raise ProvisioningError(str(exc)) from exc
        workspace = repo_path(root, 'projects/workspaces', project_id)
        scratch = repo_path(root, 'scratchpad', project_id)
        if workspace.exists() or scratch.exists():
            raise ProvisioningError('Project workspace or scratchpad already exists')
        if dry_run:
            return workspace
        manifest = dict(schema_version='1.0', project=dict(project_id=project_id,
                        display_name=display_name or project_id, domain=domain, summary=summary),
                        isolation=dict(default_posture=DENY, standalone_by_default=True,
                                       allow_cross_project_bridges=bool(bridges), approved_bridge_ids=bridges))
        with Transaction() as tx:
            tx.mkdir(workspace)
            tx.yaml(workspace / 'project_manifest.yml', manifest, fresh=True)
            tx.mkdir(scratch)
            now = now_utc()
            event_id, path = next_audit_event_path(repo_path(root, 'ledger/audit_events'), now)
            audit_event(tx, path, event_id, 'PROJECT_PROVISIONED', project_id, actor, now, bridge_ids=bridges)
        return workspace


if __name__ == '__main__':
    command(provision_project, ['project_id', 'actor'], ('--display-name', {}),
            ('--domain', {'default': 'general'}), ('--summary', {'default': ''}),
            ('--bridge-id', {'dest': 'bridge_ids', 'action': 'append'}), ('--dry-run', {'action': 'store_true'}))
