"""Read-only local invariants audit. Exit 1 if any invariant fails."""
import argparse
from dataclasses import asdict, dataclass, field
from pathlib import Path
import json
import os
import re

import yaml
from agents.lifecycle import tail_ip
from authority.tailscale.check_tailscale_consistency import check_consistency
from comms.routing_enforcer import RoutingEnforcer
from extensions.validate_extension import discover_extension_ids, load_registry_entries, validate_extension_manifest
from ygg_common import (AGENT, DENY, POINTER, SHA256, active_bridge, identifier, mapping, project_ok, read_yaml,
                        repo_path, rows)

PARTITIONS = {'builds', 'artifacts', 'snapshots', 'build_room', 'evidence_vault'}
EVENTS = {'AGENT_PROMOTED', 'AGENT_RETIRED', 'AGENT_QUARANTINED', 'PROJECT_PROVISIONED',
          'BRIDGE_APPROVED', 'BRIDGE_REVOKED', 'ROLLBACK_ANCHORED', 'ROLLBACK_EXECUTED',
          'EXTENSION_ENABLED', 'EXTENSION_DISABLED', 'ISOLATION_VIOLATION_BLOCKED'}
AUDIT_ID = re.compile(r'AE-[0-9]{8}-[0-9]{3,}')
ROLLBACK_ID = re.compile(r'RB-[0-9]{8}-[0-9]{3,}')
SECRET_PATTERNS = (
    re.compile(rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'),
    re.compile(rb'\b(?:github_pat_|gh[pousr]_)[A-Za-z0-9_]{20,}\b'),
    re.compile(rb'\btskey-(?:auth|client|api)-[A-Za-z0-9_-]{10,}\b'),
)


@dataclass
class Finding:
    invariant: str
    severity: str
    code: str
    path: str
    message: str


@dataclass
class AuditReport:
    repo_root: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, inv, code, path, msg, *, severity='FAIL'):
        self.findings.append(Finding(f'INV-{inv:03}', severity, code, str(path), msg))

    @property
    def failures(self):
        return [item for item in self.findings if item.severity == 'FAIL']

    @property
    def warnings(self):
        return [item for item in self.findings if item.severity == 'WARN']

    @property
    def passed(self):
        return not self.failures


def _workspaces(root, report):
    iso = read_yaml(repo_path(root, 'projects/isolation_policy.yml'))
    if iso.get('default_posture') != DENY:
        report.add(1, 'WEAK_DEFAULT_POSTURE', 'projects/isolation_policy.yml', 'Expected default-deny isolation')
    all_ids = set()
    for bridge in rows(iso.get('approved_bridges', [])):
        bid = bridge['bridge_id']
        if bid in all_ids:
            report.add(1, 'DUPLICATE_BRIDGE', 'projects/isolation_policy.yml', 'Bridge IDs must be unique')
        all_ids.add(bid)
        if bridge.get('status') == 'ACTIVE':
            active_bridge(iso, bid, bridge['source_project'], bridge['target_project'])
    projects = set()
    for folder in sorted(repo_path(root, 'projects/workspaces').iterdir()):
        if folder.name.startswith('_') or not (folder.is_dir() or folder.is_symlink()):
            continue
        rel = folder.relative_to(root) / 'project_manifest.yml'
        data = read_yaml(repo_path(root, rel))
        isolation = mapping(data['isolation'])
        if (not project_ok(folder.name, iso) or data['project']['project_id'] != folder.name
                or isolation.get('default_posture') != DENY or isolation.get('standalone_by_default') is not True):
            report.add(1, 'WORKSPACE_ISOLATION', rel, 'Project identity or standalone isolation failed')
            continue
        bridges = isolation.get('approved_bridge_ids', [])
        if not isinstance(bridges, list) or len(bridges) != len(set(bridges)) or isolation.get('allow_cross_project_bridges') is not bool(bridges):
            report.add(1, 'WORKSPACE_BRIDGE_SCOPE', rel, 'Bridge list does not match explicit opt-in')
        else:
            for bridge in bridges:
                try:
                    active_bridge(iso, bridge, folder.name)
                except ValueError:
                    report.add(1, 'WORKSPACE_UNAPPROVED_BRIDGE', rel, 'Workspace references a non-active or out-of-scope bridge')
        projects.add(folder.name)
    return projects


def _agents(root, report, projects):
    identities = set()
    ip_map = read_yaml(repo_path(root, 'authority/tailscale/ip_tag_map.yml'))
    listed = rows(ip_map['dynamic_agents'])
    live = {}
    for name in ('pending', 'active', 'retired'):
        folder = repo_path(root, 'agents', name)
        for child in sorted(folder.iterdir()):
            if not (child.is_dir() or child.is_symlink()):
                continue
            aid = child.name
            rel = child.relative_to(root) / 'manifest.yml'
            data = read_yaml(repo_path(root, rel))
            identity, lifecycle, scope = (mapping(data[k]) for k in ('identity', 'lifecycle', 'project_scope'))
            project = scope.get('primary_project_id')
            states = {'retired', 'quarantined'} if name == 'retired' else {name}
            if (not identifier(aid, AGENT) or aid in identities or identity.get('agent_id') != aid
                    or lifecycle.get('status') not in states or project not in projects or scope.get('allow_cross_project') is not False):
                report.add(2, 'AGENT_LIFECYCLE', rel, 'Agent identity, state, uniqueness or project scope failed')
            identities.add(aid)
            key = mapping(data['security']['key_isolation'])
            ts = mapping(data['network']['tailscale'])
            namespace = f'agent-{aid}'
            ref = f'/etc/yggdrasil/keys/{namespace}/'
            if (key.get('namespace') != namespace or key.get('secret_store_ref') != ref or root == Path(ref).resolve()
                    or root in Path(ref).resolve().parents or ts.get('tag') != f'tag:ygg-agent-{aid}'):
                report.add(4, 'IDENTITY_PARITY', rel, 'Tag/namespace mismatch or secret-store reference is not external')
            if name == 'active':
                live[aid] = (project, tail_ip(ts['ip']), ts.get('tag'), namespace)
            state_rel = child.relative_to(root) / 'state.yml'
            path = repo_path(root, state_rel)
            if path.exists() or name != 'pending':
                state = read_yaml(path)
                if state.get('agent_id') != aid or mapping(state['lifecycle']).get('status') != lifecycle.get('status'):
                    report.add(2, 'STATE_PARITY', state_rel, 'State identity or status does not match its manifest')
                if mapping(state['mode_state']).get('active_mode') not in {'proposal', 'spitball'}:
                    report.add(3, 'PERSISTED_AUTHORITY', state_rel, 'Persistent agent mode must be non-directive')
    map_live = {}
    for row in listed:
        if row.get('status') == 'ACTIVE':
            aid = row['agent_id']
            if aid in map_live:
                report.add(2, 'DUPLICATE_LIVE_AGENT', 'authority/tailscale/ip_tag_map.yml', 'Duplicate active agent')
            map_live[aid] = (row['project_id'], tail_ip(row['tailscale_ip']), row['tailscale_tag'], row['key_namespace'])
    if map_live != live:
        report.add(2, 'ACTIVE_ROSTER_PARITY', 'authority/tailscale/ip_tag_map.yml', 'Active map and manifests are inconsistent')


def _routing(root, report):
    router = RoutingEnforcer(root)
    for platform, (channel, routes) in router.channels.items():
        for route in routes.values():
            default = route.get('default_mode', channel.get('default_mode', 'spitball'))
            if default not in ('spitball', 'proposal') or (platform == 'support_ingress' and route.get('allow_state_mutation') is True):
                report.add(3, 'UNSAFE_ROUTE_MODE', 'comms/routing_rules.yml', 'Default mode must not imply authority')


def _secret_scan(root, report):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(set(dirs) - {'.git', '.venv', '__pycache__', '.pytest_cache', '.ruff_cache'})
        for name in sorted(files):
            path = Path(base) / name
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root)
            if (name.startswith('.env') and name != '.env.example') or path.suffix in {'.pem', '.key', '.p12', '.pfx'}:
                report.add(4, 'SECRET_FILE', rel, 'Secret-bearing filename is not allowed')
                continue
            with path.open('rb') as stream:
                past = b''
                while chunk := stream.read(65536):
                    combined = past + chunk
                    if any(p.search(combined) for p in SECRET_PATTERNS):
                        report.add(4, 'SECRET_MATERIAL', rel, 'Credential signature detected; contents not printed')
                        break
                    past = combined[-512:]


def _ledger(root, report, projects):
    register = repo_path(root, 'ledger/ROLLBACKS.md').read_text()
    events = {}
    audit_dir = repo_path(root, 'ledger/audit_events')
    for path in sorted(audit_dir.glob('*.yml')):
        rel = path.relative_to(root)
        data = read_yaml(repo_path(root, rel))
        if (not identifier(path.stem, AUDIT_ID) or data.get('event_id') != path.stem or data.get('event_type') not in EVENTS
                or not data.get('actor') or not data.get('timestamp_utc')
                or (data.get('project_id') not in projects and not (data.get('project_id') == 'SYSTEM-CORE'
                                                                   and data.get('event_type') == 'ISOLATION_VIOLATION_BLOCKED'))):
            report.add(5, 'BAD_AUDIT_EVENT', rel, 'Invalid audit event identity, ownership or type')
        if rb := data.get('rollback_id'):
            if rb in events:
                report.add(5, 'DUPLICATE_ROLLBACK_EVENT', rel, 'Rollback ID repeated in the audit ledger')
            events[rb] = data
    detail_ids = set()
    for path in sorted(repo_path(root, 'ledger/rollback_details').glob('*.yml')):
        rel = path.relative_to(root)
        data = read_yaml(repo_path(root, rel))
        rb = data.get('rollback_id')
        event = events.get(rb, {})
        detail_ids.add(rb)
        status = data.get('status')
        if (not identifier(rb, ROLLBACK_ID) or rb != path.stem or register.count(f'| {rb} |') != 1
                or status not in {'ANCHORED', 'VERIFIED', 'FAILED'}
                or event.get('event_type') != ('ROLLBACK_ANCHORED' if status == 'ANCHORED' else 'ROLLBACK_EXECUTED')
                or data.get('project_id') != event.get('project_id') or data.get('actor') != event.get('actor')
                or not identifier(data.get('snapshot_sha256'), SHA256) or data.get('snapshot_sha256') != event.get('snapshot_sha256')):
            report.add(5, 'ROLLBACK_PARITY', rel, 'Rollback detail, register, and audit event must agree')
    register_ids = set(re.findall(r'^\| (RB-[0-9]{8}-[0-9]{3,}) \|', register, re.M))
    if set(events) != detail_ids or register_ids != detail_ids:
        report.add(5, 'ORPHAN_ROLLBACK', 'ledger/ROLLBACKS.md', 'Rollback entries must have a register row, detail file, and audit event')


def _warehouse(root, report, projects):
    rel = 'connectors/warehouse_partitions/data_manifests.yml'
    data = read_yaml(repo_path(root, rel))
    seen = set()
    for ptr in rows(data['pointers']):
        pid = ptr.get('pointer_id')
        if (not identifier(pid, POINTER) or pid in seen or ptr.get('project_id') not in projects
                or ptr.get('partition_key') not in PARTITIONS or not identifier(ptr.get('sha256'), SHA256)):
            report.add(6, 'INVALID_WAREHOUSE_POINTER', rel, 'Invalid or duplicate pointer, project, partition, or digest')
        if isinstance(pid, str):
            seen.add(pid)
        if ptr.get('artifact_path'):
            path = repo_path(root, ptr['artifact_path'])
            if repo_path(root, 'artifacts') not in path.parents:
                report.add(6, 'WAREHOUSE_PATH', rel, 'Snapshot path must be inside artifacts/')


def _extensions(root, report):
    registry = load_registry_entries(root) or {}
    names = discover_extension_ids(root)
    for name in sorted(registry.keys() - set(names)):
        report.add(7, 'ORPHAN_EXTENSION', 'extensions/registry.yml', f'No manifest directory for {name}')
    for name in names:
        res = validate_extension_manifest(name, root, registry)
        for message in res.errors:
            report.add(7, 'EXTENSION_CONTRACT', res.manifest_path, message)
        for message in res.warnings:
            report.add(7, 'EXTENSION_SCOPE_WARNING', res.manifest_path, message, severity='WARN')


def audit_repository(repo_root):
    root = Path(repo_root).resolve()
    report = AuditReport(str(root))

    def run(inv, task, *args):
        try:
            return task(root, report, *args)
        except (AttributeError, KeyError, OSError, TypeError, ValueError, yaml.YAMLError) as exc:
            report.add(inv, 'INVALID_INPUT', '.', f'{task.__name__} could not complete ({type(exc).__name__})')
            return None

    projects = run(1, _workspaces) or set()
    run(2, _agents, projects)
    run(3, _routing)
    report.findings.extend(Finding('INV-004', 'FAIL', f.code, 'authority/tailscale', f.message)
                           for f in check_consistency(root).failures)
    run(4, _secret_scan)
    run(5, _ledger, projects)
    run(6, _warehouse, projects)
    run(7, _extensions)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo-root', type=Path, default=Path.cwd())
    p.add_argument('--json', action='store_true')
    args = p.parse_args()
    res = audit_repository(args.repo_root)
    if args.json:
        print(json.dumps(dict(asdict(res), passed=res.passed), indent=2))
    else:
        for f in res.findings:
            print(f'{f.invariant} {f.severity} {f.code} {f.path}: {f.message}')
        print(f'{"PASS" if res.passed else "FAIL"} — {len(res.failures)} failure(s), {len(res.warnings)} warning(s)')
    return int(not res.passed)


if __name__ == '__main__':
    raise SystemExit(main())
