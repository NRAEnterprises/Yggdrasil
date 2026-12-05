"""File-backed agent identity and lifecycle. Does not operate a tailnet."""
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
import math
from pathlib import Path

from onboarding.wizard import ensure_ready
from ygg_common import (AGENT, Transaction, audit_event, identifier, locked, mapping, next_audit_event_path,
                        now_utc, project_ok, read_yaml, repo_path, rows, stamp)

TAILNET = ip_network('100.64.0.0/10')
TAILNET6 = ip_network('fd7a:115c:a1e0::/48')


class AgentLifecycleError(ValueError):
    pass


class AgentRetirementError(ValueError):
    pass


def tail_ip(raw):
    addr = ip_address(raw)
    if addr not in TAILNET and addr not in TAILNET6:
        raise ValueError('IP address is not in a Tailscale address range')
    return str(addr)


def _manifest(root, source, agent_id, status):
    data = read_yaml(repo_path(root, source.relative_to(root), 'manifest.yml'))
    ident = mapping(data['identity'])
    if ident.get('agent_id') != agent_id or mapping(data['lifecycle']).get('status') != status:
        raise ValueError('Agent manifest identity or lifecycle does not match its directory')
    scope = mapping(data['project_scope'])
    project = scope.get('primary_project_id')
    policy = read_yaml(repo_path(root, 'projects/isolation_policy.yml'))
    if not project_ok(project, policy) or scope.get('allow_cross_project') is not False:
        raise ValueError('Expected an isolated, non-reserved project scope')
    if not repo_path(root, 'projects/workspaces', project, 'project_manifest.yml').is_file():
        raise ValueError('Project is not provisioned')
    schema = read_yaml(repo_path(root, 'agents/schema.yml'))
    if ident.get('class') not in schema['fields']['identity']['properties']['class']['enum']:
        raise ValueError('Agent class is not permitted')
    ts = mapping(mapping(data['network'])['tailscale'])
    key = mapping(mapping(data['security'])['key_isolation'])
    expected_tag = f'tag:ygg-agent-{agent_id}'
    expected_ns = f'agent-{agent_id}'
    expected_ref = f'/etc/yggdrasil/keys/{expected_ns}/'
    ref = Path(expected_ref).resolve()
    if (ts.get('tag') != expected_tag or key.get('namespace') != expected_ns
            or key.get('secret_store_ref') != expected_ref or ref == root or root in ref.parents):
        raise ValueError('Tailscale tag, key namespace, or external secret-store reference does not match identity')
    ts['ip'] = tail_ip(ts['ip'])
    return data, project, ts['ip'], expected_tag, expected_ns


def _apply(agent_id, actor, repo_root, *, reason=None, quarantine=False, cooldown_hours=None, dry_run=False):
    retiring = reason is not None
    if not identifier(agent_id, AGENT) or not actor.strip() or (retiring and not reason.strip()):
        raise ValueError('Invalid agent ID, actor or retirement reason')
    root = Path(repo_root).resolve()
    with locked(root):
        pending, active, retired = [repo_path(root, 'agents', state, agent_id) for state in ('pending', 'active', 'retired')]
        source = active if retiring and active.is_dir() else pending
        target = retired if retiring else active
        if retired.exists() or target.exists() or not source.is_dir() or (active.exists() and pending.exists()):
            raise ValueError('Source missing, agent already exists at target, or lifecycle directories conflict')
        manifest, project, ip, tag, ns = _manifest(root, source, agent_id, source.parent.name)
        path = repo_path(root, 'authority/tailscale/ip_tag_map.yml')
        ip_map = read_yaml(path)
        dynamic = rows(ip_map['dynamic_agents'])
        core = rows(ip_map['core_nodes'])
        held = rows(ip_map['quarantined_ips'])
        now = now_utc()
        ident = dict(agent_id=agent_id, project_id=project, tailscale_ip=ip, tailscale_tag=tag, key_namespace=ns)
        if not retiring:
            if any(row.get('agent_id') == agent_id for row in dynamic):
                raise ValueError('Agent ID already allocated')
            for row in core + dynamic:
                if row.get('status') in {'ACTIVE', 'RESERVED', 'COOLDOWN', 'QUARANTINED'}:
                    collision = (row.get('status') != 'QUARANTINED' and tail_ip(row['tailscale_ip']) == ip
                                 or row.get('tailscale_tag') == tag or row.get('key_namespace') == ns)
                    if collision:
                        raise ValueError('IP, tag, or namespace is already allocated')
            for row in held:
                if tail_ip(row['ip']) != ip:
                    continue
                if row.get('status') == 'QUARANTINED':
                    raise ValueError('IP is quarantined')
                deadline = row.get('cooldown_until_utc')
                if not deadline and (released := row.get('released_at_utc') or row.get('retired_at_utc')):
                    release_time = datetime.fromisoformat(str(released))
                    deadline = stamp(release_time + timedelta(hours=float(ip_map.get('ip_cooldown_hours', 24))))
                if row.get('status') not in {'COOLDOWN', 'RELEASED'} or not deadline or datetime.fromisoformat(str(deadline)) > now:
                    raise ValueError('IP is cooling down or has an invalid release record')
            dynamic.append(dict(ident, status='ACTIVE', promoted_at_utc=stamp(now)))
            state, event = 'active', 'AGENT_PROMOTED'
        else:
            hits = [r for r in dynamic if r.get('agent_id') == agent_id]
            if source == active:
                if len(hits) != 1 or hits[0].get('status') != 'ACTIVE' or any(hits[0].get(k) != v for k, v in ident.items()):
                    raise ValueError('Active agent is inconsistent with the IP/tag map')
            elif hits:
                raise ValueError('Pending agent must not have an active identity allocation')
            state, event = ('quarantined', 'AGENT_QUARANTINED') if quarantine else ('retired', 'AGENT_RETIRED')
            hours = float(ip_map.get('ip_cooldown_hours', 24) if cooldown_hours is None else cooldown_hours)
            if not math.isfinite(hours) or hours < 0:
                raise ValueError('Cooldown must be finite and nonnegative')
            if hits:
                hits[0].update(status=state.upper(), retired_at_utc=stamp(now), retirement_reason=reason)
            elif quarantine and any(r.get('status') in {'ACTIVE', 'RESERVED'} and tail_ip(r['tailscale_ip']) == ip for r in core + dynamic):
                raise ValueError('Cannot quarantine a pending IP allocated to another identity')
            if hits or quarantine:
                held[:] = [r for r in held if tail_ip(r['ip']) != ip]
                held.append(dict(ip=ip, previous_agent_id=agent_id, status='QUARANTINED' if quarantine else 'COOLDOWN',
                                 retired_at_utc=stamp(now), released_at_utc=None if quarantine else stamp(now),
                                 cooldown_until_utc=stamp(now + timedelta(hours=hours)), reason=reason, by=actor))
        if dry_run:
            return target
        manifest['lifecycle'].update(status=state, updated_at_utc=stamp(now), updated_by=actor)
        if retiring:
            manifest['lifecycle']['retirement_reason'] = reason
        event_id, path_audit = next_audit_event_path(repo_path(root, 'ledger/audit_events'), now)
        with Transaction() as tx:
            # Check managed files with the old location before moving a directory.
            repo_path(root, source.relative_to(root), 'state.yml')
            tx.move(source, target)
            tx.yaml(target / 'manifest.yml', manifest)
            tx.yaml(target / 'state.yml', dict(schema_version='1.0', agent_id=agent_id,
                    lifecycle=dict(status=state, updated_at_utc=stamp(now)),
                    mode_state=dict(active_mode='spitball', awaiting_directive=False),
                    health=dict(healthy=not retiring, quarantine_reason=reason if quarantine else None)))
            tx.yaml(path, ip_map)
            audit_event(tx, path_audit, event_id, event, project, actor, now, agent_id=agent_id, reason=reason)
        return target


def promote_agent(agent_id, actor, repo_root, dry_run=False):
    """Validate and promote a pending agent."""
    try:
        ensure_ready(repo_root, interactive=not dry_run)
        return _apply(agent_id, actor, repo_root, dry_run=dry_run)
    except (ValueError, KeyError, TypeError) as exc:
        raise AgentLifecycleError(str(exc)) from exc


def retire_agent(agent_id, reason, actor, repo_root, quarantine=False, cooldown_hours=None, dry_run=False):
    """Retire a pending or active agent; hold its allocated IP when appropriate."""
    try:
        return _apply(agent_id, actor, repo_root, reason=reason, quarantine=quarantine,
                      cooldown_hours=cooldown_hours, dry_run=dry_run)
    except (ValueError, KeyError, TypeError) as exc:
        raise AgentRetirementError(str(exc)) from exc
