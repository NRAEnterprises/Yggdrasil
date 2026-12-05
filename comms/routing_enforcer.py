"""Evaluate trusted ingress envelopes against local routing and isolation policy."""
from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Any

from ygg_common import (POINTER, PROJECT, active_bridge, identifier, mapping, now_utc, project_ok,
                        read_yaml, repo_path, rows, stamp)
import yaml

PLATFORMS = {'discord', 'telegram', 'support_ingress'}
MODES = {'directive', 'proposal', 'spitball'}
CORRELATION = r'CORR-[0-9]{8}-[A-Za-z0-9_-]{6,32}'
ISO_EVENT = 'ISOLATION_VIOLATION_BLOCKED'


class RoutingConfigError(ValueError):
    pass


@dataclass
class MessageEnvelope:
    project_id: str
    platform: str
    route_id: str
    sender_id: str
    origin_id: str
    correlation_id: str | None = None
    mode: str | None = None
    hop_count: int = 0
    target_agent_id: str | None = None
    target_project_id: str | None = None
    bridge_id: str | None = None
    partition_key: str | None = None
    sha256_pointer_id: str | None = None
    is_state_mutation: bool = False
    is_self_promoted_directive: bool = False
    is_external_customer_source: bool = False
    accesses_internal_memory: bool = False
    accesses_warehouse_snapshots: bool = False
    accesses_trading_or_execution: bool = False
    accesses_authority_or_tailscale: bool = False
    origin_type: str | None = None
    provider: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class EnforcementDecision:
    allowed: bool
    reason_code: str
    reasons: list[str] = field(default_factory=list)
    effective_mode: str = 'spitball'
    next_hop_count: int = 0
    audit_event_type: str | None = None
    forwarded_envelope: dict[str, Any] | None = None
    timestamp_utc: str = field(default_factory=lambda: stamp(now_utc()))


class RoutingEnforcer:
    def __init__(self, repo_root: Path):
        try:
            self.rules = read_yaml(repo_path(repo_root, 'comms/routing_rules.yml'))
            self.iso_policy = read_yaml(repo_path(repo_root, 'projects/isolation_policy.yml'))
            rows(self.iso_policy.get('approved_bridges', []))
            mapping(self.iso_policy.get('workspace_rules', {}))
            for key in ('envelope_rules', 'hop_limits', 'epistemic_enforcement', 'cross_project_routing'):
                mapping(self.rules.get(key, {}))
            er = self.rules.get('envelope_rules', {})
            for key in ('correlation_id', 'origin_tagging'):
                mapping(er.get(key, {}))
            self.correlation = re.compile(er.get('correlation_id', {}).get('pattern', CORRELATION))
            for fields in (er.get('forbid_reserved_project_ids', []), self.iso_policy.get('workspace_rules', {}).get('reserved_ids', [])):
                if not isinstance(fields, list) or any(not isinstance(x, str) for x in fields):
                    raise ValueError('Reserved project IDs must be a list of strings')
            self.bridge_pattern = re.compile(self.rules.get('cross_project_routing', {}).get('bridge_id_pattern', r'BRG-[0-9]{8}-[0-9]{3}'))
            channels = mapping(self.rules['channels'])
            if not channels or channels.keys() - PLATFORMS:
                raise ValueError('Expected known platform channels')
            self.channels = {}
            hop = self.rules.get('hop_limits', {}).get('default_max_hops', 4)
            self._validate_limit(hop)
            for platform, channel in channels.items():
                route_map = {}
                self._validate_limit(mapping(channel).get('max_hops', hop))
                if platform == 'telegram':
                    partitions = channel.get('allowed_partitions', [])
                    if not isinstance(partitions, list) or any(not isinstance(p, str) for p in partitions):
                        raise ValueError('Telegram allowed_partitions must be a list of strings')
                for route in rows(mapping(channel).get('routes', [])):
                    name = route['route_id']
                    if not isinstance(name, str) or not name or name in route_map:
                        raise ValueError('Invalid or duplicate route_id')
                    self._validate_limit(route.get('max_hops', channel.get('max_hops', hop)))
                    partitions = route.get('partition_keys', [])
                    if not isinstance(partitions, list) or any(not isinstance(p, str) for p in partitions):
                        raise ValueError('Route partition_keys must be a list of strings')
                    modes = route.get('allowed_modes', list(MODES))
                    if not isinstance(modes, list) or set(modes) - MODES:
                        raise ValueError('Route contains invalid allowed_modes')
                    route_map[name] = route
                self.channels[platform] = channel, route_map
        except (KeyError, OSError, AttributeError, ValueError, TypeError, re.error, yaml.YAMLError) as exc:
            raise RoutingConfigError(f'Invalid routing or isolation configuration: {exc}') from exc

    @staticmethod
    def _validate_limit(hops):
        if type(hops) is not int or hops <= 0:
            raise ValueError('Hop limits must be positive integers')

    def evaluate(self, env: MessageEnvelope) -> EnforcementDecision:
        er = self.rules.get('envelope_rules', {})
        epi = self.rules.get('epistemic_enforcement', {})
        hops = self.rules.get('hop_limits', {})
        cross = self.rules.get('cross_project_routing', {})
        if not isinstance(env.platform, str) or not isinstance(env.route_id, str):
            return EnforcementDecision(False, 'INVALID_ENVELOPE', ['Platform and route must be strings'])
        ch, routes = self.channels.get(env.platform, ({}, {}))
        route = routes.get(env.route_id, {})
        mode = env.mode if env.mode is not None else route.get('default_mode', ch.get('default_mode', epi.get('missing_tag_default_mode', 'spitball')))
        mode = mode.lower() if isinstance(mode, str) else ''
        hop_valid = type(env.hop_count) is int and env.hop_count >= 0
        out = EnforcementDecision(False, 'ALLOWED', effective_mode=mode, next_hop_count=env.hop_count if hop_valid else 0)

        def deny(code, detail, audit=None):
            if not out.reasons:
                out.reason_code = code
            out.reasons.append(f'{code}: {detail}')
            out.audit_event_type = out.audit_event_type or audit

        if env.platform not in PLATFORMS:
            deny('INVALID_PLATFORM', 'Unsupported platform')
        elif not ch:
            deny('UNKNOWN_CHANNEL', 'No configured channel')
        elif not route:
            deny('UNKNOWN_ROUTE', 'No configured route')
        target = env.project_id if env.target_project_id is None else env.target_project_id
        reserved = er.get('forbid_reserved_project_ids', [])
        for project in (env.project_id, target):
            if not project_ok(project, self.iso_policy) or project in reserved:
                code = 'RESERVED_PROJECT_ID' if identifier(project, PROJECT) else 'INVALID_PROJECT_ID'
                deny(code, 'Project ID is invalid or reserved', ISO_EVENT)
        if target != env.project_id:
            if not (er.get('allow_cross_project_routing') is True and cross.get('enabled') is True) or env.platform == 'support_ingress':
                deny('CROSS_PROJECT_DENIED', 'Cross-project routing is not enabled for this channel', ISO_EVENT)
            elif not identifier(env.bridge_id, self.bridge_pattern):
                deny('MISSING_OR_INVALID_BRIDGE', 'A valid bridge ID is required', ISO_EVENT)
            else:
                try:
                    active_bridge(self.iso_policy, env.bridge_id, env.project_id, target)
                except ValueError as exc:
                    code = ('BRIDGE_PROJECT_MISMATCH' if 'scope' in str(exc) else
                            'INACTIVE_BRIDGE' if any(b.get('bridge_id') == env.bridge_id for b in self.iso_policy.get('approved_bridges', [])) else 'UNAPPROVED_BRIDGE')
                    deny(code, str(exc), ISO_EVENT)
        if not isinstance(env.sender_id, str) or not env.sender_id.strip():
            deny('MISSING_SENDER_ID', 'A sender ID is required')
        if er.get('correlation_id', {}).get('required', True) or env.correlation_id is not None:
            if not identifier(env.correlation_id, self.correlation):
                deny('INVALID_CORRELATION_ID', 'Missing or malformed correlation ID')
        origin = er.get('origin_tagging', {})
        if origin.get('require_origin_id', True) and (not isinstance(env.origin_id, str) or not env.origin_id.strip()):
            deny('MISSING_ORIGIN_ID', 'An origin ID is required')
        if origin.get('drop_if_sender_equals_target_agent', True) and env.sender_id and env.sender_id == env.target_agent_id:
            deny('SELF_LOOP_DETECTED', 'Sender is also the target', ISO_EVENT)
        if origin.get('forbid_self_echo_on_same_origin', True) and hop_valid and env.hop_count > 0 and env.sender_id == env.origin_id:
            deny('ORIGIN_ECHO_LOOP', 'Forwarded message echoes its origin', ISO_EVENT)
        limit = route.get('max_hops', ch.get('max_hops', hops.get('default_max_hops', 4)))
        if not hop_valid:
            deny('INVALID_HOP_COUNT', 'Expected a nonnegative integer')
        elif env.hop_count >= limit:
            deny('HOP_LIMIT_EXCEEDED', 'Hop limit reached', hops.get('audit_event_type_on_loop', ISO_EVENT))
        if mode not in MODES:
            deny('INVALID_MODE', 'Invalid epistemic mode')
        if env.is_self_promoted_directive:
            deny('SELF_PROMOTION_FORBIDDEN', 'Operators, not agents, authorize directives')
        if mode not in route.get('allowed_modes', MODES):
            deny('MODE_NOT_ALLOWED_ON_ROUTE', 'Mode is not permitted on this route')
        if env.is_state_mutation and mode != 'directive':
            code = {'proposal': 'PROPOSAL_MUTATION_DENIED', 'spitball': 'SPITBALL_MUTATION_DENIED'}.get(mode, 'MUTATION_REQUIRES_DIRECTIVE')
            deny(code, 'State mutation requires a directive')
        if env.is_state_mutation and route.get('allow_state_mutation') is not True:
            deny('ROUTE_MUTATION_FORBIDDEN', 'This route does not allow mutations')
        if mode == 'directive' and env.mode is None and (env.is_state_mutation or route.get('directive_requires_explicit_tag')):
            deny('EXPLICIT_DIRECTIVE_REQUIRED', 'Directive must be explicitly tagged')
        if env.platform == 'discord':
            if ch.get('accept_untrusted_x_raw_posts') is not True and env.origin_type == 'x_raw_post':
                deny('UNTRUSTED_X_RAW_DENIED', 'Raw X posts are not permitted')
            if ch.get('require_webhook_origin_tag', True) and env.origin_type == 'webhook' and not env.origin_id:
                deny('MISSING_WEBHOOK_ORIGIN', 'Webhook origin ID is required')
        elif env.platform == 'telegram':
            if ch.get('require_partition_key', True) and (not env.partition_key or env.partition_key not in ch.get('allowed_partitions', [])):
                deny('INVALID_WAREHOUSE_PARTITION', 'A recognized warehouse partition is required')
            elif 'partition_keys' in route and env.partition_key not in route['partition_keys']:
                deny('ROUTE_PARTITION_MISMATCH', 'Partition not allowed on the route')
            if env.is_state_mutation and not identifier(env.sha256_pointer_id, POINTER):
                deny('MISSING_SHA256_POINTER', 'Mutation requires a valid pointer ID')
        elif env.platform == 'support_ingress':
            if env.is_external_customer_source and mode == 'directive':
                deny('EXTERNAL_CUSTOMER_DIRECTIVE_DENIED', 'Customer messages cannot issue directives')
            for requested, code in (
                (env.accesses_internal_memory, 'SUPPORT_MEMORY_ACCESS_DENIED'),
                (env.accesses_warehouse_snapshots, 'SUPPORT_SNAPSHOT_ACCESS_DENIED'),
                (env.accesses_trading_or_execution, 'SUPPORT_EXECUTION_ROUTE_DENIED'),
                (env.accesses_authority_or_tailscale, 'SUPPORT_AUTHORITY_ACCESS_DENIED'),
                (env.is_state_mutation, 'SUPPORT_MUTATION_DENIED'),
            ):
                if requested:
                    deny(code, 'Not available through support ingress', ISO_EVENT)
        if not out.reasons:
            out.allowed = True
            out.next_hop_count = env.hop_count + 1
            out.forwarded_envelope = dict(asdict(env), target_project_id=target, mode=mode, hop_count=out.next_hop_count)
        return out


def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo-root', type=Path, default=Path.cwd())
    p.add_argument('--validate-only', action='store_true', required=True)
    args = p.parse_args()
    try:
        RoutingEnforcer(args.repo_root)
    except RoutingConfigError as exc:
        p.exit(2, f'{exc}\n')
    print('Routing and isolation configuration loaded.')


if __name__ == '__main__':
    main()
