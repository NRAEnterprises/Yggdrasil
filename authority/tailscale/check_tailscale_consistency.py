"""Check offline Tailscale policy/registry invariants; never change a tailnet."""
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_interface, ip_network
import json
from pathlib import Path
import re

import yaml
from agents.lifecycle import tail_ip
from ygg_common import mapping, read_yaml, repo_path, rows

QUARANTINE = 'tag:ygg-quarantine'
QUARANTINE_DEST = 'ygg-control-01:8443'


@dataclass
class Issue:
    code: str
    message: str


@dataclass
class ConsistencyReport:
    failures: list[Issue] = field(default_factory=list)
    warnings: list[Issue] = field(default_factory=list)

    def fail(self, code, message):
        self.failures.append(Issue(code, message))


_HUJSON = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/')
_COMMAS = re.compile(r'"(?:\\.|[^"\\])*"|,(?=\s*[}\]])')


def strip_hujson_comments_and_trailing_commas(raw):
    clean = _HUJSON.sub(lambda m: m[0] if m[0].startswith('"') else ' ', raw)
    return _COMMAS.sub(lambda m: m[0] if m[0].startswith('"') else '', clean)


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('Duplicate HuJSON key')
        result[k] = v
    return result


def _covered(tag, owners):
    return any((tag == k or (k.endswith('*') and tag.startswith(k[:-1]))) and isinstance(v, list) and v
               for k, v in owners.items())


def check_consistency(repo_root):
    report = ConsistencyReport()
    try:
        policy_path = repo_path(repo_root, 'authority/tailscale/policy.hujson')
        policy = mapping(json.loads(strip_hujson_comments_and_trailing_commas(policy_path.read_text()),
                                    object_pairs_hook=_unique))
        ip_map = read_yaml(repo_path(repo_root, 'authority/tailscale/ip_tag_map.yml'))
        owners = mapping(policy['tagOwners'])
        hosts = mapping(policy['hosts'])
        active = rows(ip_map['core_nodes']) + rows(ip_map['dynamic_agents'])
        held = rows(ip_map['quarantined_ips'])
        acls, grants, ssh = (rows(policy.get(name, [])) for name in ('acls', 'grants', 'ssh'))
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        report.fail('INVALID_POLICY_OR_MAP', f'Could not load local policy or map ({type(exc).__name__})')
        return report
    seen = {k: set() for k in ('IP', 'TAG', 'NAMESPACE')}
    for entry in active:
        status = entry.get('status')
        if status not in {'ACTIVE', 'RESERVED', 'RETIRED', 'QUARANTINED', 'COOLDOWN'}:
            report.fail('INVALID_STATUS', 'Unknown node or agent status')
        if status not in {'ACTIVE', 'RESERVED'}:
            continue
        try:
            ip = tail_ip(entry['tailscale_ip'])
        except (KeyError, TypeError, ValueError):
            ip = None
        tag, namespace = entry.get('tailscale_tag'), entry.get('key_namespace')
        for label, value in (('IP', ip), ('TAG', tag), ('NAMESPACE', namespace)):
            if not isinstance(value, str) or not value:
                report.fail(f'MISSING_{label}', f'Active/reserved identity missing a valid {label.lower()}')
            elif value in seen[label]:
                report.fail(f'DUPLICATE_{label}', f'Duplicate {label.lower()}: {value}')
            else:
                seen[label].add(value)
        if isinstance(tag, str) and tag and not _covered(tag, owners):
            report.fail('MISSING_TAG_IN_POLICY', f'Tag is not owned by the local policy: {tag}')
    host_ips = set()
    for value in hosts.values():
        try:
            norm = ip_interface(value).with_prefixlen
        except (ValueError, TypeError):
            report.fail('INVALID_POLICY_HOST_IP', 'Invalid policy host address')
            continue
        if norm in host_ips:
            report.fail('DUPLICATE_POLICY_HOST_IP', f'Duplicate policy host address {norm}')
        host_ips.add(norm)
    blocked_ips = set()
    for q in held:
        try:
            ip = tail_ip(q['ip'])
        except (KeyError, TypeError, ValueError):
            report.fail('INVALID_HELD_IP', 'Invalid held IP')
            continue
        if q.get('status') == 'QUARANTINED':
            blocked_ips.add(ip)
            if ip in seen['IP']:
                report.fail('QUARANTINED_IP_ACTIVE', f'{ip} is both quarantined and allocated')
    if not owners.get(QUARANTINE):
        report.fail('MISSING_QUARANTINE_TAG_OWNER', 'Quarantine tag requires explicit owners')
    for rule in acls:
        src, dst = rule.get('src', []), rule.get('dst', [])
        if not isinstance(src, list) or not isinstance(dst, list) or not all(isinstance(s, str) for s in src + dst):
            report.fail('INVALID_ACL_RULE', 'Expected lists of selectors'); continue
        potentially_quarantined = False
        for selector in src:
            if selector in {QUARANTINE, '*', 'autogroup:tagged'} or (
                selector.startswith('tag:') and selector.endswith('*') and QUARANTINE.startswith(selector[:-1])
            ):
                potentially_quarantined = True
                break
            try:
                network = ip_network(hosts.get(selector, selector), strict=False)
            except ValueError:
                continue
            if any(ip_address(ip) in network for ip in blocked_ips):
                potentially_quarantined = True
                break
        if rule.get('action') == 'accept' and potentially_quarantined and (not dst or set(dst) != {QUARANTINE_DEST}):
            report.fail('QUARANTINE_ISOLATION_BREACH', 'Quarantine may only reach the control endpoint')
    if grants or ssh:
        report.fail('UNSUPPORTED_POLICY_RULES', 'Offline quarantine check does not support grants or SSH rules')
    return report


def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo-root', type=Path, default=Path.cwd())
    res = check_consistency(p.parse_args().repo_root)
    for finding in res.failures + res.warnings:
        print(f'{finding.code}: {finding.message}')
    print(f'{len(res.failures)} failure(s), {len(res.warnings)} warning(s)')
    return int(bool(res.failures))


if __name__ == '__main__':
    raise SystemExit(main())
