from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import shutil

import pytest
import yaml

from agents.lifecycle import AgentLifecycleError, promote_agent, retire_agent
from audit_repo import audit_repository
from authority.tailscale.check_tailscale_consistency import check_consistency, strip_hujson_comments_and_trailing_commas
from comms.routing_enforcer import MessageEnvelope, RoutingConfigError, RoutingEnforcer
from extensions.validate_extension import validate_extension_manifest
from ledger.record_rollback import RollbackError, record_rollback
from projects import provision_project as provision
from ygg_common import read_yaml

ROOT = Path(__file__).resolve().parents[1]


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setattr("agents.lifecycle.ensure_ready", lambda *_a, **_k: None)
    for name in ('agents', 'authority', 'comms', 'connectors', 'extensions', 'ledger', 'projects', 'scratchpad', 'artifacts'):
        shutil.copytree(ROOT / name, tmp_path / name, ignore=shutil.ignore_patterns('__pycache__'))
    return tmp_path


@pytest.fixture
def env():
    return MessageEnvelope('proj_alpha', 'discord', 'intel_bus', 'sender-1', 'origin-1', 'CORR-20261204-abcdef')


def test_preserves_correlation_and_flags(repo, env):
    msg = replace(env, metadata={'queue': [1]}, target_agent_id='agent-9')
    result = RoutingEnforcer(repo).evaluate(msg)
    assert result.allowed and result.reason_code == 'ALLOWED'
    assert result.forwarded_envelope['correlation_id'] == msg.correlation_id
    assert result.forwarded_envelope['hop_count'] == 1
    assert result.forwarded_envelope['target_agent_id'] == 'agent-9'
    assert result.effective_mode == 'spitball'
    result.forwarded_envelope['metadata']['queue'].append(2)
    assert msg.metadata == {'queue': [1]}


@pytest.mark.parametrize('changes, code', [
    ({'correlation_id': None}, 'INVALID_CORRELATION_ID'),
    ({'correlation_id': 'CORR-20261204-abcdef\n'}, 'INVALID_CORRELATION_ID'),
    ({'mode': 'directive'}, 'MODE_NOT_ALLOWED_ON_ROUTE'),
    ({'mode': 'proposal', 'is_state_mutation': True}, 'PROPOSAL_MUTATION_DENIED'),
    ({'is_self_promoted_directive': True}, 'SELF_PROMOTION_FORBIDDEN'),
    ({'is_state_mutation': True}, 'SPITBALL_MUTATION_DENIED'),
    ({'target_project_id': 'proj_beta'}, 'CROSS_PROJECT_DENIED'),
    ({'target_project_id': 'default'}, 'RESERVED_PROJECT_ID'),
    ({'hop_count': 3}, 'HOP_LIMIT_EXCEEDED'),
    ({'hop_count': True}, 'INVALID_HOP_COUNT'),
    ({'hop_count': 1, 'origin_id': 'sender-1'}, 'ORIGIN_ECHO_LOOP'),
    ({'target_agent_id': 'sender-1'}, 'SELF_LOOP_DETECTED'),
    ({'origin_type': 'x_raw_post'}, 'UNTRUSTED_X_RAW_DENIED'),
    ({'route_id': 'not_configured'}, 'UNKNOWN_ROUTE'),
])
def test_router_rejects_without_forwarding(repo, env, changes, code):
    decision = RoutingEnforcer(repo).evaluate(replace(env, **changes))
    assert not decision.allowed and decision.reason_code == code
    assert decision.forwarded_envelope is None


def test_telegram_pointer_and_support_access(repo, env):
    router = RoutingEnforcer(repo)
    msg = replace(env, platform='telegram', route_id='warehouse_write', mode='directive',
                  is_state_mutation=True, partition_key='snapshots')
    assert router.evaluate(msg).reason_code == 'MISSING_SHA256_POINTER'
    assert router.evaluate(replace(msg, sha256_pointer_id='PTR-20261204-0001')).allowed
    support = replace(env, platform='support_ingress', route_id='customer_support',
                      accesses_internal_memory=True, accesses_warehouse_snapshots=True)
    decision = router.evaluate(support)
    assert not decision.allowed
    assert decision.reason_code == 'SUPPORT_MEMORY_ACCESS_DENIED'
    assert any('SUPPORT_SNAPSHOT_ACCESS_DENIED' in r for r in decision.reasons)


def add_bridge(repo, status='ACTIVE'):
    file = repo / 'projects/isolation_policy.yml'
    policy = read_yaml(file)
    policy['approved_bridges'] = [dict(bridge_id='BRG-20261204-001', source_project='proj_alpha',
                                       target_project='proj_beta', status=status)]
    save(file, policy)


def test_only_active_bridge_matches_endpoints(repo, env):
    add_bridge(repo)
    file = repo / 'comms/routing_rules.yml'
    config = read_yaml(file)
    config['envelope_rules']['allow_cross_project_routing'] = True
    config['cross_project_routing']['enabled'] = True
    save(file, config)
    msg = replace(env, target_project_id='proj_beta', bridge_id='BRG-20261204-001')
    router = RoutingEnforcer(repo)
    assert router.evaluate(msg).allowed
    assert router.evaluate(replace(msg, target_project_id='proj_gamma')).reason_code == 'BRIDGE_PROJECT_MISMATCH'
    add_bridge(repo, 'REVOKED')
    assert RoutingEnforcer(repo).evaluate(msg).reason_code == 'INACTIVE_BRIDGE'


def test_router_fails_bad_config(repo):
    path = repo / 'comms/routing_rules.yml'
    path.write_text('channels: {}')
    with pytest.raises(RoutingConfigError):
        RoutingEnforcer(repo)


def test_provision_dry_run_and_audit_failure_undo(repo, monkeypatch):
    target = provision.provision_project('proj_alpha', 'operator', repo, dry_run=True)
    assert not target.exists()
    assert not (repo / 'scratchpad/proj_alpha').exists()

    def fail(*_):
        raise OSError('audit unavailable')

    monkeypatch.setattr(provision, 'next_audit_event_path', fail)
    with pytest.raises(OSError, match='audit unavailable'):
        provision.provision_project('proj_alpha', 'operator', repo)
    assert not target.exists()
    assert not (repo / 'scratchpad/proj_alpha').exists()


@pytest.mark.parametrize('pid', ['../out', 'shared', 'system-core', 'INVALID'])
def test_provision_rejects_bad_ids(repo, pid):
    with pytest.raises(provision.ProvisioningError):
        provision.provision_project(pid, 'operator', repo)


def seed(repo, agent, ip='100.64.10.2'):
    data = read_yaml(repo / 'agents/_template/manifest.yml')
    data['identity']['agent_id'] = agent
    data['project_scope']['primary_project_id'] = 'proj_alpha'
    data['network']['tailscale'] = dict(tag='tag:ygg-agent-' + agent, ip=ip)
    data['security']['key_isolation'] = dict(namespace=f'agent-{agent}', secret_store_ref=f'/etc/yggdrasil/keys/agent-{agent}/')
    save(repo / 'agents/pending' / agent / 'manifest.yml', data)


def test_promote_and_quarantine_prevent_reuse(repo):
    provision.provision_project('proj_alpha', 'operator', repo)
    seed(repo, 'scout_a')
    active = promote_agent('scout_a', 'operator', repo)
    assert active.is_dir() and not (repo / 'agents/pending/scout_a').exists()
    assert audit_repository(repo).passed
    seed(repo, 'scout_b')
    with pytest.raises(AgentLifecycleError, match='already allocated'):
        promote_agent('scout_b', 'operator', repo)
    retired = retire_agent('scout_a', 'maintenance', 'operator', repo, quarantine=True)
    assert retired.is_dir() and not active.exists()
    with pytest.raises(AgentLifecycleError, match='quarantined'):
        promote_agent('scout_b', 'operator', repo)
    assert audit_repository(repo).passed


def test_normal_retirement_enforces_cooldown(repo):
    provision.provision_project('proj_alpha', 'operator', repo)
    seed(repo, 'scout_a')
    seed(repo, 'scout_b')
    promote_agent('scout_a', 'operator', repo)
    retire_agent('scout_a', 'maintenance', 'operator', repo)
    with pytest.raises(AgentLifecycleError, match='cooling down'):
        promote_agent('scout_b', 'operator', repo)


def test_rollback_checks_project_digest_and_prior_anchor(repo):
    provision.provision_project('proj_alpha', 'operator', repo)
    artifact = repo / 'artifacts/snapshot.bin'
    snapshot = b'example snapshot'
    artifact.write_bytes(snapshot)
    file = repo / 'connectors/warehouse_partitions/data_manifests.yml'
    pointer = dict(pointer_id='PTR-20261204-0001', project_id='proj_beta', partition_key='snapshots',
                   sha256=sha256(snapshot).hexdigest(), artifact_path='artifacts/snapshot.bin', status='VERIFIED')
    save(file, dict(pointers=[pointer]))
    params = dict(project_id='proj_alpha', pointer_id=pointer['pointer_id'], reason='maintenance', actor='operator', repo_root=repo)
    with pytest.raises(RollbackError, match='Project isolation mismatch'):
        record_rollback('anchor', **params)
    pointer['project_id'] = 'proj_alpha'
    save(file, dict(pointers=[pointer]))
    with pytest.raises(RollbackError, match='prior anchor'):
        record_rollback('execute', commit_ref='123abcd', status='VERIFIED', **params)
    result = record_rollback('anchor', **params)
    assert result['status'] == 'ANCHORED'
    artifact.write_bytes(b'changed')
    with pytest.raises(RollbackError, match='SHA-256'):
        record_rollback('execute', commit_ref='123abcd', status='VERIFIED', **params)
    artifact.write_bytes(snapshot)
    assert record_rollback('execute', commit_ref='123abcd', status='VERIFIED', **params)['status'] == 'VERIFIED'
    assert audit_repository(repo).passed


def test_tailscale_duplicate_and_quarantine_acl(repo):
    path = repo / 'authority/tailscale/ip_tag_map.yml'
    data = read_yaml(path)
    row = dict(tailscale_ip='100.64.10.2', tailscale_tag='tag:ygg-agent-scout_a', key_namespace='agent-scout_a', status='ACTIVE')
    data['dynamic_agents'] = [row, dict(row)]
    data['quarantined_ips'] = [dict(ip='100.64.10.2', status='QUARANTINED')]
    save(path, data)
    policy = repo / 'authority/tailscale/policy.hujson'
    policy.write_text(policy.read_text().replace('ygg-control-01:8443', '*:*'))
    codes = {f.code for f in check_consistency(repo).failures}
    assert {'DUPLICATE_IP', 'DUPLICATE_TAG', 'DUPLICATE_NAMESPACE', 'QUARANTINED_IP_ACTIVE', 'QUARANTINE_ISOLATION_BREACH'} <= codes
    assert 'https://example.com/path,' in strip_hujson_comments_and_trailing_commas('{"url":"https://example.com/path,", // comment\n}')


def test_extension_locks_and_key_parity(repo):
    name = 'display_ext'
    provision.provision_project('proj_alpha', 'operator', repo)
    data = read_yaml(repo / 'extensions/modules/_template/extension.yml')
    data['module']['module_id'] = name
    data['project_scope']['primary_project_id'] = 'proj_alpha'
    keys = data['authority_and_keys']['key_isolation']
    keys['namespace'] = 'ext-' + name
    keys['secret_store_ref'] = f'/etc/yggdrasil/keys/ext-{name}/'
    path = repo / 'extensions/modules' / name / 'extension.yml'
    save(path, data)
    assert validate_extension_manifest(name, repo).ok
    data['authority_and_keys']['can_write_ledger_directly'] = True
    data['authority_and_keys']['allowed_emitted_modes'].append('directive')
    keys['namespace'] = 'agent-someone'
    save(path, data)
    out = validate_extension_manifest(name, repo)
    assert not out.ok and len(out.errors) == 3
    assert not audit_repository(repo).passed


def test_auditor_detects_signature_without_disclosing_contents(repo):
    sample = b'-----BEGIN ' + b'OPENSSH ' + b'PRIVATE KEY-----'
    (repo / 'unexpected.txt').write_bytes(sample)
    res = audit_repository(repo)
    assert any(f.code == 'SECRET_MATERIAL' and f.path == 'unexpected.txt' for f in res.failures)
    assert sample.decode() not in repr(res)


def test_clean_checkout_passes(repo):
    assert audit_repository(repo).passed


def test_duplicate_policy_keys_rejected(repo):
    path = repo / 'comms/routing_rules.yml'
    path.write_text(path.read_text() + '\nchannels: {}\n')
    with pytest.raises(RoutingConfigError, match='duplicate'):
        RoutingEnforcer(repo)


def test_quarantine_acl_rejects_broad_subnet_for_held_ip(repo):
    policy = repo / 'authority/tailscale/policy.hujson'
    policy.write_text(policy.read_text().replace('"tag:ygg-quarantine"], "dst": ["ygg-control-01:8443"]',
                        '"100.64.10.0/28"], "dst": ["*:*"]'))
    ip_path = repo / 'authority/tailscale/ip_tag_map.yml'
    data = read_yaml(ip_path)
    data['quarantined_ips'] = [dict(ip='100.64.10.4', status='QUARANTINED')]
    save(ip_path, data)
    assert 'QUARANTINE_ISOLATION_BREACH' in {f.code for f in check_consistency(repo).failures}


def test_malformed_envelope_does_not_forward(repo, env):
    assert RoutingEnforcer(repo).evaluate(replace(env, route_id=[])).reason_code == 'INVALID_ENVELOPE'
