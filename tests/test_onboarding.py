from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import URLError

import pytest

from agents.lifecycle import AgentLifecycleError, promote_agent
from onboarding import wizard
from onboarding.catalog import REQUIRED
from onboarding.state import SetupRequired, profile_path, read_profile, ready, write_profile
from onboarding.verify import NoRedirect, VerificationError, api_get, verify
from projects.provision_project import provision_project


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_STATE_HOME', str(tmp_path / 'state'))
    root = tmp_path / 'checkout'
    root.mkdir()
    return root


def terminal(monkeypatch, answers):
    monkeypatch.setattr(wizard.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(wizard.sys, 'stdout', SimpleNamespace(isatty=lambda: True, write=lambda *_: None))
    monkeypatch.setattr('builtins.input', lambda _prompt: next(answers))


def completed():
    return {'schema': 1, 'approved': True, 'services': {
        key: {'status': 'verified', **({'resource': 'demo-resource'} if svc.field else {})}
        for key, svc in REQUIRED.items()}}


def test_noninteractive_gate_blocks_without_contacting_providers(checkout, monkeypatch):
    call = Mock()
    monkeypatch.setattr(wizard, 'verify', call)
    with pytest.raises(AgentLifecycleError, match='First-agent setup is incomplete'):
        promote_agent('scout_alpha', 'operator', checkout, dry_run=True)
    call.assert_not_called()
    assert not (checkout / 'agents').exists()
    assert not profile_path(checkout).exists()


def test_agent_start_offers_wizard_when_interactive(checkout, monkeypatch):
    terminal(monkeypatch, iter([]))
    called = []

    def setup(repo_root):
        called.append(repo_root)
        write_profile(repo_root, completed())

    monkeypatch.setattr(wizard, 'run_setup', setup)
    wizard.ensure_ready(checkout, interactive=True)
    wizard.ensure_ready(checkout, interactive=True)
    assert called == [checkout]


def test_no_checks_or_profile_before_explicit_approval(checkout, monkeypatch):
    terminal(monkeypatch, iter(['twitch', 'home-service', '']))
    call = Mock()
    monkeypatch.setattr(wizard, 'verify', call)
    with pytest.raises(SetupRequired, match='not approved'):
        wizard.run_setup(checkout)
    call.assert_not_called()
    assert read_profile(checkout) is None


def test_real_flow_pause_resume_approval_and_isolation(checkout, monkeypatch):
    secret = 'temporary-credential-test-value'
    monkeypatch.setattr(wizard, '_secret', lambda _: secret)
    requests = []

    def fake(key, resource, credential):
        assert credential == secret
        requests.append((key, resource))
        return 'fixture provider verified'

    monkeypatch.setattr(wizard, 'verify', fake)
    terminal(monkeypatch, iter(['aws,nginx', 'home-service', 'APPROVE', 'READY', 'owner/deploy', 'LATER']))
    with pytest.raises(SetupRequired, match='paused'):
        wizard.run_setup(checkout)
    state = read_profile(checkout)
    assert state['services']['github']['status'] == 'verified'
    assert not ready(state)
    terminal(monkeypatch, iter(['READY', 'example.ts.net', 'READY', '-100123456', 'READY', 'PRIVATE', '123456789012345678',
                                'READY', 'G12345678', 'READY', 'READY', 'ALLOW', '', '', 'CONFIGURED']))
    wizard.run_setup(checkout)
    assert [key for key, _ in requests] == list(REQUIRED)
    assert ready(read_profile(checkout))
    profile = profile_path(checkout)
    state = read_profile(checkout)
    assert 'operator_confirmed' in {v['status'] for k, v in state['services'].items() if k not in REQUIRED}
    assert 'pending' in {v['status'] for k, v in state['services'].items() if k not in REQUIRED}
    assert profile.stat().st_mode & 0o777 == 0o600
    assert profile.parent.stat().st_mode & 0o777 == 0o700
    assert secret not in profile.read_text()
    assert not profile.is_relative_to(checkout)
    other = checkout.parent / 'other-user-workspace'
    other.mkdir()
    assert read_profile(other) is None


def test_x_usage_charge_requires_separate_consent(checkout, monkeypatch):
    state = completed()
    state['services']['x'] = {'status': 'pending'}
    write_profile(checkout, state)
    terminal(monkeypatch, iter(['READY', '']))
    call = Mock()
    monkeypatch.setattr(wizard, '_secret', call)
    monkeypatch.setattr(wizard, 'verify', call)
    with pytest.raises(SetupRequired, match='not authorized'):
        wizard.run_setup(checkout)
    call.assert_not_called()
    assert not ready(read_profile(checkout))


def test_profile_inside_checkout_and_relaxed_permissions_rejected(checkout, monkeypatch):
    write_profile(checkout, completed())
    profile_path(checkout).chmod(0o644)
    with pytest.raises(SetupRequired, match='private regular file'):
        read_profile(checkout)
    monkeypatch.setenv('XDG_STATE_HOME', str(checkout / 'bad'))
    with pytest.raises(SetupRequired, match='outside the checkout'):
        profile_path(checkout)


@pytest.mark.parametrize('service,resource,token,responses,expected', [
    ('github', 'owner/workspace', 'token_test_value', [dict(id=1), dict(full_name='owner/workspace', private=True, fork=False, archived=False)], 'Private repository'),
    ('tailscale', 'example.ts.net', 'token_test_value', [dict(devices=[])], 'Devices API'),
    ('telegram', '-1001234', '123456:token_test_value', [dict(ok=True, result=dict(id=2, is_bot=True)), dict(ok=True, result=dict(id=-1001234, type='supergroup')), dict(ok=True, result=dict(status='member'))], 'membership'),
    ('discord', '123456789012345678', 'token_test_value', [dict(bot=True), dict(id='123456789012345678', guild_id='6', type=0)], 'Discord bot'),
    ('slack', 'G12345678', 'xoxb-token_test_value', [dict(ok=True, bot_id='B123', user_id='U123'), dict(ok=True, channel=dict(id='G12345678', is_private=True, is_ext_shared=False, is_archived=False)), dict(ok=True, members=['U123'])], 'Slack bot'),
    ('line', '', 'token_test_value', [dict(userId='U123', basicId='@123')], 'LINE Official'),
    ('x', '', 'token_test_value', [dict(data=dict(id='1', username='someone'))], 'Authenticated X'),
])
def test_each_provider_verification_contract(service, resource, token, responses, expected):
    call = Mock(side_effect=responses)
    assert expected in verify(service, resource, token, get=call)
    assert call.call_count == len(responses)
    assert all(c.args[0].startswith('https://') for c in call.call_args_list)


def test_slack_checks_private_channel_and_paginated_membership():
    who = dict(ok=True, bot_id='B123', user_id='U123')
    channel = dict(id='G12345678', is_private=True, is_ext_shared=False, is_archived=False)
    first_page = dict(ok=True, members=['UOTHER'], response_metadata={'next_cursor': 'next='})
    call = Mock(side_effect=[who, dict(ok=True, channel=channel), first_page, dict(ok=True, members=['U123'])])
    assert 'membership' in verify('slack', 'G12345678', 'xoxb-token_test_value', get=call)
    assert 'cursor=next%3D' in call.call_args.args[0]
    missing = Mock(side_effect=[who, dict(ok=True, channel=channel), dict(ok=True, members=['UOTHER'])])
    with pytest.raises(VerificationError, match='membership was not found'):
        verify('slack', 'G12345678', 'xoxb-token_test_value', get=missing)
    shared = Mock(side_effect=[who, dict(ok=True, channel=dict(channel, is_ext_shared=True))])
    with pytest.raises(VerificationError, match='not externally shared'):
        verify('slack', 'G12345678', 'xoxb-token_test_value', get=shared)
    assert shared.call_count == 2


def test_public_workspace_and_wrong_destination_rejected():
    call = Mock(side_effect=[{'id': 1}, {'full_name': 'owner/workspace', 'private': False}])
    with pytest.raises(VerificationError, match='standalone private'):
        verify('github', 'owner/workspace', 'token_test_value', get=call)
    with pytest.raises(VerificationError, match='Unrecognized'):
        api_get('https://attacker.test/', authorization='Bearer test')
    assert NoRedirect().redirect_request(None, None, 302, '', {}, 'https://another.test') is None


def test_transport_failure_does_not_echo_telegram_url(monkeypatch):
    opener = Mock()
    opener.open.side_effect = URLError('includes bot-secret-here')
    monkeypatch.setattr('onboarding.verify.build_opener', lambda *_: opener)
    with pytest.raises(VerificationError) as caught:
        api_get('https://api.telegram.org/bot-secret-here/getMe')
    assert 'bot-secret-here' not in str(caught.value)
    assert caught.value.__suppress_context__


def test_promotion_resumes_after_real_gate_is_ready(checkout):
    source = Path(__file__).resolve().parents[1]
    for rel in ('projects/isolation_policy.yml', 'agents/schema.yml', 'authority/tailscale/ip_tag_map.yml'):
        target = checkout / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((source / rel).read_bytes())
    provision_project('proj_alpha', 'OP-01', checkout)
    pending = checkout / 'agents/pending/scout_alpha'
    pending.mkdir(parents=True)
    manifest = (source / 'agents/_template/manifest.yml').read_text()
    for key, value in {'<agent_id>': 'scout_alpha', '<project_id>': 'proj_alpha', '<tailscale_ip>': '100.64.10.2'}.items():
        manifest = manifest.replace(key, value)
    (pending / 'manifest.yml').write_text(manifest)
    write_profile(checkout, completed())
    assert promote_agent('scout_alpha', 'OP-01', checkout) == checkout / 'agents/active/scout_alpha'
    assert not pending.exists()
