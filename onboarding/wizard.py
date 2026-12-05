"""Guided onboarding: select services, approve checks, verify, then resume."""
import getpass
import re
import sys
import warnings

from onboarding.catalog import OPTIONAL, REQUIRED
from onboarding.state import SCHEMA, SetupRequired, profile_path, read_profile, ready, write_profile
from onboarding.verify import VerificationError, verify
from ygg_common import locked


def _secret(prompt):
    # getpass can fall back to echoed input if the underlying terminal is unavailable.
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise SetupRequired('Secure input is unavailable; run onboarding in a local terminal.') from None


def _choices(prompt):
    return list(dict.fromkeys(s.strip().lower() for s in input(prompt).split(',') if s.strip()))


def _select(previous):
    print('\nRequired (all must be verified): ' + ', '.join(service.name for service in REQUIRED.values()))
    print('Optional service IDs: ' + ', '.join(OPTIONAL))
    print('Custom services are local labels only; they do not grant code execution or network access.')
    while True:
        optional = _choices('Optional IDs, comma-separated (blank = none): ')
        custom = _choices('Custom slugs, comma-separated (blank = none): ')
        if all(key in OPTIONAL for key in optional) and all(re.fullmatch(r'[a-z][a-z0-9-]{1,39}', key) for key in custom) and len(custom) <= 30:
            break
        print('Use a listed optional ID and simple custom slugs of 2–40 characters (maximum 30).')
    keys = [*REQUIRED, *optional, *(f'custom:{name}' for name in custom)]
    print('\nService selection map')
    for key in keys:
        svc = REQUIRED.get(key) or OPTIONAL.get(key)
        label = svc.name if svc else key.removeprefix('custom:')
        print(f'  [x] {label} ({"required" if key in REQUIRED else "optional"})')
    print('Selected required services will receive read-only verification requests to their official APIs.')
    print('No account, repo, channel or paid plan will be created by the wizard.')
    if input('Type APPROVE to save and continue, or press Enter to stop: ').strip() != 'APPROVE':
        raise SetupRequired('Setup not approved; no checks were made and the service map was not changed.')
    old = previous['services'] if previous else {}
    return {'schema': SCHEMA, 'approved': True,
            'services': {key: old.get(key, {'status': 'pending'}) for key in keys}}


def _verify_required(key, service):
    print(f'\n{service.name}: {service.url}\n{service.steps}')
    print('New account? Register and complete the provider’s verification in your browser. Have an account? Sign in and open the intended workspace.')
    while True:
        answer = input('Type READY once configured, or LATER to save progress: ').strip().upper()
        if answer == 'LATER':
            raise SetupRequired('Setup paused. Resume with python -m onboarding.')
        if answer != 'READY':
            continue
        if key == 'discord' and input('Confirm this is your dedicated private server/channel by typing PRIVATE: ').strip() != 'PRIVATE':
            continue
        if key == 'x' and input('X may charge for the read-only verification request. Type ALLOW to proceed, or Enter to pause: ').strip() != 'ALLOW':
            raise SetupRequired('X request not authorized. Setup paused.')
        resource = input(f'{service.field}: ').strip() if service.field else ''
        credential = _secret(f'{service.credential} (hidden): ').strip()
        try:
            message = verify(key, resource, credential)
        except VerificationError as exc:
            print(f'Not verified: {exc}')
        else:
            print(f'Verified: {message}')
            result = {'status': 'verified'}
            if resource:
                result['resource'] = resource
            return result
        finally:
            del credential


def run_setup(repo_root, *, edit=False, reverify=False):
    """Run in a real terminal. On interruption, retain only previously approved progress."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SetupRequired('A terminal is required. Run python -m onboarding in an interactive shell.')
    try:
        path = profile_path(repo_root, create=True)
        with locked(path.parent):
            state = read_profile(repo_root)
            if state is None or edit:
                state = _select(state)
                write_profile(repo_root, state)
            if reverify:
                if input('Type REVERIFY to invalidate previous required checks: ').strip() != 'REVERIFY':
                    raise SetupRequired('Previous checks were not changed.')
                for key in REQUIRED:
                    state['services'][key] = {'status': 'pending'}
                write_profile(repo_root, state)
            for key, service in REQUIRED.items():
                if state['services'].get(key, {}).get('status') != 'verified':
                    state['services'][key] = _verify_required(key, service)
                    write_profile(repo_root, state)
            for key, row in state['services'].items():
                if key in REQUIRED or row['status'] != 'pending':
                    continue
                svc = OPTIONAL.get(key)
                if svc:
                    print(f'\n{svc.name}: {svc.url}\n{svc.steps}')
                else:
                    print(f'\nCustom service {key.removeprefix("custom:")}: follow the provider’s official setup instructions. Do not enter keys here.')
                if input('Type CONFIGURED to mark as operator-confirmed (not API-verified); Enter skips: ').strip() == 'CONFIGURED':
                    row['status'] = 'operator_confirmed'
                    write_profile(repo_root, state)
            print('\nRequired services verified. Local first-agent setup is complete.')
    except (EOFError, KeyboardInterrupt):
        raise SetupRequired('Setup interrupted. Resume with python -m onboarding.') from None


def print_status(repo_root):
    state = read_profile(repo_root)
    services = state['services'] if state else {}
    print('READY' if ready(state) else 'SETUP REQUIRED')
    for key in dict.fromkeys([*REQUIRED, *services]):
        print(f'{key}: {services.get(key, {}).get("status", "not approved")}')
    return 0 if ready(state) else 1


def ensure_ready(repo_root, *, interactive):
    if ready(read_profile(repo_root)):
        return
    if not interactive or not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SetupRequired('First-agent setup is incomplete. Run python -m onboarding from this checkout in a terminal.')
    run_setup(repo_root)
    if not ready(read_profile(repo_root)):
        raise SetupRequired('Required services are not all verified.')
