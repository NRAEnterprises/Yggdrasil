"""Read-only checks against fixed provider API hosts; no secrets are logged."""
import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class VerificationError(ValueError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


API_HOSTS = {
    'api.github.com', 'api.tailscale.com', 'api.telegram.org', 'discord.com',
    'slack.com', 'api.line.me', 'api.x.com',
}


def api_get(url, *, authorization=None):
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or parsed.netloc not in API_HOSTS:
        raise VerificationError('Unrecognized provider API destination.')
    headers = {'Accept': 'application/json', 'User-Agent': 'Yggdrasil-Onboarding/1'}
    if authorization:
        headers['Authorization'] = authorization
    try:
        with build_opener(NoRedirect()).open(Request(url, headers=headers, method='GET'), timeout=15) as response:
            raw = response.read(8_000_001)
            if len(raw) > 8_000_000:
                raise VerificationError('The response was too large; use a dedicated smaller workspace.')
            result = json.loads(raw)
    except HTTPError as exc:
        raise VerificationError(f'Provider returned HTTP {exc.code}; check access and permissions.') from None
    except (URLError, OSError, ValueError) as exc:
        if isinstance(exc, VerificationError):
            raise
        raise VerificationError('Could not reach the provider or read its response. Try again.') from None
    if not isinstance(result, dict):
        raise VerificationError('Unexpected provider response.')
    return result


def require(value, reason):
    if not value:
        raise VerificationError(reason)


def verify(service, resource, credential, *, get=api_get):
    """Verify minimum access; no messages, writes, resource creation, or credentials on disk."""
    require(re.fullmatch(r'[!-~]{8,4096}', credential), 'Invalid verification credential format.')
    bearer = f'Bearer {credential}'

    if service == 'github':
        require(re.fullmatch(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}', resource), 'Use the owner/name format.')
        owner, repo = resource.split('/')
        require(repo not in {'.', '..'}, 'Invalid repository name.')
        who = get('https://api.github.com/user', authorization=bearer)
        result = get(f'https://api.github.com/repos/{owner}/{repo}', authorization=bearer)
        require(who.get('id') and str(result.get('full_name', '')).lower() == resource.lower(), 'Could not verify the GitHub account and repository.')
        require(result.get('private') is True and result.get('visibility', 'private') == 'private' and result.get('fork') is False,
                'Use a standalone private repository, not a public or internal repository or a fork.')
        require(result.get('archived') is False, 'Use a repository that is not archived.')
        return 'Private repository is accessible to the authenticated GitHub account.'

    if service == 'tailscale':
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.@_-]{1,252}', resource), 'Use the actual tailnet name, not a wildcard.')
        result = get(f'https://api.tailscale.com/api/v2/tailnet/{quote(resource, safe="")}/devices?fields=default', authorization=bearer)
        require(isinstance(result.get('devices'), list), 'Could not verify read access to the tailnet.')
        return 'Tailnet Devices API is accessible; network isolation must be configured separately.'

    if service == 'telegram':
        require(re.fullmatch(r'-[0-9]{4,24}', resource), 'Use the negative numeric ID of the intended group or channel.')
        require(re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', credential), 'Use the BotFather token, not a personal credential.')
        base = f'https://api.telegram.org/bot{credential}'  # Telegram requires the token in its HTTPS path.
        who = get(f'{base}/getMe')
        require(who.get('ok') is True and isinstance(who.get('result'), dict) and who['result'].get('is_bot') is True and who['result'].get('id'), 'Telegram bot did not verify.')
        chat = get(f'{base}/getChat?{urlencode({"chat_id": resource})}')
        require(chat.get('ok') is True and isinstance(chat.get('result'), dict), 'Bot cannot access the chat.')
        info = chat['result']
        require(str(info.get('id')) == resource and info.get('type') in ('group', 'supergroup', 'channel')
                and not info.get('username') and not info.get('active_usernames'), 'Use a private group or channel without a public username.')
        member = get(f'{base}/getChatMember?{urlencode({"chat_id": resource, "user_id": who["result"]["id"]})}')
        require(member.get('ok') is True and isinstance(member.get('result'), dict) and member['result'].get('status') in ('member', 'administrator', 'creator'), 'Add the bot to the intended chat before retrying.')
        return 'Telegram bot membership and private chat metadata verified.'

    if service == 'discord':
        require(re.fullmatch(r'[0-9]{15,24}', resource), 'Use a numeric Discord channel ID.')
        auth = f'Bot {credential}'
        who = get('https://discord.com/api/v10/users/@me', authorization=auth)
        channel = get(f'https://discord.com/api/v10/channels/{resource}', authorization=auth)
        require(who.get('bot') is True and channel.get('id') == resource and channel.get('guild_id') and channel.get('type') in (0, 5), 'The bot must be able to view a server text or announcement channel.')
        return 'Discord bot and channel access verified; server/channel privacy is confirmed by the operator.'

    if service == 'slack':
        require(re.fullmatch(r'[CG][A-Z0-9]{7,24}', resource) and credential.startswith('xoxb-'), 'Use a Slack bot token and a valid channel ID.')
        who = get('https://slack.com/api/auth.test', authorization=bearer)
        out = get(f'https://slack.com/api/conversations.info?{urlencode({"channel": resource})}', authorization=bearer)
        channel = out.get('channel')
        require(who.get('ok') is True and who.get('bot_id') and who.get('user_id'), 'Use an installed Slack bot token.')
        require(out.get('ok') is True and isinstance(channel, dict)
                and channel.get('id') == resource and channel.get('is_private') is True
                and channel.get('is_ext_shared') is False and channel.get('is_archived') is False,
                'Use a private, active channel that is not externally shared and invite the bot.')
        params = {'channel': resource, 'limit': 200}
        for _ in range(10):
            members = get(f'https://slack.com/api/conversations.members?{urlencode(params)}', authorization=bearer)
            require(members.get('ok') is True and isinstance(members.get('members'), list), 'Could not verify Slack channel membership.')
            if who['user_id'] in members['members']:
                return 'Slack bot membership and private channel verified.'
            metadata = members.get('response_metadata')
            cursor = metadata.get('next_cursor') if isinstance(metadata, dict) else None
            if not isinstance(cursor, str) or not cursor or cursor == params.get('cursor'):
                break
            params['cursor'] = cursor
        raise VerificationError('Bot membership was not found. Invite the bot and use a dedicated smaller channel.')

    if service == 'line':
        out = get('https://api.line.me/v2/bot/info', authorization=bearer)
        require(out.get('userId') and out.get('basicId'), 'LINE Messaging API bot did not verify.')
        return 'LINE Official Account bot verified; no chat destination was tested.'

    if service == 'x':
        data = get('https://api.x.com/2/users/me', authorization=bearer).get('data')
        require(isinstance(data, dict) and data.get('id') and data.get('username'), 'Use a user-context access token with the required scopes and API access.')
        return 'Authenticated X user verified; no posting or feed access was tested.'

    raise VerificationError('Unknown required service.')
