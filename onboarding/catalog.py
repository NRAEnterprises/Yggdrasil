"""Official sign-in and developer entry points; never accept account passwords."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Service:
    name: str
    url: str
    steps: str
    field: str = ''
    credential: str = ''


REQUIRED = {
    'github': Service('GitHub', 'https://github.com/login',
        'Create or sign into your account, then create a NEW private repository at https://github.com/new (not a public fork). Create a fine-grained personal access token limited to your private repository with read access to metadata.',
        'Private repository (owner/name)', 'Fine-grained GitHub token'),
    'tailscale': Service('Tailscale', 'https://login.tailscale.com/admin',
        'Create or sign into your account. Use a dedicated tailnet or isolated configuration you administer. Create a short-lived API access token, or exchange a Devices Read OAuth client credential for an access token using https://tailscale.com/kb/1215/oauth-clients. Do not enter the client secret or a node enrollment key.',
        'Tailnet name (example: example.com or example.ts.net)', 'Tailscale API access token'),
    'telegram': Service('Telegram', 'https://telegram.org/apps',
        'Sign in or create an account in Telegram. Create a dedicated bot with the official @BotFather and add it to a new private group or private channel. Copy the numeric chat ID; the bot must be a member.',
        'Private group/channel numeric chat ID', 'Telegram bot token'),
    'discord': Service('Discord', 'https://discord.com/login',
        'Sign in or register. Create a private server or dedicated private text channel. At https://discord.com/developers/applications create a bot and grant it View Channel on the dedicated channel; do not grant Administrator. Enable Developer Mode to copy the channel ID.',
        'Server text channel ID', 'Discord bot token'),
    'slack': Service('Slack', 'https://slack.com/signin',
        'Sign in or create a workspace. Create a private channel. At https://api.slack.com/apps create and install an app with groups:read, then invite its bot to the private channel. Copy the channel ID from channel details.',
        'Private channel ID', 'Slack bot token'),
    'line': Service('LINE', 'https://developers.line.biz/console/',
        'Sign in or create a LINE account; create a dedicated LINE Official Account, then enable its Messaging API channel and obtain a channel access token. The wizard verifies the bot, not group delivery.',
        '', 'LINE Messaging API channel access token'),
    'x': Service('X', 'https://x.com/i/flow/login',
        'Sign in or register. In the official developer portal (https://developer.x.com/) create or select an app with user authentication, then obtain a user-context OAuth 2.0 access token with users.read and tweet.read. An app-only bearer token will not verify. API access or usage charges may apply; the wizard will not buy a plan.',
        '', 'X OAuth 2.0 user access token'),
}

OPTIONAL = {
    'whatsapp': Service('WhatsApp', 'https://business.whatsapp.com/', 'Set up a dedicated Business account and number if needed.'),
    'twitch': Service('Twitch', 'https://www.twitch.tv/', 'Sign in and choose a dedicated channel or app.'),
    'youtube': Service('YouTube', 'https://studio.youtube.com/', 'Sign in and create or choose a dedicated channel.'),
    'linkedin': Service('LinkedIn', 'https://www.linkedin.com/', 'Sign in and choose the relevant personal profile, Page, or developer app.'),
    'nginx': Service('NGINX', 'https://nginx.org/', 'Install or choose an instance you operate; no vendor account is required for open-source NGINX.'),
    'ngrok': Service('ngrok', 'https://dashboard.ngrok.com/', 'Sign in and choose a dedicated endpoint; do not expose internal admin services.'),
    'cloudflare': Service('Cloudflare', 'https://dash.cloudflare.com/', 'Sign in and choose a dedicated zone or project.'),
    'vercel': Service('Vercel', 'https://vercel.com/login', 'Sign in and choose a team and dedicated project.'),
    'supabase': Service('Supabase', 'https://supabase.com/dashboard', 'Sign in and choose a dedicated project.'),
    'obsidian': Service('Obsidian', 'https://obsidian.md/', 'Create a dedicated local vault; a Sync account is optional.'),
    'railway': Service('Railway', 'https://railway.com/', 'Sign in and choose a dedicated project.'),
    'gdc': Service('Google Distributed Cloud (GDC)', 'https://cloud.google.com/distributed-cloud', 'Choose a dedicated organization project or environment if available.'),
    'aws': Service('AWS', 'https://aws.amazon.com/console/', 'Choose a dedicated account or resources with least-privilege access.'),
    'azure': Service('Azure', 'https://portal.azure.com/', 'Choose a dedicated resource group or subscription.'),
    'oracle': Service('Oracle Cloud', 'https://cloud.oracle.com/', 'Choose a dedicated compartment or tenancy.'),
}
