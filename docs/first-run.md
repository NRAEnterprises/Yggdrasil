# First agent: connect your own services

The public source repository is for code. **Create a separate, standalone private GitHub repo** for your own workspace, and use dedicated channels, bots, and cloud resources. The wizard will not use the maintainer's accounts or provision resources on your behalf.

## Start

```bash
python -m onboarding                  # Start or resume guided setup
python -m onboarding --status         # Check local readiness without making API calls
python -m onboarding --edit           # Change your optional/custom service selection
python -m onboarding --reverify       # Redo required checks; startup pauses until they pass again
```

If you go straight to `python -m agents.promote_agent` in a terminal, it starts the same wizard before any lifecycle changes. An unattended process or dry-run will fail with setup instructions instead of prompting. Future agent runners should call `onboarding.wizard.ensure_ready(repo_root, interactive=...)` before doing any work; `python -m agents.runtime` is a prerequisite check, not an agent executor.

1. Review the service map. The seven required services are checked automatically. Pick optional IDs and enter any custom service slugs you want tracked. Type `APPROVE` to continue.
2. For each required service, follow the official link and open or create your account. Complete any email/phone verification in the provider's own browser or app. Create or choose your dedicated resource. Don't paste account passwords into the terminal.
3. Return to Yggdrasil, type `READY`, and enter the requested resource ID and narrowly scoped token. The token prompt is hidden. A failed check never marks a service verified; retry or type `LATER` at the readiness prompt. X may bill for its read request, so its step asks for separate approval.
4. Finish optional setup or skip it. Optional and custom entries can be operator-confirmed but **are not API-verified integrations** and never block agent startup.

## What is checked

| Required | Verification |
| --- | --- |
| GitHub | The token authenticates a GitHub account and can read the chosen standalone, unarchived private repository. The wizard does not make it a Git remote or request write access. |
| Tailscale | The token can read the named tailnet's Devices API. This is not a check that your live ACLs enforce isolation. |
| Telegram | The BotFather token identifies a bot that is a member of the target group/channel; the chat has no public username. This does not inspect who has an invite link. |
| Discord | The bot can access the selected server text/announcement channel. You confirm privacy yourself by inspecting its actual roles and channel permissions. |
| Slack | The installed bot is a member of the selected active private channel and it is not externally shared. |
| LINE | The Messaging API token identifies the dedicated LINE Official Account bot. Group delivery is not tested. |
| X | A user-context OAuth 2.0 token can read the signed-in X account. A developer app with suitable API access is required; the wizard does not pay for a plan or post anything. |

Optional: WhatsApp, Twitch, YouTube, LinkedIn, NGINX, ngrok, Cloudflare, Vercel, Supabase, Obsidian, Railway, Google Distributed Cloud, AWS, Azure, and Oracle Cloud. Custom entries are local labels only: they do not install plugins, run arbitrary code, or send requests to user-provided endpoints. Add another at any time with `--edit`.

## Privacy and limits

- Only the approved service map, statuses, and needed non-secret resource IDs are saved. The owner-only profile lives under `${XDG_STATE_HOME:-$HOME/.local/state}/yggdrasil/`, outside the checkout, keyed to the local checkout path. A new checkout path or OS user gets a separate profile. Moving a checkout requires setup again unless it returns to the original path.
- Tokens are used for read-only requests to fixed provider endpoints, not stored for runtime, added to Git, or sent to custom services. No cross-service credential sharing. Use short-lived, least-privilege credentials and revoke them when no longer needed.
- Local readiness records past success, not continuing access. Use `--reverify` after moving services, changing permissions, or rotating credentials. An administrator who controls the local files can alter them; this is not a server-side authorization boundary.
- No live message transports, agent executor, automated OAuth login, or cloud provisioning are bundled. Tests exercise provider contracts with mock responses; actual provider access is verified on the operator's machine.
