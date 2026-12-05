# Yggdrasil

Local Python toolkit for project isolation, message-envelope routing, agent lifecycle, rollback records, and auditing. The attached scaffold was reconstructed as a working repository; it is not a deployed service.

## Set up your workspace

Before promoting your first agent, run `python -m onboarding` in a local terminal. The wizard guides you through seven required account/resource checks and lets you opt into optional or custom services. Use your own **separate private GitHub workspace**, not the source repository. See the [first-run guide](docs/first-run.md).

## Run it

Use Python 3.11+ on Linux/macOS and run from the repository root.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install '.[test]'
python -m pytest -q
python audit_repo.py
```

```bash
python -m comms.routing_enforcer --validate-only
python -m projects.provision_project --project-id proj_alpha --actor OP-01 --dry-run
python -m projects.provision_project --project-id proj_alpha --actor OP-01
python -m authority.tailscale.check_tailscale_consistency
python -m extensions.validate_extension
python -m onboarding --status
python audit_repo.py --json
```

| Area | Entry point | Behavior |
| --- | --- | --- |
| Routing | `comms.routing_enforcer.RoutingEnforcer` | Evaluates trusted envelopes and returns a decision; does not send messages or execute directives. |
| Agents | `python -m agents.promote_agent` / `python -m agents.retire_agent` | Validates local manifests, updates the IP/tag registry and writes an audit event. `--quarantine` blocks reuse in the local registry. |
| Rollbacks | `python -m ledger.record_rollback` | Anchors a snapshot by its project-scoped pointer and SHA-256. `--mode execute` records an operator's result after a prior anchor; it never performs a restore. |
| Extensions | `python -m extensions.validate_extension` | Validates manifests without importing or running extensions. |
| Audit | `python audit_repo.py` | Checks seven invariants and exits nonzero on failure. |

Copy `agents/_template/manifest.yml` to `agents/pending/<agent_id>/manifest.yml` and replace the placeholders before promotion. Add verified snapshot pointers to `connectors/warehouse_partitions/data_manifests.yml`; use a repository-relative `artifacts/...` path and keep the actual snapshot files out of Git. The [`ECOSYSTEM_RULES.md`](ECOSYSTEM_RULES.md) explains how the policies fit together.

## Boundaries

- No live Discord, Telegram, support ingress, warehouse or Tailscale connections are configured. There are no UI or extension runtime implementations; the scaffold describes contracts for those surfaces.
- The operator field is for attribution, not authentication. The router assumes an authenticated upstream adapter derives envelope flags. A routing approval is not proof of authorization or snapshot integrity.
- `policy.hujson` is an offline reference. Its wildcard tag convention is for local consistency checks, not a validated Tailscale deployment. Set up and verify ACLs, keys, and Tailnet Lock through the actual tailnet administration surface.
- The ledger is append-only through these commands, not tamper-proof. File updates use local locking and undo on handled exceptions, not crash recovery or distributed transactions. Run on a trusted checkout and use external durable audit storage for production.
