# Ecosystem rules

1. **Projects.** Provision one workspace and scratchpad per project. Cross-project envelopes are denied by default. Both global routing switches and a matching active bridge are required before the router can approve a cross-project envelope. Review workspace opt-ins and authenticate both endpoints at the ingress boundary.
2. **Agents.** Start with a pending manifest, promote it only after validating scope and identity, and retire or quarantine it through the lifecycle command. The IP registry is local metadata, not network enforcement.
3. **Epistemic modes.** `spitball` is the default; `proposal` recommends; `directive` is operator-authorized. Ingress must derive action and identity flags from trusted authorization context, never from raw client input.
4. **Secrets.** Use a separately managed secret store; only references and namespaces enter the repository. Keep local artifacts, credentials, and scratchpad data out of version control.
5. **Ledger and warehouse.** Record project-scoped events. Verify snapshot bytes before anchoring or recording a rollback. Recording `--mode execute` does not restore data or invoke Git. Protect the default branch and export audit events to immutable storage if tamper resistance is required.
6. **Extensions.** The template is a data contract for read-only views, avatars, or voice surfaces. It grants no authority and does not load plugin code. Validate before staging an extension; do not infer permission from its status field.
