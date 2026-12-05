"""Validate a declarative extension manifest without importing or running extension code."""
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from ygg_common import PROJECT, active_bridge, identifier, mapping, project_ok, read_yaml, repo_path, rows

CATEGORIES = {'spatial_ui_3d', 'agent_avatar', 'voice_interface', 'telemetry_view'}
STATUSES = {'disabled', 'staged', 'enabled'}
MODES = {'spitball', 'proposal'}
LOCKS = ('can_mutate_core_state', 'can_issue_directives', 'can_modify_tailscale_acl_or_keys',
         'can_write_ledger_directly')


@dataclass
class ValidationResult:
    module_id: str
    manifest_path: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self):
        return not self.errors


def discover_extension_ids(repo_root):
    return sorted(p.name for p in repo_path(repo_root, 'extensions/modules').iterdir()
                  if not p.name.startswith('_') and (p.is_dir() or p.is_symlink()))


def load_registry_entries(repo_root):
    path = repo_path(repo_root, 'extensions/registry.yml')
    if not path.exists():
        return None
    result = {}
    for entry in rows(read_yaml(path)['extensions']):
        module_id = entry.get('module_id')
        if not identifier(module_id, PROJECT) or module_id in result:
            raise ValueError('Extension registry contains an invalid or duplicate module ID')
        result[module_id] = entry
    return result


def validate_extension_manifest(module_id, repo_root, registry_entries=None):
    rel = f'extensions/modules/{module_id}/extension.yml'
    result = ValidationResult(module_id, rel)
    fail = result.errors.append
    if not identifier(module_id, PROJECT):
        fail('Invalid module directory ID')
        return result
    try:
        root = Path(repo_root).resolve()
        data = read_yaml(repo_path(root, rel))
        iso = read_yaml(repo_path(root, 'projects/isolation_policy.yml'))
        mod, scope, authority = [mapping(data.get(k, {})) for k in ('module', 'project_scope', 'authority_and_keys')]
        key = mapping(authority.get('key_isolation', {}))
        permissions = mapping(data.get('data_access', {}))
        if data.get('contract_kind') != 'yggdrasil_extension_module':
            fail('Invalid contract_kind')
        if mod.get('module_id') != module_id:
            fail('Directory/ID parity mismatch')
        if mod.get('category') not in CATEGORIES or mod.get('status') not in STATUSES:
            fail('Invalid extension category or status')
        project = scope.get('primary_project_id')
        if scope.get('project_scoped') is not True or not project_ok(project, iso):
            fail('A valid project scope is required')
        elif not repo_path(root, 'projects/workspaces', project, 'project_manifest.yml').is_file():
            result.warnings.append(f'Workspace manifest not found for {project}')
        bridge_ids = scope.get('approved_bridge_ids', [])
        if not isinstance(bridge_ids, list) or scope.get('allow_cross_project') is not bool(bridge_ids):
            fail('Explicit cross-project opt-in must match the approved bridge list')
        else:
            for bridge in bridge_ids:
                try:
                    active_bridge(iso, bridge, project)
                except ValueError as exc:
                    fail(str(exc))
        for lock in LOCKS:
            if authority.get(lock) is not False:
                fail(f'authority_and_keys.{lock} must be false')
        modes = authority.get('allowed_emitted_modes', [])
        default = authority.get('default_emitted_mode')
        if not isinstance(modes, list) or not modes or any(m not in MODES for m in modes) or default not in modes:
            fail("Allowed modes must be spitball/proposal, must include the default, and cannot include 'directive'")
        expected_ns = f'ext-{module_id}'
        expected_ref = f'/etc/yggdrasil/keys/{expected_ns}/'
        if key.get('namespace') != expected_ns:
            fail('Key namespace parity mismatch')
        if key.get('secret_store_ref') != expected_ref:
            fail('Secret store path mismatch')
        elif (resolved := Path(expected_ref).resolve()) == root or root in resolved.parents:
            fail('Secret store is inside the Yggdrasil repository')
        for k in ('forbid_shared_agent_keys', 'forbid_secrets_in_repo'):
            if key.get(k) is not True:
                fail(f'key_isolation.{k} must be true')
        for k in ('allow_agent_memory_mutation', 'allow_warehouse_pointer_write'):
            if permissions.get(k, False) is not False:
                fail(f'data_access.{k} must be false')
        for k in ('read_only_snapshots', 'forbid_support_ingress_bridge', 'forbid_raw_x_feed_bypass'):
            if permissions.get(k, True) is not True:
                fail(f'data_access.{k} must be true')
        if registry_entries is not None:
            entry = registry_entries.get(module_id)
            if entry is not None:
                if entry.get('status') != mod.get('status'):
                    fail('Registry status mismatch')
                if entry.get('key_namespace') != expected_ns:
                    fail('Registry key namespace mismatch')
            elif mod.get('status') == 'enabled':
                fail('Enabled extension is not registered')
    except (OSError, TypeError, ValueError, yaml.YAMLError) as exc:
        fail(f'Invalid extension configuration ({type(exc).__name__})')
    return result


def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo-root', type=Path, default=Path.cwd())
    p.add_argument('--module-id', action='append')
    args = p.parse_args()
    try:
        registry = load_registry_entries(args.repo_root) or {}
        results = [validate_extension_manifest(m, args.repo_root, registry)
                   for m in (args.module_id or discover_extension_ids(args.repo_root))]
    except (OSError, KeyError, ValueError, yaml.YAMLError) as exc:
        p.exit(2, f'Invalid extension registry or directory ({type(exc).__name__})\n')
    for res in results:
        print(res.module_id, 'PASS' if res.ok else 'FAIL', *res.errors, *res.warnings, sep='\n')
    print(f'Checked {len(results)} extension manifest(s).')
    return 0 if all(r.ok for r in results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
