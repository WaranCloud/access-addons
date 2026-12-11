# Odoo 19 access controls — Waran Cloud

Odoo 19 port of IT-Projects LLC / itpp-labs access-addons (MIT). The `17.0`
branch remains unchanged. `access_apps` and `access_restricted` carry the Settings
fix as version `19.0.1.1.0`; `access_settings_menu` and `ir_rule_protected` remain
`19.0.1.0.0`.

## Delivery and client-administrator policy

Install the required business modules **before handover** using the separate
Waran Cloud administrator. Give the delivery/client user the explicit
`access_restricted.group_restricted_setup` group plus the approved business
application roles. `setup` is a login convention, not a security check: the same
restricted group must be assigned to every delivery/client-admin identity.

The restricted role:

- Keeps ordinary business access granted by its sector groups (sales, accounting,
  inventory, manufacturing, school, etc.) and its own preferences.
- Receives `base.group_erp_manager`, which Odoo 19 requires for the Settings menu,
  for `env.is_admin()` inside `res.config.settings.execute()` and for `res.company`
  writes. It does **not** receive `base.group_system`: Apps, module management and
  technical/security administration remain operator-owned.
- Can open and save Settings for business configuration. The permission toggles
  (`group_*`), app-installation toggles (`module_*`) and `config_parameter` fields
  are reported readonly and dropped server-side before `set_values`/`execute` act,
  so a crafted RPC payload cannot use Settings to grant a group, install an app or
  write a global parameter.
- Cannot change its groups/role, remove its restriction, create users, edit other
  users or change technical security/configuration records. The actor restriction
  survives `sudo()` calls that preserve the original uid.
- Cannot install, upgrade or uninstall modules, change module state or install
  from Settings. Apps menus are limited to trusted app managers.
- Cannot be combined with Settings, Access Rights or either app-installation group.
  Both direct user writes and group-side membership/implied-group edits are checked.

Keep `base.user_admin` unrestricted and keep its credentials out of delivery/client
handover. Installation assigns it `access_apps.group_allow_apps`; other trusted
operator accounts require that explicit group for module management. True uid 1,
server/database administrators and trusted code deliberately switching to uid 1
remain outside this security boundary. Third-party business modules must not expose
arbitrary code execution or deliberately bypass the actor identity.

## Modules

| Module | Purpose |
| --- | --- |
| `access_restricted` | Explicit restricted-setup role and server-side actor restrictions |
| `access_apps` | Module-manager checks on CRUD and install/upgrade/uninstall entry points |
| `access_settings_menu` | Optional Settings-menu visibility without granting administration |
| `ir_rule_protected` | Protected record rules writable only by true superuser |

Showing the Settings menu does **not** grant access to its contents. No unrestricted
`fields_get().sudo()` or global per-view user cache is used in the 19.0 port.
The old 17.0 generated user-group view hooks and test-only configuration field
were removed because Odoo 19 uses real `group_ids` and group privileges.
Historical module `doc/` and translations describe upstream versions; this README
is authoritative for the Waran Cloud 19.0 security policy.

## Deployment

1. Pin this repository's `19.0` commit in the image/addons source. Ensure the running
   process and maintenance commands resolve the same persistent addons path.
2. Back up each affected database and its filestore. Pause all schedulers that can
   touch the target during module installation; preserve their prior activation state.
3. Install `access_apps,access_restricted,access_settings_menu,ir_rule_protected`.
4. Create or update the intended delivery identity as trusted operator: preserve
   approved business groups; remove technical/administrative groups; assign
   `access_restricted.group_restricted_setup`. Audit **effective** `all_group_ids`,
   not only directly assigned groups. Do not copy the administrator's groups wholesale.
5. Verify a real login and menus, denied API operations, business-app operations,
   and a positive control using the permanent administrator. Keep passwords unique
   per database and outside git. Restore schedulers only after registry checks.

Do not uninstall these modules as a rollback strategy. Restore the matched
pre-change database/filestore and source configuration if rollback is required.
No automatic migration of 17.0 database security records is claimed: this branch
is tested for a fresh module installation on Odoo 19 databases.

## Tests

Run on an isolated Odoo 19 database, never a production database:

```sh
odoo -d access_security_test -i access_apps,access_restricted,access_settings_menu,ir_rule_protected \
  --with-demo --test-enable \
  --test-tags=/access_apps,/access_restricted,/access_settings_menu,/ir_rule_protected \
  --stop-after-init --no-http --max-cron-threads=0 \
  --http-interface=127.0.0.1 --http-port=0
```

Supply your configuration and complete addons path explicitly. The isolated database
must be excluded from every other scheduler. The current runtime suite includes
negative security tests and positive controls for ordinary business access and the
trusted administrator; static parsing alone is not evidence of a successful port.
