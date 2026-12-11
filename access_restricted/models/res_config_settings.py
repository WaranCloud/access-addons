# Copyright 2026 Waran Cloud. License MIT.
"""Settings access for the restricted setup role.

Odoo 19 gates Settings on ``base.group_erp_manager``: the Settings menu is
restricted to ``group_system``/``group_erp_manager`` (base/views/base_menus.xml)
and ``res.config.settings.execute()`` refuses any caller that is not
``env.is_admin()``, which is ``_is_superuser() or has_group('base.group_erp_manager')``
(base/models/res_users.py).  The ``res.config.settings`` and ``res.config`` models
are granted to ``base.group_system`` only (base/security/ir.model.access.csv), so
the restricted setup role gets those rows, plus read on ``ir.module.module``
because opening Settings classifies every ``module_*`` field against it.

The restricted role therefore holds ``group_erp_manager`` (Settings) but not
``group_system`` (Apps, module management, technical administration).

What the role may change *through Settings* is enforced here, server-side.  The
``group_*`` (permission toggles), ``module_*`` (app installation) and
``config_parameter``-backed fields are removed from the classification that
``set_values``/``execute`` act on.  A save that only touches business settings
still succeeds; a crafted RPC payload cannot grant a group, install an app or
write a global parameter.  The same fields are reported ``readonly`` by
``fields_get`` so the form does not offer changes that would be discarded.
"""
from odoo import api, models, _

from .res_users import restricted

BLOCK_CONTEXT_KEY = "access_restricted_settings_block_sensitive"


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    @api.model
    def _get_classified_fields(self, fnames=None):
        classified = super()._get_classified_fields(fnames)
        if not self.env.context.get(BLOCK_CONTEXT_KEY):
            return classified
        classified = dict(classified)
        classified["group"] = []
        classified["module"] = self.env["ir.module.module"]
        classified["config"] = []
        return classified

    @api.model
    def _restricted_blocked_fields(self):
        classified = super()._get_classified_fields()
        names = [name for name, _groups, _implied in classified["group"]]
        names += ["module_%s" % module.name for module in classified["module"]]
        names += [name for name, _parameter in classified["config"]]
        return names

    @api.model
    def fields_get(self, allfields=None, attributes=None):
        fields = super().fields_get(allfields, attributes)
        if not restricted(self.env):
            return fields
        for name in self._restricted_blocked_fields():
            if name in fields:
                help_text = fields[name].get("help") or ""
                fields[name].update(
                    readonly=True,
                    help=help_text + _(
                        "\nRestricted setup accounts cannot change permissions, install apps "
                        "or set global parameters from Settings."
                    ),
                )
        return fields

    def set_values(self):
        if restricted(self.env):
            # Sensitive fields are discarded instead of aborting the whole save.
            self = self.with_context(**{BLOCK_CONTEXT_KEY: True})
        return super().set_values()

    def execute(self):
        if restricted(self.env):
            # Module install/uninstall toggles never reach core's install step.
            self = self.with_context(**{BLOCK_CONTEXT_KEY: True})
        return super().execute()
