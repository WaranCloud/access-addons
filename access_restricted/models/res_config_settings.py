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
``config_parameter``-backed fields are reset to their current value right before
``set_values``/``execute`` act on them, so a save that only touches business
settings still succeeds while a crafted RPC payload cannot grant a group, install
an app or write a global parameter.

Resetting the values (instead of dropping them from the classification) matters:
app overrides read their own group field through ``default_get`` (product's
``set_values`` does ``self.default_get(['group_product_pricelist'])``), and dropping
classification entries raises ``KeyError`` there.  The same fields are reported
``readonly`` by ``fields_get`` so the form does not offer changes that are discarded.
"""
from odoo import api, models, _

from .res_users import restricted, restricted_settings_save


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    @api.model
    def _restricted_blocked_fields(self):
        classified = super()._get_classified_fields()
        names = [name for name, _groups, _implied in classified["group"]]
        names += [name for name, _parameter in classified["config"]]
        # Every module_* toggle is an app-install request, whether or not the
        # module exists in this database (unknown ones are ignored by core).
        names += [name for name in self._fields if name.startswith("module_")]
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

    def _neutralise_restricted_fields(self):
        classified = super()._get_classified_fields()
        names = [name for name, _groups, _implied in classified["group"]]
        names += [name for name in self._fields if name.startswith("module_")]
        current = self.default_get(names) if names else {}
        for name in names:
            if name in current:
                self[name] = current[name]
        # Global parameters: use the raw stored value, not the field default, so a
        # parameter that was never set is not "applied" (core's config loop would
        # otherwise write the field default and hit the ir.config_parameter guard).
        parameter = self.env["ir.config_parameter"].sudo()
        for name, key in classified["config"]:
            self[name] = self.default_get([name]).get(name) if parameter.get_param(key) else False

    def set_values(self):
        if restricted(self.env):
            # Permission toggles and global parameters are reset, not applied;
            # the rest of the save (company, defaults, layouts) proceeds normally.
            self._neutralise_restricted_fields()
            with restricted_settings_save():
                return super().set_values()
        return super().set_values()

    def execute(self):
        if restricted(self.env):
            # App install/uninstall toggles never reach core's install step.
            self._neutralise_restricted_fields()
            with restricted_settings_save():
                return super().execute()
        return super().execute()
