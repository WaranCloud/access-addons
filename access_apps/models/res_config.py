# Copyright 2026 Waran Cloud. License MIT.
from odoo import api, models, _
from odoo.exceptions import AccessError
from odoo.addons.access_restricted.models.res_users import restricted


class IrModuleModule(models.Model):
    _inherit = "ir.module.module"

    def _check_app_manager(self):
        if restricted(self.env) or (not self.env.su and not self.env.user.has_group("access_apps.group_allow_apps")):
            raise AccessError(_("Only the designated Waran Cloud app administrator can manage modules."))

    @api.model_create_multi
    def create(self, vals_list):
        self._check_app_manager()
        return super().create(vals_list)

    def write(self, vals):
        self._check_app_manager()
        return super().write(vals)

    def unlink(self):
        self._check_app_manager()
        return super().unlink()

    def button_install(self):
        self._check_app_manager()
        return super().button_install()

    def button_immediate_install(self):
        self._check_app_manager()
        return super().button_immediate_install()

    def button_upgrade(self):
        self._check_app_manager()
        return super().button_upgrade()

    def button_immediate_upgrade(self):
        self._check_app_manager()
        return super().button_immediate_upgrade()

    def button_uninstall(self):
        self._check_app_manager()
        return super().button_uninstall()

    def button_immediate_uninstall(self):
        self._check_app_manager()
        return super().button_immediate_uninstall()

    @api.model
    def update_list(self):
        self._check_app_manager()
        return super().update_list()


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    def _install_modules(self, modules):
        # Core res.config.settings.execute() calls this on every save, with an
        # empty recordset when nothing is ticked: only a real install request is
        # denied, otherwise Settings would be unusable for the restricted role.
        if modules and restricted(self.env):
            raise AccessError(_("Restricted setup cannot install apps through Settings."))
        if self.env.user.has_group("access_apps.group_allow_apps_only_from_settings"):
            return super(ResConfigSettings, self.sudo())._install_modules(modules)
        return super()._install_modules(modules)
