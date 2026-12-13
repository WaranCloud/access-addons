# Copyright 2026 Waran Cloud. License MIT.
import logging
import threading
from contextlib import contextmanager

from odoo import api, models, _
from odoo.exceptions import AccessError, ValidationError

_logger = logging.getLogger(__name__)

RESTRICTED = "access_restricted.group_restricted_setup"
# base.group_erp_manager is deliberately NOT dangerous: it is what Odoo 19 uses
# for the Settings menu and for env.is_admin() inside res.config.settings.execute.
# It grants no app installation and no technical administration on its own.
DANGEROUS = ("base.group_system",
             "access_apps.group_allow_apps", "access_apps.group_allow_apps_only_from_settings",
             "access_restricted.group_allow_add_implied_from_settings")

# Thread-local, not client-supplied context: only our own res.config.settings
# save path opens it, so an RPC caller cannot forge it via the call context.
_settings_save_state = threading.local()


def restricted(env):
    # sudo() preserves uid: do not let an application sudo erase the actor policy.
    if env.uid == 1:
        return False
    group = env.ref(RESTRICTED, raise_if_not_found=False)
    return bool(group and group in env.user.sudo().all_group_ids)


def deny(env):
    raise AccessError(env._("Restricted setup accounts cannot change security or system administration. Contact Waran Cloud."))


@contextmanager
def restricted_settings_save():
    """Mark the current thread as running a restricted Settings save."""
    depth = getattr(_settings_save_state, "depth", 0)
    _settings_save_state.depth = depth + 1
    try:
        yield
    finally:
        _settings_save_state.depth = depth


def in_settings_save():
    return getattr(_settings_save_state, "depth", 0) > 0


class Base(models.AbstractModel):
    _inherit = "base"

    def _check_setup_security_write(self):
        guarded = (self._name in {"res.groups", "res.groups.privilege", "ir.rule", "ir.config_parameter",
                                  "ir.ui.view", "ir.ui.menu", "ir.cron", "ir.module.module",
                                  "ir.module.module.dependency", "base.automation", "res.users.deletion"}
                   or self._name.startswith(("ir.model", "ir.actions.")))
        if not guarded or not restricted(self.env):
            return
        # A Settings save legitimately (re)writes declared parameters and syncs
        # the activation of settings-driven crons (crm.set_values does the latter
        # on every save). Direct RPC writes stay blocked, and every other guarded
        # model is denied even inside the save.
        if self._name in ("ir.config_parameter", "ir.cron") and in_settings_save():
            return
        deny(self.env)

    @api.model_create_multi
    def create(self, vals_list):
        self._check_setup_security_write()
        return super().create(vals_list)

    def write(self, vals):
        self._check_setup_security_write()
        return super().write(vals)

    def unlink(self):
        self._check_setup_security_write()
        return super().unlink()


class ResPartner(models.Model):
    _inherit = "res.partner"

    def _check_setup_partner_write(self):
        """A restricted actor must not edit the contact of another user.

        ``res.users.email`` is a non-stored related on ``partner_id.email``, so
        writing another user's partner silently changes that user's login email
        (password-reset / notification takeover).
        """
        if not restricted(self.env):
            return
        for partner in self:
            if partner.sudo().user_ids - self.env.user:
                deny(self.env)

    def write(self, vals):
        self._check_setup_partner_write()
        return super().write(vals)

    def unlink(self):
        self._check_setup_partner_write()
        return super().unlink()


class ResUsers(models.Model):
    _inherit = "res.users"

    @api.model_create_multi
    def create(self, vals_list):
        if restricted(self.env):
            deny(self.env)
        users = super().create(vals_list)
        users._check_setup_groups()
        return users

    def write(self, vals):
        if restricted(self.env):
            if set(self.ids) != {self.env.uid} or set(vals) - set(self.SELF_WRITEABLE_FIELDS):
                deny(self.env)
        result = super().write(vals)
        self._check_setup_groups()
        return result

    def unlink(self):
        if restricted(self.env):
            deny(self.env)
        return super().unlink()

    @api.constrains("group_ids")
    def _check_setup_groups(self):
        role = self.env.ref(RESTRICTED, raise_if_not_found=False)
        if not role:
            return
        forbidden = self.env["res.groups"]
        for xmlid in DANGEROUS:
            forbidden |= self.env.ref(xmlid, raise_if_not_found=False) or self.env["res.groups"]
        for user in self.sudo():
            if role in user.all_group_ids:
                bad = user.all_group_ids & forbidden
                if bad:
                    names = sorted(user.all_group_ids.get_external_id().get(g.id, g.name) for g in bad)
                    _logger.warning(
                        "restricted setup: user %s (id %s) also holds %s", user.login, user.id, names)
                    raise ValidationError(_(
                        "Restricted setup cannot also hold the Administrator role or application-access "
                        "groups. Remove: %s. The Settings menu comes from Access Rights, which this role "
                        "already implies; ticking Administrator is not needed and is refused.",
                        ", ".join(names)))


class ResGroups(models.Model):
    _inherit = "res.groups"

    def write(self, vals):
        if restricted(self.env):
            deny(self.env)
        result = super().write(vals)
        if set(vals) & {"user_ids", "implied_ids", "implied_by_ids"}:
            role = self.env.ref(RESTRICTED, raise_if_not_found=False)
            if role:
                self.env["res.users"].sudo().with_context(active_test=False).search([
                    ("all_group_ids", "in", role.ids)
                ])._check_setup_groups()
        return result
