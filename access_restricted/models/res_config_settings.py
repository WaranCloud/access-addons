# Copyright 2026 Waran Cloud. License MIT.
from odoo import models
from .res_users import restricted, deny


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    def execute(self):
        if restricted(self.env):
            deny(self.env)
        return super().execute()

    def set_values(self):
        if restricted(self.env):
            deny(self.env)
        return super().set_values()
