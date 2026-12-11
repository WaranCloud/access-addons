from odoo import Command
from odoo.exceptions import AccessError
from odoo.tests.common import TransactionCase, tagged


@tagged('post_install','-at_install')
class TestAppsSecurity(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.setup=cls.env['res.users'].with_context(no_reset_password=True).create({
            'name':'Apps restricted test','login':'apps-restricted-test',
            'group_ids':[Command.set([cls.env.ref('access_restricted.group_restricted_setup').id])],
        })

    def test_module_operations_denied(self):
        module=self.env['ir.module.module'].search([('name','=','base')]).with_user(self.setup)
        for name in ('button_install','button_immediate_install','button_upgrade','button_immediate_upgrade','button_uninstall','button_immediate_uninstall','update_list'):
            for sudo in (False,True):
                with self.subTest(method=name,sudo=sudo), self.assertRaises(AccessError):
                    getattr(module.sudo(sudo),name)()

    def test_apps_menu_hidden(self):
        menus=self.env['ir.ui.menu'].with_user(self.setup).load_menus(False)
        self.assertNotIn(self.env.ref('base.menu_management').id,menus)

    def test_admin_apps_menu_visible(self):
        admin=self.env.ref('base.user_admin')
        menus=self.env['ir.ui.menu'].with_user(admin).load_menus(False)
        self.assertIn(self.env.ref('base.menu_management').id,menus)
        self.env['ir.module.module'].with_user(admin)._check_app_manager()

    def test_settings_module_path_denied(self):
        module = self.env['ir.module.module'].search([('state', '=', 'uninstalled')], limit=1)
        if not module:
            self.skipTest('no uninstalled module available in this database')
        with self.assertRaises(AccessError):
            self.env['res.config.settings'].with_user(self.setup).sudo()._install_modules(module)

    def test_settings_save_without_install_is_allowed(self):
        # Every Settings save calls _install_modules with an empty recordset.
        settings = self.env['res.config.settings'].with_user(self.setup).create({})
        self.assertFalse(settings._install_modules(self.env['ir.module.module']))

    def test_plain_settings_admin_cannot_write_module_state(self):
        user=self.env['res.users'].with_context(no_reset_password=True).create({
            'name':'Settings only', 'login':'settings-only-test',
            'group_ids':[Command.set([self.env.ref('base.group_system').id])],
        })
        module=self.env['ir.module.module'].search([('name','=','base')])
        with self.assertRaises(AccessError):
            module.with_user(user).write({'state':'installed'})

    def test_module_state_write_denied(self):
        module=self.env['ir.module.module'].search([('name','=','base')])
        with self.assertRaises(AccessError):
            module.with_user(self.setup).sudo().write({'state':'to remove'})
