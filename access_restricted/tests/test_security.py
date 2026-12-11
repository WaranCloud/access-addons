from odoo import Command
from odoo.exceptions import AccessError, ValidationError
from odoo.tests.common import TransactionCase, tagged


@tagged('post_install', '-at_install')
class TestRestrictedSetup(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.role = cls.env.ref('access_restricted.group_restricted_setup')
        cls.setup = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Restricted test', 'login': 'restricted-security-test',
            'group_ids': [Command.set([cls.role.id, cls.env.ref('base.group_partner_manager').id])],
        })
        cls.admin = cls.env.ref('base.user_admin')

    def test_erp_manager_but_not_system(self):
        # group_erp_manager is what Odoo 19 requires for the Settings menu and
        # for res.config.settings.execute(); group_system stays operator-owned.
        self.assertTrue(self.setup.has_group('base.group_erp_manager'))
        self.assertFalse(self.setup.has_group('base.group_system'))

    def test_sudo_does_not_erase_actor(self):
        with self.assertRaises(AccessError):
            self.setup.with_user(self.setup).sudo().write({'group_ids': [Command.set([self.env.ref('base.group_system').id])]})

    def test_direct_self_elevation(self):
        with self.assertRaises(AccessError):
            self.setup.with_user(self.setup).write({'group_ids': [Command.link(self.env.ref('base.group_system').id)]})

    def test_remove_own_restriction(self):
        with self.assertRaises(AccessError):
            self.setup.with_user(self.setup).write({'group_ids': [Command.unlink(self.role.id)]})

    def test_role_field_elevation(self):
        with self.assertRaises(AccessError):
            self.setup.with_user(self.setup).write({'role': 'group_system'})

    def test_admin_takeover(self):
        with self.assertRaises(AccessError):
            self.admin.with_user(self.setup).sudo().write({'password': 'not-a-real-credential'})

    def test_admin_partner_email_takeover(self):
        with self.assertRaises(AccessError):
            self.admin.partner_id.with_user(self.setup).write({'email':'takeover@example.invalid'})

    def test_user_creation(self):
        with self.assertRaises(AccessError):
            self.env['res.users'].with_user(self.setup).sudo().create({'name':'Escalation','login':'escalation-test'})

    def test_group_inverse(self):
        with self.assertRaises(AccessError):
            self.env.ref('base.group_system').with_user(self.setup).sudo().write({'user_ids': [Command.link(self.setup.id)]})

    def test_implied_group(self):
        with self.assertRaises(AccessError):
            self.role.with_user(self.setup).sudo().write({'implied_ids':[Command.link(self.env.ref('base.group_system').id)]})

    def test_admin_cannot_accidentally_mix_roles(self):
        with self.assertRaises(ValidationError), self.cr.savepoint():
            self.setup.write({'group_ids': [Command.link(self.env.ref('base.group_system').id)]})

    def test_group_inverse_cannot_mix_roles(self):
        with self.assertRaises(ValidationError), self.cr.savepoint():
            self.env.ref('base.group_system').write({'user_ids':[Command.link(self.setup.id)]})

    def test_security_model_creation(self):
        for model in ('ir.model.access','ir.rule','ir.actions.server','ir.config_parameter','ir.cron','ir.ui.view','ir.ui.menu'):
            with self.subTest(model=model), self.assertRaises(AccessError):
                self.env[model].with_user(self.setup).sudo().create(
                    {'name':'probe', 'model':'res.partner', 'arch':'<form><field name="name"/></form>'}
                    if model == 'ir.ui.view' else {})

    def _restricted_settings(self):
        return self.env['res.config.settings'].with_user(self.setup).create({})

    def test_settings_menu_visible(self):
        menus = self.env['ir.ui.menu'].with_user(self.setup).load_menus(False)
        self.assertIn(self.env.ref('base.menu_administration').id, menus)

    def test_settings_open_and_save(self):
        settings = self._restricted_settings()
        settings.check_access_rights('write', raise_exception=True)
        settings.execute()

    def test_parameter_write_closed_after_save(self):
        # The Settings save may rewrite declared parameters and settings-driven
        # crons; a direct RPC write immediately afterwards must still be refused.
        self._restricted_settings().execute()
        with self.assertRaises(AccessError):
            self.env['ir.config_parameter'].with_user(self.setup).set_param(
                'web.base.url', 'http://evil.invalid')
        cron = self.env['ir.cron'].search([], limit=1)
        if cron:
            with self.assertRaises(AccessError):
                cron.with_user(self.setup).write({'active': not cron.active})

    def test_settings_sensitive_fields_readonly(self):
        fields = self.env['res.config.settings'].with_user(self.setup).fields_get()
        sensitive = [name for name in fields if name.startswith(('group_', 'module_'))]
        if not sensitive:
            self.skipTest('no group_/module_ settings fields in this database')
        for name in sensitive:
            with self.subTest(field=name):
                self.assertTrue(fields[name].get('readonly'), name)

    def test_settings_permission_toggle_discarded(self):
        settings = self._restricted_settings()
        classified = settings._get_classified_fields()
        if not classified['group']:
            self.skipTest('no group_* settings fields in this database')
        name, groups, implied_group = classified['group'][0]
        groups = groups.sudo()
        implied_group = implied_group.sudo()
        before = implied_group in groups.all_implied_ids
        if settings._fields[name].type == 'boolean':
            value = not before
        else:
            value = '0' if before else '1'
        settings.write({name: value})
        settings.set_values()
        self.assertEqual(implied_group in groups.all_implied_ids, before)

    def test_settings_module_toggle_discarded(self):
        settings = self._restricted_settings()
        classified = settings._get_classified_fields()
        if not classified['module']:
            self.skipTest('no module_* settings fields in this database')
        module = classified['module'][0]
        settings.write({'module_%s' % module.name: True})
        state_before = module.state
        settings.execute()
        self.assertEqual(module.state, state_before)

    def test_preferences_work(self):
        self.setup.with_user(self.setup).write({'tz':'Africa/Mogadishu'})
        self.assertEqual(self.setup.tz,'Africa/Mogadishu')

    def test_business_contact_works(self):
        partner=self.env['res.partner'].with_user(self.setup).create({'name':'Restricted business contact'})
        partner.write({'phone':'+252000000000'})
        self.assertEqual(partner.phone,'+252000000000')

    def test_admin_positive_control(self):
        g=self.env['res.groups'].with_user(self.admin).create({'name':'Admin security positive control'})
        g.write({'comment':'Unrestricted administrator remains functional'})
        g.unlink()

    def test_protected_rule_and_view(self):
        rule=self.env['ir.rule'].create({'name':'Protected test','model_id':self.env.ref('base.model_res_partner').id,'domain_force':'[(1,"=",1)]','protected':True})
        from odoo.exceptions import UserError
        with self.assertRaises(UserError):
            rule.with_user(self.admin).write({'protected':False})
        self.assertIn('protected',self.env['ir.rule'].get_view(self.env.ref('base.view_rule_form').id)['arch'])
        rule.write({'name':'Superuser positive control'})

    def test_self_preferences_view(self):
        self.setup.with_user(self.setup).get_views([[self.env.ref('base.view_users_form_simple_modif').id,'form']])
