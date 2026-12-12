'use strict';
'require view';
'require form';
'require poll';
'require subconverter_extended.api as api';

// Keep values set outside LuCI, such as a specific LAN address or a custom file.
const ServiceList = form.ListValue.extend({
	load: function(sid) {
		const value = this.super('load', [ sid ]);
		if (value && !this.keylist.includes(value))
			this.value(value, value);
		return value;
	}
});

function inheritedOption(section, tab, key, title, description) {
	const option = section.taboption(tab, ServiceList, key, title, description);
	option.value('', _('Inherit from file'));
	option.default = '';
	return option;
}

return view.extend({
	load: function() {
		return api.updateStatus();
	},

	render: function(status) {
		const m = new form.Map('subconverter-extended', _('SubConverter-Extended'),
			_('Settings here take precedence over the selected file. Applying changes restarts the service if it is running.'));
		const s = m.section(api.SettingsSection, 'service', 'service');
		s.tab('basic', _('Basic settings'));
		s.tab('advanced', _('Advanced settings'));

		let o = s.taboption('basic', ServiceList, 'config_file', _('Configuration file'),
			_('At startup, the service creates a missing file from a template. Switching formats does not convert your existing settings.'));
		o.value('/etc/subconverter/pref.toml', '/etc/subconverter/pref.toml');
		o.value('/etc/subconverter/pref.yml', '/etc/subconverter/pref.yml');
		o.value('/etc/subconverter/pref.ini', '/etc/subconverter/pref.ini');
		o.default = '/etc/subconverter/pref.toml';
		o.rmempty = false;

		o = inheritedOption(s, 'basic', 'listen_address', _('Listen address'));
		o.value('127.0.0.1', _('Loopback only (127.0.0.1)'));
		o.value('0.0.0.0', _('All IPv4 interfaces (0.0.0.0)'));
		o.value('::', _('All IPv6 and supported dual-stack interfaces (::)'));

		o = s.taboption('basic', form.Value, 'listen_port', _('Listen port'));
		o.datatype = 'and(port,min(1))';
		o.placeholder = _('Leave blank to inherit');

		o = inheritedOption(s, 'basic', 'security_profile', _('Security profile'),
			_('Use Public or Strict public when the service is reachable outside a trusted LAN.'));
		o.value('lan', _('LAN compatibility'));
		o.value('public', _('Public'));
		o.value('strict', _('Strict public'));

		o = inheritedOption(s, 'basic', 'allow_public_upload', _('Public uploads'),
			_('Only applies to the Public profile. LAN compatibility always allows uploads and Strict public always blocks them.'));
		o.value('0', _('Disabled'));
		o.value('1', _('Enabled'));
		o.depends('security_profile', '');
		o.depends('security_profile', 'public');
		o.retain = true;

		o = inheritedOption(s, 'advanced', 'resource_control', _('Resource control'));
		o.value('compat', _('Compatibility'));
		o.value('adaptive', _('Adaptive'));
		o.value('force_max', _('Hardware-aware maximum'));

		o = inheritedOption(s, 'advanced', 'log_level', _('Log level'));
		o.value('info', _('Info'));
		o.value('warn', _('Warning'));
		o.value('error', _('Error'));
		o.value('fatal', _('Fatal'));
		o.value('verbose', _('Verbose'));
		o.value('debug', _('Debug'));

		o = inheritedOption(s, 'advanced', 'statistics_enabled', _('Statistics'));
		o.value('0', _('Disabled'));
		o.value('1', _('Enabled'));

		if (!api.canWrite())
			m.readonly = true;

		if (!api.busy(status))
			return m.render();

		m.readonly = true;
		const message = _('Settings are read-only during an update. This page will refresh when the update finishes.');
		const notice = E('div', { class: 'alert-message notice' }, [ message ]);
		poll.add(function() {
			return api.updateStatus().then(function(fresh) {
				if (!api.busy(fresh))
					window.location.reload();
				else
					notice.textContent = message;
			}).catch(function() {
				notice.textContent = _('Unable to check update status. Settings remain read-only while retrying.');
			});
		}, 5);
		return m.render().then(function(node) {
			return E('div', {}, [ notice, node ]);
		});
	},

	handleSave: function(ev) {
		return api.guardSave(this, ev);
	}
});
