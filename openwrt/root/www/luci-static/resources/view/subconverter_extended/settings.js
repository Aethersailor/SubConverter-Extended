'use strict';
'require view';
'require form';
'require dom';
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

async function readPreferences(file) {
	try {
		return await api.preferences(file);
	}
	catch (error) {
		return { file: error.file || file, active_file: error.active_file, error };
	}
}

function addSettings(s, debugForced) {
	let o = s.taboption('basic', ServiceList, 'listen_address', _('Listen address'));
	o.value('127.0.0.1', _('Loopback only (127.0.0.1)'));
	o.value('0.0.0.0', _('All IPv4 interfaces (0.0.0.0)'));
	o.value('::', _('All IPv6 and supported dual-stack interfaces (::)'));

	o = s.taboption('basic', form.Value, 'listen_port', _('Listen port'));
	o.datatype = 'and(port,min(1))';
	o.rmempty = false;

	o = s.taboption('basic', ServiceList, 'security_profile', _('Security profile'),
		_('Use Public or Strict public when the service is reachable outside a trusted LAN.'));
	o.value('lan', _('LAN compatibility'));
	o.value('public', _('Public'));
	o.value('strict', _('Strict public'));

	o = s.taboption('basic', ServiceList, 'allow_public_upload', _('Public uploads'),
		_('Only applies to the Public profile. LAN compatibility always allows uploads and Strict public always blocks them.'));
	o.value('0', _('Disabled'));
	o.value('1', _('Enabled'));
	o.depends('security_profile', 'public');
	o.retain = true;

	o = s.taboption('advanced', ServiceList, 'resource_control', _('Resource control'));
	o.value('compat', _('Compatibility'));
	o.value('adaptive', _('Adaptive'));
	o.value('force_max', _('Hardware-aware maximum'));

	o = s.taboption('advanced', ServiceList, 'log_level', _('Log level'),
		debugForced ? _('print_debug_info forces verbose logging. Changing the log level disables print_debug_info.') : null);
	o.value('info', _('Info'));
	o.value('warn', _('Warning'));
	o.value('error', _('Error'));
	o.value('fatal', _('Fatal'));
	o.value('verbose', _('Verbose'));
	o.value('debug', _('Debug'));

	o = s.taboption('advanced', ServiceList, 'statistics_enabled', _('Statistics'));
	o.value('0', _('Disabled'));
	o.value('1', _('Enabled'));
}

return view.extend({
	load: function() {
		return readPreferences('');
	},

	render: async function(initial) {
		this.notice = E('div', { class: 'alert-message warning', 'aria-live': 'polite' });
		this.body = E('div');
		await this.show(initial);
		poll.add(() => this.refresh(), 5);
		return E('div', {}, [ this.notice, this.body ]);
	},

	show: async function(data) {
		const m = new form.JSONMap({ service: { ...data.values, config_file: data.file } }, _('SubConverter-Extended'),
			_('Save writes to the selected file. Save & Apply also restarts the service if it is running.'));
		m.readonly = !api.canWrite();
		const s = m.section(form.NamedSection, 'service', 'service');
		s.tab('basic', _('Basic settings'));
		s.tab('advanced', _('Advanced settings'));

		const file = s.taboption('basic', ServiceList, 'config_file', _('Configuration file'),
			_('Saving selects this file for the service. Switching formats does not convert existing settings.'));
		if (!data.file)
			file.value('', _('Unavailable'));
		for (const path of [ '/etc/subconverter/pref.toml', '/etc/subconverter/pref.yml', '/etc/subconverter/pref.ini' ])
			file.value(path, path);
		if (data.values)
			addSettings(s, data.debug_forced);

		dom.content(this.body, await m.render());
		this.snapshot = data;
		this.section = s;
		const selector = file.getUIElement('service');
		selector.node.addEventListener('change', () => {
			if (Object.keys(this.changes()).length) {
				selector.setValue(data.file);
				api.notifyError(new Error(_('Save or reset your changes before switching files.')));
				return;
			}
			return this.openFile(selector.getValue());
		});
		this.updateStatus(data);
		if (data.error)
			api.notifyError(data.error);
	},

	changes: function() {
		const values = this.section.formvalue('service');
		const changes = {};
		for (const [ key, value ] of Object.entries(this.snapshot.values || {}))
			if (values[key] !== value)
				changes[key] = values[key];
		return changes;
	},

	updateStatus: function(data, conflict) {
		this.blocked = data.error ? _('Unable to read the configuration. Correct the file or select another one.') :
			conflict ? _('The configuration changed outside LuCI. Your edits are preserved. Copy them before using Reset to load the latest settings.') :
			data.locked ? _('Settings are read-only during an update.') : '';
		const message = this.blocked ||
			(data.missing && _('This file is missing. Saving creates it from a template.')) ||
			(data.pending && _('The running service still uses earlier settings. Use Save & Apply to reload it.'));
		this.notice.hidden = !message;
		this.notice.textContent = message || '';
		this.body.querySelectorAll('input, select').forEach(input => {
			input.disabled = !api.canWrite() || data.locked;
		});
	},

	refresh: async function() {
		if (this.body.inert)
			return;
		const previous = this.snapshot;
		let next = await readPreferences(previous.file);
		if (previous.file === previous.active_file && next.active_file && next.active_file !== previous.active_file)
			next = await readPreferences('');
		if (this.body.inert || previous !== this.snapshot)
			return;

		const activeChanged = previous.active_file !== next.active_file;
		const changed = !next.error && (previous.revision !== next.revision || activeChanged);
		const selectionConflict = activeChanged && previous.file !== previous.active_file && previous.file !== next.active_file;
		if (changed && (previous.error || (!selectionConflict && !Object.keys(this.changes()).length)))
			return this.show(next);
		this.updateStatus(next, changed);
	},

	openFile: async function(file) {
		if (this.body.inert)
			return;
		this.body.inert = true;
		try {
			await this.show(await readPreferences(file));
		}
		finally {
			this.body.inert = false;
		}
	},

	save: async function(apply) {
		if (!api.canWrite() || this.body.inert)
			return;
		if (this.blocked)
			return api.notifyError(new Error(this.blocked));

		this.body.inert = true;
		try {
			const { file, revision, active_file } = this.snapshot;
			this.section.map.checkDepends();
			await this.section.map.parse();
			await this.show(await api.savePreferences(file, revision, active_file, this.changes(), apply));
		}
		catch (error) {
			api.notifyError(error);
		}
		finally {
			this.body.inert = false;
		}
	},

	handleSave: function() {
		return this.save(false);
	},

	handleSaveApply: function() {
		return this.save(true);
	},

	handleReset: function() {
		return this.openFile('');
	}
});
