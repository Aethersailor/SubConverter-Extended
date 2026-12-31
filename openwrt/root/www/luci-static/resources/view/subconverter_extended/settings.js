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

function toggle(s, tab, key, label, description) {
	const o = s.taboption(tab, ServiceList, key, label, description);
	o.value('0', _('Disabled'));
	o.value('1', _('Enabled'));
	return o;
}

function integer(s, tab, key, label, min, max, description) {
	const o = s.taboption(tab, form.Value, key, label, description);
	o.datatype = 'and(uinteger,range(%s,%s))'.format(min, max);
	o.rmempty = false;
	return o;
}

function addBasic(s) {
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

	o = toggle(s, 'basic', 'allow_public_upload', _('Public uploads'),
		_('Only applies to the Public profile. LAN compatibility always allows uploads and Strict public always blocks them.'));
	o.depends('security_profile', 'public');
	o.retain = true;
}

function addConversion(s, redacted) {
	const source = 'default_external_config';
	const prefix = 'managed_config_prefix';
	for (const [ key, label, description, clear ] of [
		[ source, _('Default external configuration'), _('Enter an HTTP(S) URL or a local template path. Leave blank to use the program default.'), _('Restore the default configuration URL') ],
		[ prefix, _('Managed configuration prefix'), _('Optional HTTP(S) prefix for generated URLs.'), _('Clear the stored prefix') ]
	]) {
		const stored = redacted.includes(key);
		if (stored) {
			const reset = s.taboption('conversion', form.Flag, key + '_clear', clear);
			reset.load = () => '0';
		}
		const o = s.taboption('conversion', form.Value, key, label, stored ? _('Leave blank to keep the stored value.') : description);
		if (stored) {
			o.depends(key + '_clear', '0');
			o.placeholder = _('Stored');
			o.password = true;
		}
		o.validate = (sid, value) => !value || (key === source && !value.includes('://')) ||
			/^https?:\/\/[^/\s?#]\S*$/i.test(value) || _('Enter an HTTP(S) URL.');
	}

	toggle(s, 'conversion', 'fallback_to_default_external_config', _('Fall back to the default configuration'),
		_('Use the default when the requested configuration cannot be loaded.'));
	toggle(s, 'conversion', 'skip_failed_links', _('Skip failed subscription links'),
		_('Continue converting the remaining subscriptions if one fails.'));
}

function addNetwork(s, values, redacted) {
	for (const [ key, label ] of [
		[ 'proxy_config', _('Configuration proxy') ],
		[ 'proxy_ruleset', _('Ruleset proxy') ],
		[ 'proxy_subscription', _('Subscription proxy') ]
	]) {
		const stored = redacted.includes(key);
		const mode = values[key].trim().toUpperCase() || 'NONE';
		const custom = stored || (mode !== 'NONE' && mode !== 'SYSTEM');
		const selector = s.taboption('network', form.ListValue, key + '_mode', label);
		selector.value('NONE', _('Direct'));
		selector.value('SYSTEM', _('System proxy'));
		selector.value('CUSTOM', _('Custom proxy'));
		selector.load = () => custom ? 'CUSTOM' : mode;

		const o = s.taboption('network', form.Value, key, _('Proxy URL'),
			stored ? _('Leave blank to keep the stored value.') : _('Use an HTTP(S) or SOCKS URL with a port, or a cors: relay URL.'));
		o.depends(key + '_mode', 'CUSTOM');
		o.load = () => custom ? values[key] : '';
		o.password = true;
		o.rmempty = stored;
		o.placeholder = stored ? _('Stored') : 'http://127.0.0.1:7890';
		o.validate = (sid, value) => !value || /^(?:https?|socks4a?|socks5h?|cors:https?):\/\/\S+$/i.test(value) ||
			_('Enter a valid proxy URL.');
	}

	s.taboption('network', form.Value, 'proxy_bypass', _('Proxy bypass'),
		_('Applies to custom proxies. Separate rules with commas, for example LAN,CGNAT,DOMAIN:example.org,CIDR:10.0.0.0/8. Public requests in Public or Strict public mode ignore these rules.'));
}

function addCache(s) {
	toggle(s, 'cache', 'enable_cache', _('Disk cache'), _('Set a lifetime to 0 to disable caching for that resource.'));
	for (const [ key, label ] of [
		[ 'cache_subscription', _('Subscription lifetime (seconds)') ],
		[ 'cache_config', _('Configuration lifetime (seconds)') ],
		[ 'cache_ruleset', _('Ruleset lifetime (seconds)') ]
	])
		integer(s, 'cache', key, label, 0, 2147483647).depends('enable_cache', '1');

	toggle(s, 'cache', 'serve_cache_on_fetch_fail', _('Use stale cache if a download fails'),
		_('Cached nodes and rules may be out of date.')).depends('enable_cache', '1');
}

function addAdvanced(s, data, redacted) {
	let o = s.taboption('advanced', ServiceList, 'resource_control', _('Resource control'));
	o.value('compat', _('Compatibility'));
	o.value('adaptive', _('Adaptive'));
	o.value('force_max', _('Dedicated server (no application quotas)'));

	o = s.taboption('advanced', form.Value, 'request_deadline_ms', _('Request deadline (seconds)'),
		_('Enter 0.1 to 300 seconds, with up to three decimal places.'));
	o.load = () => String(data.values.request_deadline_ms / 1000);
	o.rmempty = false;
	o.datatype = 'range(0.1,300)';
	o.validate = (sid, value) => /^\d+(?:\.\d{1,3})?$/.test(value) || _('Use at most three decimal places.');

	o = integer(s, 'advanced', 'max_allowed_download_size', _('Maximum download size'), 0, data.max_download_bytes ?? 2147483647,
		_('Choose a preset or enter bytes. 0 removes the fixed limit. Hardware-based limits may still apply.'));
	o.value('0', _('No fixed limit'));
	for (const mib of [ 1, 4, 8, 16, 32, 64 ])
		o.value(String(mib * 1048576), mib + ' MiB');
	integer(s, 'advanced', 'max_allowed_rulesets', _('Maximum rulesets per conversion'), 0, data.max_rulesets ?? 4294967295,
		_('0 allows any number of rulesets.'));
	toggle(s, 'advanced', 'async_fetch_ruleset', _('Download rulesets in parallel'));
	toggle(s, 'advanced', 'enable_request_coalescing', _('Combine identical concurrent conversion requests'));

	o = s.taboption('advanced', ServiceList, 'log_level', _('Log level'),
		data.debug_forced ? _('print_debug_info forces verbose logging. Changing the log level disables print_debug_info.') : null);
	o.value('info', _('Info'));
	o.value('warn', _('Warning'));
	o.value('error', _('Error'));
	o.value('fatal', _('Fatal'));
	o.value('verbose', _('Verbose'));
	o.value('debug', _('Debug'));

	toggle(s, 'advanced', 'statistics_enabled', _('Statistics'));
	integer(s, 'advanced', 'statistics_flush_interval', _('Statistics write interval (seconds)'), 1, 2147483647)
		.depends('statistics_enabled', '1');
	toggle(s, 'advanced', 'dashboard_auth_enabled', _('Dashboard authentication'),
		_('Use HTTPS to protect HTTP Basic credentials in transit.')).depends('statistics_enabled', '1');

	const auth = { statistics_enabled: '1', dashboard_auth_enabled: '1' };
	o = s.taboption('advanced', form.Value, 'dashboard_auth_username', _('Dashboard username'));
	o.depends(auth);
	o.rmempty = false;
	o.validate = (sid, value) => !value.includes(':') || _('The username cannot contain a colon.');

	const stored = redacted.includes('dashboard_auth_password');
	o = s.taboption('advanced', form.Value, 'dashboard_auth_password', _('Dashboard password'),
		stored ? _('Leave blank to keep the stored value.') : null);
	o.depends(auth);
	o.password = true;
	o.rmempty = stored;
	if (stored)
		o.placeholder = _('Stored');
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

		const file = s.taboption('basic', ServiceList, 'config_file', _('Configuration file'),
			_('Saving selects this file for the service. Switching formats does not convert existing settings.'));
		if (!data.file)
			file.value('', _('Unavailable'));
		for (const path of [ '/etc/subconverter/pref.toml', '/etc/subconverter/pref.yml', '/etc/subconverter/pref.ini' ])
			file.value(path, path);
		if (data.values) {
			const redacted = data.redacted || [];
			s.tab('conversion', _('Conversion settings'));
			s.tab('network', _('Network settings'));
			s.tab('cache', _('Cache settings'));
			s.tab('advanced', _('Advanced settings'));
			addBasic(s);
			addConversion(s, redacted);
			addNetwork(s, data.values, redacted);
			addCache(s);
			addAdvanced(s, data, redacted);
		}

		dom.content(this.body, await m.render());
		this.snapshot = data;
		this.section = s;
		if (data.values) {
			const input = s.getUIElement('service', 'proxy_bypass').node.querySelector('input');
			const presets = [ 'LOOPBACK', 'PRIVATE', 'LAN', 'CGNAT', 'LAN,CGNAT' ];
			input.setAttribute('list', 'proxy-bypass-presets');
			input.after(E('datalist', { id: 'proxy-bypass-presets' }, presets.map(value => E('option', { value }))));
			this.body.querySelectorAll('input.cbi-input-password').forEach(field => field.autocomplete = 'new-password');
		}
		const selector = file.getUIElement('service');
		selector.node.addEventListener('change', () => {
			if (this.isDirty()) {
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

	isDirty: function() {
		return this.section.children.some(o => o.option !== 'config_file' && o.formvalue('service') !== o.cfgvalue('service'));
	},

	changes: function() {
		const values = this.section.formvalue('service');
		const initial = this.section.cfgvalue('service');
		const changes = {};
		for (const key of Object.keys(this.snapshot.values)) {
			const mode = key + '_mode';
			if (values[key + '_clear'] === '1')
				changes[key] = '';
			else if (values[mode] && values[mode] !== 'CUSTOM') {
				if (values[mode] !== initial[mode])
					changes[key] = values[mode];
			}
			else if (values[key] !== initial[key] && this.section.getOption(key).isActive('service'))
				changes[key] = values[key];
		}
		if ('request_deadline_ms' in changes)
			changes.request_deadline_ms = String(Math.round(changes.request_deadline_ms * 1000));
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
		this.body.querySelectorAll('input, select, button').forEach(input => {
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
		if (changed && (previous.error || (!selectionConflict && !this.isDirty())))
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
