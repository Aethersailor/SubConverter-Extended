'use strict';
'require view';
'require form';
'require poll';
'require uci';
'require ui';
'require subconverter_extended.api as api';

const config = 'subconverter-extended';
const sources = {
	auto: _('Automatic proxy pool'),
	'gh-proxy': 'gh-proxy.com',
	yylx: 'git.yylx.win',
	direct: _('Direct GitHub')
};

function version(value, fallback) {
	return value && value !== 'unknown' ? value : fallback;
}

function formatTime(value) {
	return Number(value) > 0 ? new Date(value * 1000).toLocaleString() : _('Not recorded');
}

function statusTable(rows) {
	return E('table', { class: 'table' }, rows.map(function(row) {
		return E('tr', { class: 'tr' }, [
			E('td', { class: 'td left', width: '35%' }, [ row[0] ]),
			E('td', { class: 'td left' }, [ row[1] ])
		]);
	}));
}

function confirmAction(title, label, target, message, run) {
	ui.showModal(title, [
		target && target !== 'unknown' ? E('p', {}, [ label, ' ', E('strong', {}, [ target ]) ]) : '',
		E('p', {}, [ message ]),
		E('div', { class: 'right' }, [
			E('button', { class: 'btn', click: ui.hideModal }, [ _('Cancel') ]), ' ',
			E('button', {
				class: 'btn cbi-button-positive',
				click: function() {
					ui.hideModal();
					return run();
				}
			}, [ title ])
		])
	]);
}

function updatePanel(initial, proxy, settings) {
	const state = E('span', { 'aria-live': 'polite' });
	const current = E('span');
	const latest = E('span');
	const progress = E('div', { class: 'cbi-progressbar', role: 'progressbar', 'aria-label': _('Progress') }, [ E('div') ]);
	const history = E('div');
	const error = E('div');
	const check = E('button', { class: 'btn cbi-button-action', click: () => start('check') }, [ _('Check for updates') ]);
	const apply = E('button', {
		class: 'btn cbi-button-positive',
		click: () => confirmAction(_('Install update'), _('Version at last check'), status.latest_version,
			_('The latest stable release will be checked again and installed. Service is interrupted briefly. Settings are preserved and failed validation triggers rollback.'),
			() => start('apply'))
	}, [ _('Install update') ]);
	const rollback = E('button', {
		class: 'btn cbi-button-negative',
		click: () => confirmAction(_('Roll back'), _('Target version'), status.rollback_version,
			_('Rollback briefly interrupts the service. The updater keeps your configuration, restores the retained package and validates the service.'),
			() => start('rollback'))
	}, [ _('Roll back') ]);
	let status = {};
	let submitting = false;

	function controls() {
		const locked = submitting || api.busy(status);
		const disabled = locked || !api.canWrite() || status.state === 'unavailable';
		check.disabled = disabled;
		apply.disabled = disabled || !status.available;
		apply.classList.toggle('hidden', !status.available);
		rollback.disabled = disabled || !status.rollback_available;
		settings.disabled = locked;
		settings.inert = locked;
	}

	async function start(action) {
		submitting = true;
		controls();
		try {
			const changes = await uci.changes();
			const staged = (changes[config] || []).some(change => change[1] === 'update' && change[2] === 'proxy_mode');
			if (staged || proxy.formvalue('update') !== (proxy.cfgvalue('update') || proxy.default))
				throw new Error(_('Apply or discard your proxy changes before starting an update task.'));

			await api.updateAction(action);
			refresh({ ...status, state: 'queued', locked: true, progress: 0, error: '' });
		}
		catch (e) {
			api.notifyError(e);
		}
		finally {
			submitting = false;
			controls();
		}
	}

	function refresh(next) {
		if (next.error !== status.error) {
			const open = error.firstChild && error.firstChild.open;
			error.replaceChildren();
			if (next.error) {
				const detail = api.detailNode(_('Update error'), next.error);
				detail.className = 'alert-message warning';
				detail.open = open;
				error.appendChild(detail);
			}
		}
		const changed = next.updated_at !== status.updated_at || next.state !== status.state;
		status = next;
		controls();
		state.textContent = api.stateLabel(status);
		current.textContent = version(status.current_version, _('Unavailable'));
		latest.textContent = version(status.latest_version, _('Not checked'));
		const showProgress = api.busy(status) && status.progress > 0 && status.progress < 100;
		progress.classList.toggle('hidden', !showProgress);
		if (showProgress) {
			progress.setAttribute('aria-valuenow', status.progress);
			progress.title = status.progress + '%';
			progress.firstChild.style.width = progress.title;
		}

		if (!changed)
			return;

		const cooldown = status.manual_rollback_cooldown;
		const metadata = status.api_source || status.source;
		history.replaceChildren(statusTable([
			[ _('Architecture'), status.architecture || _('Unavailable') ],
			[ _('Metadata source'), sources[metadata] || metadata || _('Not checked') ],
			[ _('Download source'), sources[status.download_source] || status.download_source || _('Not selected') ],
			[ _('Status updated'), formatTime(status.updated_at) ],
			[ _('Last successful version'), status.last_good_version || _('Not recorded') ],
			[ _('Last successful update'), formatTime(status.last_good_at) ],
			[ cooldown ? _('Version before manual rollback') : _('Last failed version'), status.last_failure_version || _('Not recorded') ],
			[ cooldown ? _('Manual rollback time') : _('Last failed update'), formatTime(status.last_failure_at) ]
		]));
	}

	refresh(initial);
	poll.add(async function() {
		if (submitting)
			return;
		try {
			const next = await api.updateStatus();
			if (!submitting)
				refresh(next);
		}
		catch (e) {
			refresh({ ...status, state: 'unavailable', error: e.message });
		}
	}, 3);

	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, [ _('Update status') ]),
		statusTable([
			[ _('State'), state ],
			[ _('Current version'), current ],
			[ _('Latest version'), latest ]
		]),
		progress,
		error,
		E('div', { class: 'cbi-page-actions', style: 'padding:1em' }, [ check, ' ', apply ]),
		E('details', { style: 'padding:1em' }, [
			E('summary', {}, [ _('Sources, history and rollback') ]),
			history,
			E('div', { class: 'cbi-page-actions' }, [ rollback ])
		])
	]);
}

function validateClock(sectionId, value) {
	return /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(value || '') || _('Enter a time in 24-hour HH:MM format.');
}

function updateForm() {
	const map = new form.Map(config);
	if (!api.canWrite())
		map.readonly = true;

	const section = map.section(api.SettingsSection, 'update', 'update', _('Update settings'));
	const proxy = section.option(form.ListValue, 'proxy_mode', _('Proxy mode'),
		_('Automatic mode tries public proxies before connecting directly to GitHub. Save and apply changes before checking for updates.'));
	for (const [ key, name ] of Object.entries(sources))
		proxy.value(key, name);
	proxy.default = 'auto';
	proxy.rmempty = false;

	// Keep the existing UCI flags, including custom schedules when automatic updates are off.
	let o = section.option(form.ListValue, '_mode', _('Automatic updates'));
	o.value('off', _('Disabled'));
	o.value('check', _('Check only'));
	o.value('install', _('Check and install automatically'));
	o.rmempty = false;
	o.load = function(sid) {
		if (uci.get(config, sid, 'enabled') === '0' || uci.get(config, sid, 'auto_check') === '0')
			return 'off';
		return uci.get(config, sid, 'auto_install') === '1' ? 'install' : 'check';
	};
	o.write = function(sid, mode) {
		uci.set(config, sid, 'enabled', mode === 'off' ? '0' : '1');
		uci.set(config, sid, 'auto_check', mode === 'off' ? '0' : '1');
		uci.set(config, sid, 'auto_install', mode === 'install' ? '1' : '0');
	};

	o = section.option(form.Value, 'check_interval', _('Check interval'),
		_('Select a preset or enter 3600 to 604800 seconds.'));
	o.value('21600', _('Every 6 hours'));
	o.value('43200', _('Every 12 hours'));
	o.value('86400', _('Daily'));
	o.value('604800', _('Weekly'));
	o.datatype = 'and(uinteger,range(3600,604800))';
	o.default = '86400';
	o.rmempty = false;
	o.retain = true;
	o.depends('_mode', 'check');
	o.depends('_mode', 'install');

	o = section.option(form.Value, 'install_start', _('Installation window starts'));
	o.default = '03:00';
	o.rmempty = false;
	o.retain = true;
	o.validate = validateClock;
	o.depends('_mode', 'install');

	o = section.option(form.Value, 'install_end', _('Installation window ends'),
		_('Use router local time. The window can cross midnight. Equal start and end times allow installation all day.'));
	o.default = '05:00';
	o.rmempty = false;
	o.retain = true;
	o.validate = validateClock;
	o.depends('_mode', 'install');

	return { map, proxy };
}

return view.extend({
	load: function() {
		return api.updateStatus();
	},

	render: async function(status) {
		const title = E('h2', {}, [ _('SubConverter-Extended') ]);
		if (status.state === 'manual') {
			this.handleSave = null;
			this.handleSaveApply = null;
			this.handleReset = null;
			return E('div', {}, [
				title,
				E('p', {}, [ _('Current version') + ': ' + version(status.current_version, _('Unavailable')) ]),
				E('p', {}, [ _('IPK packages are updated manually. Download the Release IPK matching the device package architecture, then install it with opkg.') ]),
				E('pre', {}, [ 'opkg install ./SubConverter-Extended-<version>-openwrt-<architecture>.ipk' ])
			]);
		}

		const { map, proxy } = updateForm();
		const settings = E('fieldset', { style: 'border:0; padding:0; margin:0; min-width:0' }, [ await map.render() ]);
		return E('div', {}, [ title, updatePanel(status, proxy, settings), settings ]);
	},

	handleSave: function(ev) {
		return api.guardSave(this, ev);
	}
});
