'use strict';
'require view';
'require poll';
'require ui';
'require subconverter_extended.api as api';

function serviceState(service) {
	if (!service.running)
		return _('Stopped');
	return service.health === 'starting' ? _('Starting') : _('Running');
}

function row(title, ...values) {
	return E('div', { class: 'cbi-value' }, [
		E('label', { class: 'cbi-value-title' }, [ title ]),
		E('div', { class: 'cbi-value-field', style: 'display:flex; flex-wrap:wrap; align-items:center; gap:.5em' }, values)
	]);
}

function addressRow(title, base) {
	const input = E('input', {
		type: 'text', class: 'cbi-input-text', readonly: '', 'aria-label': title,
		value: base + '/sub', click: ev => ev.target.select()
	});
	const button = E('button', {
		class: 'btn cbi-button-action',
		click: async function() {
			input.select();
			try {
				if (navigator.clipboard)
					await navigator.clipboard.writeText(input.value);
				else if (!document.execCommand('copy'))
					throw new Error();
				button.textContent = _('Copied');
				window.setTimeout(() => { button.textContent = _('Copy'); }, 1600);
			}
			catch (e) {
				input.focus();
				input.select();
				ui.addNotification(null, E('p', {}, [ _('Address selected. Copy it manually.') ]), 'info');
			}
		}
	}, [ _('Copy') ]);

	return row(title, input, button);
}

function renderAddresses(config) {
	const address = config.effective_listen_address;
	const port = config.effective_listen_port;
	const router = window.location.hostname;
	const rows = [];
	const v6 = address.includes(':');
	const loopback = v6 ? '[::1]' : address.startsWith('127.') ? address : '127.0.0.1';
	const local = address === 'localhost' || address === '::1' || address.startsWith('127.');
	const wildcard = address === '0.0.0.0' || address === '::' || address === '*';

	if (local || wildcard)
		rows.push(addressRow(_('On this router (OpenClash)'), 'http://' + loopback + ':' + port));

	if (local)
		rows.push(E('p', {}, [ _('Only applications on this router can connect.') ]));
	else if (wildcard && v6 !== router.includes(':'))
		rows.push(E('p', {}, [ _('The LuCI host does not match the listening address family. Use the router address for the selected protocol.') ]));
	else {
		const host = wildcard ? router : v6 ? '[' + address + ']' : address;
		const base = 'http://' + host + ':' + port;
		rows.push(addressRow(_('Other devices'), base));
		if (wildcard)
			rows.push(E('div', { class: 'cbi-section-descr' }, [
				_('This address uses the current LuCI host. Check that the client can reach the service port.')
			]));

		const links = [ [ '/inspect', _('Inspect') ], [ '/version', _('Version information') ] ];
		if (config.effective_statistics_enabled)
			links.push([ '/dashboard', _('Dashboard') ]);
		rows.push(row(_('Application pages'), ...links.map(([ path, label ]) =>
			E('a', { class: 'btn cbi-button-action', href: base + path, target: '_blank',
				rel: 'noopener noreferrer' }, [ label ])
		)));
	}
	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, [ _('Conversion addresses') ]),
		E('div', { class: 'cbi-section-node', style: 'padding-block:.75em' }, rows)
	]);
}

function renderDetails(status, updater) {
	const { build, config } = status;
	const stats = config.effective_statistics_enabled;
	const unavailable = _('Unavailable');
	const buildTime = Date.parse(build.build_date);
	const rows = [
		[ _('Configuration file'), config.config_file ],
		[ _('Listen address'), config.effective_listen_address ],
		[ _('Listen port'), config.effective_listen_port ],
		[ _('Statistics'), stats == null ? unavailable : stats ? _('Enabled') : _('Disabled') ],
		[ _('Revision'), build.revision?.slice(0, 12) ],
		[ _('Build date'), Number.isFinite(buildTime) ? new Date(buildTime).toLocaleString() : build.build_date ],
		[ _('Update status'), api.stateLabel(updater) ]
	];

	return E('table', { class: 'table' }, rows.map(([ title, value ]) =>
		E('tr', { class: 'tr' }, [
			E('td', { class: 'td left', width: '35%' }, [ title ]),
			E('td', { class: 'td left' }, [ value || unavailable ])
		])
	));
}

function loadStatus() {
	return Promise.all([ api.status(), api.updateStatus() ]);
}

return view.extend({
	load: loadStatus,

	render: function(initial) {
		const state = E('strong', { 'aria-live': 'polite' });
		const boot = E('span');
		const version = E('span');
		const addresses = E('div');
		const details = E('div');
		const warning = E('div', { class: 'alert-message warning', hidden: '' });
		const power = E('button', { class: 'btn', click: () => act(status.service.running ? 'stop' : 'start') });
		const restart = E('button', { class: 'btn cbi-button-action', click: () => act('restart') }, [ _('Restart') ]);
		const toggle = E('button', { class: 'btn cbi-button-action', click: () => act(status.service.enabled ? 'disable' : 'enable') });
		let status, updater, pending = false;

		function controls() {
			const locked = pending || !api.canWrite() || api.busy(updater);
			power.disabled = toggle.disabled = locked;
			restart.disabled = locked || !status.service.running;
		}

		function refresh([ next, update ]) {
			const { service, config } = next;
			const changed = !status || service.running !== status.service.running ||
				config.effective_listen_address !== status.config.effective_listen_address ||
				config.effective_listen_port !== status.config.effective_listen_port ||
				config.effective_statistics_enabled !== status.config.effective_statistics_enabled;
			if (changed) {
				addresses.replaceChildren();
				if (service.running && config.effective_listen_address && config.effective_listen_port)
					addresses.appendChild(renderAddresses(config));
			}
			if (changed || next.build.revision !== status.build.revision ||
			    config.config_file !== status.config.config_file || api.stateLabel(updater) !== api.stateLabel(update))
				details.replaceChildren(renderDetails(next, update));
			status = next;
			updater = update;
			state.textContent = serviceState(service);
			boot.textContent = service.enabled ? _('Enabled') : _('Disabled');
			version.textContent = next.build.version || _('Unavailable');
			power.textContent = service.running ? _('Stop') : _('Start');
			power.className = service.running ? 'btn cbi-button-negative' : 'btn cbi-button-positive';
			toggle.textContent = service.enabled ? _('Disable start at boot') : _('Enable start at boot');
			warning.hidden = !api.busy(update) && !config.pending;
			warning.textContent = api.busy(update)
				? _('Service controls are locked during an update.') + ' ' + api.stateLabel(update)
				: _('The configuration has changed. Apply the settings or restart the service to use them.');
			controls();
		}

		async function act(action) {
			pending = true;
			controls();
			try {
				await api.serviceAction(action);
				refresh(await loadStatus());
			}
			catch (e) {
				api.notifyError(e);
			}
			finally {
				pending = false;
				controls();
			}
		}

		refresh(initial);
		poll.add(async function() {
			if (pending)
				return;
			try {
				const data = await loadStatus();
				if (!pending)
					refresh(data);
			}
			catch (e) {
				warning.textContent = _('Unable to refresh service status. Retrying automatically.');
				warning.hidden = false;
			}
		}, 5);

		return E('div', {}, [
			E('h2', {}, [ _('SubConverter-Extended') ]),
			warning,
			E('div', { class: 'cbi-section cbi-section-node', style: 'padding-block:1em' }, [
				row(_('Service status'), state, version, restart, power),
				row(_('Start at boot'), boot, toggle)
			]),
			addresses,
			E('div', { class: 'cbi-section', style: 'padding:1em' }, [
				E('details', {}, [ E('summary', {}, [ _('Runtime details') ]), details ])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
