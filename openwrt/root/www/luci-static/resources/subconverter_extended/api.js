'use strict';
'require rpc';
'require ui';
'require form';
'require baseclass';

function declare(method, params) {
	return rpc.declare({ object: 'luci.subconverter_extended', method, params, reject: true });
}

const calls = {
	preferences: declare('preferences', [ 'file' ]),
	savePreferences: declare('save_preferences', [ 'file', 'revision', 'active_file', 'changes', 'apply' ]),
	status: declare('status'),
	updateStatus: declare('update_status'),
	logs: declare('logs'),
	serviceAction: declare('service_action', [ 'action' ]),
	updateAction: declare('update_action', [ 'action' ])
};

const states = {
	manual: _('Manual update (IPK)'),
	idle: _('Not checked'),
	queued: _('Queued'),
	preparing: _('Preparing'),
	checking: _('Checking'),
	available: _('Update available'),
	up_to_date: _('Up to date'),
	downloading: _('Downloading'),
	verifying: _('Verifying'),
	verified: _('Verified'),
	stopping: _('Stopping service'),
	installing: _('Installing'),
	validating: _('Validating'),
	rolling_back: _('Rolling back'),
	rolled_back: _('Operation failed. Previous version restored.'),
	success: _('Completed'),
	completed: _('Completed'),
	failed: _('Failed'),
	error: _('Failed'),
	recovering: _('Recovering'),
	recovered: _('Recovered'),
	recovery_failed: _('Recovery failed'),
	configuration_error: _('Installed; configuration reload failed'),
	updater_error: _('Installed; updater reload failed'),
	newer_local: _('Local build is newer'),
	unavailable: _('Unavailable')
};

function busy(status) {
	// Older rpcd modules report the phase only.
	return status.locked ?? [ 'queued', 'preparing', 'checking', 'downloading', 'verifying',
		'verified', 'stopping', 'installing', 'validating', 'rolling_back', 'recovering' ].includes(status.state);
}

function stateLabel(status) {
	if (status.state === 'success' && status.operation === 'rollback')
		return _('Rolled back');
	return states[status.state] || _('Unavailable');
}

async function checked(promise) {
	const result = await promise;
	if (!result || result.ok !== true) {
		const messages = {
			unsupported_path: _('LuCI can only edit regular TOML, YAML and INI files directly in /etc/subconverter-extended or the existing /etc/subconverter directory.'),
			editor_unavailable: _('The local configuration editor is unavailable. Check the installed package.'),
			migration_required: _('The previous OpenWrt settings have not been migrated. Check the system log before editing.'),
			preferences_changed: _('The file has changed. Your edits were not saved. Reset to load the latest settings.'),
			read_failed: _('Cannot read the configuration file or its template.'),
			invalid_preferences: _('Check the configuration syntax. LuCI cannot safely read or edit this file.'),
			invalid_setting: _('A setting contains an unsupported value.'),
			invalid_proxy: _('Check the proxy protocol, address and port.'),
			invalid_proxy_bypass: _('Check the proxy bypass presets, domains and CIDR ranges.'),
			invalid_managed_prefix: _('Use an HTTP(S) prefix without credentials, a query or a fragment.'),
			invalid_dashboard_credentials: _('The dashboard username cannot contain a colon. The username and password may total at most 761 UTF-8 bytes.'),
			dashboard_credentials_required: _('Enter a username and password for dashboard authentication.'),
			private_file_required: _('Cannot store credentials. Check that the file is owned by root and has private permissions.'),
			write_failed: _('Could not confirm the file was saved. Check storage and reload the settings.'),
			selection_failed: _('File saved, but OpenWrt could not select it for the service.'),
			reload_failed: _('File saved, but service reload failed. Check the service log.'),
			update_in_progress: _('An update is in progress. Try again when it finishes.'),
			service_action_failed: _('Service action failed. Check the service log.'),
			updater_missing: _('The updater is unavailable.'),
			updater_start_failed: _('Unable to start the updater.')
		};
		const error = new Error(messages[result?.error_code] || _('Operation failed'));
		error.detail = result?.error;
		error.file = result?.file;
		error.files = result?.files;
		error.active_file = result?.active_file;
		throw error;
	}
	return result;
}

async function updateStatus() {
	// A failed update still carries a valid status document and recovery details.
	const result = await calls.updateStatus();
	if (!result?.state)
		throw new Error(_('Update status is unavailable.'));
	return result;
}

function detailNode(summary, detail) {
	return E('details', {}, [
		E('summary', {}, [ summary ]),
		E('pre', { style: 'white-space: pre-wrap; overflow-wrap: anywhere' }, [ String(detail) ])
	]);
}

function notifyError(error) {
	const rpcError = error.name === 'RPCError';
	const message = rpcError ? _('Request failed. Check your connection and permissions.') : error.message;
	const detail = rpcError ? error.message : error.detail;
	const nodes = [ E('p', {}, [ message || _('Operation failed') ]) ];
	if (detail && detail !== message)
		nodes.push(detailNode(_('Technical details'), detail));
	ui.addNotification(null, E('div', {}, nodes), 'error');
}

return baseclass.extend({
	// LuCI parses siblings together. A failed save must not leave other fields
	// staged in the UCI client after the user restores their original values.
	SettingsSection: form.NamedSection.extend({
		parse: function() {
			const invalid = this.children.find(o => o.isActive(this.section) && !o.isValid(this.section));
			return invalid ? invalid.parse(this.section) : this.super('parse', []);
		}
	}),
	busy,
	stateLabel,
	updateStatus,
	detailNode,
	notifyError,
	canWrite: function() { return L.hasViewPermission() === true; },
	preferences: function(file) { return checked(calls.preferences(file)); },
	savePreferences: function(file, revision, active, changes, apply) {
		return checked(calls.savePreferences(file, revision, active, changes, apply));
	},
	status: function() { return checked(calls.status()); },
	logs: function() { return checked(calls.logs()); },
	serviceAction: function(action) { return checked(calls.serviceAction(action)); },
	updateAction: function(action) { return checked(calls.updateAction(action)); },

	guardSave: async function(view, ev) {
		try {
			if (busy(await updateStatus()))
				throw new Error(_('An update is in progress. Try again when it finishes.'));
		}
		catch (error) {
			notifyError(error);
			throw error;
		}
		return view.super('handleSave', [ ev ]);
	}
});
