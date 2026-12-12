'use strict';
'require rpc';
'require ui';
'require form';
'require baseclass';

function declare(method, params) {
	return rpc.declare({ object: 'luci.subconverter_extended', method, params, reject: true });
}

const calls = {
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
			update_in_progress: _('An update is in progress. Try again when it finishes.'),
			service_action_failed: _('Service action failed. Check the service log.'),
			updater_missing: _('The updater is unavailable.'),
			updater_start_failed: _('Unable to start the updater.')
		};
		const error = new Error(messages[result?.error_code] || _('Operation failed'));
		error.detail = result?.error;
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
