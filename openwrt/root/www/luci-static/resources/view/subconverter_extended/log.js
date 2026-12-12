'use strict';
'require view';
'require poll';
'require subconverter_extended.api as api';

function updateText(output, text, follow) {
	const selection = window.getSelection();
	if (output.textContent === text || (selection && !selection.isCollapsed && selection.containsNode(output, true)))
		return;

	const position = output.scrollTop;
	output.textContent = text;
	output.scrollTop = follow ? output.scrollHeight : position;
}

function diagnosticsPanel() {
	const details = api.detailNode(_('Status and update diagnostics'), _('Loading…'));
	const output = details.querySelector('pre');
	output.style.maxHeight = '45vh';
	output.style.overflow = 'auto';

	function refresh() {
		if (!details.open)
			return;

		return Promise.all([ api.status(), api.updateStatus() ]).then(function(data) {
			const status = data[0];
			updateText(output, JSON.stringify({
				service: status.service,
				config: status.config,
				build: status.build,
				update: data[1]
			}, null, 2), false);
		}).catch(function() {
			updateText(output, _('Unable to load diagnostics.'), false);
		});
	}

	details.addEventListener('toggle', refresh);
	return { details, refresh };
}

return view.extend({
	render: function() {
		const diagnostics = diagnosticsPanel();
		const filter = E('input', {
			type: 'search', class: 'cbi-input-text',
			placeholder: _('Keyword or request ID'), 'aria-label': _('Filter log entries')
		});
		const paused = E('input', { type: 'checkbox' });
		const follow = E('input', { type: 'checkbox', checked: '' });
		const output = E('pre', {
			style: 'max-height: 50vh; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere'
		}, [ _('Loading…') ]);
		const warning = E('div', { class: 'alert-message warning', hidden: '' }, [
			_('Unable to refresh the log. Retrying automatically.')
		]);
		let lines = '';

		function display() {
			const query = filter.value.trim().toLowerCase();
			const text = query ? lines.split('\n').filter(function(line) {
				return line.toLowerCase().includes(query);
			}).join('\n') : lines;
			updateText(output, text || _('No matching log entries.'), follow.checked);
		}

		function refresh() {
			if (paused.checked)
				return;

			return api.logs().then(function(logs) {
				if (paused.checked)
					return;
				warning.hidden = true;
				lines = logs.lines || '';
				display();
			}).catch(function() {
				warning.hidden = false;
			});
		}

		filter.addEventListener('input', display);
		paused.addEventListener('change', refresh);
		follow.addEventListener('change', function() {
			if (follow.checked)
				output.scrollTop = output.scrollHeight;
		});
		output.addEventListener('scroll', function() {
			if (output.scrollTop + output.clientHeight < output.scrollHeight - 1)
				follow.checked = false;
		});

		refresh();
		poll.add(function() {
			return Promise.all([ refresh(), diagnostics.refresh() ]);
		}, 5);

		return E('div', {}, [
			E('h2', {}, _('SubConverter-Extended')),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, _('Service log')),
				E('div', { class: 'cbi-section-descr' }, [
					_('Search recent service and system log entries on this device. The log refreshes every five seconds.')
				]),
				E('div', { style: 'display:flex; flex-wrap:wrap; gap:1em; align-items:center; margin:1em 0' }, [
					filter,
					E('label', {}, [ paused, ' ', _('Pause log refresh') ]),
					E('label', {}, [ follow, ' ', _('Follow latest entries') ])
				]),
				warning,
				output
			]),
			E('div', { class: 'cbi-section', style: 'padding:1em' }, [ diagnostics.details ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
