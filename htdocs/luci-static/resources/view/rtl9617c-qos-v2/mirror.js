'use strict';
'require view';
'require dom';
'require form';
'require rpc';
'require ui';
'require uci';
'require rtl9617c-qos-v2.common as q';

var callMirrorCmd = rpc.declare({
	object: 'luci.rtl9617c-qos-v2',
	method: 'mirror_cmd',
	params: [ 'cmd' ],
	expect: { '': {} },
	reject: true
});

var FALLBACK_MIRROR_PORTS = [
	{ id: '6', dev: 'lan1', label: _('LAN1 Port (2.5G · Port #6)') },
	{ id: '4', dev: 'lan1', label: _('LAN1 Port (2.5G · Port #4)') },
	{ id: '1', dev: 'lan2', label: _('LAN Port #1 (GbE)') },
	{ id: '2', dev: 'lan3', label: _('LAN Port #2 (GbE)') },
	{ id: '3', dev: 'lan4', label: _('LAN Port #3 (GbE)') },
	{ id: '0', dev: 'lan4', label: _('LAN Port #0 (GbE)') }
];

function buildMirrorPortMap(ports) {
	var list = [];
	var labels = {};
	var lan1Port = '6';

	if (Array.isArray(ports)) {
		ports.forEach(function(p) {
			if (!p || !p.device || p.device.indexOf('lan') !== 0 || p.hw_port == null)
				return;
			var id = String(p.hw_port);
			var tier = (p.device === 'lan1' || Number(p.speed) >= 2500 || p.hw_port === 4 || p.hw_port === 6) ? '2.5G' : 'GbE';
			var label = '%s (%s · Port #%s)'.format(p.device.toUpperCase(), tier, id);
			list.push({ id: id, dev: p.device, label: label });
			labels[id] = label;
			if (p.device === 'lan1')
				lan1Port = id;
		});
	}

	if (!list.length) {
		list = FALLBACK_MIRROR_PORTS;
		FALLBACK_MIRROR_PORTS.forEach(function(p) { labels[p.id] = p.label; });
	}

	return { list: list, labels: labels, lan1Port: lan1Port };
}

function renderLiveMirror(container, data) {
	var canWrite = L.hasViewPermission();
	var roDis = !canWrite ? 'disabled' : null;
	var mirror = (data && data.mirror) || {};
	var portMap = buildMirrorPortMap(data && (data.ni_ports || data.ports));
	var enabled = !!mirror.enabled;
	var portKey = mirror.port != null ? String(mirror.port) : '';
	var portLabel = portMap.labels[portKey] || (portKey ? _('Hardware Port #%s').format(portKey) : _('Not specified'));
	var snapLen = mirror.len != null ? Number(mirror.len) : 2048;
	var mode = mirror.mode || 'global';
	var mireList = mirror.mire || [];

	var runMir = function(cmd, msg) {
		return callMirrorCmd(cmd).then(function(res) {
			if (res && res.ok)
				ui.addNotification(null, E('p', msg), 'info');
			else
				ui.addNotification(null, E('p', _('Mirror command failed: %s').format((res && res.error) || _('Unknown error'))), 'warning');
		}).catch(function(err) { ui.addNotification(null, E('p', String(err)), 'danger'); });
	};

	var mireRows = mireList.map(function(s) {
		return E('tr', {}, [
			E('td', { class: 'rq-mono' }, ['MIRE #' + s.session]),
			E('td', {}, [q.badge(s.mode.toUpperCase(), s.mode === 'off' ? '' : 'good')]),
			E('td', { class: 'rq-mono' }, ['lspid=' + s.lspid + ' / ldpid=' + s.ldpid]),
			E('td', { class: 'rq-mono' }, [portMap.labels[String(s.dst_ldpid)] || ('Port #' + s.dst_ldpid)]),
			E('td', {}, [
				s.mode !== 'off'
					? E('button', { type: 'button', class: 'cbi-button cbi-button-remove rq-btn-sm', disabled: roDis, click: function() { runMir('mire ' + s.session + ' off', _('Disabled L2FE MIRE session #%d.').format(s.session)); } }, _('Disable'))
					: E('button', { type: 'button', class: 'cbi-button cbi-button-action rq-btn-sm', disabled: roDis, click: function() { runMir('mire ' + s.session + ' ingress 7 ' + portMap.lan1Port, _('Enabled MIRE #%d: PON (7) -> LAN1 (%s).').format(s.session, portMap.lan1Port)); } }, _('Mirror PON→LAN1'))
			])
		]);
	});

	dom.content(container, [
		q.guideCard(_('How to Use (Hardware Traffic Mirroring, Per-Flow MRR_EN & L2FE MIRE)'), [
			_('1. In Global Mode, all hardware-offloaded flows are mirrored to the selected LAN port; in Selective (Per-Flow) Mode, only flows marked with MRR_EN (or matched by an L3 CLS TCAM mirror=1 rule) are mirrored.'),
			_('2. L2FE MIRE provides 4 independent L2 ingress/egress port-mirror sessions (0..3) directly on physical ports (e.g., mirror PON ingress port 7 to LAN1 port 6 for Wireshark capture).'),
			_('3. To prevent loopback storms, mirroring to router CPU ports is blocked by the driver. Disable mirroring after troubleshooting to avoid consuming extra port bandwidth.')
		]),
		E('div', { class: 'rq-grid' }, [
			q.card(_('Hardware Mirroring Status'),
				enabled ? q.badge(_('Mirroring Active (%s)').format(mode), 'warn') : q.badge(_('Disabled'), 'good'),
				[
					E('div', { class: 'rq-kpi' }, [
						enabled
							? (mode === 'selective'
								? _('Selective Per-Flow (%d flows marked)').format(mirror.mirrored_flows || 0)
								: _('Global Flow Mirror Active'))
							: _('Not enabled (Recommended for Normal Use)')
					]),
					E('p', { class: 'rq-note' }, [
						enabled
							? _('Mode: %s · Marked flows: %d · Use L3 CLS TCAM mirror=1 or flow <hidx> 1 in selective mode.').format(mode, mirror.mirrored_flows || 0)
							: _('Hardware-forwarded traffic is not mirrored; zero extra port or CPU overhead.')
					])
				]),
			q.card(_('Mirror Target & Snapshot Length'),
				enabled ? q.badge(_('Active'), 'good') : q.badge(_('Pending'), ''),
				[
					E('div', { class: 'rq-kpi' }, [
						enabled ? (portLabel + ' · ' + String(snapLen) + ' B') : _('Mirror output inactive')
					]),
					E('p', { class: 'rq-note' }, [
						_('Snapshot length can be adjusted from 64 to 4095 bytes: 128 captures protocol headers only, while 2048 retains full standard Ethernet frames.')
					])
				])
		]),
		mireRows.length ? q.card(_('L2FE MIRE Hardware Port Mirror Sessions (0 ~ 3)'),
			q.badge(_('4 HW Sessions'), ''),
			[
				E('div', { class: 'rq-table-wrap' }, [
					E('table', { class: 'rq-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [_('Session')]),
								E('th', {}, [_('Direction')]),
								E('th', {}, [_('Match Port')]),
								E('th', {}, [_('Capture Target')]),
								E('th', {}, [_('Action')])
							])
						]),
						E('tbody', {}, mireRows)
					])
				])
			]) : E('span')
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('rtl9617c_qos_v2'),
			L.resolveDefault(q.callStatusScoped('mirror'), {}),
			q.ensureCss()
		]);
	},

	render: function(loaded) {
		var status = (loaded && loaded[1]) || {};
		var portMap = buildMirrorPortMap(status.ni_ports || status.ports);
		var liveMount = E('div');
		var m = new form.Map('rtl9617c_qos_v2', null, null);

		var sg = m.section(form.NamedSection, 'global', 'global', _('Hardware Traffic Mirroring Settings'));
		sg.anonymous = true;
		sg.addremove = false;

		var o;
		o = sg.option(form.Flag, 'mirror_enabled', _('Enable Hardware Flow Traffic Mirroring'),
			_('When enabled, the ASIC copies matching hardware-offloaded flow packets to the target capture port selected below. Keep disabled during normal operation.'));
		o.default = '0';
		o.rmempty = false;

		o = sg.option(form.ListValue, 'mirror_mode', _('Flow Mirror Scope'));
		o.depends('mirror_enabled', '1');
		o.default = 'global';
		o.value('global', _('Global (mirror all hardware-offloaded flows)'));
		o.value('selective', _('Selective (per-flow MRR_EN & L3 CLS TCAM mirror=1 only)'));

		o = sg.option(form.ListValue, 'mirror_port', _('Mirror Output Target Port'));
		o.depends('mirror_enabled', '1');
		o.default = portMap.list.length > 1 ? portMap.list[1].id : portMap.lan1Port;
		portMap.list.forEach(function(p) {
			o.value(p.id, p.label);
		});

		o = sg.option(form.Value, 'mirror_len', _('Max Mirrored Packet Snapshot Length (Bytes)'),
			_('Range 64 ~ 4095 bytes. Use 128 for headers only, or 2048 for full Ethernet frames.'));
		o.depends('mirror_enabled', '1');
		o.datatype = 'range(64,4095)';
		o.default = '2048';

		renderLiveMirror(liveMount, status);

		return m.render().then(function(formNode) {
			return q.setupLivePage(
				_('Hardware Traffic Mirroring'),
				function(soc) {
					return _('Configure %s ASIC-level hardware flow traffic mirroring to copy offloaded traffic to a physical LAN port for Wireshark packet capture.').format(soc);
				},
				liveMount,
				function(next) {
					renderLiveMirror(liveMount, next);
				},
				formNode,
				{ statusScope: 'mirror', skipInitialFetch: true, initialSoc: status.soc }
			);
		});
	}
});
