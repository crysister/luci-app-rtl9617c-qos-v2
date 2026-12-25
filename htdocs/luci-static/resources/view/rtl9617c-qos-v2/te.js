'use strict';
'require view';
'require dom';
'require form';
'require rpc';
'require ui';
'require uci';
'require rtl9617c-qos-v2.common as q';

var callPieCmd = rpc.declare({
	object: 'luci.rtl9617c-qos-v2',
	method: 'pie_cmd',
	params: [ 'cmd' ],
	expect: { '': {} },
	reject: true
});

var callPfcCmd = rpc.declare({
	object: 'luci.rtl9617c-qos-v2',
	method: 'pfc_cmd',
	params: [ 'mode' ],
	expect: { '': {} },
	reject: true
});

function renderLiveTe(container, data) {
	var canWrite = L.hasViewPermission();
	var roDis = !canWrite ? 'disabled' : null;
	var tf = (data && data.te_flow) || {};
	var fe = (data && data.fe_summary) || {};
	var hp = (data && data.hostpol) || {};
	var pie = (data && data.pie) || {};
	var pfc = (data && data.pfc) || {};

	var runPie = function(cmd, msg) {
		return callPieCmd(cmd).then(function(res) {
			if (res && res.ok)
				ui.addNotification(null, E('p', msg), 'info');
			else
				ui.addNotification(null, E('p', _('PIE command failed: %s').format((res && res.error) || _('Unknown error'))), 'warning');
		}).catch(function(err) { ui.addNotification(null, E('p', String(err)), 'danger'); });
	};
	var runPfc = function(mode) {
		return callPfcCmd(mode).then(function(res) {
			if (res && res.ok)
				ui.addNotification(null, E('p', _('Updated XGE6 2.5G 802.1Qbb PFC mode: %s').format(mode)), 'info');
			else
				ui.addNotification(null, E('p', _('PFC command failed: %s').format((res && res.error) || _('Unknown error'))), 'warning');
		}).catch(function(err) { ui.addNotification(null, E('p', String(err)), 'danger'); });
	};

	var flowRows = (tf.flow_policers || []).map(function(p) {
		return E('tr', {}, [
			E('td', { class: 'rq-mono' }, [String(p.slot)]),
			E('td', {}, [q.formatKbpsLimit(p.cir_kbps)]),
			E('td', {}, [q.formatKbpsLimit(p.pir_kbps)]),
			E('td', { class: 'rq-mono' }, [String(p.cbs) + ' / ' + String(p.pbs)])
		]);
	});
	if (!flowRows.length) {
		flowRows.push(E('tr', {}, [
			E('td', { colspan: 4, class: 'rq-note' }, [_('No active per-flow hardware policer channels (all 160 slots free).')])
		]));
	}

	var grpRows = (tf.group_policers || []).map(function(g) {
		return E('tr', {}, [
			E('td', { class: 'rq-mono' }, [String(g.group)]),
			E('td', {}, [q.formatKbpsLimit(g.cir_kbps)]),
			E('td', {}, [q.formatKbpsLimit(g.pir_kbps)]),
			E('td', { class: 'rq-mono' }, [String(g.cbs) + ' / ' + String(g.pbs)])
		]);
	});
	if (!grpRows.length) {
		grpRows.push(E('tr', {}, [
			E('td', { colspan: 4, class: 'rq-note' }, [_('No active multi-flow shared policer groups.')])
		]));
	}

	var soc = (data && data.soc) || q.getSocName();
	dom.content(container, [
		q.guideCard(_('How to Use (Hardware Policer Channels & Shared Groups)'), [
			_('1. Manage the %s forwarding ASIC\'s per-flow policer channels (0–159) and multi-flow shared policer groups (0–63) for precise hardware rate limiting and burst control.').format(soc),
			_('2. For per-device rate limiting, use Per-Device Rate Limiting (which has 96 dedicated reserved hardware channels); the 160 channels and 64 shared groups here are for fine-grained flow-level policing.'),
			E('span', {}, [
				_('3. Hardware DoS Protection and Hardware Traffic Mirroring are now separate pages:'), ' ',
				E('a', { href: L.url('admin/network/rtl9617c_dos') }, [_('Network → Hardware DoS Protection')]),
				' / ',
				E('a', { href: L.url('admin/network/rtl9617c_mirror') }, [_('Network → Hardware Traffic Mirroring')])
			])
		]),
		E('div', { class: 'rq-grid' }, [
			q.card(_('Per-Flow Hardware Policer Channels'),
				tf.available ? q.badge(_('160 channels total'), 'good') : q.badge(_('Unavailable'), 'danger'),
				[
					E('div', { class: 'rq-kpi' }, [
						_('%d / %d used').format(tf.flow_slots_used || 0, tf.flow_slots_total || 160)
					]),
					q.meterBar(tf.flow_slots_used || 0, tf.flow_slots_total || 160),
					E('p', { class: 'rq-note' }, [
						_('Flows bound to per-flow hardware policers: %d (in addition, 96 dedicated channels are reserved for Per-Device Rate Limiting; currently %d used).').format(
							fe.pol_flow || 0,
							(hp.entries_used || 0) * 2
						)
					])
				]),
			q.card(_('Multi-Flow Shared Policer Groups'),
				tf.group64_ready ? q.badge(_('64 groups ready'), 'good') : q.badge(_('Standard Mode'), 'warn'),
				[
					E('div', { class: 'rq-kpi' }, [
						_('%d / %d groups used').format(tf.group_slots_used || 0, tf.group_slots_total || 64)
					]),
					q.meterBar(tf.group_slots_used || 0, tf.group_slots_total || 64),
					E('p', { class: 'rq-note' }, [
						_('Hardware rate-limiting pools allowing multiple connections to share a single combined bandwidth cap.')
					])
				]),
			q.card(_('Hardware Queue WRED / PIE / ECN Status'),
				pie.cm_selection
					? q.badge(_('Hardware PIE AQM Active'), 'good')
					: ((tf.wred_hw_en && tf.wred_port_active && (tf.wred_queues || []).length > 0)
						? q.badge(_('Hardware WRED Active'), 'good')
						: (((tf.wred_queues || []).length > 0 || tf.wred_hw_en) ? q.badge(_('Port Not Enabled'), 'warn') : q.badge(_('Not enabled'), ''))),
				[
					E('div', { class: 'rq-kpi' }, [
						_('Mode: %s · ECN: %s').format(
							pie.cm_selection ? 'PIE (Delay AQM)' : (tf.wred_hw_en ? 'WRED' : _('Off')),
							(pie.ecn || tf.wred_ecn_hw_en) ? _('On') : _('Off')
						)
					]),
					E('p', { class: 'rq-note' }, [
						_('l3_glb_ctrl: %s · WRED queues: %d%s.').format(
							tf.l3_glb_ctrl || _('unknown'),
							(tf.wred_queues || []).length,
							tf.te_pm
								? ' · ' + _('WRED/PIE drop: %d · ECN mark: %d').format(
									(tf.te_pm.wred_g_drop || 0) + (tf.te_pm.wred_y_drop || 0),
									tf.te_pm.ce_mark || 0
								)
								: ''
						)
					])
				]),
			q.card(_('2.5G XGE6 802.1Qbb PFC (Priority Flow Control)'),
				pfc.available
					? ((pfc.qbb_tx || pfc.qbb_rx) ? q.badge(_('PFC Enabled'), 'good') : q.badge(_('Disabled'), ''))
					: (pfc.unsupported ? q.badge(_('Not Applicable'), '') : q.badge(_('Unavailable'), 'warn')),
				[
					E('div', { class: 'rq-kpi' }, [
						pfc.available
							? _('TX %s · RX %s · 802.3x Pause %s/%s').format(
								pfc.qbb_tx ? _('On') : _('Off'),
								pfc.qbb_rx ? _('On') : _('Off'),
								pfc.pause_tx ? _('On') : _('Off'),
								pfc.pause_rx ? _('On') : _('Off')
							)
							: (pfc.unsupported ? _('No XGE6 port on this board (2.5G uses GE Port 4)') : _('Awaiting updated kernel'))
					]),
					pfc.available ? E('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px' }, [
						E('button', { type: 'button', class: 'cbi-button rq-btn-sm ' + (pfc.qbb_tx && pfc.qbb_rx ? 'cbi-button-apply' : 'cbi-button-neutral'), disabled: roDis, click: function() { runPfc('on'); } }, _('PFC On (TX+RX)')),
						E('button', { type: 'button', class: 'cbi-button rq-btn-sm cbi-button-neutral', disabled: roDis, click: function() { runPfc('tx'); } }, _('TX Only')),
						E('button', { type: 'button', class: 'cbi-button rq-btn-sm cbi-button-neutral', disabled: roDis, click: function() { runPfc('rx'); } }, _('RX Only')),
						E('button', { type: 'button', class: 'cbi-button rq-btn-sm cbi-button-remove', disabled: roDis, click: function() { runPfc('off'); } }, _('PFC Off'))
					]) : E('span')
				])
		]),
		pie.available ? q.card(_('L3TE Hardware PIE Delay-Based AQM (Mutually Exclusive with WRED)'),
			pie.cm_selection ? q.badge(_('PIE Active (cm_sel=1)'), 'good') : q.badge(_('Standby (WRED Mode)'), ''),
			[
				E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px' }, [
					E('button', {
						type: 'button',
						class: 'cbi-button rq-btn-sm ' + (pie.cm_selection ? 'cbi-button-remove' : 'cbi-button-positive'),
						disabled: roDis,
						click: function() {
							runPie(pie.cm_selection ? 'enable 0' : 'enable 1',
								pie.cm_selection ? _('Disabled L3TE Hardware PIE AQM.') : _('Enabled L3TE Hardware PIE AQM (switched from WRED).'));
						}
					}, pie.cm_selection ? _('Disable Hardware PIE') : _('Enable Hardware PIE AQM')),
					E('button', {
						type: 'button',
						class: 'cbi-button cbi-button-action rq-btn-sm',
						disabled: roDis,
						click: function() { runPie('target all all 15000 5000 150000 100000', _('Applied 15 ms PIE target latency across all 16 VoQs.')); }
					}, _('Preset: 15ms Target')),
					E('button', {
						type: 'button',
						class: 'cbi-button cbi-button-action rq-btn-sm',
						disabled: roDis,
						click: function() { runPie('target all all 5000 2000 50000 50000', _('Applied 5 ms low-latency PIE target across all 16 VoQs.')); }
					}, _('Preset: 5ms Esports')),
					E('button', {
						type: 'button',
						class: 'cbi-button cbi-button-neutral rq-btn-sm',
						disabled: roDis,
						click: function() { runPie('rate all 1000 2500', _('Configured PIE service/peak rate (1000 / 2500 Mbps).')); }
					}, _('Rate: 1G / 2.5G')),
					E('button', {
						type: 'button',
						class: 'cbi-button cbi-button-neutral rq-btn-sm',
						disabled: roDis,
						click: function() { runPie('reset', _('Reset L3TE PIE hardware defaults.')); }
					}, _('Reset Defaults'))
				]),
				E('p', { class: 'rq-note' }, [
					_('Hash AQM Flow-Size Classifier: set=%s · mid=%d B · big=%d B · Mapped VoQs: %d').format(
						pie.aqm_set || '0x0', pie.aqm_mid || 0, pie.aqm_big || 0, (pie.maps || []).length
					)
				]),
				E('div', { class: 'rq-table-wrap' }, [
					E('table', { class: 'rq-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [_('PIE VoQ')]),
								E('th', {}, [_('State')]),
								E('th', {}, [_('Target Delay')]),
								E('th', {}, [_('Live Queue Delay')]),
								E('th', {}, [_('Accumulated Bytes')])
							])
						]),
						E('tbody', {}, (pie.voqs || []).slice(0, 8).map(function(v) {
							return E('tr', {}, [
								E('td', { class: 'rq-mono' }, ['VoQ ' + v.voq]),
								E('td', {}, [q.badge(v.state, v.state === 'ACTIVE' ? 'good' : '')]),
								E('td', { class: 'rq-mono' }, [String(v.target_us) + ' us']),
								E('td', { class: 'rq-mono' }, [String(v.qdelay_us) + ' us']),
								E('td', { class: 'rq-mono' }, [String(v.accu_bytes) + ' B'])
							]);
						}))
					])
				])
			]) : E('span'),
		E('div', { class: 'rq-grid' }, [
			q.card(_('Active Per-Flow Hardware Policers (0 ~ 159)'), null, [
				E('div', { class: 'rq-table-wrap' }, [
					E('table', { class: 'rq-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [_('Slot')]),
								E('th', {}, [_('Committed Rate (CIR)')]),
								E('th', {}, [_('Peak Rate (PIR)')]),
								E('th', {}, [_('Burst Buffer (Bytes)')])
							])
						]),
						E('tbody', {}, flowRows)
					])
				])
			]),
			q.card(_('Active Multi-Flow Shared Policer Groups (0 ~ 63)'), null, [
				E('div', { class: 'rq-table-wrap' }, [
					E('table', { class: 'rq-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [_('Group')]),
								E('th', {}, [_('Committed Rate (CIR)')]),
								E('th', {}, [_('Peak Rate (PIR)')]),
								E('th', {}, [_('Burst Buffer (Bytes)')])
							])
						]),
						E('tbody', {}, grpRows)
					])
				])
			])
		])
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('rtl9617c_qos_v2'),
			q.callStatusScoped('te').catch(function() { return null; }),
			q.ensureCss()
		]);
	},

	render: function(loaded) {
		var initStatus = loaded && loaded[1];
		var liveMount = E('div');
		var m = new form.Map('rtl9617c_qos_v2', null, null);
		var o;

		var sf = m.section(form.GridSection, 'flow_policer', _('Per-Flow Hardware Policer Presets (Slots 0 ~ 159)'),
			_('Pre-configure the ASIC\'s 160 per-flow hardware policer channels (in kbps, 100000 = 100 Mbps; burst buffer range 1 ~ 4095).'));
		sf.addremove = true;
		sf.anonymous = true;
		sf.nodescriptions = true;

		o = sf.option(form.Flag, 'enabled', _('Enable'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = sf.option(form.Value, 'slot', _('Hardware Slot (0 ~ 159)'));
		o.datatype = 'range(0,159)';
		o.rmempty = false;
		o.placeholder = '0';

		o = sf.option(form.Value, 'cir_kbps', _('Committed Rate CIR (kbps)'));
		o.datatype = 'range(1,32767999)';
		o.default = '50000';
		o.rmempty = false;

		o = sf.option(form.Value, 'pir_kbps', _('Peak Rate PIR (kbps)'));
		o.datatype = 'range(1,32767999)';
		o.default = '50000';
		o.rmempty = false;

		o = sf.option(form.Value, 'cbs', _('Committed Burst CBS (1~4095)'));
		o.datatype = 'range(1,4095)';
		o.default = '2048';
		o.rmempty = false;

		o = sf.option(form.Value, 'pbs', _('Peak Burst PBS (1~4095)'));
		o.datatype = 'range(1,4095)';
		o.default = '4095';
		o.rmempty = false;

		var sgrp = m.section(form.GridSection, 'group_policer', _('Multi-Flow Shared Policer Groups (Groups 0 ~ 63)'),
			_('Configure the ASIC\'s 64 multi-flow shared bandwidth policer groups (in kbps, 100000 = 100 Mbps; burst buffer range 1 ~ 4095).'));
		sgrp.addremove = true;
		sgrp.anonymous = true;
		sgrp.nodescriptions = true;

		o = sgrp.option(form.Flag, 'enabled', _('Enable'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;

		o = sgrp.option(form.Value, 'group', _('Shared Group ID (0 ~ 63)'));
		o.datatype = 'range(0,63)';
		o.rmempty = false;
		o.placeholder = '0';

		o = sgrp.option(form.Value, 'cir_kbps', _('Shared Committed Rate CIR (kbps)'));
		o.datatype = 'range(1,32767999)';
		o.default = '100000';
		o.rmempty = false;

		o = sgrp.option(form.Value, 'pir_kbps', _('Shared Peak Rate PIR (kbps)'));
		o.datatype = 'range(1,32767999)';
		o.default = '100000';
		o.rmempty = false;

		o = sgrp.option(form.Value, 'cbs', _('Committed Burst CBS (1~4095)'));
		o.datatype = 'range(1,4095)';
		o.default = '2048';
		o.rmempty = false;

		o = sgrp.option(form.Value, 'pbs', _('Peak Burst PBS (1~4095)'));
		o.datatype = 'range(1,4095)';
		o.default = '4095';
		o.rmempty = false;

		if (initStatus)
			renderLiveTe(liveMount, initStatus);

		return m.render().then(function(formNode) {
			return q.setupLivePage(
				_('Hardware Policer Channels & Shared Groups'),
				function(soc) {
					return _('Monitor and pre-configure %s\'s 160 per-flow hardware policer channels and 64 multi-flow shared policer groups.').format(soc);
				},
				liveMount,
				function(next) {
					renderLiveTe(liveMount, next);
				},
				formNode,
				{
					statusScope: 'te',
					skipInitialFetch: !!initStatus,
					initialData: initStatus
				}
			);
		});
	}
});
