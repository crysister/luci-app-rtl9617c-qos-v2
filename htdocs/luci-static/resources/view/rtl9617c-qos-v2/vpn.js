'use strict';
'require view';
'require dom';
'require form';
'require rpc';
'require ui';
'require uci';
'require rtl9617c-qos-v2.common as q';
'require rtl9617c-qos-v2.pe_hook as peHook';

var callCryptoCmd = rpc.declare({
	object: 'luci.rtl9617c-qos-v2',
	method: 'crypto_cmd',
	params: [ 'cmd' ],
	expect: { '': {} },
	reject: true
});

function makeTable(headers, rows, emptyText) {
	if (!rows.length) {
		return E('p', { class: 'rq-note' }, [emptyText]);
	}
	return E('div', { class: 'rq-table-wrap' }, [
		E('table', { class: 'rq-table' }, [
			E('thead', {}, [
				E('tr', {}, headers.map(function(h) { return E('th', {}, [h]); }))
			]),
			E('tbody', {}, rows)
		])
	]);
}

function renderLiveVpn(container, data) {
	var canWrite = L.hasViewPermission();
	var vpn = (data && data.vpn) || {};
	var tun = vpn.tunnel || {};
	var kmods = vpn.kmods || [];
	var tools = vpn.tools || [];
	var ifaces = vpn.interfaces || [];
	var crypto = vpn.crypto || {};

	var kmodReady = kmods.filter(function(m) { return m.loaded; }).length;
	var toolReady = tools.filter(function(t) { return t.present; }).length;
	var upIfaces = ifaces.filter(function(i) { return i.up; }).length;
	var xl2tpd = tools.filter(function(t) { return t.name === 'xl2tpd'; })[0];

	var slotRows = [];
	(tun.control_items || []).forEach(function(item) {
		slotRows.push(E('tr', {}, [
			E('td', {}, [_('Control #%d').format(item.idx)]),
			E('td', {}, [q.badge(String(item.type_name || item.type_id).toUpperCase(), 'good')]),
			E('td', {}, [String(item.owner)]),
			E('td', { class: 'rq-mono rq-wrap' }, [item.raw || '—'])
		]));
	});
	(tun.content_items || []).forEach(function(item) {
		slotRows.push(E('tr', {}, [
			E('td', {}, [_('Content #%d').format(item.idx)]),
			E('td', {}, [q.badge(String(item.type_name || item.type_id).toUpperCase(), 'good')]),
			E('td', {}, [String(item.owner)]),
			E('td', { class: 'rq-mono rq-wrap' }, [item.raw || '—'])
		]));
	});
	(tun.eif_items || []).forEach(function(item) {
		slotRows.push(E('tr', {}, [
			E('td', {}, ['EIF Hash #' + item.hash + ' → Phys #' + item.phys]),
			E('td', {}, [q.badge(_('%d flow refs').format(item.refs), 'good')]),
			E('td', {}, ['FE']),
			E('td', { class: 'rq-mono' }, ['param=0x' + item.param])
		]));
	});

	var envRows = [];
	kmods.forEach(function(m) {
		envRows.push(E('tr', {}, [
			E('td', { class: 'rq-mono' }, [m.name]),
			E('td', {}, [_('Kernel Module')]),
			E('td', {}, [m.loaded ? q.badge(_('Loaded (ref %d)').format(m.refcnt), 'good') : q.badge(_('Not loaded'), 'warn')]),
			E('td', { class: 'rq-wrap' }, [m.role ? _(m.role) : '—'])
		]));
	});
	tools.forEach(function(t) {
		var statusBadge;
		if (!t.present)
			statusBadge = q.badge(_('Missing'), 'danger');
		else if (t.running === true)
			statusBadge = q.badge(_('Ready · Running'), 'good');
		else if (t.running === false)
			statusBadge = q.badge(_('Installed · Standby'), 'good');
		else
			statusBadge = q.badge(_('Installed'), 'good');
		envRows.push(E('tr', {}, [
			E('td', { class: 'rq-mono' }, [t.name]),
			E('td', {}, [_('Userspace Tool')]),
			E('td', {}, [statusBadge]),
			E('td', { class: 'rq-wrap' }, [(t.role ? _(t.role) : '') + ' (' + (t.path || '') + ')'])
		]));
	});

	var ifaceRows = ifaces.map(function(i) {
		return E('tr', {}, [
			E('td', {}, [i.name]),
			E('td', {}, [String(i.proto || '').toUpperCase()]),
			E('td', { class: 'rq-mono' }, [i.server || '—']),
			E('td', { class: 'rq-mono' }, [i.netdev || '—']),
			E('td', {}, [
				i.disabled ? q.badge(_('Disabled'), '') :
				i.up ? q.badge(_('Connected (%s)').format(i.operstate), 'good') : q.badge(_('Disconnected'), 'warn')
			])
		]);
	});

	var bestByAlgo = {};
	(crypto.algos || []).forEach(function(a) {
		if (a.selftest === 'passed' && (bestByAlgo[a.name] == null || a.priority > bestByAlgo[a.name]))
			bestByAlgo[a.name] = a.priority;
	});
	var cryptoRows = (crypto.algos || []).map(function(a) {
		var isDefault = a.selftest === 'passed' && bestByAlgo[a.name] === a.priority;
		return E('tr', {}, [
			E('td', { class: 'rq-mono' }, [a.name]),
			E('td', { class: 'rq-mono' }, [a.driver]),
			E('td', {}, [a.hw_engine ? q.badge(_('On-Chip HW Engine'), 'good') : q.badge('CPU ARMv8 CE', '')]),
			E('td', {}, [String(a.priority)]),
			E('td', {}, [
				a.selftest === 'passed'
					? q.badge(isDefault ? _('Passed · Kernel Default') : _('Passed · Fallback'), isDefault ? 'good' : '')
					: q.badge(a.selftest || _('unknown'), 'warn')
			])
		]);
	});

	var hw = crypto.hw || {};
	var ktls = crypto.ktls || {};
	var benchRows = (hw.bench || []).map(function(b) {
		var fmtMbps = function(kbps) { return kbps ? (kbps / 1000).toFixed(1) + ' MB/s' : '—'; };
		return E('tr', { class: 'tr' }, [
			E('td', {}, [b.size >= 1024 ? (b.size / 1024) + ' KiB' : b.size + ' B']),
			E('td', {}, [E('strong', {}, [fmtMbps(b.hw_poll_kbps)])]),
			E('td', {}, [fmtMbps(b.hw_irq_kbps)]),
			E('td', {}, [fmtMbps(b.cpu_ce_kbps)]),
			E('td', {}, [b.ok ? q.badge(_('Bit-Exact Pass'), 'good') : q.badge(_('Mismatch'), 'warn')])
		]);
	});
	var runCrypto = function(cmd, msg) {
		return callCryptoCmd(cmd).then(function(res) {
			if (res && res.ok)
				ui.addNotification(null, E('p', msg), 'info');
			else
				ui.addNotification(null, E('p', _('Crypto command failed: %s').format((res && res.error) || _('Unknown error'))), 'warning');
		}).catch(function(err) {
			ui.addNotification(null, E('p', String(err)), 'danger');
		});
	};

	var soc = (data && data.soc) || q.getSocName();
	dom.content(container, [
		q.guideCard(_('What Is This? (%s VPN Hardware Offload & Crypto Engine)').format(soc), [
			_('1. With "L2TPv2 / PPTP Hardware Offload" enabled, plaintext PPP-encapsulated L2TPv2 (UDP 1701) and PPTP (GREv1) data planes are encapsulated/decapsulated directly by the %s L3PE dual-header ASIC, sharply reducing CPU usage.').format(soc),
			_('2. If a tunnel negotiates MPPE encryption, CCP compression, VJ compression, or IPsec encapsulation, the kernel safely falls back to software processing without affecting connectivity.'),
			_('3. The on-chip crypto engine 90500000.crypto supports zero-copy scatter-gather DMA, NIST-KAT-guarded runtime clock scaling (div_crypto_clk 50–400 MHz), and exclusive PE0/PE1 handover (ATU[7]) for zero-CPU PE IPsec ESP offload.'),
			_('4. When PE0/PE1 owns the crypto engine for hardware IPsec ESP, ARM Linux crypto requests transparently fall back to ARMv8 AES-CE instructions with zero interruption.')
		]),
		E('div', { class: 'rq-grid' }, [
			q.card(_('L2TP / PPTP ASIC Offload'),
				vpn.vpn_offload
					? q.badge(tun.ready ? _('Enabled · Engine Ready') : _('Enabled'), 'good')
					: q.badge(_('Disabled'), 'warn'),
				[
					E('div', { class: 'rq-kpi' }, [
						_('Control %d/%d · Content %d/%d').format(
							tun.control_used || 0,
							tun.control_max || 16,
							tun.content_used || 0,
							tun.content_max || 16
						)
					]),
					q.meterBar((tun.control_used || 0) + (tun.content_used || 0), (tun.control_max || 16) + (tun.content_max || 16), true),
					E('p', { class: 'rq-note' }, [
						_('L2TP slots: %d · PPTP slots: %d · EIF active flow refs: %d · Clear on free: %s').format(
							tun.l2tp_slots || 0,
							tun.pptp_slots || 0,
							tun.eif_refs || 0,
							vpn.clear_on_free ? _('On') : _('Off')
						)
					])
				]),
			q.card(_('Kernel Modules & Dialer Tools'),
				(kmodReady === kmods.length && toolReady === tools.length)
					? q.badge(_('All Ready'), 'good')
					: q.badge(_('Partially Missing'), 'warn'),
				[
					E('div', { class: 'rq-kpi' }, [
						_('Modules %d/%d · Tools %d/%d').format(kmodReady, kmods.length, toolReady, tools.length)
					]),
					E('p', { class: 'rq-note' }, [
						_('xl2tpd status: %s').format(!xl2tpd || !xl2tpd.present ? _('Not installed') : (xl2tpd.running ? _('Running') : _('Installed (on-demand)')))
					])
				]),
			q.card(_('Configured VPN Dialer Interfaces'),
				upIfaces > 0 ? q.badge(_('%d online').format(upIfaces), 'good')
					: (ifaces.length > 0 ? q.badge(_('All Disconnected'), 'warn') : q.badge(_('Not configured'), '')),
				[
					E('div', { class: 'rq-kpi' }, [
						ifaces.length > 0 ? _('%d / %d connected').format(upIfaces, ifaces.length) : _('0 interfaces')
					]),
					E('p', { class: 'rq-note' }, [
						_('Go to'), ' ',
						E('a', { href: L.url('admin/network/network') }, [_('Network → Interfaces')]),
						' ', _('to add an L2TP or PPTP interface; hardware offload activates automatically.')
					])
				]),
			q.card(_('On-Chip Crypto Engine (90500000.crypto)'),
				hw.pe_owned
					? q.badge(_('PE Exclusive Mode'), 'good')
					: ((crypto.available && (crypto.rtk_passed > 0 || hw.kat === 'pass'))
						? q.badge(
							(hw.mode === 'hybrid' ? _('Hybrid HW+CPU') : (hw.mode === 'hw' ? _('HW First') : _('CPU Only'))) +
							(ktls.available ? ' · kTLS' : ''),
							'good')
						: q.badge(_('Not ready'), 'warn')),
				[
					E('div', { class: 'rq-kpi' }, [
						(crypto.clk_mhz != null ? crypto.clk_mhz + ' MHz' : '—') +
						' · IRQ ' + (crypto.irqs || 0) +
						(hw.available ? (' · ' + (hw.rev || '0x0')) : '')
					]),
					E('p', { class: 'rq-note' }, [
						hw.available
							? _('Mode: %s (min %d B, Q=%d, prio %d) · SG/Bounce: %d/%d · CPU Small/Overflow/PE-FB: %d/%d/%d · KAT: %s (%d us) · kTLS: %s (TX %d / RX %d)').format(
								hw.mode || 'hybrid',
								hw.min_hw_bytes != null ? hw.min_hw_bytes : 4096,
								hw.max_hw_queue != null ? hw.max_hw_queue : 2,
								hw.prio || 150,
								hw.ops_sg || 0,
								hw.ops_bounce || 0,
								hw.ops_small_cpu || 0,
								hw.ops_overflow_cpu || 0,
								hw.ops_pe_fallback || 0,
								hw.kat || '—',
								hw.kat_us || 0,
								ktls.available ? _('Ready') : _('Off'),
								ktls.curr_tx_sw || 0,
								ktls.curr_rx_sw || 0
							)
							: _('Priority 150 (fallback); IPsec/TLS defaults to faster CPU ARMv8 CE (priority 300).')
					]),
					hw.available ? E('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin-top:8px' }, [
						100, 200, 300, 400
					].map(function(mhz) {
						return E('button', {
							type: 'button',
							class: 'cbi-button rq-btn-sm ' + (crypto.clk_mhz === mhz ? 'cbi-button-apply' : 'cbi-button-neutral'),
							disabled: (!canWrite || hw.pe_owned) ? 'disabled' : null,
							click: function() {
								runCrypto('clock ' + mhz, _('Scaled crypto clock to %d MHz (10x NIST KAT verified).').format(mhz));
							}
						}, mhz + ' MHz');
					}).concat([
						{ id: 'hybrid', label: _('Hybrid Overflow') },
						{ id: 'cpu', label: _('CPU Only') },
						{ id: 'hw', label: _('HW Always') }
					].map(function(m) {
						return E('button', {
							type: 'button',
							class: 'cbi-button rq-btn-sm ' + (hw.mode === m.id ? 'cbi-button-positive' : 'cbi-button-neutral'),
							disabled: (!canWrite || hw.pe_owned) ? 'disabled' : null,
							click: function() {
								runCrypto('mode ' + m.id, _('Switched crypto scheduling mode to %s.').format(m.label));
							}
						}, m.label);
					})).concat([
						E('button', {
							type: 'button',
							class: 'cbi-button cbi-button-action rq-btn-sm',
							disabled: (!canWrite || hw.pe_owned) ? 'disabled' : null,
							click: function() {
								runCrypto('kat', _('On-chip crypto NIST CBC/GCM KAT passed.'));
							}
						}, _('Run NIST KAT')),
						E('button', {
							type: 'button',
							class: 'cbi-button cbi-button-action rq-btn-sm',
							disabled: (!canWrite || hw.pe_owned) ? 'disabled' : null,
							click: function() {
								runCrypto('bench', _('Completed 1K–64K AES-128-GCM benchmark & TLS 1.3 16385B verification.'));
							}
						}, _('Run 1K–64K Bench'))
					])) : E('span')
				])
		]),
		hw.available ? q.card(_('On-Chip Crypto Benchmark (AES-128-GCM, HW vs CPU ARMv8-CE)'),
			hw.bench_clk_mhz != null
				? q.badge(_('@ %d MHz · TLS 1.3 16385B: %s').format(hw.bench_clk_mhz, hw.tls13_16385 === 'pass' ? _('Pass') : _('Fail')), hw.tls13_16385 === 'pass' ? 'good' : 'warn')
				: q.badge(_('Not run yet'), ''),
			[
				makeTable(
					[_('Block Size'), _('HW Polled (DMA SG)'), _('HW IRQ (DMA SG)'), _('CPU ARMv8-CE (1 Core)'), _('Cross-Check')],
					benchRows,
					_('Click "Run 1K–64K Bench" above to measure real throughput at the current clock frequency and verify multi-segment TLS 1.3 (16385 B) output byte-for-byte against ARMv8-CE.')
				)
			]) : E('span'),
		q.card(_('Live L3PE Dual-Header Tunnel Hardware Slots'),
			slotRows.length ? q.badge(_('%d active hardware entries').format(slotRows.length), 'good') : q.badge(_('Idle (no active tunnels)'), ''),
			[
				makeTable(
					[_('Hardware Slot'), _('Type / Refs'), _('Owner'), _('Hardware Register Readback / Params')],
					slotRows,
					_('No active L2TP / PPTP hardware offload slots. Once a plaintext L2TPv2 or PPTP tunnel connects and forwards traffic, allocated Control / Content / EIF slots appear here in real time.')
				)
			]),
		q.card(_('Configured L2TP / PPTP Interfaces'),
			ifaces.length ? q.badge(_('%d interfaces').format(ifaces.length), 'good') : q.badge(_('Not configured'), ''),
			[
				makeTable(
					[_('Interface'), _('Protocol'), _('Peer Server'), _('System Netdev'), _('Connection Status')],
					ifaceRows,
					_('No L2TP or PPTP interfaces configured in /etc/config/network yet. Go to Network → Interfaces to add one with the L2TP or PPTP protocol.')
				)
			]),
		q.card(_('VPN Kernel Modules & Userspace Dialer Self-Check'),
			q.badge(_('Live Check'), ''),
			[
				makeTable(
					[_('Component'), _('Category'), _('Status'), _('Description / Path')],
					envRows,
					_('Unable to read module and tool status.')
				)
			]),
		q.card(_('Crypto Algorithm Priority Comparison (On-Chip HW Engine vs CPU ARMv8 CE)'),
			q.badge('/proc/crypto', ''),
			[
				makeTable(
					[_('Algorithm'), _('Driver'), _('Execution Unit'), _('Priority'), _('Self-Test & Selection')],
					cryptoRows,
					_('Unable to read /proc/crypto algorithm list.')
				)
			])
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('rtl9617c_qos_v2'),
			q.callStatusScoped('vpn').catch(function() { return null; }),
			peHook.callStatus(),
			q.ensureCss()
		]);
	},

	render: function(loaded) {
		var initStatus = loaded && loaded[1];
		var initPe = loaded && loaded[2];
		var liveMount = E('div');
		var m = new form.Map('rtl9617c_qos_v2', null, null);

		var sg = m.section(form.NamedSection, 'global', 'global', _('VPN Hardware Offload Switch'));
		sg.anonymous = true;
		sg.addremove = false;

		var o = sg.option(form.Flag, 'vpn_offload', _('Enable L2TPv2 / PPTP ASIC Tunnel Hardware Offload'),
			_('Maps to kernel module parameter /sys/module/rtl9617c_ni/parameters/vpn_offload. Offloads plaintext L2TPv2 (UDP/1701) and PPTP (GREv1) flows on the L3PE dual-header ASIC; encrypted/compressed tunnels automatically fall back to software.'));
		o.default = '1';
		o.rmempty = false;

		if (initStatus)
			renderLiveVpn(liveMount, initStatus);

		return m.render().then(function(formNode) {
			var peMount = E('div');
			var refreshPe = peHook.mount(peMount, [ 'ipsec', 'srv6', 'direct_rx' ], _('PE Coprocessor IPsec ESP / SRv6 / Direct-RX Offload'), false, initPe);
			var combinedLive = E('div', {}, [ liveMount, peMount ]);
			return q.setupLivePage(
				_('VPN Hardware Offload & Crypto Engine'),
				function(soc) {
					return _('Centrally manage %s L2TPv2 / PPTP ASIC tunnel offload, dialer stack diagnostics, and on-chip crypto engine status.').format(soc);
				},
				combinedLive,
				function(next) {
					renderLiveVpn(liveMount, next);
					refreshPe();
				},
				formNode,
				{
					statusScope: 'vpn',
					skipInitialFetch: !!initStatus,
					initialData: initStatus
				}
			);
		});
	}
});
