'use strict';
'require view';
'require dom';
'require form';
'require rpc';
'require ui';
'require uci';
'require rtl9617c-qos-v2.common as q';

var callClsCmd = rpc.declare({ object: 'luci.rtl9617c-qos-v2', method: 'cls_cmd', params: ['cmd'], expect: { '': {} }, reject: true });
var callStormCmd = rpc.declare({ object: 'luci.rtl9617c-qos-v2', method: 'storm_cmd', params: ['cmd'], expect: { '': {} }, reject: true });
var callSpecPktCmd = rpc.declare({ object: 'luci.rtl9617c-qos-v2', method: 'specpkt_cmd', params: ['cmd'], expect: { '': {} }, reject: true });
var callL2ClsCmd = rpc.declare({ object: 'luci.rtl9617c-qos-v2', method: 'l2_cls_cmd', params: ['cmd'], expect: { '': {} }, reject: true });

var DOS_LABELS = {
	icmp_flood: _('ICMP Flood (massive ping request flooding)'),
	fin_flood: _('TCP FIN Flood (forged connection teardown packets)'),
	syn_flood: _('TCP SYN Flood (half-open connection table exhaustion)'),
	syn_with_data: _('TCP SYN with Payload (non-standard handshake attack)'),
	udp_bomb: _('UDP Bomb (malformed UDP length mismatching IP length)'),
	ping_of_death: _('Ping of Death (oversized fragmented ping > 65535 bytes)'),
	icmp_fragment: _('ICMP Fragment Attack (forged fragmented ICMP packet)'),
	tcp_frag_error: _('TCP Fragment Offset Error (malformed evasion fragment)'),
	tcp_short_hdr: _('TCP Short Header (corrupted header < 20 bytes)'),
	syn1024: _('Low-Port SYN Block (Warning: breaks WAN 80/443 SYN+ACK replies; off by default)'),
	null_scan: _('TCP NULL Stealth Scan (illegal probe with all flags zero)'),
	xma_scan: _('TCP Xmas Scan (malicious probe with FIN+URG+PSH set)'),
	syn_fin_scan: _('TCP SYN+FIN Scan (illegal packet with both SYN and FIN set)'),
	blat_attacks: _('Blat Same-Port Spoofing (source port equals destination port)'),
	land_attacks: _('LAND Loopback Attack (source IP equals destination IP)'),
	smac_eq_dmac: _('MAC Loopback Packet (source MAC equals destination MAC)')
};

function renderLiveDos(container, data) {
	var canWrite = L.hasViewPermission();
	var tf = (data && data.te_flow) || {};
	var dos = (data && data.dos) || {};
	var cls = (data && data.cls) || {};
	var storm = (data && data.storm) || {};
	var specpkt = (data && data.specpkt) || {};
	var l2cls = (data && data.l2_cls) || {};
	var types = dos.types || [];
	var l3Active = 0;
	var l2Active = 0;

	var dosRows = types.map(function(t) {
		if (t.l3_en)
			l3Active++;
		if (t.l2_en)
			l2Active++;
		var thText = t.l3_th != null ? (parseInt(t.l3_th, 16) + ' (' + t.l3_th + ')') : _('Instant drop');
		var l3Badge = t.l3_en
			? (t.l3_act === 'trap' ? q.badge(_('Trap to CPU'), 'warn') : q.badge(_('HW Drop'), 'good'))
			: q.badge(_('Not enabled'), '');
		var l2Badge = t.l2_en
			? (t.l2_act === 'trap' ? q.badge(_('Trap to CPU'), 'warn') : q.badge(_('HW Drop'), 'good'))
			: q.badge(_('Not enabled'), '');
		return E('tr', {}, [
			E('td', { class: 'rq-mono' }, [String(t.idx)]),
			E('td', {}, [E('strong', {}, [DOS_LABELS[t.name] || t.name])]),
			E('td', { class: 'rq-mono' }, [t.name]),
			E('td', { class: 'rq-mono' }, [thText]),
			E('td', {}, [l3Badge]),
			E('td', {}, [l2Badge])
		]);
	});
	if (!dosRows.length) {
		dosRows.push(E('tr', {}, [
			E('td', { colspan: 6, class: 'rq-note' }, [_('Hardware DoS protection table is not available yet.')])
		]));
	}

	var totalTypes = types.length || 16;
	var activeCount = Math.max(l3Active, l2Active);
	var l3Mask = dos.l3_port_mask || '0x0000000000000000';
	var l2Mask = dos.l2_port_mask || '0x0000000000000000';
	var maskArmed = (l3Mask !== '0x0000000000000000' || l2Mask !== '0x0000000000000000');
	var hwActive = activeCount > 0 && maskArmed;

	var soc = (data && data.soc) || q.getSocName();
	dom.content(container, [
		q.guideCard(_('How to Use (Hardware-Level Automatic DoS Protection)'), [
			_('1. During port scans, SYN/ICMP floods, or malformed packet attacks, software firewalls on traditional routers can max out the CPU and drop connectivity. With this master switch enabled, the %s ASIC inspects and drops all 16 attack types at the physical port front-end with 0% CPU usage.').format(soc),
			_('2. Recommended setup: check "Enable Hardware Automatic DoS Blocking" below and click "Save & Apply". Safe default flood thresholds (ICMP 1000 / SYN 2000 / FIN 2000) and zero-CPU hardware drop on physical ports (excluding CPU ports) are configured automatically.'),
			_('3. If false positives occur during speed tests, LAN scanning, or NAT traversal, exempt individual checks under "Exempted (Disabled) Attack Types" or raise the flood rate thresholds.')
		]),
		E('div', { class: 'rq-grid' }, [
			q.card(_('Hardware DoS Engine & Active Ports'),
				hwActive ? q.badge(_('Zero-CPU HW Drop Active'), 'good') : q.badge(_('Inactive'), ''),
				[
					E('div', { class: 'rq-kpi' }, [
						hwActive ? _('Physical Ports Armed (Drop)') : _('Unarmed')
					]),
					E('p', { class: 'rq-note' }, [
						_('L3 port mask: %s · L2 port mask: %s · Flood window registers: L3=%d / L2=%d.').format(
							l3Mask,
							l2Mask,
							dos.l3_flood_count != null ? dos.l3_flood_count : 1018,
							dos.l2_flood_count != null ? dos.l2_flood_count : 255
						)
					])
				]),
			q.card(_('16 Attack Protection Rules Status'),
				hwActive
					? q.badge(_('%d / %d enabled').format(activeCount, totalTypes), 'good')
					: q.badge(_('All disabled'), ''),
				[
					E('div', { class: 'rq-kpi' }, [
						_('L3 %d / %d · L2 %d / %d').format(l3Active, totalTypes, l2Active, totalTypes)
					]),
					E('p', { class: 'rq-note' }, [
						_('Enables 15 safe flood & malformed packet checks (hardware drop) by default, keeping syn1024 off to avoid breaking HTTP/HTTPS replies. Exempt individual rules below as needed.')
					])
				])
		]),
		q.card(_('Hardware Protection Details for 16 Network Attacks & Malformed Packets'),
			hwActive ? q.badge(_('Protection Active'), 'good') : q.badge(_('Inactive'), ''),
			[
				E('div', { class: 'rq-table-wrap' }, [
					E('table', { class: 'rq-table' }, [
						E('thead', {}, [
							E('tr', {}, [
								E('th', {}, [_('#')]),
								E('th', {}, [_('Attack / Malformed Packet Type')]),
								E('th', {}, [_('Hardware Signature ID')]),
								E('th', {}, [_('Threshold')]),
								E('th', {}, [_('L3 Routing Protection')]),
								E('th', {}, [_('L2 Bridging Protection')])
							])
						]),
						E('tbody', {}, dosRows)
					])
				])
			]),
		E('div', { class: 'rq-grid' }, [
			q.card(_('256-Entry L3 CLS TCAM (HW ACL / PBR / CIDR / PE Redirect)'),
				cls.available
					? q.badge(_('WAN %d/%d · LAN %d/%d').format(cls.wan_used || 0, cls.wan_max || 112, cls.lan_used || 0, cls.lan_max || 112), (cls.rules || []).length ? 'good' : '')
					: q.badge(_('Awaiting updated kernel'), 'warn'),
				[
					E('div', { class: 'rq-table-wrap' }, [
						E('table', { class: 'rq-table' }, [
							E('thead', {}, [
								E('tr', {}, [
									E('th', {}, [_('Profile / Slot')]),
									E('th', {}, [_('Match (CIDR / L4)')]),
									E('th', {}, [_('Action / Target')]),
									E('th', {}, [_('Delete')])
								])
							]),
							E('tbody', {}, (cls.rules || []).length ? (cls.rules || []).map(function(r) {
								var matchParts = [];
								if (r.src) matchParts.push('src=' + r.src);
								if (r.dst) matchParts.push('dst=' + r.dst);
								if (r.proto) matchParts.push('proto=' + r.proto);
								if (r.dport) matchParts.push('dport=' + r.dport);
								if (r.dscp) matchParts.push('dscp=' + r.dscp);
								var actParts = [r.action || '—'];
								if (r.ldpid != null) actParts.push('ldpid=' + r.ldpid);
								if (r.set_cos != null) actParts.push('cos=' + r.set_cos);
								if (r.mirror === '1') actParts.push('mirror');
								return E('tr', {}, [
									E('td', { class: 'rq-mono' }, [(r.profile || 'wan') + '#' + (r.slot || '0') + ' (row ' + (r.hw_row || '-') + ')']),
									E('td', { class: 'rq-mono rq-wrap' }, [matchParts.join(' ') || 'any']),
									E('td', { class: 'rq-mono' }, [actParts.join(' ')]),
									E('td', {}, [
										E('button', {
											type: 'button',
											class: 'cbi-button cbi-button-remove rq-btn-sm',
											disabled: !canWrite ? 'disabled' : null,
											click: function() {
												callClsCmd('del ' + (r.profile || 'wan') + ' ' + (r.slot || '0')).then(function(res) {
													if (res && res.ok)
														ui.addNotification(null, E('p', _('Removed L3 CLS TCAM rule.')), 'info');
													else
														ui.addNotification(null, E('p', _('Command failed: %s').format((res && res.error) || _('Unknown error'))), 'warning');
												}).catch(function(err) {
													ui.addNotification(null, E('p', String(err && err.message ? err.message : err)), 'danger');
												});
											}
										}, _('Delete'))
									])
								]);
							}) : [ E('tr', {}, [ E('td', { colspan: 4, class: 'rq-note' }, [_('No L3 CLS TCAM rules active (rows 0..15 & 128..143 reserved for tunnels).')]) ]) ])
						])
					])
				]),
			q.card(_('L2/L3 Hardware Storm Control & Drop Counters'),
				storm.available
					? q.badge(_('%d active policers').format((storm.l2_storm || []).length + (storm.l3_storm || []).length + (storm.agr_storm || []).length), ((storm.l2_storm || []).length + (storm.l3_storm || []).length) ? 'good' : '')
					: q.badge(_('Awaiting updated kernel'), 'warn'),
				[
					E('div', { class: 'rq-table-wrap' }, [
						E('table', { class: 'rq-table' }, [
							E('thead', {}, [
								E('tr', {}, [
									E('th', {}, [_('Scope / Port / Type')]),
									E('th', {}, [_('Rate Limit')]),
									E('th', {}, [_('Total / Dropped Pkts')])
								])
							]),
							E('tbody', {}, (function() {
								var rows = [];
								(storm.l2_storm || []).forEach(function(it) {
									rows.push(E('tr', {}, [
										E('td', { class: 'rq-mono' }, ['L2 port ' + it.port + ' · ' + it.type.toUpperCase()]),
										E('td', { class: 'rq-mono' }, [it.rate + ' ' + it.mode]),
										E('td', { class: 'rq-mono' }, [it.total_pkt + ' / ' + it.drop_pkt + ' (' + it.drop_bytes + ' B)'])
									]));
								});
								(storm.l3_storm || []).forEach(function(it) {
									rows.push(E('tr', {}, [
										E('td', { class: 'rq-mono' }, ['L3 slot #' + it.slot]),
										E('td', { class: 'rq-mono' }, [it.rate + ' ' + it.mode]),
										E('td', { class: 'rq-mono' }, [it.total_pkt + ' / ' + it.drop_pkt])
									]));
								});
								if (!rows.length)
									rows.push(E('tr', {}, [ E('td', { colspan: 3, class: 'rq-note' }, [_('No active broadcast/multicast/unknown-unicast storm limits.')]) ]));
								return rows;
							})())
						])
					])
				])
		]),
		E('div', { class: 'rq-grid' }, [
			q.card(_('Special-Packet Guard & Hardware ARP Filter'),
				specpkt.available
					? (specpkt.arp_filter ? q.badge(_('ARP HW Filter Active'), 'good') : q.badge(_('Ready (PON OAM/MPCP Protected)'), ''))
					: q.badge(_('Awaiting updated kernel'), 'warn'),
				[
					E('div', { class: 'rq-kpi' }, [
						specpkt.available
							? _('ARP Filter: %s (%s / %s) · Last L2 Type: %d').format(
								specpkt.arp_filter ? _('On') : _('Off'),
								specpkt.arp_ip || '0.0.0.0',
								specpkt.arp_mask || '0.0.0.0',
								specpkt.last_l2_type || 0
							)
							: _('Unavailable')
					]),
					E('p', { class: 'rq-note' }, [
						_('Active special-packet overrides: L2=%d · L3=%d (PON spb=7 and OAM/MPCP/UDF0 are strictly kernel-isolated).').format(
							(specpkt.l2_spcl || []).length, (specpkt.l3_spcl || []).length
						)
					])
				]),
			q.card(_('L2FE CLE_IGR Hardware TCAM (Slots 1 ~ 31)'),
				l2cls.available
					? q.badge(_('%d / 31 slots used').format((l2cls.rules || []).length), (l2cls.rules || []).length ? 'good' : '')
					: q.badge(_('Awaiting updated kernel'), 'warn'),
				[
					E('pre', { class: 'rq-note rq-mono', style: 'white-space:pre-wrap;margin:0' }, [
						(l2cls.rules || []).length
							? (l2cls.rules || []).map(function(r) { return r.raw; }).join('\n')
							: _('No active L2 CLE_IGR rules (slot 0 reserved by kernel).')
					])
				])
		])
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('rtl9617c_qos_v2'),
			q.callStatusScoped('dos').catch(function() { return null; }),
			q.ensureCss()
		]);
	},

	render: function(loaded) {
		var initStatus = loaded && loaded[1];
		var liveMount = E('div');
		var m = new form.Map('rtl9617c_qos_v2', null, null);

		var sg = m.section(form.NamedSection, 'global', 'global', _('Hardware DoS Protection Settings'));
		sg.anonymous = true;
		sg.addremove = false;

		var o;
		o = sg.option(form.Flag, 'dos_enabled', _('Enable Hardware Automatic DoS Blocking'),
			_('When enabled, the forwarding ASIC automatically blocks the 16 attack and malformed packet types listed above (ICMP/SYN/FIN floods, Ping of Death, UDP bomb, stealth port scans, etc.) directly in hardware with zero CPU overhead.'));
		o.rmempty = false;
		o.default = '0';

		o = sg.option(form.Value, 'dos_icmp_th', _('ICMP Flood Trigger Threshold (1 ~ 65535)'),
			_('Hardware packet-rate threshold for Ping (ICMP) flood blocking (leave blank for default 1000 to avoid dropping normal pings).'));
		o.depends('dos_enabled', '1');
		o.datatype = 'range(1,65535)';
		o.placeholder = _('Default 1000');
		o.rmempty = true;

		o = sg.option(form.Value, 'dos_syn_th', _('TCP SYN Flood Trigger Threshold (1 ~ 65535)'),
			_('Hardware packet-rate threshold for TCP SYN half-open flood blocking (leave blank for default 2000 to avoid blocking normal connections).'));
		o.depends('dos_enabled', '1');
		o.datatype = 'range(1,65535)';
		o.placeholder = _('Default 2000');
		o.rmempty = true;

		o = sg.option(form.Value, 'dos_fin_th', _('TCP FIN Flood Trigger Threshold (1 ~ 65535)'),
			_('Hardware packet-rate threshold for TCP FIN flood blocking (leave blank for default 2000 to avoid blocking normal disconnects).'));
		o.depends('dos_enabled', '1');
		o.datatype = 'range(1,65535)';
		o.placeholder = _('Default 2000');
		o.rmempty = true;

		o = sg.option(form.MultiValue, 'dos_disabled_types', _('Exempted (Disabled) Attack Types'),
			_('15 safe protection rules are enabled by default (excluding syn1024, which blocks 80/443 replies). Select any rule here to disable it individually if false positives occur.'));
		o.depends('dos_enabled', '1');
		o.rmempty = true;
		Object.keys(DOS_LABELS).forEach(function(k) {
			if (k !== 'syn1024')
				o.value(k, DOS_LABELS[k]);
		});

		o = sg.option(form.Flag, 'dos_allow_syn1024', _('Force-Enable Low-Port SYN Block (syn1024)'),
			_('Warning: This hardware rule matches all TCP packets with source port < 1024 and SYN flag set, which drops normal SYN+ACK replies from WAN HTTP/HTTPS/DNS (80/443/53) servers and breaks web browsing! Keep disabled unless in a special LAN-only environment.'));
		o.depends('dos_enabled', '1');
		o.default = '0';
		o.rmempty = false;

		return m.render().then(function(formNode) {
			var canWrite = L.hasViewPermission();
			var roDis = !canWrite ? 'disabled' : null;
			var inpCls = E('input', {
				type: 'text', class: 'cbi-input-text', style: 'flex:1;min-width:260px', disabled: roDis,
				placeholder: 'add profile=lan dst=10.20.0.0/16 action=redirect ldpid=pe0'
			});
			var inpStorm = E('input', {
				type: 'text', class: 'cbi-input-text', style: 'flex:1;min-width:220px', disabled: roDis,
				placeholder: 'l2 set 6 bc 500 pps'
			});
			var inpSpec = E('input', {
				type: 'text', class: 'cbi-input-text', style: 'flex:1;min-width:220px', disabled: roDis,
				placeholder: 'arp 1 192.168.2.0 255.255.255.0'
			});
			var inpL2Cls = E('input', {
				type: 'text', class: 'cbi-input-text', style: 'flex:1;min-width:220px', disabled: roDis,
				placeholder: 'add 1 ethtype=0x8863 action=trap cos=6'
			});

			var runCmd = function(fn, cmd, okMsg) {
				if (!cmd) return;
				fn(cmd).then(function(res) {
					if (res && res.ok)
						ui.addNotification(null, E('p', okMsg), 'info');
					else
						ui.addNotification(null, E('p', _('Command failed: %s').format((res && res.error) || _('Unknown error'))), 'warning');
				}).catch(function(err) { ui.addNotification(null, E('p', String(err && err.message ? err.message : err)), 'danger'); });
			};

			var hwTools = E('div', { class: 'rq-card', style: 'margin-top:14px' }, [
				E('div', { class: 'rq-card-head' }, [
					E('h3', {}, [_('Hardware ACL / Storm / Special-Packet / L2 TCAM Live Controls')])
				]),
				E('div', { style: 'display:flex;flex-direction:column;gap:10px' }, [
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center' }, [
						E('strong', { style: 'min-width:130px' }, [_('L3 CLS TCAM:')]),
						inpCls,
						E('button', { type: 'button', class: 'cbi-button cbi-button-apply rq-btn-sm', disabled: roDis, click: function() { runCmd(callClsCmd, inpCls.value.trim(), _('Applied L3 CLS TCAM rule.')); } }, _('Apply')),
						E('button', { type: 'button', class: 'cbi-button cbi-button-remove rq-btn-sm', disabled: roDis, click: function() { runCmd(callClsCmd, 'flush all', _('Flushed all user L3 CLS TCAM rules.')); } }, _('Flush All'))
					]),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center' }, [
						E('strong', { style: 'min-width:130px' }, [_('Storm Control:')]),
						inpStorm,
						E('button', { type: 'button', class: 'cbi-button cbi-button-apply rq-btn-sm', disabled: roDis, click: function() { runCmd(callStormCmd, inpStorm.value.trim(), _('Applied storm control policer.')); } }, _('Apply')),
						E('button', { type: 'button', class: 'cbi-button cbi-button-remove rq-btn-sm', disabled: roDis, click: function() { runCmd(callStormCmd, 'reset', _('Reset all storm policers.')); } }, _('Reset'))
					]),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center' }, [
						E('strong', { style: 'min-width:130px' }, [_('SpecPkt / ARP:')]),
						inpSpec,
						E('button', { type: 'button', class: 'cbi-button cbi-button-apply rq-btn-sm', disabled: roDis, click: function() { runCmd(callSpecPktCmd, inpSpec.value.trim(), _('Applied special-packet / ARP hardware rule.')); } }, _('Apply'))
					]),
					E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center' }, [
						E('strong', { style: 'min-width:130px' }, [_('L2 CLE_IGR:')]),
						inpL2Cls,
						E('button', { type: 'button', class: 'cbi-button cbi-button-apply rq-btn-sm', disabled: roDis, click: function() { runCmd(callL2ClsCmd, inpL2Cls.value.trim(), _('Applied L2 CLE_IGR TCAM rule.')); } }, _('Apply')),
						E('button', { type: 'button', class: 'cbi-button cbi-button-remove rq-btn-sm', disabled: roDis, click: function() { runCmd(callL2ClsCmd, 'clear', _('Cleared all L2 CLE_IGR TCAM rules.')); } }, _('Clear All'))
					])
				])
			]);

			function applyStatus(next) {
				var ports = (next && (next.ni_ports || next.ports)) || [];
				for (var i = 0; i < ports.length; i++) {
					if (ports[i] && ports[i].device === 'lan1' && ports[i].hw_port != null) {
						inpStorm.placeholder = 'l2 set ' + ports[i].hw_port + ' bc 500 pps';
						break;
					}
				}
				renderLiveDos(liveMount, next);
			}

			if (initStatus)
				applyStatus(initStatus);

			var combinedForm = E('div', {}, [ formNode, hwTools ]);
			return q.setupLivePage(
				_('Hardware DoS, ACL TCAM & L2 Security'),
				function(soc) {
					return _('Manage %s 16-type hardware DoS blocking, 256-entry L3 CLS TCAM ACL/PBR/CIDR rules, L2/L3 storm control, special-packet guard, and L2 CLE_IGR TCAM.').format(soc);
				},
				liveMount,
				applyStatus,
				combinedForm,
				{
					statusScope: 'dos',
					skipInitialFetch: !!initStatus,
					initialData: initStatus
				}
			);
		});
	}
});
