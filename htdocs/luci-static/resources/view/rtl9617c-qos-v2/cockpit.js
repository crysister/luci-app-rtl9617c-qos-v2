'use strict';
'require dom';
'require ui';
'require view';
'require rtl9617c-qos-v2.common as qos';
'require rtl9617c-qos-v2.pe_hook as peHook';

return view.extend({
	load: function() {
		return Promise.all([
			qos.callStatusScoped('cockpit').catch(function() { return null; }),
			peHook.callStatus(),
			qos.ensureCss()
		]);
	},

	render: function(loaded) {
		var initStatus = loaded && loaded[0];
		var initPe = loaded && loaded[1];
		var liveMount = E('div');
		var peMount = E('div');
		var refreshPe = peHook.mount(peMount, ['fq_codel'], _('PE Coprocessor 64-Flow FQ-CoDel (PON Uplink Anti-Bufferbloat)'), true, initPe);
		var strictSel = null;

		function applyQueuePreset(presetId, refreshFn) {
			var sb = strictSel ? parseInt(strictSel.value, 10) : -1;
			qos.callApplyQueuePreset(presetId, sb, ['lan1', 'pon0']).then(function(res) {
				if (res && res.ok)
					ui.addNotification(null, E('p', {}, [_('Hardware 8-VoQ weight preset "%s" applied with zero reboot.').format(presetId)]), 'info');
				else
					ui.addNotification(null, E('p', {}, [_('Failed to apply queue preset: %s').format(res ? res.error : '')]), 'warning');
				if (refreshFn) refreshFn();
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
			});
		}

		function applyScenario(presetId, label, refreshFn) {
			qos.callApplyPreset(presetId).then(function(res) {
				if (res && res.ok)
					ui.addNotification(null, E('p', {}, [_('Scenario "%s" applied to DPI, nftables, WRED, and 8-VoQ scheduler.').format(label)]), 'info');
				else
					ui.addNotification(null, E('p', {}, [_('Failed to apply scenario: %s').format(res ? res.error : '')]), 'warning');
				if (refreshFn) refreshFn();
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
			});
		}

		var lastRefresh = null;
		var canWrite = L.hasViewPermission();

		function renderLive(data) {
			var dpi = data.dpi || {};
			var fe = data.fe_summary || { total: 0, cos_counts: [0,0,0,0,0,0,0,0], cos_high: 0, cos_normal: 0, cos_low: 0, cos_explicit: 0 };
			var te = data.te_flow || {};
			var ar = data.autorate || {};
			var nft = data.nft || {};
			var roles = data.queue_roles || [];
			var curPreset = data.queue_preset || 'smart_default';

			/* 1. Top 4 KPI Cards */
			var dpiAvail = !!dpi.available;
			var dpiTone = !dpiAvail ? 'info' : (dpi.enabled ? 'good' : 'warn');
			var dpiText = !dpiAvail ? _('Hardware Only (No DPI)') : (dpi.enabled ? (nft.dpi_gate ? _('Active · Delay Gate') : _('Active · Passive')) : _('Paused'));
			var dpiCard = qos.card(_('First-Packet L7 DPI'), qos.badge(dpiText, dpiTone), dpiAvail ? [
				E('div', { class: 'rq-kpi' }, [_('%d classified').format(dpi.flows_classified || 0)]),
				E('p', { class: 'rq-note' }, [
					_('SNI %d · QUIC %d · HTTP %d · OAF %d · Anti-BT %d').format(
						dpi.sni_hits || 0, dpi.quic_hits || 0, dpi.http_hits || 0, dpi.oaf_hits || 0, dpi.bt_hits || 0)
				]),
				E('p', { class: 'rq-note' }, [
					_('Elephant %d · PPS Guard %d · Manual %d · Rules %d/%d').format(
						dpi.elephant_hits || 0, dpi.pps_guard_hits || 0, dpi.manual_overrides || 0,
						dpi.dom_rules || 0, dpi.sig_rules || 0)
				])
			] : [
				E('div', { class: 'rq-kpi' }, [_('Hardware Only (No DPI)')]),
				E('p', { class: 'rq-note' }, [
					_('Pure hardware QoS mode active: L3FE/L3TE hardware queues, dnsmasq nftset, Host Policing, Port Shaper, and WRED run at wire speed with zero DPI overhead.')
				])
			]);

			var feCard = qos.card(_('L3FE Hardware Offload'), qos.badge(fe.total > 0 ? _('0% Steady CPU') : _('Idle'), fe.total > 0 ? 'good' : ''), [
				E('div', { class: 'rq-kpi' }, [_('%d HW flows').format(fe.total || 0)]),
				qos.meterBar(fe.cos_explicit || 0, Math.max(1, fe.total || 1), true),
				E('p', { class: 'rq-note' }, [
					_('Explicit CoS %d · High(Q5-7) %d · Normal(Q2-4) %d · Bulk(Q0-1) %d · POL2 %d').format(
						fe.cos_explicit || 0, fe.cos_high || 0, fe.cos_normal || 0, fe.cos_low || 0, fe.pol2_bound || 0)
				])
			]);

			var pm = te.te_pm || {};
			var wredCard = qos.card(_('Hardware WRED / ECN'), qos.badge(te.wred_hw_en ? (te.wred_ecn_hw_en ? _('WRED + ECN') : _('WRED Active')) : _('Disabled'), te.wred_hw_en ? 'good' : 'warn'), [
				E('div', { class: 'rq-kpi' }, [_('%d WRED drops').format((pm.wred_g_drop || 0) + (pm.wred_y_drop || 0))]),
				E('p', { class: 'rq-note' }, [
					_('Tail drops %d · ECN CE marks %d · Policer drops %d').format(
						pm.tail_drop || 0, pm.ce_mark || 0, pm.pol_drop || 0)
				]),
				E('p', { class: 'rq-note' }, [
					_('Host MAC buckets: %d/%d · Flow/Group slots: %d/%d, %d/%d').format(
						(data.hostpol || {}).entries_used || 0, (data.hostpol || {}).entries_max || 32,
						te.flow_slots_used || 0, te.flow_slots_total || 160,
						te.group_slots_used || 0, te.group_slots_total || 64)
				])
			]);

			var arTone = ar.running ? (ar.state === 'throttling' ? 'warn' : 'good') : '';
			var arBadge = ar.running ? _('%s · %s').format(ar.state || 'active', ar.backend || 'auto') : _('Standby');
			var arCard = qos.card(_('RTT Autorate Shaper'), qos.badge(arBadge, arTone), [
				E('div', { class: 'rq-kpi' }, [
					ar.running ? qos.formatKbpsLimit(ar.rate_kbps) : _('Not Enabled')
				]),
				E('p', { class: 'rq-note' }, [
					ar.running
						? _('RTT %sms · Baseline %sms · Δ +%sms (%s)').format(
							ar.rtt_ms != null ? ar.rtt_ms : '—',
							ar.baseline_ms != null ? ar.baseline_ms : '—',
							ar.delta_ms != null ? ar.delta_ms : '0',
							ar.reflector || '—')
						: _('Enable RTT Autorate in Port Shaping & Autorate to dynamically adapt uplink rate against ISP bufferbloat.')
				])
			]);

			/* 2. 8-Queue Hardware Telemetry & Hot Weight Presets */
			var totalFlows = Math.max(1, fe.total || 0);
			var qRows = [];
			for (var c = 7; c >= 0; c--) {
				var role = roles.filter(function(r) { return r.cos === c; })[0] || { tag: 'Q' + c, name: 'Queue ' + c };
				var cnt = (fe.cos_counts && fe.cos_counts[c]) || 0;
				var pct = fe.total > 0 ? Math.round((cnt / totalFlows) * 100) : 0;
				var dpiHits = ((nft.rules || {})['__dpi_q' + c] || {}).packets || 0;
				var manHits = ((nft.rules || {})['__manual_q' + c] || {}).packets || 0;
				qRows.push(E('div', { class: 'rq-q-row' }, [
					qos.queueTag(c),
					E('span', { class: 'rq-q-name', style: 'font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap' }, [_(role.name)]),
					E('div', { class: 'rq-q-bar', title: cnt + ' flows (' + pct + '%)' }, [
						E('span', { class: 'q' + c, style: 'width:' + pct + '%' })
					]),
					E('span', { class: 'rq-mono', style: 'text-align:right;color:var(--rq-muted)' }, [
						'%d (%d%%)%s'.format(cnt, pct, (dpiHits + manHits) > 0 ? (' · ' + (dpiHits + manHits) + 'p') : '')
					])
				]));
			}

			strictSel = E('select', { class: 'rq-sel', disabled: !canWrite ? 'disabled' : null, title: _('Strict Priority Top Bands') }, [
				E('option', { value: '-1', selected: 'selected' }, _('Preset Default SP')),
				E('option', { value: '0' }, _('0 SP (All WRR)')),
				E('option', { value: '1' }, _('1 SP (Q7)')),
				E('option', { value: '2' }, _('2 SP (Q7-Q6)')),
				E('option', { value: '3' }, _('3 SP (Q7-Q5)')),
				E('option', { value: '8' }, _('8 SP (All Strict)'))
			]);

			var qPresets = [
				{ id: 'smart_default', label: _('Smart Default') },
				{ id: 'esports', label: _('Esports Ultra-Low') },
				{ id: 'media_priority', label: _('Media Priority') },
				{ id: 'fair_all', label: _('Fair All-Queue') }
			];

			var qCard = qos.card(_('8-VoQ Hardware Queue Telemetry & Hot Weight Tuning'), qos.badge(_('Preset: %s').format(curPreset), 'info'), [
				E('div', { class: 'rq-q-list' }, qRows),
				E('div', { class: 'rq-toolbar', style: 'margin:4px 0 0;padding-top:10px;border-top:1px solid var(--rq-border)' }, [
					E('span', { class: 'rq-note', style: 'margin:0 4px 0 0;font-weight:600' }, [_('Hot-Apply 8-VoQ Weights:')]),
					strictSel
				].concat(qPresets.map(function(p) {
					return E('button', {
						type: 'button',
						class: 'btn cbi-button rq-btn-sm' + (curPreset === p.id ? ' cbi-button-apply' : ''),
						disabled: !canWrite ? 'disabled' : null,
						click: function() { applyQueuePreset(p.id, lastRefresh); }
					}, [p.label]);
				})).concat([
					E('a', { href: L.url('admin/network/rtl9617c_qos_v2/conntrack'), class: 'btn cbi-button rq-btn-sm', style: 'margin-left:auto' }, [_('Inspect Live Connections ↗')])
				]))
			]);

			/* 3. Per-App & Rule Hit Pills */
			var pills = [];
			(data.dpi_apps || []).slice(0, 24).forEach(function(a) {
				pills.push(E('span', { class: 'rq-hit-pill', title: a.app_id + ' · ' + qos.sourceLabel(a.source) + ' · ' + qos.formatBytes(a.bytes) }, [
					E('strong', {}, [a.app_name || a.app_id]),
					E('span', {}, ['→']),
					qos.queueTag(a.cos),
					E('span', { class: 'rq-pill-cnt' }, ['(' + a.hits + ')'])
				]));
			});

			var specialNft = [
				{ k: '__pure_ack', name: _('Pure TCP ACK'), cos: 6 },
				{ k: '__web_jhash', name: _('Web Multi-Queue Hash'), cos: 4 },
				{ k: '__small_pkt', name: _('Small Interactive'), cos: 6 },
				{ k: '__dscp_scrub', name: _('WAN DSCP Scrubbed'), cos: 2 }
			];
			specialNft.forEach(function(sp) {
				var r = (nft.rules || {})[sp.k];
				if (r && r.packets > 0) {
					pills.push(E('span', { class: 'rq-hit-pill' }, [
						E('strong', {}, [sp.name]),
						E('span', {}, ['→']),
						qos.queueTag(sp.cos),
						E('span', { class: 'rq-pill-cnt' }, ['(' + r.packets + 'p)'])
					]));
				}
			});

			var auditMib = data.audit_mib || {};
			var pol2Pills = [];
			if (auditMib.available && auditMib.enabled) {
				(auditMib.groups || []).filter(function(g) { return (g.total_bytes || 0) > 0; }).slice(0, 8).forEach(function(g) {
					pol2Pills.push(E('span', { class: 'rq-hit-pill', title: 'POL2 #' + g.grp + ' · ↑' + qos.formatBytes(g.ul_bytes || 0) + ' ↓' + qos.formatBytes(g.dl_bytes || 0) }, [
						E('span', { class: 'rq-hw-tag' }, ['HW']),
						E('strong', {}, [_(g.label || ('#' + g.grp))]),
						E('span', { class: 'rq-pill-cnt' }, [qos.formatBytes(g.total_bytes || 0)])
					]));
				});
			}

			var pillCard = qos.card(_('Live App & Classification Hit Pills'), qos.badge(_('%d active signatures').format(pills.length), pills.length ? 'good' : ''), [
				pills.length
					? E('div', { class: 'rq-pill-cloud' }, pills)
					: E('p', { class: 'rq-note' }, [_('No L7 DPI or nftables classification hits yet. Open a game, video, or website to watch real-time per-app hits appear here.')]),
				pol2Pills.length ? E('div', { style: 'margin-top:10px;padding-top:10px;border-top:1px solid var(--rq-border)' }, [
					E('div', { style: 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;margin-bottom:4px' }, [
						E('span', { class: 'rq-note', style: 'margin:0;font-weight:600' }, [
							_('POL2 Hardware Traffic (%s total):').format(qos.formatBytes(auditMib.total_bytes || 0))
						]),
						dpiAvail ? E('a', { href: L.url('admin/network/rtl9617c_audit'), class: 'btn cbi-button rq-btn-sm' }, [_('Open Hardware Behavior Audit ↗')]) : null
					]),
					E('div', { class: 'rq-pill-cloud' }, pol2Pills)
				]) : (dpiAvail ? E('div', { class: 'rq-actions-row' }, [
					E('a', { href: L.url('admin/network/rtl9617c_audit'), class: 'btn cbi-button rq-btn-sm' }, [_('Open Hardware Behavior Audit ↗')])
				]) : null)
			]);

			/* 4. One-Click Scenario Presets */
			var scenarios = [
				{
					id: 'gaming',
					title: _('Esports Gaming & Anti-Bloat'),
					tag: dpiAvail ? _('3-SP · DPI + Anti-BT + Elephant + ACK') : _('3-SP · ETS + WRED + Port & DNS Rules + ACK'),
					desc: dpiAvail
						? _('Prioritizes mobile/PC/console games, voice, and pure ACKs into Q6 while demoting BT/P2P & large downloads to Q0/Q1 with WRED active.')
						: _('Prioritizes game/voice ports, dnsmasq app domains, and pure ACKs into Q6 with WRED active in pure hardware QoS mode.')
				},
				{
					id: 'office',
					title: _('Remote Work & Meetings'),
					tag: dpiAvail ? _('2-SP · Voice + Remote + Web Hash') : _('2-SP · ETS + WRED + Voice/Remote & Web Hash'),
					desc: dpiAvail
						? _('Guarantees smooth video meetings, RDP/SSH, and balanced multi-tab browsing across Q4/Q3/Q2 while keeping bulk downloads in Q0.')
						: _('Guarantees smooth voice/remote ports and balanced multi-tab browsing across Q4/Q3/Q2 in pure hardware QoS mode.')
				},
				{ id: 'small_only', title: _('Lightweight Small-Packet'), tag: _('Zero DPI · Pure ACK + Small UDP'), desc: _('Minimal rule footprint: prioritizes small interactive packets and pure TCP ACKs without first-packet DPI delay.') },
				{ id: 'clear', title: _('Reset to Clean Defaults'), tag: _('Disable QoS Rules & DPI'), desc: _('Clears custom SQM rules, disables DPI delayed offload gate, and restores standard wire-speed hardware forwarding.') }
			];

			var scenarioCard = qos.card(_('One-Click SQM v2 Scenarios'), qos.badge(_('Zero Reboot'), 'good'), [
				E('div', { class: 'rq-preset-grid' }, scenarios.map(function(sc) {
					return E('div', { class: 'rq-card rq-preset-card' }, [
						E('div', { class: 'rq-card-head' }, [E('h3', {}, [sc.title])]),
						E('div', { class: 'rq-card-body' }, [
							E('p', { class: 'rq-note rq-preset-tagline' }, [sc.tag]),
							E('p', { class: 'rq-note rq-preset-desc' }, [sc.desc]),
							E('button', {
								type: 'button',
								class: 'btn cbi-button rq-preset-action ' + (sc.id === 'clear' ? 'cbi-button-remove' : 'cbi-button-apply'),
								disabled: !canWrite ? 'disabled' : null,
								click: function() { applyScenario(sc.id, sc.title, lastRefresh); }
							}, [sc.id === 'clear' ? _('Reset Now') : _('Apply Scenario')])
						])
					]);
				}))
			]);

			dom.content(liveMount, [
				E('div', { class: 'rq-grid' }, [dpiCard, feCard, wredCard, arCard]),
				qCard,
				pillCard,
				peMount,
				scenarioCard
			]);
		}

		if (initStatus)
			renderLive(initStatus);

		return qos.setupLivePage(
			_('Live Smart Hardware SQM Cockpit'),
			_('Real-time 8-VoQ ASIC telemetry, First-Packet L7 DPI (TLS SNI / OAF / Anti-BT), Elephant & PPS Guard protection, and RTT Autorate status with zero steady-state CPU overhead.'),
			liveMount,
			function(data) {
				renderLive(data);
				refreshPe();
			},
			null,
			{
				statusScope: 'cockpit',
				skipInitialFetch: !!initStatus,
				initialData: initStatus,
				extraControls: [
					function(refreshFn) {
						lastRefresh = refreshFn;
						if (!canWrite)
							return null;
						return E('button', {
							type: 'button',
							class: 'btn cbi-button',
							click: function() {
								qos.callResetCounters().then(function(res) {
									if (res && res.ok === false) {
										ui.addNotification(null, E('p', {}, [_('Failed: %s').format(res.error || _('Unknown error'))]), 'warning');
										return;
									}
									ui.addNotification(null, E('p', {}, [_('DPI & nftables hit counters reset.')]), 'info');
									refreshFn();
								}).catch(function(err) {
									ui.addNotification(null, E('p', {}, [_('Failed: %s').format(err && err.message ? err.message : String(err))]), 'error');
								});
							}
						}, [_('Reset Counters')]);
					}
				]
			}
		);
	}
});
