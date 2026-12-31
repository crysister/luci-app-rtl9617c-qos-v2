// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 coffeelb
'use strict';
'require view';
'require dom';
'require ui';
'require rtl9617c-qos-v2.common as q';

function protoText(p) {
	return p === 'tcp' ? _('TCP only') : (p === 'udp' ? _('UDP only') : _('TCP + UDP'));
}

function fmtNum(n) {
	return Number(n || 0).toLocaleString();
}

function clMeterBar(used, total, warnPct, dangerPct) {
	var u = Number(used || 0);
	var t = Math.max(1, Number(total || 1));
	var pct = Math.min(100, Math.round((u / t) * 100));
	var cls = 'rq-meter' + (pct >= (dangerPct || 90) ? ' is-danger' : (pct >= (warnPct || 70) ? ' is-warn' : ''));
	return E('div', { class: cls, title: u + ' / ' + t }, [
		E('span', { style: 'width:' + pct + '%' })
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			q.callConnlimitStatus().catch(function() { return null; }),
			q.callHostHints().catch(function() { return {}; }),
			q.ensureCss()
		]);
	},

	render: function(loaded) {
		var initData = (loaded && loaded[0]) || {};
		var canWrite = L.hasViewPermission();
		var state = {
			data: initData,
			hints: q.normalizeHints(loaded ? loaded[1] : {}),
			globalDirty: false,
			toggling: false
		};
		var liveMount = E('div');
		var statusBadgeMount = E('span');
		var masterBtn = null;
		var triggerRefresh = null;

		var PRESETS = [
			{ icon: '📦', label: _('PCDN / High-Load Cap (2000)'), mode: 'limit', max_conn: 2000, proto: 'all' },
			{ icon: '🔗', label: _('P2P / BT Cap (300)'), mode: 'limit', max_conn: 300, proto: 'all' },
			{ icon: '📱', label: _('Guest / IoT Cap (150)'), mode: 'limit', max_conn: 150, proto: 'all' },
			{ icon: '🛡️', label: _('Whitelist (Unlimited)'), mode: 'whitelist', max_conn: 0, proto: 'all' }
		];

		function isModalOpen() {
			return document.body && document.body.classList.contains('modal-overlay-active');
		}

		function notifyApplyErr(err) {
			var msg = (err && (err.error || err.message)) || String(err || '');
			ui.addNotification(null, E('p', {}, [_('Apply failed: %s').format(msg)]), 'error');
		}

		function syncHeaderControls() {
			var d = state.data || {};
			var g = d.global || {};
			var modReady = !!d.module_ready;
			dom.content(statusBadgeMount, [
				q.badge(
					g.enabled ? (modReady ? _('Active') : _('Error')) : _('Disabled'),
					g.enabled ? (modReady ? 'good' : 'danger') : ''
				)
			]);
			if (masterBtn) {
				masterBtn.disabled = state.toggling;
				masterBtn.className = 'btn cbi-button' + (g.enabled ? '' : ' cbi-button-apply');
				masterBtn.textContent = g.enabled ? _('Disable') : _('Enable Connection Limits');
			}
		}

		function toggleService(want) {
			var g = (state.data && state.data.global) || { global_enabled: true, global_limit: 500, global_proto: 'all', exclude_dns: true, lan_ifname: 'br-lan' };
			state.toggling = true;
			syncHeaderControls();
			q.callConnlimitSaveGlobal(!!want, g.global_enabled, g.global_limit, g.global_proto, g.exclude_dns, g.lan_ifname)
				.then(function(res) {
					state.toggling = false;
					if (!res || !res.ok) {
						syncHeaderControls();
						notifyApplyErr(res);
						return;
					}
					if (triggerRefresh) triggerRefresh();
				}).catch(function(err) {
					state.toggling = false;
					syncHeaderControls();
					notifyApplyErr(err);
				});
		}

		function openModal(initial, isEdit) {
			if (!canWrite) return;
			var draft = {
				id: isEdit ? (initial.id || '') : '',
				enabled: (initial && initial.enabled != null) ? !!initial.enabled : true,
				name: (initial && initial.name) || '',
				mac: (initial && initial.mac) || '',
				mode: (initial && initial.mode === 'whitelist') ? 'whitelist' : 'limit',
				max_conn: (initial && initial.max_conn > 0) ? Number(initial.max_conn) : 500,
				proto: (initial && initial.proto) || 'all'
			};

			var nameInp = E('input', { type: 'text', value: draft.name, placeholder: _('e.g. PCDN Box / NAS') });
			var macInp = E('input', { type: 'text', class: 'rq-mono', value: draft.mac, placeholder: 'aa:bb:cc:dd:ee:ff' });
			var limInp = E('input', { type: 'number', class: 'rq-mono', min: '10', max: '65535', value: String(draft.max_conn) });
			var protoSel = E('select', {}, [
				E('option', { value: 'all', selected: draft.proto === 'all' ? 'selected' : null }, [_('TCP + UDP (All)')]),
				E('option', { value: 'tcp', selected: draft.proto === 'tcp' ? 'selected' : null }, [_('TCP only')]),
				E('option', { value: 'udp', selected: draft.proto === 'udp' ? 'selected' : null }, [_('UDP only')])
			]);

			var pills = [150, 300, 500, 1000, 2000, 5000].map(function(v) {
				return E('button', {
					type: 'button',
					class: 'rq-applim-pill' + (Number(limInp.value) === v ? ' is-active' : ''),
					'data-val': String(v),
					click: function() { limInp.value = String(v); syncPills(); }
				}, [String(v)]);
			});
			function syncPills() {
				var cur = String(limInp.value);
				pills.forEach(function(b) { b.classList.toggle('is-active', b.getAttribute('data-val') === cur); });
			}
			limInp.addEventListener('input', syncPills);

			var limitBox = E('div', { class: 'rq-cat-modal' }, [
				E('div', { class: 'rq-cat-field' }, [
					E('label', {}, [_('Max Concurrent Connections (IPv4 + IPv6 combined per MAC)')]),
					limInp,
					E('div', { class: 'rq-applim-pills' }, pills)
				]),
				E('div', { class: 'rq-cat-field' }, [
					E('label', {}, [_('Protocol Scope')]),
					protoSel
				])
			]);

			var wlBox = E('div', { class: 'rq-cl-wl-note' }, [
				_('Whitelist: Exempts this MAC from the global cap while still reporting its O(1) active connection count.')
			]);

			var btnLim, btnWl;
			function syncMode() {
				var isWl = (draft.mode === 'whitelist');
				btnLim.classList.toggle('is-limit-active', !isWl);
				btnWl.classList.toggle('is-wl-active', isWl);
				limitBox.style.display = isWl ? 'none' : '';
				wlBox.style.display = isWl ? '' : 'none';
			}
			btnLim = E('button', { type: 'button', class: 'rq-applim-action-btn', click: function() { draft.mode = 'limit'; syncMode(); } }, ['🔗 ' + _('Per-MAC Limit')]);
			btnWl = E('button', { type: 'button', class: 'rq-applim-action-btn', click: function() { draft.mode = 'whitelist'; syncMode(); } }, ['🛡️ ' + _('Whitelist')]);
			syncMode();

			var hintList = Object.keys(state.hints).map(function(k) { return state.hints[k]; })
				.sort(function(a, b) { return (a.name || a.mac).localeCompare(b.name || b.mac); });
			var hostOpts = [E('option', { value: '' }, [_('-- Pick an online LAN device --')])];
			hintList.forEach(function(h) {
				hostOpts.push(E('option', { value: h.mac }, [(h.name ? h.name + ' — ' : '') + h.mac + (h.ips.length ? ' (' + h.ips[0] + ')' : '')]));
			});
			var hostSel = E('select', {
				change: function(ev) {
					var mac = ev.target.value;
					if (!mac) return;
					macInp.value = mac;
					var h = state.hints[mac];
					if (h && h.name && !nameInp.value.trim()) nameInp.value = h.name;
				}
			}, hostOpts);

			var saveBtn = E('button', {
				type: 'button',
				class: 'btn cbi-button cbi-button-apply',
				click: function() {
					var mac = macInp.value.trim().toLowerCase();
					if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) {
						ui.addNotification(null, E('p', {}, [_('Please enter a valid MAC address.')]), 'error');
						return;
					}
					var maxConn = draft.mode === 'whitelist' ? 0 : parseInt(limInp.value, 10);
					if (draft.mode === 'limit' && (!isFinite(maxConn) || maxConn < 10 || maxConn > 65535)) {
						ui.addNotification(null, E('p', {}, [_('Max connections must be between 10 and 65535.')]), 'error');
						return;
					}
					saveBtn.disabled = true;
					q.callConnlimitRuleSave(draft.id, draft.enabled, nameInp.value.trim(), mac, draft.mode, maxConn, protoSel.value)
						.then(function(res) {
							saveBtn.disabled = false;
							if (!res || !res.ok) {
								ui.addNotification(null, E('p', {}, [_('Save failed: %s').format((res && res.error) || '')]), 'error');
								return;
							}
							ui.hideModal();
							ui.addNotification(null, E('p', {}, [_('Rule applied for %s.').format(mac)]), 'info');
							if (triggerRefresh) triggerRefresh();
						}).catch(function(err) {
							saveBtn.disabled = false;
							ui.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
						});
				}
			}, [_('Save & Apply')]);

			ui.showModal(isEdit ? _('Edit Connection Limit Rule') : _('Add Connection Limit Rule'), [
				E('div', { class: 'rq-cat-modal rq-applim-modal' }, [
					E('div', { class: 'rq-cat-field' }, [
						E('label', {}, [_('Mode')]),
						E('div', { class: 'rq-applim-action-row' }, [btnLim, btnWl])
					]),
					hintList.length ? E('div', { class: 'rq-cat-field' }, [E('label', {}, [_('Quick Select Online Device')]), hostSel]) : null,
					E('div', { class: 'rq-applim-rate-grid' }, [
						E('div', { class: 'rq-cat-field' }, [E('label', {}, [_('Device Name')]), nameInp]),
						E('div', { class: 'rq-cat-field' }, [E('label', {}, [_('MAC Address')]), macInp])
					]),
					limitBox,
					wlBox,
					E('div', { class: 'rq-cat-footer' }, [
						E('span'),
						E('div', { style: 'display:flex;gap:8px;flex-wrap:wrap' }, [
							E('button', { type: 'button', class: 'btn cbi-button', click: function() { ui.hideModal(); } }, [_('Cancel')]),
							saveBtn
						])
					])
				])
			]);
		}

		function renderLive() {
			var d = state.data || {};
			var soc = d.soc || q.getSocName();
			var g = d.global || { enabled: false, global_enabled: true, global_limit: 500, global_proto: 'all', exclude_dns: true, lan_ifname: 'br-lan' };
			var rules = Array.isArray(d.rules) ? d.rules : [];
			var unlisted = Array.isArray(d.active_unlisted) ? d.active_unlisted : [];
			var stats = d.stats || {};
			var fe = d.fe || { available: false, flows: 0, hash_entries: 65536 };
			var modReady = !!d.module_ready;
			var gLimitVal = (g.global_limit != null) ? Number(g.global_limit) : 500;

			var limCnt = 0, wlCnt = 0;
			rules.forEach(function(r) { if (r.enabled) { if (r.mode === 'whitelist') wlCnt++; else limCnt++; } });

			var bannerEl = !modReady
				? E('div', { class: 'rq-cat-result is-error rq-cl-banner' }, [
					E('span', {}, [_('Kernel module kmod-rtl9617c-connlimit is not loaded (/proc/rtl9617c_connlimit/stats missing).')])
				])
				: (!g.enabled ? E('div', { class: 'rq-cat-result rq-cl-banner is-warn' }, [
					E('span', {}, [_('Connection limiter is disabled (0% CPU). Enable the switch above to cap per-MAC connections.')]),
					canWrite ? E('button', {
						type: 'button',
						class: 'btn cbi-button cbi-button-apply rq-btn-sm',
						disabled: state.toggling ? 'disabled' : null,
						click: function() { toggleService(true); }
					}, [_('Enable Connection Limits')]) : null
				]) : null);

			/* KPI 1: Engine */
			var k1 = q.card(_('O(1) Kernel Engine'),
				q.badge(modReady ? _('O(1) Atomic Ready') : _('Not Loaded'), modReady ? 'good' : 'danger'),
				[
					E('div', { class: 'rq-kpi' }, [
						(g.global_enabled && gLimitVal > 0 ? _('Global %d/MAC').format(gLimitVal) : _('Global Off')) +
						' · ' + _('%d cap · %d whitelist').format(limCnt, wlCnt)
					]),
					E('p', { class: 'rq-note' }, [_('Tracked LAN flows: %s · Drops excess new connections before DPI & flow offload.').format(fmtNum(stats.tracked || 0))])
				]);

			/* KPI 2: ASIC 65,536 Hardware Hash Table Occupancy */
			var hwMax = fe.hash_entries || 65536;
			var hwUsed = fe.flows || 0;
			var hwPct = Math.min(100, Math.round((hwUsed / hwMax) * 100));
			var hwTone = hwPct >= 80 ? 'danger' : (hwPct >= 55 ? 'warn' : 'good');
			var k2 = q.card(_('ASIC Hardware Flow Table'),
				q.badge(fe.available ? (hwPct + '%') : _('N/A'), fe.available ? hwTone : ''),
				[
					E('div', { class: 'rq-kpi rq-mono' }, [fmtNum(hwUsed) + ' / ' + fmtNum(hwMax)]),
					clMeterBar(hwUsed, hwMax, 55, 80),
					E('p', { class: 'rq-note' }, [_('Shared %s L3FE hash table (~32,768 bidirectional flows max). Cap PCDN devices to keep headroom.').format(soc)])
				]);

			/* KPI 3: Excess Drops */
			var clearBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button rq-btn-sm',
				click: function() {
					clearBtn.disabled = true;
					q.callConnlimitClearCounters().then(function(res) {
						clearBtn.disabled = false;
						if (!res || !res.ok) { notifyApplyErr(res); return; }
						if (triggerRefresh) triggerRefresh();
					}).catch(function(err) { clearBtn.disabled = false; notifyApplyErr(err); });
				}
			}, [_('Clear Counters')]) : null;

			var k3 = q.card(_('Excess Connections Dropped'), clearBtn, [
				E('div', { class: 'rq-kpi' }, [_('%s dropped').format(fmtNum(stats.total_drops || 0))]),
				E('p', { class: 'rq-note' }, [_('Constant-time atomic counter; established flows forward in ASIC at 0% CPU.')])
			]);

			/* Global Policy Card (Proposal B: Left Params + Right Switch Panel) */
			var gEnCb = E('input', { type: 'checkbox', checked: g.global_enabled ? 'checked' : null, disabled: !canWrite ? 'disabled' : null, change: function() { state.globalDirty = true; } });
			var gLimInp = E('input', { type: 'number', class: 'rq-mono', style: 'width:110px;flex:none', min: '0', max: '65535', value: String(gLimitVal), disabled: !canWrite ? 'disabled' : null, input: function() { state.globalDirty = true; syncGPills(); } });
			var gPills = [300, 500, 1000, 2000, 5000].map(function(v) {
				return E('button', {
					type: 'button',
					class: 'rq-applim-pill' + (gLimitVal === v ? ' is-active' : ''),
					'data-val': String(v),
					disabled: !canWrite ? 'disabled' : null,
					click: function() { gLimInp.value = String(v); state.globalDirty = true; syncGPills(); }
				}, [String(v)]);
			});
			function syncGPills() {
				var cur = String(gLimInp.value);
				gPills.forEach(function(b) { b.classList.toggle('is-active', b.getAttribute('data-val') === cur); });
			}
			var gProtoSel = E('select', { disabled: !canWrite ? 'disabled' : null, change: function() { state.globalDirty = true; } }, [
				E('option', { value: 'all', selected: g.global_proto === 'all' ? 'selected' : null }, [_('TCP + UDP (All)')]),
				E('option', { value: 'tcp', selected: g.global_proto === 'tcp' ? 'selected' : null }, [_('TCP only')]),
				E('option', { value: 'udp', selected: g.global_proto === 'udp' ? 'selected' : null }, [_('UDP only')])
			]);
			var gDnsCb = E('input', { type: 'checkbox', checked: g.exclude_dns ? 'checked' : null, disabled: !canWrite ? 'disabled' : null, change: function() { state.globalDirty = true; } });
			var gIfInp = E('input', { type: 'text', class: 'rq-mono', value: g.lan_ifname || 'br-lan', disabled: !canWrite ? 'disabled' : null, input: function() { state.globalDirty = true; } });
			var gSaveBtn = canWrite ? E('button', {
				type: 'button',
				class: 'btn cbi-button cbi-button-apply rq-btn-sm',
				click: function() {
					var lim = parseInt(gLimInp.value, 10);
					if (!isFinite(lim) || lim < 0 || (lim > 0 && lim < 10) || lim > 65535) {
						ui.addNotification(null, E('p', {}, [_('Global limit must be 0 or between 10 and 65535.')]), 'error');
						return;
					}
					gSaveBtn.disabled = true;
					q.callConnlimitSaveGlobal(g.enabled, !!gEnCb.checked, lim, gProtoSel.value, !!gDnsCb.checked, gIfInp.value.trim() || 'br-lan')
						.then(function(res) {
							gSaveBtn.disabled = false;
							if (!res || !res.ok) {
								ui.addNotification(null, E('p', {}, [_('Save failed: %s').format((res && res.error) || '')]), 'error');
								return;
							}
							state.globalDirty = false;
							ui.addNotification(null, E('p', {}, [_('Global policy saved.')]), 'info');
							if (triggerRefresh) triggerRefresh();
						}).catch(function(err) {
							gSaveBtn.disabled = false;
							ui.addNotification(null, E('p', {}, [err.message || String(err)]), 'error');
						});
				}
			}, [_('Save Global Policy')]) : null;

			var globalCard = E('section', { class: 'rq-card' }, [
				E('div', { class: 'rq-card-head' }, [
					E('div', { class: 'rq-cl-head-left' }, [
						E('h3', {}, [_('Global Default Per-MAC Cap')]),
						q.badge(
							g.global_enabled ? (gLimitVal > 0 ? _('%d / MAC').format(gLimitVal) : _('Unlimited')) : _('Disabled'),
							g.global_enabled ? 'good' : ''
						)
					]),
					gSaveBtn || E('span')
				]),
				E('div', { class: 'rq-card-body' }, [
					E('div', { class: 'rq-cl-split' }, [
						E('div', { class: 'rq-cl-split-left' }, [
							E('div', { class: 'rq-cl-field' }, [
								E('label', {}, [_('Max Concurrent Connections per MAC (IPv4 + IPv6)')]),
								E('div', { class: 'rq-cl-lim-row' }, [
									gLimInp,
									E('div', { class: 'rq-applim-pills' }, gPills)
								])
							]),
							E('div', { class: 'rq-cl-subgrid' }, [
								E('div', { class: 'rq-cl-field' }, [
									E('label', {}, [_('Protocol Scope')]),
									gProtoSel
								]),
								E('div', { class: 'rq-cl-field' }, [
									E('label', {}, [_('LAN Interface')]),
									gIfInp
								])
							])
						]),
						E('div', { class: 'rq-cl-sw-panel' }, [
							E('label', { class: 'rq-cl-sw-row' }, [
								E('div', {}, [
									E('div', { class: 'rq-cl-sw-title' }, [_('Apply to unlisted LAN devices')]),
									E('div', { class: 'rq-note', style: 'margin:2px 0 0' }, [_('When off, only per-device override rules below are enforced.')])
								]),
								E('span', { class: 'rq-cl-sw' }, [gEnCb, E('span', { class: 'rq-cl-sw-track' })])
							]),
							E('label', { class: 'rq-cl-sw-row' }, [
								E('div', {}, [
									E('div', { class: 'rq-cl-sw-title' }, [_('Exempt DNS (port 53)')]),
									E('div', { class: 'rq-note', style: 'margin:2px 0 0' }, [_('Allow external DNS queries even when a client reaches its cap.')])
								]),
								E('span', { class: 'rq-cl-sw' }, [gDnsCb, E('span', { class: 'rq-cl-sw-track' })])
							])
						])
					])
				])
			]);

			/* Presets Card */
			var presetCard = canWrite ? q.card(_('Quick Per-Device Presets'),
				E('div', { style: 'display:flex;gap:8px;flex-wrap:wrap' }, [
					E('button', { type: 'button', class: 'btn cbi-button rq-btn-sm', click: function() { openModal({ mode: 'whitelist' }, false); } }, ['🛡️ ' + _('+ Add Whitelist')]),
					E('button', { type: 'button', class: 'btn cbi-button cbi-button-apply rq-btn-sm', click: function() { openModal({ mode: 'limit', max_conn: 1000, proto: 'all' }, false); } }, [_('+ Add Device Cap')])
				]),
				[
					E('div', { class: 'rq-applim-presets' }, PRESETS.map(function(p) {
						return E('button', { type: 'button', class: 'btn cbi-button rq-btn-sm', click: function() { openModal(p, false); } }, [p.icon + ' ' + p.label]);
					}))
				]) : null;

			/* Configured Per-MAC Rules Table */
			var rows = rules.map(function(r) {
				var isWl = (r.mode === 'whitelist');
				var h = state.hints[r.mac];
				var label = r.name || (h && h.name) || _('Unnamed Device');
				var ip = (h && h.ips && h.ips.length) ? h.ips[0] : '';

				var cb = E('input', {
					type: 'checkbox',
					checked: r.enabled ? 'checked' : null,
					disabled: !canWrite ? 'disabled' : null,
					change: function(ev) {
						var want = !!ev.target.checked;
						cb.disabled = true;
						q.callConnlimitRuleToggle(r.id, want).then(function(res) {
							cb.disabled = false;
							if (!res || !res.ok) { ev.target.checked = !want; notifyApplyErr(res); return; }
							if (triggerRefresh) triggerRefresh();
						}).catch(function(err) { cb.disabled = false; ev.target.checked = !want; notifyApplyErr(err); });
					}
				});

				var usageEl;
				if (isWl) {
					usageEl = E('div', { class: 'rq-mono' }, [
						E('span', { style: 'color:var(--rq-good);font-weight:600' }, [_('Unlimited')]),
						E('div', { class: 'rq-note', style: 'margin:2px 0 0' }, [_('Active: %s').format(fmtNum(r.active || 0))])
					]);
				} else {
					var pct = r.max_conn > 0 ? Math.min(100, Math.round(((r.active || 0) / r.max_conn) * 100)) : 0;
					usageEl = E('div', { style: 'min-width:130px' }, [
						E('div', { class: 'rq-mono', style: 'display:flex;justify-content:space-between;gap:8px' }, [
							E('strong', {}, [fmtNum(r.active || 0) + ' / ' + fmtNum(r.max_conn)]),
							E('span', { class: 'rq-note', style: 'margin:0' }, [pct + '%'])
						]),
						clMeterBar(r.active || 0, r.max_conn || 1, 70, 90)
					]);
				}

				return E('tr', { style: (g.enabled && r.enabled) ? '' : 'opacity:0.65' }, [
					E('td', { style: 'text-align:center' }, [cb]),
					E('td', { class: 'rq-wrap' }, [
						E('div', {}, [E('strong', {}, [label])]),
						E('div', { class: 'rq-note rq-mono', style: 'margin:2px 0 0' }, [r.mac + (ip ? ' · ' + ip : '')])
					]),
					E('td', {}, [q.badge(isWl ? _('Whitelist') : _('Per-MAC Limit'), isWl ? 'good' : 'info')]),
					E('td', {}, [usageEl]),
					E('td', { class: 'rq-mono' }, [isWl ? _('All') : protoText(r.proto)]),
					E('td', { class: 'rq-mono' }, [
						isWl ? E('span', { class: 'rq-note', style: 'margin:0' }, ['—'])
							: E('span', { style: (r.drops || 0) > 0 ? 'color:var(--rq-warn);font-weight:600' : 'color:var(--rq-muted)' }, [fmtNum(r.drops || 0)])
					]),
					canWrite ? E('td', {}, [
						E('div', { style: 'display:flex;gap:6px;flex-wrap:wrap' }, [
							E('button', { type: 'button', class: 'btn cbi-button rq-btn-sm', click: function() { openModal(r, true); } }, [_('Edit')]),
							E('button', {
								type: 'button', class: 'btn cbi-button cbi-button-remove rq-btn-sm',
								click: function() {
									if (!window.confirm(_('Delete rule for "%s" (%s)?').format(label, r.mac))) return;
									q.callConnlimitRuleDelete(r.id).then(function(res) {
										if (!res || !res.ok) { notifyApplyErr(res); return; }
										if (triggerRefresh) triggerRefresh();
									}).catch(notifyApplyErr);
								}
							}, [_('Delete')])
						])
					]) : null
				]);
			});

			var tableCard = q.card(_('Per-Device Rules'),
				q.badge(_('%d rules').format(rules.length), (limCnt > 0 || wlCnt > 0) ? 'good' : ''),
				[
					E('div', { class: 'rq-table-wrap' }, [
						E('table', { class: 'rq-table' }, [
							E('thead', {}, [E('tr', {}, [
								E('th', { style: 'width:48px;text-align:center' }, [_('On')]),
								E('th', {}, [_('Device / MAC / IP')]),
								E('th', {}, [_('Mode')]),
								E('th', {}, [_('Active / Cap')]),
								E('th', {}, [_('Protocol')]),
								E('th', {}, [_('Dropped')]),
								canWrite ? E('th', {}, [_('Actions')]) : null
							])]),
							E('tbody', {}, rows.length ? rows : [
								E('tr', {}, [E('td', { colspan: canWrite ? 7 : 6, class: 'rq-note', style: 'text-align:center;padding:18px' }, [
									_('No per-device overrides. All LAN clients follow the global per-MAC cap.')
								])])
							])
						])
					])
				]);

			/* Live Unlisted Active Clients (O(1) visibility for high-connection clients) */
			var liveCard = unlisted.length ? q.card(_('Active Unlisted LAN Clients (Top 16)'),
				q.badge(_('Live O(1) kernel counters'), 'info'),
				[
					E('div', { class: 'rq-table-wrap' }, [
						E('table', { class: 'rq-table' }, [
							E('thead', {}, [E('tr', {}, [
								E('th', {}, [_('Device / MAC / IP')]),
								E('th', {}, [_('Active Flows')]),
								E('th', {}, [_('Dropped')]),
								canWrite ? E('th', {}, [_('Quick Action')]) : null
							])]),
							E('tbody', {}, unlisted.map(function(u) {
								var h = state.hints[u.mac];
								var name = (h && h.name) || _('Unnamed Device');
								var ip = (h && h.ips && h.ips.length) ? h.ips[0] : '';
								return E('tr', {}, [
									E('td', { class: 'rq-wrap' }, [
										E('strong', {}, [name]),
										E('div', { class: 'rq-note rq-mono', style: 'margin:2px 0 0' }, [u.mac + (ip ? ' · ' + ip : '')])
									]),
									E('td', { class: 'rq-mono' }, [E('strong', {}, [fmtNum(u.active)])]),
									E('td', { class: 'rq-mono' }, [fmtNum(u.drops)]),
									canWrite ? E('td', {}, [
										E('button', {
											type: 'button',
											class: 'btn cbi-button rq-btn-sm',
											click: function() { openModal({ name: (h && h.name) || '', mac: u.mac, mode: 'limit', max_conn: 500, proto: 'all' }, false); }
										}, [_('Set Cap')])
									]) : null
								]);
							}))
						])
					])
				]) : null;

			dom.content(liveMount, [
				bannerEl,
				E('div', { class: 'rq-grid' }, [k1, k2, k3]),
				globalCard,
				presetCard,
				tableCard,
				liveCard
			]);
		}

		if (canWrite) {
			masterBtn = E('button', {
				type: 'button',
				class: 'btn cbi-button',
				click: function() {
					var cur = !!(state.data && state.data.global && state.data.global.enabled);
					toggleService(!cur);
				}
			}, [_('Enable Connection Limits')]);
		}

		syncHeaderControls();
		renderLive();

		return q.setupLivePage(
			_('Client Connection Limits'),
			function(soc) {
				return _('O(1) bidirectional atomic per-MAC connection limiter protecting the %s 65,536-entry hardware flow table at near-zero CPU.').format(soc);
			},
			liveMount,
			function(next) {
				if (next && next.ok) {
					state.data = next;
					state.globalDirty = false;
					syncHeaderControls();
					renderLive();
				}
			},
			null,
			{
				interval: 5,
				hideApply: true,
				skipInitialFetch: true,
				initialSoc: initData.soc,
				fetcher: function() {
					if (isModalOpen() || state.globalDirty)
						return Promise.resolve(null);
					return Promise.all([
						q.callConnlimitStatus(),
						q.callHostHints().catch(function() { return null; })
					]).then(function(r) {
						if (r[1])
							state.hints = q.normalizeHints(r[1]);
						return r[0];
					});
				},
				extraControls: [
					function(refresh) {
						triggerRefresh = refresh;
						return statusBadgeMount;
					},
					function() {
						return masterBtn;
					}
				]
			}
		);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
