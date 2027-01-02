// SPDX-License-Identifier: GPL-2.0-or-later
// Auto device traffic monitor: pure slot-allocation logic (no I/O, unit-testable).
'use strict';

import * as qos from 'rtl9617c.qos_v2';

/* Upper bound of auto-created sections kept in UCI (randomized MACs would grow forever). */
export const MAX_AUTO_RULES = 96;
/* max_auto counts devices (hardware MAC slots); unset means "all the hardware has". */
export function settings(sec, hw_entries) {
	sec = sec || {};
	let hw = hw_entries || qos.HOSTPOL_MAX_ENTRIES;
	let max_auto = qos.parse_uint(sec.max_auto ?? ('' + hw), 0, 4096) ?? hw;
	return {
		enabled: qos.is_truthy(sec.enabled ?? '0'),
		online_only: qos.is_truthy(sec.online_only ?? '0'),
		max_auto: max_auto > hw ? hw : max_auto
	};
};

/* Created by auto monitor and not edited by the user since. */
export function is_auto(sec) {
	return sec != null && qos.is_truthy(sec.auto ?? '0');
};

/* "Exclude from auto disable". */
export function is_keep(sec) {
	return sec != null && qos.is_truthy(sec.keep ?? '0');
};

/* Switched off by auto monitor (not by the user), so it may be switched on again. */
export function is_standby(sec) {
	return sec != null && !qos.is_truthy(sec.enabled ?? '1') &&
		(qos.is_truthy(sec.am_off ?? '0') || is_auto(sec));
};

/*
 * True when a scan cannot change anything, so the neighbor table need not be
 * read: offline eviction is off and every device slot is already in use.
 */
export function is_idle(sections, cfg, now_tm) {
	if (cfg.online_only)
		return false;
	let used = 0;
	let evictable = 0;
	for (let s in (sections || [])) {
		let r = qos.normalize_host_rule(s, now_tm);
		if (!r.effective_active || r.action != 'limit')
			continue;
		used++;
		if (!is_keep(s))
			evictable++;
	}
	return used == cfg.max_auto || (used > cfg.max_auto && !evictable);
};

/*
 * opts: { sections, online: {mac: name}, leased: {mac}, max_auto, online_only,
 *         hw_entries, hw_vmeters, now_tm }
 * returns: { add: [{mac,name,enabled}], update: [{id,enabled}], remove: [id], cap, active, standby }
 *
 * online = neighbor REACHABLE; only these are added or switched back on
 * leased = MAC has a DHCP lease
 *
 * Every active rate-limit/monitor rule takes one of `max_auto` device slots. Rules
 * flagged keep=1 are never changed; silent-block rules, rules the user switched
 * off and rules outside their schedule are ignored.
 */
export function plan(opts) {
	let online = opts.online || {};
	let leased = opts.leased || {};
	let hw = opts.hw_entries || qos.HOSTPOL_MAX_ENTRIES;
	let cap = opts.max_auto ?? hw;
	if (cap > hw)
		cap = hw;
	let max_vm = opts.hw_vmeters || qos.HOSTPOL_MAX_VMETERS;

	let is_online = (mac) => exists(online, mac);
	/* Disable rank: 0 = no lease, 1 = leased, 2 = REACHABLE. */
	let rank = (mac) => exists(online, mac) ? 2 : (exists(leased, mac) ? 1 : 0);

	/* MACs owned by a user rule: an auto rule for the same device is redundant. */
	let user_macs = {};
	for (let s in (opts.sections || [])) {
		let mac = qos.normalize_mac(s.mac);
		if (mac != null && !is_auto(s))
			user_macs[mac] = true;
	}

	let remove = [];
	let cands = [];
	let known = {};
	let used = 0;
	let vm = 0;
	let order = 0;
	for (let s in (opts.sections || [])) {
		let mac = qos.normalize_mac(s.mac);
		if (is_auto(s) && (mac == null || exists(user_macs, mac) || exists(known, mac))) {
			push(remove, s['.name']);
			continue;
		}
		if (mac == null)
			continue;
		known[mac] = true;

		let was = qos.is_truthy(s.enabled ?? '1');
		if (!was && !is_standby(s))
			continue;
		let r = qos.normalize_host_rule({ ...s, enabled: '1' }, opts.now_tm);
		if (!r.effective_active || r.action != 'limit')
			continue;
		let need = (r.ingress_kbps > 0 ? 1 : 0) + (r.egress_kbps > 0 ? 1 : 0);
		if (is_keep(s)) {
			if (was) {
				used++;
				vm += need;
			}
			continue;
		}
		if (was)
			vm += need;
		push(cands, { id: s['.name'], mac, was, on: was, need, auto: is_auto(s),
			online: is_online(mac), rank: rank(mac), order: order++ });
	}
	for (let mac in sort(keys(online))) {
		if (qos.normalize_mac(mac) != mac || exists(known, mac))
			continue;
		known[mac] = true;
		push(cands, { id: null, mac, name: online[mac], was: false, on: false, need: 0,
			auto: true, online: true, rank: 2, order: order++ });
	}

	used += length(filter(cands, (c) => c.on));

	/* Disable order when over the cap: no lease, leased, online; auto-created first. */
	let holders = sort(filter(cands, (c) => c.on), (a, b) => {
		if (a.rank != b.rank)
			return a.rank - b.rank;
		if (a.auto != b.auto)
			return a.auto ? -1 : 1;
		return b.order - a.order;
	});

	let turn_off = (c) => { c.on = false; used--; vm -= c.need; };
	let turn_on = (c) => {
		if (used >= cap || vm + c.need > max_vm)
			return;
		c.on = true;
		used++;
		vm += c.need;
	};

	/* 1. Over the cap (cap lowered, or the user added rules). */
	for (let c in holders) {
		if (used <= cap)
			break;
		turn_off(c);
	}

	/* 2. Fill free slots with devices confirmed online. */
	for (let c in cands)
		if (!c.on && c.online)
			turn_on(c);

	/*
	 * 3. Full with online devices queued. First disable every non-REACHABLE rule
	 * without a DHCP lease; if that is not enough, every non-REACHABLE rule.
	 */
	if (opts.online_only) {
		/* Only devices that a free slot would really help (limiters permitting). */
		let waiting = () => length(filter(cands, (c) => !c.on && c.online && vm + c.need <= max_vm));
		for (let max_rank in [0, 1]) {
			if (!waiting())
				break;
			for (let c in holders)
				if (c.on && c.rank <= max_rank)
					turn_off(c);
			for (let c in cands)
				if (!c.on && c.online)
					turn_on(c);
		}
	}

	/* 4. Bound UCI growth: forget the longest-offline auto-created standby devices. */
	let excess = length(filter(cands, (c) => c.auto)) - MAX_AUTO_RULES;
	if (excess > 0) {
		let idle = sort(filter(cands, (c) => c.auto && !c.on && c.rank < 2), (a, b) => a.rank - b.rank);
		for (let i = 0; i < length(idle) && i < excess; i++)
			idle[i].drop = true;
	}

	let add = [];
	let update = [];
	let standby = 0;
	let autos = 0;
	for (let c in cands) {
		if (c.drop) {
			if (c.id != null)
				push(remove, c.id);
			continue;
		}
		if (c.auto && ++autos > MAX_AUTO_RULES && c.id == null && !c.on)
			continue;
		if (c.id == null)
			push(add, { mac: c.mac, name: c.name || '', enabled: c.on });
		else if (c.on != c.was)
			push(update, { id: c.id, enabled: c.on });
		if (!c.on)
			standby++;
	}

	return { add, update, remove, cap, active: used, standby };
};
