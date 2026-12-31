// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 coffeelb
// Shared helpers for RTL9617C O(1) bidirectional per-MAC connection limiter.
'use strict';

import { access, open } from 'fs';

export const PROC_CFG = '/proc/rtl9617c_connlimit/config';
export const PROC_STATS = '/proc/rtl9617c_connlimit/stats';
export const APPLY_BIN = '/usr/libexec/rtl9617c-connlimit-apply';

export function truthy(v) {
	let s = lc(trim('' + (v ?? '')));
	return (s == '1' || s == 'true' || s == 'yes' || s == 'on');
};

export function norm_mac(v) {
	let s = lc(trim('' + (v ?? '')));
	return match(s, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/) ? s : null;
};

export function norm_proto(v) {
	let s = lc(trim('' + (v ?? 'all')));
	return (s == 'tcp' || s == 'udp') ? s : 'all';
};

export function proto_num(v) {
	let s = norm_proto(v);
	return s == 'tcp' ? 1 : (s == 'udp' ? 2 : 0);
};

export function norm_limit(v, def) {
	let n = int(v);
	if (!(n >= 0))
		return def;
	return n > 65535 ? 65535 : n;
};

export function norm_id(v) {
	let s = trim('' + (v ?? ''));
	return match(s, /^[a-zA-Z0-9_]+$/) ? s : null;
};

export function norm_ifs(raw, sep) {
	let out = [];
	for (let p in split(trim('' + (raw ?? 'br-lan')), /[ \t\r\n,]+/)) {
		if (match(p, /^[a-zA-Z0-9._-]+$/) && length(p) <= 15)
			push(out, p);
		if (length(out) >= 4)
			break;
	}
	return length(out) ? join(sep || ' ', out) : 'br-lan';
};

export function parse_proc_stats(txt) {
	let out = { tracked: 0, total_drops: 0, by_mac: {} };
	if (!txt)
		return out;
	for (let line in split(txt, '\n')) {
		let m;
		if ((m = match(line, /^enabled=.*tracked=([0-9]+)\s+total_drops=([0-9]+)/))) {
			out.tracked = +m[1];
			out.total_drops = +m[2];
		} else if ((m = match(line, /^mac=([0-9a-f:]{17})\s+mode=([0-9]+)\s+limit=([0-9]+)\s+proto=([0-9]+)\s+active=([0-9]+)\s+drops=([0-9]+)/))) {
			out.by_mac[m[1]] = { mode: +m[2], limit: +m[3], proto: +m[4], active: +m[5], drops: +m[6] };
		}
	}
	return out;
};

export function build_apply_payload(g, rules) {
	g = g || {};
	let lines = ['begin_rules'];
	let en = truthy(g.enabled ?? '0') ? 1 : 0;
	let gen = truthy(g.global_enabled ?? '1') ? 1 : 0;
	let glim = norm_limit(g.global_limit ?? '500', 500);
	let gproto = proto_num(g.global_proto ?? 'all');
	let edns = truthy(g.exclude_dns ?? '1') ? 1 : 0;
	let ifs = norm_ifs(g.lan_ifname ?? 'br-lan', ',');

	for (let s in (rules || [])) {
		if (!s || !truthy(s.enabled ?? '1'))
			continue;
		let mac = norm_mac(s.mac);
		if (!mac)
			continue;
		let rmode = (lc(trim('' + (s.mode ?? 'limit'))) == 'whitelist') ? 2 : 1;
		let rlim = rmode == 2 ? 0 : norm_limit(s.max_conn ?? '300', 300);
		if (rmode == 1 && rlim < 1)
			continue;
		push(lines, `rule ${mac} ${rmode} ${rlim} ${proto_num(s.proto ?? 'all')}`);
	}

	push(lines, 'end_rules');
	push(lines, `global ${en} ${gen} ${glim} ${gproto} ${edns} ${ifs}`);
	return join('\n', lines) + '\n';
};

export function build_stop_payload() {
	return 'global 0 0 0 0 1 br-lan\nreset_rules\n';
};

export function build_clear_payload() {
	return 'clear_drops\n';
};

export function write_proc_file(path, payload) {
	if (!access(path, 'w'))
		return false;
	let fd = open(path, 'w');
	if (!fd)
		return false;
	let n = fd.write(payload);
	let fl = (n != null && n >= 0) ? fd.flush() : null;
	let cl = fd.close();
	return (n != null && n >= 0 && fl != null && cl != null);
};
