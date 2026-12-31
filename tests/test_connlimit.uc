// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 coffeelb
'use strict';

import { readfile, unlink, writefile } from 'fs';
import * as cl from 'rtl9617c.qos_v2_connlimit';

let passed = 0;

function assert(cond, msg) {
	if (!cond) {
		warn(`FAIL: ${msg}\n`);
		exit(1);
	}
	passed++;
}

function assert_eq(got, exp, msg) {
	if (got !== exp) {
		warn(`FAIL: ${msg}: got=${got} exp=${exp}\n`);
		exit(1);
	}
	passed++;
}

/* 1. Normalization helpers */
assert(cl.truthy('1') && cl.truthy('true') && cl.truthy('YES') && cl.truthy(true), 'truthy true cases');
assert(!cl.truthy('0') && !cl.truthy('false') && !cl.truthy('') && !cl.truthy(null), 'truthy false cases');

assert_eq(cl.norm_mac(' AA:BB:CC:11:22:33 '), 'aa:bb:cc:11:22:33', 'norm_mac valid uppercase');
assert_eq(cl.norm_mac('aa:bb:cc:11:22'), null, 'norm_mac rejects short MAC');
assert_eq(cl.norm_mac('gg:bb:cc:11:22:33'), null, 'norm_mac rejects non-hex');

assert_eq(cl.norm_proto('TCP'), 'tcp', 'norm_proto tcp');
assert_eq(cl.norm_proto('udp'), 'udp', 'norm_proto udp');
assert_eq(cl.norm_proto('icmp'), 'all', 'norm_proto defaults to all');
assert_eq(cl.proto_num('all'), 0, 'proto_num all');
assert_eq(cl.proto_num('tcp'), 1, 'proto_num tcp');
assert_eq(cl.proto_num('udp'), 2, 'proto_num udp');

assert_eq(cl.norm_limit('0', 500), 0, 'norm_limit preserves 0');
assert_eq(cl.norm_limit('2000', 500), 2000, 'norm_limit valid');
assert_eq(cl.norm_limit('99999', 500), 65535, 'norm_limit clamps upper');
assert_eq(cl.norm_limit('-5', 500), 500, 'norm_limit rejects negative');
assert_eq(cl.norm_limit('', 500), 500, 'norm_limit rejects empty');

assert_eq(cl.norm_id('r_aabbcc112233'), 'r_aabbcc112233', 'norm_id valid');
assert_eq(cl.norm_id('bad-id;rm'), null, 'norm_id rejects shell chars');

assert_eq(cl.norm_ifs(' br-lan, br-guest  eth0.2 ', ','), 'br-lan,br-guest,eth0.2', 'norm_ifs comma');
assert_eq(cl.norm_ifs('br-lan,br-iot', ' '), 'br-lan br-iot', 'norm_ifs space');
assert_eq(cl.norm_ifs('a b c d e f', ','), 'a,b,c,d', 'norm_ifs caps at 4');
assert_eq(cl.norm_ifs('!!! ;rm', ','), 'br-lan', 'norm_ifs fallback');

/* 2. /proc/rtl9617c_connlimit/stats parser */
let empty_ps = cl.parse_proc_stats(null);
assert_eq(empty_ps.tracked, 0, 'parse_proc_stats null tracked');
assert_eq(empty_ps.total_drops, 0, 'parse_proc_stats null drops');

let sample_stats =
	'enabled=1 global_en=1 global_limit=500 global_proto=0 exclude_dns=1 tracked=2410 total_drops=12862 lan_ifs=br-lan\n' +
	'mac=aa:bb:cc:00:11:22 mode=1 limit=2000 proto=0 active=1842 drops=12468\n' +
	'mac=00:11:32:99:88:77 mode=2 limit=0 proto=0 active=412 drops=0\n';
let ps = cl.parse_proc_stats(sample_stats);
assert_eq(ps.tracked, 2410, 'parse_proc_stats tracked');
assert_eq(ps.total_drops, 12862, 'parse_proc_stats total_drops');
assert_eq(ps.by_mac['aa:bb:cc:00:11:22'].active, 1842, 'parse_proc_stats active');
assert_eq(ps.by_mac['aa:bb:cc:00:11:22'].drops, 12468, 'parse_proc_stats drops');
assert_eq(ps.by_mac['00:11:32:99:88:77'].mode, 2, 'parse_proc_stats whitelist mode');

/* 3. Atomic apply / stop / clear payload generation */
let payload = cl.build_apply_payload(
	{ enabled: '1', global_enabled: '1', global_limit: '500', global_proto: 'all', exclude_dns: '1', lan_ifname: 'br-lan br-guest' },
	[
		{ enabled: '1', mac: 'AA:BB:CC:00:11:22', mode: 'limit', max_conn: '2000', proto: 'tcp' },
		{ enabled: '1', mac: '00:11:32:99:88:77', mode: 'whitelist', max_conn: '999', proto: 'udp' },
		{ enabled: '0', mac: '11:22:33:44:55:66', mode: 'limit', max_conn: '100', proto: 'all' },
		{ enabled: '1', mac: 'invalid-mac', mode: 'limit', max_conn: '100', proto: 'all' },
		{ enabled: '1', mac: '22:33:44:55:66:77', mode: 'limit', max_conn: '0', proto: 'all' }
	]
);
let expected_payload =
	'begin_rules\n' +
	'rule aa:bb:cc:00:11:22 1 2000 1\n' +
	'rule 00:11:32:99:88:77 2 0 2\n' +
	'end_rules\n' +
	'global 1 1 500 0 1 br-lan,br-guest\n';
assert_eq(payload, expected_payload, 'build_apply_payload atomic transaction');
assert_eq(cl.build_stop_payload(), 'global 0 0 0 0 1 br-lan\nreset_rules\n', 'build_stop_payload');
assert_eq(cl.build_clear_payload(), 'clear_drops\n', 'build_clear_payload');

/* 4. write_proc_file flush/close verification */
let tmp_path = (ARGV[0] || '/tmp/test_connlimit_proc.tmp');
writefile(tmp_path, '');
assert(cl.write_proc_file(tmp_path, payload), 'write_proc_file succeeds on writable file');
assert_eq(readfile(tmp_path), payload, 'write_proc_file wrote full payload');
unlink(tmp_path);
assert(!cl.write_proc_file('/nonexistent/rtl9617c_connlimit/config', payload), 'write_proc_file returns false when missing');

print(`test_connlimit.uc: PASS (${passed} assertions)\n`);
