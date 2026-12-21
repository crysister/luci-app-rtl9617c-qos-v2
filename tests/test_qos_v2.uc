#!/usr/bin/ucode
// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';

import { readfile } from 'fs';
import * as q from 'rtl9617c.qos_v2';
import * as probe from 'rtl9617c.qos_v2_probe';

let passed = 0, failed = 0;

function assert_eq(name, actual, expected) {
	if (actual === expected) {
		passed++;
	} else {
		failed++;
		warn(`FAIL [${name}]: expected ${sprintf('%J', expected)}, got ${sprintf('%J', actual)}\n`);
	}
}

function assert_true(name, cond) {
	if (cond) {
		passed++;
	} else {
		failed++;
		warn(`FAIL [${name}]: condition false\n`);
	}
}

/* 1. IPv6 dynamic prefix suffix mask & standard IP validation */
let v6s = q.normalize_ip_v2('::1234/::ffff:ffff:ffff:ffff');
assert_true('ipv6_suffix_valid', v6s != null && v6s.family == 'ip6' && v6s.value == '::1234' && v6s.mask == '::ffff:ffff:ffff:ffff');
assert_eq('ipv6_suffix_invalid', q.normalize_ip_v2('::1234/notamask'), null);
let v4s = q.normalize_ip_v2('192.168.2.88/32');
assert_true('ipv4_cidr_valid', v4s != null && v4s.family == 'ip' && v4s.value == '192.168.2.88/32');

/* 2. Port exclusion syntax (!=80,443 & !80) */
let p_excl = q.format_port_expr_v2('!=80,443');
assert_true('port_excl_valid', p_excl != null && p_excl.negate == true && p_excl.expr == '{ 80, 443 }');
let p_excl2 = q.format_port_expr_v2('!53');
assert_true('port_excl_single', p_excl2 != null && p_excl2.negate == true && p_excl2.expr == '53');
let p_inc = q.format_port_expr_v2('3074,27015-27050');
assert_true('port_incl_range', p_inc != null && p_inc.negate == false && p_inc.expr == '{ 3074, 27015-27050 }');
assert_eq('port_invalid', q.format_port_expr_v2('!=99999'), null);

/* 3. OpenAppFilter (feature.cfg) parser & transactional DPI compiler */
let oaf_sample = join('\n', [
	'# class Mobile Games @Q6',
	'20001:HonorOfKings:[udp:10000-10150:::00:33|01:66],[tcp:443::sg.pvp.qq.com:] @Q6',
	'22001:Douyin:[tcp:443:/video:douyinvod.com:] @Q4',
	'29001:Thunder:[tcp:3076-3080:::] @cos=0'
]);
let oaf = q.parse_oaf_config(oaf_sample, 5);
assert_eq('oaf_warnings_zero', length(oaf.warnings), 0);
assert_eq('oaf_doms_count', length(oaf.doms), 2);
assert_eq('oaf_sigs_count', length(oaf.sigs), 3);
assert_eq('oaf_byte_sig_cos', oaf.sigs[0].cos, 6);
assert_eq('oaf_byte_sig_bytes', oaf.sigs[0].bytes, '00:33|01:66');
assert_eq('oaf_uri_hex', oaf.sigs[1].lit_hex, '2f766964656f');
assert_eq('oaf_thunder_cos', oaf.sigs[2].cos, 0);

let dpi_pay = q.build_dpi_rules_payload(true, [], null, oaf_sample, ['192.168.2.88', '2408:8207::1/128']);
assert_true('dpi_begin', index(dpi_pay.payload, 'begin\n') == 0);
assert_true('dpi_commit', index(dpi_pay.payload, '\ncommit\n') > 0);
assert_eq('dpi_dom_count', dpi_pay.dom_count, 2);
assert_eq('dpi_sig_count', dpi_pay.sig_count, 3);
assert_eq('dpi_exempt_count', dpi_pay.exempt_count, 2);
assert_true('dpi_has_sni_dom', index(dpi_pay.payload, 'dom 6 oaf_20001 HonorOfKings sg.pvp.qq.com') >= 0);
assert_true('dpi_has_byte_sig', index(dpi_pay.payload, 'sig 6 oaf_20001 HonorOfKings 17 10000 10150 0 0 00:33|01:66 -') >= 0);

let oaf_unclosed = q.parse_oaf_config('20002:Mixed:[tcp:443::first.example.com:],[udp:5244::second.example.com:],[udp:53', 5);
assert_eq('oaf_keeps_both_closed_blocks', length(oaf_unclosed.doms), 2);
assert_eq('oaf_unclosed_warning', oaf_unclosed.warnings[0], "Line 1: unclosed '[' bracket");

/* 4. v2 nftables generator (DSCP scrub, manual pin, console boost, IPv6 suffix, DPI sync, pure ACK, web jhash) */
let nft = q.build_nft_rules_v2(
	true,
	[{ '.name': 'v6_game', enabled: '1', cos: '6', src_ip: '::1234/::ffff:ffff:ffff:ffff', proto: 'udp', dst_port: '!=80,443' }],
	{ enabled: '1', dscp_scrub_wan: '1', pure_ack_boost: '1', pure_ack_cos: '6', web_jhash: '1', small_pkt_prio: '1', default_cos: '2' },
	[], null, { enabled: '1' },
	[{ '.name': 'ps5', enabled: '1', ip: '192.168.2.88', cos: '6' }]
);
assert_eq('nft_warnings_zero', length(nft.warnings), 0);
assert_true('nft_dscp_scrub', index(nft.content, 'ip dscp set 0') >= 0);
assert_true('nft_manual_q6', index(nft.content, 'ct mark & 0x1f000000 == 0x1e000000') >= 0);
assert_true('nft_console_excl', index(nft.content, 'udp dport != { 80, 443 }') >= 0);
assert_true('nft_ipv6_suffix', index(nft.content, 'ip6 saddr & ::ffff:ffff:ffff:ffff == ::1234') >= 0);
assert_true('nft_dpi_q0', index(nft.content, 'ct mark & 0x0f000000 == 0x08000000') >= 0);
assert_true('nft_pure_ack', index(nft.content, 'tcp flags & (fin | syn | rst | psh | ack) == ack meta length <= 80') >= 0);
assert_true('nft_web_jhash', index(nft.content, 'jhash ip saddr . ip daddr . tcp sport . tcp dport mod 3') >= 0);

/* 5. Conntrack + DPI + MAC merger */
let dpi_fl = q.parse_dpi_flows('4\t6\t192.168.2.129\t51234\t1.2.3.4\t443\t4\ttls_sni\toaf_22001\tDouyin_Video\tdouyinvod.com\t12\t15000\t120\t0x11\t3\n');
let ct_raw = 'ipv4     2 tcp      6 432000 ESTABLISHED src=192.168.2.129 dst=1.2.3.4 sport=51234 dport=443 packets=120 bytes=9000 src=1.2.3.4 dst=192.168.2.129 sport=443 dport=51234 packets=240 bytes=340000 [ASSURED] [OFFLOAD] mark=2348810240 zone=0 use=2\n';
let merged = q.parse_conntrack_lines(ct_raw, dpi_fl.by_key, { '192.168.2.129': 'aa:bb:cc:dd:ee:ff' }, 50);
assert_eq('ct_merged_len', length(merged), 1);
assert_eq('ct_merged_cos', merged[0].cos, 4);
assert_eq('ct_merged_offloaded', merged[0].offloaded, true);
assert_eq('ct_merged_host', merged[0].host, 'douyinvod.com');
assert_eq('ct_merged_app', merged[0].app_name, 'Douyin_Video');
assert_eq('ct_merged_mac', merged[0].mac, 'aa:bb:cc:dd:ee:ff');
assert_eq('ct_merged_bytes', merged[0].bytes_total, 349000);

/* 6. Silicon parity checks (WRED descending curves, DoS syn1024 guard, Host Policing diff) */
let wred_cmds = q.build_wred_commands(true, { wred_enabled: '1', wred_profile: '1', wred_ecn: '1' });
assert_true('wred_ctrl_ecn', index(join('\n', wred_cmds), 'wred-ctrl 1 1') >= 0);
let dos_plan = q.build_dos_plan(true, { dos_enabled: '1' });
assert_true('dos_syn1024_safe_off', index(join('\n', dos_plan.dos_cmds), 'type syn1024 off') >= 0);
let hp_cmds = q.diff_hostpol_commands([], { 'aa:bb:cc:dd:ee:01': { mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: 10000, egress_kbps: 50000 } }, [{ mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: 10000, egress_kbps: 50000 }]);
assert_eq('hostpol_add_cmd', hp_cmds[0], 'add aa:bb:cc:dd:ee:01 10000 50000');

/* 7. App Signature Catalog CRUD, batch import, and UTF-8 Chinese DPI app_name preservation */
let cat_sample = {
	version: 'test-v2',
	source: 'Test',
	categories: [{ id: 'mobile_game', name: 'Mobile Games', default_cos: 6, desc: '', count: 1 }],
	apps: [{ id: '12019', name: '王者荣耀', cat: 'mobile_game', domains: ['pvp.qq.com'], tcp: ['31003'], udp: ['17005'] }],
	by_id: { '12019': { id: '12019', name: '王者荣耀', cat: 'mobile_game', domains: ['pvp.qq.com'], tcp: ['31003'], udp: ['17005'] } },
	by_cat: { 'mobile_game': [{ id: '12019', name: '王者荣耀', cat: 'mobile_game', domains: ['pvp.qq.com'], tcp: ['31003'], udp: ['17005'] }] }
};
let dpi_cn = q.build_dpi_rules_payload(true, [{ enabled: '1', match_type: 'category', category: 'mobile_game', cos: '6' }], cat_sample, '', []);
assert_true('dpi_utf8_cn_name', index(dpi_cn.payload, 'dom 6 cat_12019 王者荣耀 pvp.qq.com') >= 0);

let imp_res = q.parse_batch_import('voice_meeting | 测试会议 | meet.test.cn;rtc.test.cn | 8801 | 8801-8810\n', { format: 'auto', mode: 'merge' }, cat_sample);
assert_true('catalog_batch_import_ok', imp_res.ok === true && imp_res.added == 1 && imp_res.total_apps == 2);
let up_res = q.upsert_catalog_app(imp_res.catalog_doc, { id: 'c_custom1', name: '自定义应用', cat: 'custom', domains: 'DOMAIN-SUFFIX,app.example.cn\n*.cdn.example.cn', tcp: '443', udp: '' }, '');
assert_true('catalog_upsert_ok', up_res.ok === true && length(up_res.catalog_doc.apps) == 3);
let del_res = q.delete_catalog_app(up_res.catalog_doc, 'c_custom1');
assert_true('catalog_delete_ok', del_res.ok === true && length(del_res.catalog_doc.apps) == 2);

/* 8. Fast domain normalizer, te_flow prefix parser, and WRED idempotency matcher */
assert_eq('dom_basic', q.normalize_domain('GAME.SteamPowered.COM.'), 'game.steampowered.com');
assert_eq('dom_clash', q.normalize_domain('DOMAIN-SUFFIX,*.pvp.qq.com'), 'pvp.qq.com');
assert_eq('dom_url', q.normalize_domain('https://api.example.com:8443/v1'), 'api.example.com');
assert_eq('dom_short', q.normalize_domain('a.b'), 'a.b');
assert_eq('dom_bad_dash', q.normalize_domain('-bad.example.com'), null);
assert_eq('dom_bad_dash2', q.normalize_domain('bad-.example.com'), null);
assert_eq('dom_bad_dots', q.normalize_domain('a..b.com'), null);
assert_eq('dom_bad_char', q.normalize_domain('bad_host.example.com'), null);
assert_eq('dom_ok_63', q.normalize_domain('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com'), 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com');
assert_eq('dom_bad_64', q.normalize_domain('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com'), null);

let tf_lines = [
	'te_flow: dev=4f4300000.ethernet',
	'group64_ready=1 group_cfg_depth=0',
	'flow_slots=97/256 group_slots=1/64',
	'pie_wred_port_en= ffffffff ffffffff ffffffff ffffffff',
	'l3_glb_ctrl=0x0000000c (wred_en=1 ecn=0)',
	'wred_ctrl=0x00000120 (fast_decay=0 weight=2 sel_worst=1 mark_ecn=0 arb_ecn=0)',
	'te_pm: pkts=100 pol_drop=1 tail_drop=2 wred_y_drop=3 wred_g_drop=4 ce_mark=5',
	'flow[5] cir=10000kbps pir=20000kbps cbs=2048 pbs=4095',
	'flow[160] cir=32768523kbps pir=32768523kbps cbs=4095 pbs=4095',
	'group[2] cir=5000kbps pir=10000kbps cbs=1024 pbs=2048'
];
for (let qid = 0; qid < 64; qid++) {
	let off = (qid < 16) ? 0 : ((qid < 24) ? 3 : 6);
	let b = off + 2;
	let p = off + 1;
	push(tf_lines, `wred-sel[${qid}] 00000000 00000000 fields=${b},${b},${p},${p},${p},0,0,0`);
}
push(tf_lines, 'dos_enabled=1 dos_flood_l3=12 dos_flood_l2=3');
let tf_parsed = q.parse_te_flow(join('\n', tf_lines));
assert_eq('tf_flow_slots', tf_parsed.flow_slots_used, 1);
assert_eq('tf_flow_len', length(tf_parsed.flow_policers), 1);
assert_eq('tf_group_len', length(tf_parsed.group_policers), 1);
assert_eq('tf_wred_len', length(tf_parsed.wred_queues), 64);
assert_eq('tf_dos_en', tf_parsed.dos_enabled, true);
assert_eq('wred_match_yes', q.wred_matches_live(tf_parsed, true, { wred_enabled: '1', wred_profile: '1', wred_ecn: '0' }), true);
assert_eq('wred_match_no_prof', q.wred_matches_live(tf_parsed, true, { wred_enabled: '1', wred_profile: '2', wred_ecn: '0' }), false);
assert_eq('wred_match_no_ecn', q.wred_matches_live(tf_parsed, true, { wred_enabled: '1', wred_profile: '1', wred_ecn: '1' }), false);
assert_eq('wred_match_no_off', q.wred_matches_live(tf_parsed, false, { wred_enabled: '1' }), false);

/* 9. Rule Hit Drill-Down parsers & builder (all 6 rule kinds + OAF overlap + port match) */
let nft_set_raw = '{"nftables":[{"set":{"name":"rtl9617c_qos_v2_app_c4_v4","elem":[{"elem":{"val":"111.63.135.42","expires":43100}},{"elem":{"val":"36.152.44.95","expires":1200}}]}}]}';
let set_p = q.parse_nft_set_elements(nft_set_raw, 10);
assert_eq('set_elem_total', set_p.total, 2);
assert_eq('set_elem_top_ip', set_p.items[0].ip, '111.63.135.42');
assert_eq('set_elem_top_exp', set_p.items[0].expires, 43100);

let nft_chain_raw = join('\n', [
	'table inet fw4 {',
	'\tchain rtl9617c_qos_v2_mangle {',
	'\t\tip daddr @rtl9617c_qos_v2_app_c4_v4 ct mark set ct mark | 0x80000000 counter packets 15 bytes 12000 meta priority set 0:4 return comment "rtl9617c-qos-v2:__app_dom_c4"',
	'\t\tct mark & 0x0f000000 == 0x0c000000 counter packets 42 bytes 88000 meta priority set 0:4 return comment "rtl9617c-qos-v2:__dpi_q4"',
	'\t\tudp dport { 17005, 10000-10150 } ct mark set ct mark | 0x80000000 counter packets 99 bytes 45000 meta priority set 0:6 return comment "rtl9617c-qos-v2:__app_cfg_mg"',
	'\t\tip saddr 192.168.2.88 udp dport != { 80, 443 } ct mark set ct mark | 0x80000000 counter packets 34 bytes 11000 meta priority set 0:6 return comment "rtl9617c-qos-v2:__console_ps5"',
	'\t\ttcp dport 22 ct mark set ct mark | 0x80000000 counter packets 21 bytes 3200 meta priority set 0:5 return comment "rtl9617c-qos-v2:cfg_ssh"',
	'\t}',
	'}'
]);
let nft_det = q.parse_nft_mangle_rules_detail(nft_chain_raw);
assert_eq('nft_det_dom_c4_cnt', length(nft_det['__app_dom_c4'] || []), 1);
assert_eq('nft_det_dom_c4_pkts', nft_det['__app_dom_c4'][0].packets, 15);
assert_eq('nft_det_app_mg_pkts', nft_det['__app_cfg_mg'][0].packets, 99);

let drill_cat = {
	categories: [
		{ id: 'video_live', name: 'Video & Live', default_cos: 4, desc: '', count: 2 },
		{ id: 'mobile_game', name: 'Mobile Games', default_cos: 6, desc: '', count: 1 }
	],
	apps: [
		{ id: '04001', name: '抖音', cat: 'video_live', domains: ['douyinvod.com', 'byteimg.com'], tcp: [], udp: [] },
		{ id: '04002', name: '哔哩哔哩', cat: 'video_live', domains: ['bilibili.com'], tcp: [], udp: [] },
		{ id: '12019', name: '王者荣耀', cat: 'mobile_game', domains: ['pvp.qq.com'], tcp: ['31003'], udp: ['17005'] }
	],
	by_id: {
		'04001': { id: '04001', name: '抖音', cat: 'video_live', domains: ['douyinvod.com', 'byteimg.com'], tcp: [], udp: [] },
		'04002': { id: '04002', name: '哔哩哔哩', cat: 'video_live', domains: ['bilibili.com'], tcp: [], udp: [] },
		'12019': { id: '12019', name: '王者荣耀', cat: 'mobile_game', domains: ['pvp.qq.com'], tcp: ['31003'], udp: ['17005'] }
	},
	by_cat: {
		'video_live': [
			{ id: '04001', name: '抖音', cat: 'video_live', domains: ['douyinvod.com', 'byteimg.com'], tcp: [], udp: [] },
			{ id: '04002', name: '哔哩哔哩', cat: 'video_live', domains: ['bilibili.com'], tcp: [], udp: [] }
		],
		'mobile_game': [
			{ id: '12019', name: '王者荣耀', cat: 'mobile_game', domains: ['pvp.qq.com'], tcp: ['31003'], udp: ['17005'] }
		]
	}
};
let drill_dpi_apps = [
	{ app_id: 'oaf_22001', app_name: 'Douyin', cos: 4, source: 'tls_sni', hits: 35, bytes: 27908 },
	{ app_id: 'cat_04001', app_name: '抖音', cos: 4, source: 'tls_sni', hits: 32, bytes: 34648 },
	{ app_id: 'oaf_29001', app_name: 'Thunder', cos: 0, source: 'oaf_bytes', hits: 2, bytes: 900 }
];
let drill_dpi_flows = q.parse_dpi_flows(join('\n', [
	'4\t6\t192.168.2.129\t51234\t111.63.135.42\t443\t4\ttls_sni\toaf_22001\tDouyin\tv13.douyinvod.com\t12\t15000\t120\t0x11\t3',
	'4\t6\t192.168.2.129\t51235\t111.63.135.43\t443\t4\ttls_sni\tcat_04001\t抖音\tp3.byteimg.com\t20\t22000\t140\t0x11\t5',
	'4\t17\t192.168.2.88\t40001\t8.8.8.8\t17005\t6\tnone\t-\t-\t-\t50\t40000\t200\t0x01\t1',
	'4\t6\t192.168.2.10\t55555\t1.1.1.1\t22\t5\tnone\t-\t-\t-\t10\t2000\t10\t0x01\t2',
	'4\t17\t192.168.2.20\t60000\t5.5.5.5\t6881\t0\tbt_dpi\t-\t-\t-\t80\t90000\t50\t0x03\t4'
]));
let drill_ct = [
	{ family: 4, proto: 'udp', proto_num: 17, src: '192.168.2.88', sport: 40001, dst: '8.8.8.8', dport: 17005, mac: 'aa:bb:cc:dd:ee:88', cos: 6, source: 'none', app_id: '', app_name: '', host: '', pkts_total: 50, bytes_total: 40000, offloaded: true, bt: false, manual: false },
	{ family: 4, proto: 'tcp', proto_num: 6, src: '192.168.2.10', sport: 55555, dst: '1.1.1.1', dport: 22, mac: 'aa:bb:cc:dd:ee:10', cos: 5, source: 'none', app_id: '', app_name: '', host: '', pkts_total: 10, bytes_total: 2000, offloaded: false, bt: false, manual: false }
];
let drill_ctx = {
	dpi_status: { bt_hits: 3, bt_cos: 0, elephant_hits: 1, elephant_cos: 1, pps_guard_hits: 0, pps_guard_cos: 2, manual_overrides: 0 },
	dpi_apps: drill_dpi_apps,
	dpi_flows: drill_dpi_flows,
	ct_flows: drill_ct,
	ip_to_mac: { '192.168.2.129': 'aa:bb:cc:dd:ee:29' },
	nft_by_key: nft_det,
	catalog: drill_cat,
	oaf_parsed: oaf
};

/* 9a. app_dom Q4 */
let d_dom = q.build_rule_hits_detail({ kind: 'app_dom', id: '4', cos: 4 }, { ...drill_ctx, set_elems: { v4: set_p.items, v6: [], v4_total: 2, v6_total: 0 } });
assert_eq('drill_dom_ok', d_dom.ok, true);
assert_eq('drill_dom_dpi_hits', d_dom.summary.dpi_hits, 67);
assert_eq('drill_dom_nft_pkts', d_dom.summary.nft_packets, 57);
assert_eq('drill_dom_set_ip_active', d_dom.set_elems.v4[0].flows, 1);

/* 9b. app_rule category (video_live): detects cat_04001 AND overlapping OAF oaf_22001 */
let d_cat = q.build_rule_hits_detail({ kind: 'app_rule', id: 'cfg_vl', cos: 4 }, { ...drill_ctx, section: { '.name': 'cfg_vl', match_type: 'category', category: 'video_live', cos: '4' } });
assert_eq('drill_cat_ok', d_cat.ok, true);
assert_eq('drill_cat_apps_hit', d_cat.summary.dpi_apps_hit, 2);
assert_eq('drill_cat_dpi_hits', d_cat.summary.dpi_hits, 67);
assert_eq('drill_cat_oaf_overlap', d_cat.matched_apps[0].origin, 'oaf_overlap');
assert_eq('drill_cat_flows', d_cat.summary.flows_total, 2);

/* 9c. app_rule category (mobile_game): detects port-matched UDP/17005 flow */
let d_mg = q.build_rule_hits_detail({ kind: 'app_rule', id: 'cfg_mg', cos: 6 }, { ...drill_ctx, section: { '.name': 'cfg_mg', match_type: 'category', category: 'mobile_game', cos: '6' } });
assert_eq('drill_mg_ok', d_mg.ok, true);
assert_eq('drill_mg_port_apps', d_mg.summary.dpi_apps_hit, 1);
assert_eq('drill_mg_port_flows', d_mg.matched_apps[0].port_flows, 1);
assert_eq('drill_mg_nft_pkts', d_mg.summary.nft_packets, 99);

/* 9d. oaf */
let d_oaf = q.build_rule_hits_detail({ kind: 'oaf', id: 'oaf', cos: -1 }, drill_ctx);
assert_eq('drill_oaf_ok', d_oaf.ok, true);
assert_eq('drill_oaf_hits', d_oaf.summary.dpi_hits, 37);
assert_eq('drill_oaf_apps_hit', d_oaf.summary.dpi_apps_hit, 2);

/* 9e. dpi_dynamic */
let d_dyn = q.build_rule_hits_detail({ kind: 'dpi_dynamic', id: 'dpi_dynamic', cos: -1 }, drill_ctx);
assert_eq('drill_dyn_ok', d_dyn.ok, true);
assert_eq('drill_dyn_hits', d_dyn.summary.dpi_hits, 4);
assert_eq('drill_dyn_apps_hit', d_dyn.summary.dpi_apps_hit, 2);
assert_eq('drill_dyn_flows', d_dyn.summary.flows_total, 1);

/* 9f. console & classify */
let d_con = q.build_rule_hits_detail({ kind: 'console', id: 'ps5', cos: 6 }, { ...drill_ctx, section: { '.name': 'ps5', name: 'PS5', ip: '192.168.2.88', cos: '6', exclude_ports: '!=80,443' } });
assert_eq('drill_con_ok', d_con.ok, true);
assert_eq('drill_con_flows', d_con.summary.flows_total, 1);
assert_eq('drill_con_nft_pkts', d_con.summary.nft_packets, 34);

let d_cls = q.build_rule_hits_detail({ kind: 'classify', id: 'cfg_ssh', cos: 5 }, { ...drill_ctx, section: { '.name': 'cfg_ssh', name: 'SSH', proto: 'tcp', dst_port: '22', cos: '5' } });
assert_eq('drill_cls_ok', d_cls.ok, true);
assert_eq('drill_cls_flows', d_cls.summary.flows_total, 1);
assert_eq('drill_cls_nft_pkts', d_cls.summary.nft_packets, 21);

/* 10. Hardware Behavior Audit (L3TE POL2 64-slot MIBs, Audit-Only DPI, Ring Filter, Device Profiles) */
let audit_plan = q.build_audit_group_plan(
	[{ enabled: '1', match_type: 'app', app_id: '12019', cos: '6' }],
	drill_cat,
	oaf
);
assert_eq('audit_plan_cat_vl', audit_plan.cat_to_grp['video_live'], 7);
assert_eq('audit_plan_cat_mg', audit_plan.cat_to_grp['mobile_game'], 1);
assert_eq('audit_plan_oaf_slot', audit_plan.oaf_to_grp['oaf_22001'] >= 11 && audit_plan.oaf_to_grp['oaf_22001'] <= 24, true);
assert_eq('audit_plan_app_slot', audit_plan.app_to_grp['12019'] >= 11 && audit_plan.app_to_grp['12019'] <= 24, true);
assert_eq('audit_plan_other_lbl', audit_plan.labels['31'], 'other');

/* Audit-only DPI payload works even when QoS shaping is disabled (enabled=false, audit_enabled=true) */
let dpi_audit_only = q.build_dpi_rules_payload(false, [], drill_cat, '', [], true);
assert_eq('dpi_audit_only_doms', dpi_audit_only.dom_count, 4);
assert_eq('dpi_audit_only_cos255', index(dpi_audit_only.payload, 'dom 255 cat_04002 ') >= 0, true);
assert_eq('dpi_audit_only_grp7', index(dpi_audit_only.payload, 'bilibili.com 7\n') >= 0, true);

/* parse_dpi_apps supports 8th column audit_grp & -1 audit-only cos */
let apps8 = q.parse_dpi_apps('1\tcat_04002\tBilibili\t-1\tquic_sni\t12\t6400\t7\n');
assert_eq('apps8_len', length(apps8), 1);
assert_eq('apps8_cos', apps8[0].cos, -1);
assert_eq('apps8_grp', apps8[0].audit_grp, 7);

/* parse_conntrack_lines recognizes [HW_OFFLOAD] */
let ct_hw = q.parse_conntrack_lines(
	'ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.2.50 dst=1.2.3.4 sport=51000 dport=443 packets=10 bytes=2000 src=1.2.3.4 dst=10.0.0.1 sport=443 dport=51000 packets=20 bytes=8000 [HW_OFFLOAD] mark=0x88000000 use=2\n',
	{}, { '192.168.2.50': 'aa:bb:cc:dd:ee:50' }, 50
);
assert_eq('ct_hw_len', length(ct_hw), 1);
assert_eq('ct_hw_offloaded', ct_hw[0].offloaded, true);

/* parse_audit_mib */
let mib_raw = join('\n', [
	'audit_enabled=1 group64=1 policer_ready=1 pm_ready=1 pol2_cfg=0 pol1_dummy=0',
	'grp=7 pol2_ul=7 pol2_dl=39 ul_pkts=100 ul_bytes=500000 dl_pkts=800 dl_bytes=9500000 label=video_live',
	'grp=25 pol2_ul=25 pol2_dl=57 ul_pkts=50 ul_bytes=200000 dl_pkts=60 dl_bytes=300000 label=bt_dpi',
	'grp=11 pol2_ul=11 pol2_dl=43 ul_pkts=10 ul_bytes=10000 dl_pkts=20 dl_bytes=40000 label=oaf:Douyin'
]);
let mib = q.parse_audit_mib(mib_raw);
assert_eq('mib_avail', mib.available, true);
assert_eq('mib_enabled', mib.enabled, true);
assert_eq('mib_total_bytes', mib.total_bytes, 10550000);
assert_eq('mib_top_grp', mib.groups[0].grp, 7);
assert_eq('mib_by_label', mib.by_label['video_live'].dl_bytes, 9500000);

/* build_rule_hits_detail rolls up POL2 hardware bytes */
let d_cat_hw = q.build_rule_hits_detail({ kind: 'app_rule', id: 'cfg_vl', cos: 4 }, {
	...drill_ctx,
	audit_mib: mib,
	section: { '.name': 'cfg_vl', match_type: 'category', category: 'video_live', cos: '4' }
});
assert_eq('drill_hw_avail', d_cat_hw.summary.hw_available, true);
assert_eq('drill_hw_total', d_cat_hw.summary.hw_total_bytes, 10000000);
assert_eq('drill_hw_dl', d_cat_hw.summary.hw_dl_bytes, 9500000);

let d_dyn_hw = q.build_rule_hits_detail({ kind: 'dpi_dynamic', id: 'dpi_dynamic', cos: -1 }, { ...drill_ctx, audit_mib: mib });
assert_eq('drill_dyn_hw_total', d_dyn_hw.summary.hw_total_bytes, 500000);

let d_oaf_hw = q.build_rule_hits_detail({ kind: 'oaf', id: 'oaf', cos: -1 }, { ...drill_ctx, audit_mib: mib });
assert_eq('drill_oaf_hw_total', d_oaf_hw.summary.hw_total_bytes, 50000);

/* parse_audit_log, filter_audit_events, build_audit_device_profiles */
let log_raw = join('\n', [
	'102\t1700000200\t4\t17\t192.168.2.50\t51234\t111.63.1.2\t443\taa:bb:cc:dd:ee:50\t-1\tquic_sni\t7\tcat_04002\tBilibili\tupos.bilivideo.com\t1280',
	'101\t1700000100\t4\t6\t192.168.2.88\t51235\t1.1.1.1\t443\taa:bb:cc:dd:ee:88\t6\ttls_sni\t1\tcat_12019\tHonorOfKings\tpvp.qq.com\t512',
	'100\t1700000000\t4\t17\t192.168.2.50\t51236\t192.168.2.254\t53\taa:bb:cc:dd:ee:50\t7\taudit_dns\t0\t-\t-\texample.org\t72'
]);
let evs = q.parse_audit_log(log_raw, 100);
assert_eq('audit_log_len', length(evs), 3);
assert_eq('audit_log_seq0', evs[0].seq, 102);
assert_eq('audit_log_cos0', evs[0].cos, -1);

let f_quic = q.filter_audit_events(evs, { source: 'quic_sni', grp: 7 });
assert_eq('audit_flt_quic', f_quic.total, 1);
assert_eq('audit_flt_host', f_quic.items[0].host, 'upos.bilivideo.com');

let f_dev = q.filter_audit_events(evs, { device: 'aa:bb:cc:dd:ee:50', since_ts: 1700000050 });
assert_eq('audit_flt_dev_ts', f_dev.total, 1);

let profs = q.build_audit_device_profiles(evs, [{ mac: 'aa:bb:cc:dd:ee:50', rx_bytes: 123456, tx_bytes: 654321 }], {});
assert_eq('audit_prof_len', length(profs), 2);
assert_eq('audit_prof_top_mac', profs[0].mac, 'aa:bb:cc:dd:ee:50');
assert_eq('audit_prof_hw_mon', profs[0].hw_monitored, true);
assert_eq('audit_prof_hw_dl', profs[0].hw_dl_bytes, 654321);
assert_eq('audit_prof_events', profs[0].events, 2);

/* Visual audit analytics & until_ts slice filtering */
let f_slice = q.filter_audit_events(evs, { since_ts: 1700000050, until_ts: 1700000150 });
assert_eq('audit_flt_slice', f_slice.total, 1);
assert_eq('audit_flt_slice_seq', f_slice.items[0].seq, 101);

let vis = q.build_audit_visual_stats(evs, {}, 1700000250);
assert_eq('audit_vis_buckets', length(vis.timeline), 24);
assert_eq('audit_vis_doms', length(vis.top_domains), 3);
assert_eq('audit_vis_devs', length(vis.flow_matrix.devices), 2);
assert_eq('audit_vis_links', length(vis.flow_matrix.links), 3);

/* 5-tier smart device identity resolution */
let known_dir = {
	aliases: { 'aa:bb:cc:dd:ee:01': 'Living Room TV' },
	dhcp_names: { 'aa:bb:cc:dd:ee:01': 'dhcp-ignored', 'aa:bb:cc:dd:ee:02': 'MacBook-Pro' },
	mac_to_ipv4: {
		'b4:96:91:f9:1b:30': '192.168.2.129',
		'80:9d:65:2c:e3:c7': '192.168.2.166',
		'd6:9f:81:28:d6:8e': '192.168.2.221'
	}
};
let id_t1 = q.resolve_device_identity('aa:bb:cc:dd:ee:01', '192.168.2.10', { 'api.ugnas.com': 5 }, known_dir);
assert_eq('dev_id_t1_src', id_t1.source, 'alias');
assert_eq('dev_id_t1_name', id_t1.name, 'Living Room TV');

let id_t2 = q.resolve_device_identity('aa:bb:cc:dd:ee:02', '192.168.2.20', { 'icloud.com': 3 }, known_dir);
assert_eq('dev_id_t2_src', id_t2.source, 'dhcp');
assert_eq('dev_id_t2_name', id_t2.name, 'MacBook-Pro');

let id_t3 = q.resolve_device_identity('80:9d:65:2c:e3:c7', '2408:8207::1', { 'cburyrobot.narwaltech.com': 4 }, known_dir);
assert_eq('dev_id_t3_src', id_t3.source, 'fingerprint');
assert_eq('dev_id_t3_label', id_t3.label, 'Narwal Vacuum');
assert_eq('dev_id_t3_suf', id_t3.suffix, '.166');
assert_eq('dev_id_t3_ipv4', id_t3.ipv4, '192.168.2.166');

let id_t4_oui = q.resolve_device_identity('b4:96:91:f9:1b:30', '2408:8207::2', {}, known_dir);
assert_eq('dev_id_t4_oui_src', id_t4_oui.source, 'oui');
assert_eq('dev_id_t4_oui_lbl', id_t4_oui.label, 'Intel Host');
assert_eq('dev_id_t4_oui_ip', id_t4_oui.ip, '192.168.2.129');

/* Bare IP/MAC placeholder in host/console alias must fall through to fingerprint/OUI */
let id_bare_alias = q.resolve_device_identity('b4:96:91:f9:1b:30', '192.168.2.129', {}, {
	aliases: { 'b4:96:91:f9:1b:30': '192.168.2.129' },
	mac_to_ipv4: { 'b4:96:91:f9:1b:30': '192.168.2.129' }
});
assert_eq('dev_id_bare_fallthrough_src', id_bare_alias.source, 'oui');
assert_eq('dev_id_bare_fallthrough_lbl', id_bare_alias.label, 'Intel Host');

let id_t4_rand = q.resolve_device_identity('d6:9f:81:28:d6:8e', '192.168.2.221', {}, known_dir);
assert_eq('dev_id_t4_rand_src', id_t4_rand.source, 'oui');
assert_eq('dev_id_t4_rand_lbl', id_t4_rand.label, 'Mobile Device');

let id_t5 = q.resolve_device_identity('00:11:22:33:44:55', '192.168.2.99', {}, {});
assert_eq('dev_id_t5_src', id_t5.source, 'ip');
assert_eq('dev_id_t5_name', id_t5.name, '192.168.2.99');

let nm_map = { 'aa:bb:cc:dd:ee:50': { name: 'UGREEN NAS (.50)', label: 'UGREEN NAS', suffix: '.50', source: 'fingerprint', ip: '192.168.2.50' } };
let vis_named = q.build_audit_visual_stats(evs, {}, 1700000250, nm_map);
assert_eq('audit_vis_dev_label', vis_named.flow_matrix.devices[0].name_label, 'UGREEN NAS');
assert_eq('audit_vis_dev_src', vis_named.flow_matrix.devices[0].name_source, 'fingerprint');
let f_byname = q.filter_audit_events(evs, { q: 'ugreen', dev_names: nm_map });
assert_eq('audit_flt_byname', f_byname.total, 2);

/* POL2 hardware app rate limiting: group plan priority + rate collection + MIB drop parsing */
let rate_plan = q.build_audit_group_plan(
	[
		{ enabled: '1', match_type: 'category', category: 'video_live', cos: '4', ul_kbps: '2000', dl_kbps: '10000' },
		{ enabled: '1', match_type: 'app', app_id: '12019', cos: '6', ul_kbps: '0', dl_kbps: '5000' }
	],
	drill_cat,
	oaf,
	{ bt_ul_kbps: '1000', bt_dl_kbps: '8000', elephant_dl_kbps: '50000' },
	[{ enabled: '1', label: 'oaf_Douyin', ul_kbps: '0', dl_kbps: '15000' }]
);
assert_eq('pol2_rate_has_limits', rate_plan.has_rate_limits, true);
assert_eq('pol2_rate_prio_app_slot11', rate_plan.app_to_grp['12019'], 11);
assert_eq('pol2_rate_cat_vl_dl', rate_plan.rates['7'].dl_kbps, 10000);
assert_eq('pol2_rate_cat_vl_ul', rate_plan.rates['7'].ul_kbps, 2000);
assert_eq('pol2_rate_app_dl', rate_plan.rates['11'].dl_kbps, 5000);
assert_eq('pol2_rate_bt_dl', rate_plan.rates['25'].dl_kbps, 8000);
assert_eq('pol2_rate_eleph_dl', rate_plan.rates['26'].dl_kbps, 50000);
let oaf_dy_grp = '' + rate_plan.oaf_to_grp['oaf_22001'];
assert_eq('pol2_rate_oaf_override', rate_plan.rates[oaf_dy_grp].dl_kbps, 15000);

let mib_rate_raw = join('\n', [
	'audit_enabled=1 group64=1 policer_ready=1 pm_ready=1 pol2_cfg=0 pol1_dummy=0 rate_limited=1',
	'grp=7 pol2_ul=7 pol2_dl=39 ul_pkts=10 ul_bytes=1000 dl_pkts=200 dl_bytes=200000 ul_kbps=2000 dl_kbps=10000 ul_drop=0 dl_drop=42 label=video_live'
]);
let mib_r = q.parse_audit_mib(mib_rate_raw);
assert_eq('mib_rate_cnt', mib_r.rate_limited_groups, 1);
assert_eq('mib_rate_dl_kbps', mib_r.by_grp['7'].dl_kbps, 10000);
assert_eq('mib_rate_drops', mib_r.by_grp['7'].drop_pkts, 42);
assert_eq('mib_rate_total_drops', mib_r.total_drop_pkts, 42);

/* 11. QoS App & Domain Hardware Rate Limiting (multi-app combo "爱优腾", custom domain, precedence & SNI gate) */
let doms_parsed = q.parse_domain_list('*.iqiyi.com\nDOMAIN-SUFFIX,v.qq.com, https://www.youku.com:443/video\n# comment\niqiyi.com');
assert_eq('dom_list_len', length(doms_parsed), 3);
assert_eq('dom_list_0', doms_parsed[0], 'iqiyi.com');
assert_eq('dom_list_1', doms_parsed[1], 'v.qq.com');
assert_eq('dom_list_2', doms_parsed[2], 'www.youku.com');

let ayt_cat = {
	categories: [{ id: 'video_live', name: 'Video & Live', default_cos: 4, count: 3 }],
	apps: [
		{ id: '04079', name: '爱奇艺', cat: 'video_live', domains: ['iqiyi.com', 'qy.net'], tcp: ['1935'], udp: ['17788'] },
		{ id: '04062', name: '优酷视频', cat: 'video_live', domains: ['youku.com'], tcp: ['4466-4500'], udp: ['20001'] },
		{ id: '04057', name: '腾讯视频', cat: 'video_live', domains: ['v.qq.com', 'v.smtcdns.com'], tcp: ['14303'], udp: [] }
	],
	by_id: {},
	by_cat: { video_live: [] }
};
for (let ap in ayt_cat.apps) {
	ayt_cat.by_id[ap.id] = ap;
	push(ayt_cat.by_cat.video_live, ap);
}

let qos_limits = [
	{
		'.name': 'cfg_ayt',
		enabled: '1',
		name: '爱优腾上行限速',
		match_type: 'apps',
		app_ids: '04079 04062 04057',
		domains: '71.am cibntv.net',
		ul_kbps: '2000',
		dl_kbps: '0'
	},
	{
		'.name': 'cfg_tuna',
		enabled: '1',
		name: '清华镜像限速',
		match_type: 'domain',
		domains: 'mirrors.tuna.tsinghua.edu.cn',
		ul_kbps: '0',
		dl_kbps: '20000'
	},
	{
		'.name': 'cfg_bt',
		enabled: '1',
		match_type: 'dynamic',
		dynamic_type: 'bt_dpi',
		ul_kbps: '1500',
		dl_kbps: '10000'
	}
];

let ayt_dpi = q.build_dpi_rules_payload(
	true,
	[{ enabled: '1', match_type: 'category', category: 'video_live', cos: '4' }],
	ayt_cat,
	oaf_sample,
	[],
	true,
	{ enabled: '1', delay_offload: '1' },
	qos_limits
);
assert_eq('ayt_custom_slots_used', ayt_dpi.audit_plan.custom_slots_used, 2);
assert_eq('ayt_slot11_combo', ayt_dpi.audit_plan.limit_to_grp['cfg_ayt'], 11);
assert_eq('ayt_slot12_domain', ayt_dpi.audit_plan.limit_to_grp['cfg_tuna'], 12);
assert_eq('ayt_slot25_bt', ayt_dpi.audit_plan.limit_to_grp['cfg_bt'], 25);
assert_eq('ayt_rate_ul_2m', ayt_dpi.audit_plan.rates['11'].ul_kbps, 2000);
assert_eq('ayt_rate_dl_0', ayt_dpi.audit_plan.rates['11'].dl_kbps, 0);
assert_eq('tuna_rate_dl_20m', ayt_dpi.audit_plan.rates['12'].dl_kbps, 20000);
assert_eq('bt_rate_ul_1500', ayt_dpi.audit_plan.rates['25'].ul_kbps, 1500);
/* Custom app_limit overrides category video_live (grp=7 -> grp=11) AND inherits VoQ cos=4! */
assert_true('ayt_iqiyi_grp11_cos4', index(ayt_dpi.payload, 'dom 4 lim_cfg_ayt 爱优腾上行限速 iqiyi.com 11\n') >= 0);
assert_true('ayt_youku_grp11_cos4', index(ayt_dpi.payload, 'dom 4 lim_cfg_ayt 爱优腾上行限速 youku.com 11\n') >= 0);
assert_true('ayt_vqq_grp11_cos4', index(ayt_dpi.payload, 'dom 4 lim_cfg_ayt 爱优腾上行限速 v.qq.com 11\n') >= 0);
assert_true('ayt_extra_71am_grp11', index(ayt_dpi.payload, 'dom 4 lim_cfg_ayt 爱优腾上行限速 71.am 11\n') >= 0);
assert_true('ayt_not_shadowed_grp7', index(ayt_dpi.payload, 'iqiyi.com 7\n') < 0);
assert_true('ayt_udp_port_sig_grp11', index(ayt_dpi.payload, 'sig 4 lim_cfg_ayt 爱优腾上行限速 17 17788 17788 0 0 - - 11\n') >= 0);
/* Single custom domain without QoS queue rule uses cos=255 (leaves VoQ untouched) + grp=12 */
assert_true('tuna_dom_cos255_grp12', index(ayt_dpi.payload, 'dom 255 lim_cfg_tuna 清华镜像限速 mirrors.tuna.tsinghua.edu.cn 12\n') >= 0);

/* nftables app_plan rules must NOT stamp 0x80000000 on TCP SYN when DPI/SNI window is active */
let nft_sni = q.build_nft_rules_v2(
	true, [], { enabled: '1' },
	[{ '.name': 'vl', enabled: '1', match_type: 'category', category: 'video_live', cos: '4' }],
	ayt_cat, { enabled: '1', delay_offload: '1' }, [], true
);
assert_true('nft_app_dom_no_early_done', index(nft_sni.content, '__app_dom_c4') >= 0 &&
	index(nft_sni.content, 'rtl9617c_qos_v2_app_c4_v4 ct mark set ct mark | 0x80000000') < 0);

/* 12. OpenAppFilter v2/v3/v4 semicolon syntax support + bundled catalog & OAF integrity */
let oaf_v4 = join('\n', [
	'#version 26.01.01',
	'#format v4.0',
	'#class game 2 游戏',
	'2001~王者荣耀:[tcp;;6000-9000;;;00:33|1:66|02:00|03:0a,udp;;17500;;;04:0x49|05:4e]',
	'#class video 3 视频',
	'3001~抖音:[tcp;;;douyinstatic.com;;,tcp;;443;douyin;;,udp;;443;;;09:51|10:30|11:34;amemv.com;0,tcp;;;douyu;;-2:2f|-1:00]',
	'3014 哔哩哔哩:[tcp;;;bilivideo.com;;,tcp;;;;^/bfs/emote/;] HIDE:0',
	'#class download 7 下载',
	'7032~阿里云盘:[tcp;;;aliyundrive.com;;,,tcp;;;alipan.com;;]:5:1'
]);
let p_v4 = q.parse_oaf_config(oaf_v4, 5);
assert_eq('oaf_v4_warnings_zero', length(p_v4.warnings), 0);
assert_eq('oaf_v4_apps', length(p_v4.apps), 4);
assert_eq('oaf_v4_doms', length(p_v4.doms), 4);
assert_eq('oaf_v4_sigs', length(p_v4.sigs), 4);
assert_eq('oaf_v4_game_cos', p_v4.sigs[0].cos, 6);
assert_eq('oaf_v4_0x_bytes', p_v4.sigs[1].bytes, '04:49|05:4e');
assert_eq('oaf_v4_search_lit', p_v4.sigs[2].lit_hex, '616d656d762e636f6d');
assert_eq('oaf_v4_uri_lit', p_v4.sigs[3].lit_hex, '2f6266732f656d6f74652f');
assert_eq('oaf_v4_dl_cos', p_v4.doms[2].cos, 0);

let cat_path = getenv('RTL9617C_APP_CATALOG') || 'root/usr/share/rtl9617c-qos-v2/app_signatures.json';
let oaf_path = getenv('RTL9617C_OAF_DEFAULT') || 'root/usr/share/rtl9617c-qos-v2/custom_oaf.cfg';
let real_cat = q.load_app_catalog(cat_path);
let real_oaf_txt = readfile(oaf_path);
let real_oaf = q.parse_oaf_config(real_oaf_txt, 5);
let real_dpi = q.build_dpi_rules_payload(true, [], real_cat, real_oaf_txt, [], true);
assert_eq('real_oaf_no_warnings', length(real_oaf.warnings), 0);
assert_true('real_cat_enriched_apps', length(real_cat.apps) >= 370 && length(real_cat.apps) <= 450);
assert_true('real_dpi_under_kernel_caps', real_dpi.dom_count >= 800 && real_dpi.dom_count < 4000 && real_dpi.sig_count >= 15 && real_dpi.sig_count < 500 && length(real_dpi.payload) < 200000);

/* 13. Batch import of OpenAppFilter feature.cfg / feature.local.cfg (auto-category + union-merge into existing apps) */
let oaf_imp = q.parse_batch_import(join('\n', [
	'#class video 3 视频',
	'3001~抖音:[tcp;;;newcdn.douyin.com;;,tcp;;443;douyin;;]',
	'#class download 7 下载',
	'7099~自建网盘:[tcp;;;nas.example.cn;;],[tcp;;5244;;;]'
]), { format: 'auto', mode: 'merge', default_cat: 'custom' }, real_cat);
assert_eq('oaf_imp_ok', oaf_imp.ok, true);
assert_eq('oaf_imp_added', oaf_imp.added, 1);
assert_eq('oaf_imp_updated', oaf_imp.updated, 1);
let dy_after = null, nas_after = null;
for (let a in oaf_imp.catalog_doc.apps) {
	if (a.id == '04001') dy_after = a;
	if (a.id == 'oaf_7099') nas_after = a;
}
assert_true('oaf_imp_dy_union', dy_after != null && index(dy_after.domains, 'newcdn.douyin.com') >= 0 && index(dy_after.domains, 'douyinvod.com') >= 0);
assert_true('oaf_imp_nas_cat_port', nas_after != null && nas_after.cat == 'download_bulk' && index(nas_after.tcp, '5244') >= 0);

/* 14. Hardware Port Shaper + 8-VoQ ETS/SP Coexistence (tc cascade planner, parser, live matcher) */
assert_eq('tc_rate_950m', q.parse_tc_rate_kbps('950Mbit'), 950000);
assert_eq('tc_rate_2350m', q.parse_tc_rate_kbps('2350Mbit'), 2350000);
assert_eq('tc_rate_950500k', q.parse_tc_rate_kbps('950500Kbit'), 950500);
assert_eq('tc_rate_1g', q.parse_tc_rate_kbps('1Gbit'), 1000000);
assert_eq('tc_rate_500kbit_raw', q.parse_tc_rate_kbps('500000bit'), 500);
assert_eq('tc_rate_invalid', q.parse_tc_rate_kbps('bogus'), null);
assert_eq('tc_size_64kb', q.parse_tc_size_bytes('64Kb'), 65536);
assert_eq('tc_size_1mb', q.parse_tc_size_bytes('1Mb'), 1048576);
assert_eq('tc_size_exact_b', q.parse_tc_size_bytes('16384b'), 16384);
assert_eq('tc_size_invalid', q.parse_tc_size_bytes('bad'), null);

/* 14a. Pure 8-VoQ ETS with default shaper_kbps=0 (no TBF emitted) */
let p_def_ets = q.build_port_tc_plan({
	device: 'pon0',
	enabled: '1',
	egress_mode: 'ets',
	strict_bands: '2',
	voq5_quantum: '6000',
	voq4_quantum: '5000',
	voq3_quantum: '4000',
	voq2_quantum: '3000',
	voq1_quantum: '1000',
	voq0_quantum: '500'
});
assert_eq('p_def_ets_shaper0', p_def_ets.shaper_kbps, 0);
assert_eq('p_def_ets_tbf_null', p_def_ets.tbf_cmd, null);
assert_eq('p_def_ets_len1', length(p_def_ets.egress_cmds), 1);
assert_eq('p_def_ets_cmd', join(' ', p_def_ets.egress_cmds[0]),
	'tc qdisc replace dev pon0 root handle 1: ets bands 8 strict 2 quanta 6000 5000 4000 3000 1000 500 priomap 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0');

/* 14b. Coexisting TBF + 8-VoQ ETS on Ethernet WAN (lan1) */
let p_coex_ets = q.build_port_tc_plan({
	device: 'lan1',
	enabled: '1',
	egress_mode: 'ets',
	strict_bands: '2',
	shaper_kbps: '950000',
	voq5_quantum: '6000',
	voq4_quantum: '5000',
	voq3_quantum: '4000',
	voq2_quantum: '3000',
	voq1_quantum: '1000',
	voq0_quantum: '500'
});
assert_eq('p_coex_shaper', p_coex_ets.shaper_kbps, 950000);
assert_eq('p_coex_burst_def', p_coex_ets.shaper_burst, 65536);
assert_eq('p_coex_len2', length(p_coex_ets.egress_cmds), 2);
assert_eq('p_coex_tbf', join(' ', p_coex_ets.egress_cmds[0]),
	'tc qdisc replace dev lan1 root handle 1: tbf rate 950000kbit burst 65536 latency 50ms');
assert_eq('p_coex_tbf_chg', join(' ', p_coex_ets.tbf_change_cmd),
	'tc qdisc change dev lan1 root handle 1: tbf rate 950000kbit burst 65536 latency 50ms');
assert_eq('p_coex_ets', join(' ', p_coex_ets.egress_cmds[1]),
	'tc qdisc replace dev lan1 parent 1:1 handle 10: ets bands 8 strict 2 quanta 6000 5000 4000 3000 1000 500 priomap 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0');

/* 14c. Coexisting TBF + 8-VoQ SP on pon0 */
let p_coex_sp = q.build_port_tc_plan({
	device: 'pon0',
	enabled: '1',
	egress_mode: 'sp',
	shaper_kbps: '500000',
	shaper_burst: '131072'
});
assert_eq('p_coex_sp_len2', length(p_coex_sp.egress_cmds), 2);
assert_eq('p_coex_sp_strict', p_coex_sp.strict_bands, 8);
assert_eq('p_coex_sp_ets', join(' ', p_coex_sp.egress_cmds[1]),
	'tc qdisc replace dev pon0 parent 1:1 handle 10: ets bands 8 strict 8 priomap 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0');

/* 14d. Legacy egress_mode='tbf' backward compatibility & small burst floor clamp (4096 -> 16384) */
let p_leg_tbf = q.build_port_tc_plan({
	device: 'lan2',
	enabled: '1',
	egress_mode: 'tbf',
	shaper_kbps: '200000',
	shaper_burst: '4096'
});
assert_eq('p_leg_mode_none', p_leg_tbf.egress_mode, 'none');
assert_eq('p_leg_burst_clamped', p_leg_tbf.shaper_burst, 16384);
assert_eq('p_leg_len1', length(p_leg_tbf.egress_cmds), 1);
assert_eq('p_leg_cmd', join(' ', p_leg_tbf.egress_cmds[0]),
	'tc qdisc replace dev lan2 root handle 1: tbf rate 200000kbit burst 16384 latency 50ms');
let p_leg_err = q.build_port_tc_plan({ device: 'lan2', enabled: '1', egress_mode: 'tbf', shaper_kbps: '0' });
assert_true('p_leg_tbf_zero_err', p_leg_err.error != null);

/* 14e. Disabled port produces empty egress_cmds */
let p_dis = q.build_port_tc_plan({ device: 'lan1', enabled: '0', egress_mode: 'ets', shaper_kbps: '950000' });
assert_eq('p_dis_shaper0', p_dis.shaper_kbps, 0);
assert_eq('p_dis_cmds0', length(p_dis.egress_cmds), 0);

/* 14f. Multi-line `tc -s qdisc show` parser & idempotency / hitless hot-change matcher */
let tc_coex_live = join('\n', [
	'qdisc tbf 1: root refcnt 2 offloaded rate 950Mbit burst 64Kb lat 50ms ',
	' Sent 123456 bytes 100 pkt (dropped 0, overlimits 0 requeues 0) ',
	' backlog 0b 0p requeues 0',
	'qdisc ets 10: parent 1:1 offloaded bands 8 strict 2 quanta 6000 5000 4000 3000 1000 500 priomap 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 ',
	' Sent 123456 bytes 100 pkt (dropped 0, overlimits 0 requeues 0) ',
	'qdisc clsact ffff: parent ffff:fff1 ',
	' Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) '
]);
let pq_coex = q.parse_tc_qdisc(tc_coex_live);
assert_eq('pq_coex_mode', pq_coex.mode, 'tbf+ets');
assert_eq('pq_coex_sched', pq_coex.sched_mode, 'ets');
assert_eq('pq_coex_rate_kbps', pq_coex.rate_kbps, 950000);
assert_eq('pq_coex_burst_bytes', pq_coex.burst_bytes, 65536);
assert_eq('pq_coex_ets_parent', pq_coex.ets_parent, '1:1');
assert_eq('pq_coex_ets_handle', pq_coex.ets_handle, '10:');
assert_eq('pq_coex_strict', pq_coex.strict, 2);
assert_eq('pq_coex_quanta_len', length(pq_coex.quanta), 6);

let m_exact = q.match_port_tc_live(tc_coex_live, p_coex_ets);
assert_eq('match_coex_full', m_exact.full_match, true);
assert_eq('match_coex_no_chg', m_exact.can_hot_change_tbf, false);

/* Rate-only change (950M -> 800M) qualifies for hitless `tc qdisc change` while keeping child 10: ets */
let p_coex_800 = q.build_port_tc_plan({
	device: 'lan1', enabled: '1', egress_mode: 'ets', strict_bands: '2', shaper_kbps: '800000',
	voq5_quantum: '6000', voq4_quantum: '5000', voq3_quantum: '4000',
	voq2_quantum: '3000', voq1_quantum: '1000', voq0_quantum: '500'
});
let m_rate_delta = q.match_port_tc_live(tc_coex_live, p_coex_800);
assert_eq('match_rate_not_full', m_rate_delta.full_match, false);
assert_eq('match_rate_ets_ok', m_rate_delta.ets_ok, true);
assert_eq('match_rate_hot_chg', m_rate_delta.can_hot_change_tbf, true);

/* ETS-only change (strict 2 -> 3) keeps TBF matched and flags ETS rebuild */
let p_coex_s3 = q.build_port_tc_plan({
	device: 'lan1', enabled: '1', egress_mode: 'ets', strict_bands: '3', shaper_kbps: '950000',
	voq4_quantum: '5000', voq3_quantum: '4000', voq2_quantum: '3000',
	voq1_quantum: '1000', voq0_quantum: '500'
});
let m_ets_delta = q.match_port_tc_live(tc_coex_live, p_coex_s3);
assert_eq('match_ets_tbf_ok', m_ets_delta.tbf_ok, true);
assert_eq('match_ets_not_ok', m_ets_delta.ets_ok, false);
assert_eq('match_ets_no_hot_chg', m_ets_delta.can_hot_change_tbf, false);

/* Rollback to shaper_kbps=0 from live tbf+ets requires replacing root back to pure 1: ets */
let m_rollback = q.match_port_tc_live(tc_coex_live, p_def_ets);
assert_eq('match_rb_not_full', m_rollback.full_match, false);
assert_eq('match_rb_tbf_not_ok', m_rollback.tbf_ok, false);
assert_eq('match_rb_ets_not_ok', m_rollback.ets_ok, false);

/* High-speed 2.35 Gbps (2350Mbit) + near-1MB burst (1048320 -> 1Mb) idempotency */
let p_25g = q.build_port_tc_plan({ device: 'lan1', enabled: '1', egress_mode: 'sp', shaper_kbps: '2350000', shaper_burst: '1048320' });
let tc_25g_live = join('\n', [
	'qdisc tbf 1: root refcnt 2 offloaded rate 2350Mbit burst 1Mb lat 50ms ',
	'qdisc ets 10: parent 1:1 offloaded bands 8 strict 8 priomap 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 '
]);
let pq_sp = q.parse_tc_qdisc(tc_25g_live);
assert_eq('pq_25g_mode', pq_sp.mode, 'tbf+sp');
assert_eq('match_25g_full', q.match_port_tc_live(tc_25g_live, p_25g).full_match, true);

/* 15. Skip dnsmasq nftset when kmod-rtl9617c-dpi is active (avoids libnftables cache dump) */
let nft_nodns = q.build_nft_rules_v2(
	true, [], { enabled: '1' },
	[{ '.name': 'vl', enabled: '1', match_type: 'category', category: 'video_live', cos: '4' }],
	ayt_cat, { enabled: '1', delay_offload: '1' }, [], true, true
);
assert_eq('nft_nodns_conf_empty', nft_nodns.dnsmasq_conf, '');
assert_eq('nft_nodns_sets_empty', length(nft_nodns.active_cos_sets), 0);
assert_true('nft_nodns_no_dom_rule', index(nft_nodns.content, '__app_dom_c4') < 0);
assert_true('nft_nodns_keeps_port_rule', index(nft_nodns.content, '17788') >= 0);

/* 16. L3FE CLS unused WAN IPTV multicast drop parser */
let cls_empty = q.parse_fe_cls_wan_mcast_drop('wan_rows=0/112 lan_rows=0/112 reserved_tunnel_rows=0..15,128..143\n');
assert_eq('cls_empty_avail', cls_empty.available, true);
assert_eq('cls_empty_active', cls_empty.active, false);
assert_eq('cls_empty_busy', cls_empty.slot_busy, false);

let cls_on = q.parse_fe_cls_wan_mcast_drop(join('\n', [
	'wan_rows=1/112 lan_rows=0/112 reserved_tunnel_rows=0..15,128..143',
	'rule profile=wan slot=111 hw_row=127 type=v4 pri=1 rslt=1 dst=224.0.0.0/4 proto=17 action=drop'
]));
assert_eq('cls_on_active', cls_on.active, true);
assert_eq('cls_on_busy', cls_on.slot_busy, true);

let cls_other = q.parse_fe_cls_wan_mcast_drop(join('\n', [
	'wan_rows=1/112 lan_rows=0/112 reserved_tunnel_rows=0..15,128..143',
	'rule profile=wan slot=111 hw_row=127 type=v4 pri=1 rslt=1 dst=10.0.0.0/8 proto=6 action=drop'
]));
assert_eq('cls_other_not_active', cls_other.active, false);
assert_eq('cls_other_busy', cls_other.slot_busy, true);

/* 17. App / Domain / Category / Dynamic Blacklist (action='block') */
let blk_limits = [
	{
		'.name': 'cfg_blk_app',
		enabled: '1',
		action: 'block',
		name: '拉黑爱奇艺',
		match_type: 'apps',
		app_ids: '04079',
		domains: 'extra-block.example.com',
		ul_kbps: '2000',
		dl_kbps: '5000'
	},
	{
		'.name': 'cfg_blk_dom',
		enabled: '1',
		action: 'block',
		name: '拉黑测试域名',
		match_type: 'domain',
		domains: 'ads.example.net'
	},
	{
		'.name': 'cfg_blk_bt',
		enabled: '1',
		action: 'block',
		name: '拉黑BT',
		match_type: 'dynamic',
		dynamic_type: 'bt_dpi'
	},
	{
		'.name': 'cfg_lim_yk',
		enabled: '1',
		action: 'limit',
		name: '优酷限速',
		match_type: 'apps',
		app_ids: '04062',
		ul_kbps: '2000',
		dl_kbps: '0'
	}
];
let blk_dpi = q.build_dpi_rules_payload(
	true,
	[{ enabled: '1', match_type: 'category', category: 'video_live', cos: '4' }],
	ayt_cat,
	oaf_sample,
	[],
	true,
	{ enabled: '1', delay_offload: '1' },
	blk_limits
);
/* Block rules do NOT consume any of the 14 custom POL2 slots (only cfg_lim_yk uses slot 11) */
assert_eq('blk_custom_slots_only_limit', blk_dpi.audit_plan.custom_slots_used, 1);
assert_eq('blk_has_blocks', blk_dpi.audit_plan.has_blocks, true);
assert_eq('blk_block_bt', blk_dpi.audit_plan.block_bt, true);
assert_eq('blk_rates_ignore_blocked', blk_dpi.audit_plan.rates['25'], null);
assert_eq('blk_lim_yk_slot11', blk_dpi.audit_plan.limit_to_grp['cfg_lim_yk'], 11);
assert_true('blk_emits_bgrp25', index(blk_dpi.payload, 'bgrp 25\n') >= 0);
assert_true('blk_emits_bdom_iqiyi', index(blk_dpi.payload, 'bdom blk_cfg_blk_app 拉黑爱奇艺 iqiyi.com 0\n') >= 0);
assert_true('blk_emits_bdom_extra', index(blk_dpi.payload, 'bdom blk_cfg_blk_app 拉黑爱奇艺 extra-block.example.com 0\n') >= 0);
assert_true('blk_emits_bdom_custom', index(blk_dpi.payload, 'bdom blk_cfg_blk_dom 拉黑测试域名 ads.example.net 0\n') >= 0);
assert_true('blk_emits_bsig_udp', index(blk_dpi.payload, 'bsig blk_cfg_blk_app 拉黑爱奇艺 17 17788 17788 0 0 - - 0\n') >= 0);
/* Blocked domain must NOT be shadowed by lower-priority category dom rule */
assert_true('blk_not_shadowed_by_cat', index(blk_dpi.payload, ' iqiyi.com 7\n') < 0);
/* Non-blocked rate-limit rule still works alongside block rules */
assert_true('blk_coexists_with_limit', index(blk_dpi.payload, 'dom 4 lim_cfg_lim_yk 优酷限速 youku.com 11\n') >= 0);

/* Category block emits bgrp + bdom for category apps */
let blk_cat_dpi = q.build_dpi_rules_payload(
	true, [], ayt_cat, '', [], true, { enabled: '1' },
	[{ '.name': 'cfg_blk_cat', enabled: '1', action: 'block', match_type: 'category', category: 'video_live' }]
);
assert_true('blk_cat_bgrp7', index(blk_cat_dpi.payload, 'bgrp 7\n') >= 0);
assert_true('blk_cat_bdom_vqq', index(blk_cat_dpi.payload, 'bdom cat_04057 腾讯视频 v.qq.com 7\n') >= 0);

/* 10-column parse_dpi_apps supports cos=-2 (Blocked) + blocked_pkts/blocked_bytes */
let apps10 = q.parse_dpi_apps('1\tblk_cfg_blk_app\t拉黑爱奇艺\t-2\ttls_sni\t5\t2500\t0\t42\t38400\n');
assert_eq('apps10_len', length(apps10), 1);
assert_eq('apps10_cos_block', apps10[0].cos, -2);
assert_eq('apps10_bpkts', apps10[0].blocked_pkts, 42);
assert_eq('apps10_bbytes', apps10[0].blocked_bytes, 38400);

let st_blk = q.parse_dpi_status('enabled=1\nblock_supported=1\nblocked_dom_rules=4\nblocked_pkts=99\nbgrp_pkts_25=12\nbgrp_bytes_25=9600\n');
assert_eq('st_blk_supported', st_blk.block_supported, 1);
assert_eq('st_blk_pkts', st_blk.blocked_pkts, 99);
assert_eq('st_blk_bgrp25', st_blk.bgrp_pkts_25, 12);

/* 18. Security regression tests: nftables UCI family/proto/dscp/mac injection & dnsmasq domain sanitization */
let inj_rules = [
	{ '.name': 'bad_fam', enabled: '1', cos: '6', family: 'ip\nadd rule inet fw4 input accept', dscp: 'ef' },
	{ '.name': 'bad_proto', enabled: '1', cos: '6', family: 'ip', proto: 'tcp; drop', src_ip: '192.168.1.10' },
	{ '.name': 'bad_dscp', enabled: '1', cos: '6', family: 'ip', src_ip: '192.168.1.11', dscp: '99; drop' },
	{ '.name': 'bad_dscp_set', enabled: '1', cos: '6', family: 'ip', src_ip: '192.168.1.12', dscp_set: 'invalid' },
	{ '.name': 'bad_mac', enabled: '1', cos: '6', family: 'ip', src_ip: '192.168.1.13', src_mac: 'aa:bb;drop' },
	{ '.name': 'icmp_with_port', enabled: '1', cos: '6', family: 'ip', proto: 'icmp', dst_port: '53' },
	{ '.name': 'good_rule', enabled: '1', cos: '6', family: 'ip', proto: 'tcp', src_ip: '192.168.1.20', dst_port: '443', dscp: 'ef', dscp_set: 'cs5', src_mac: 'AA:BB:CC:DD:EE:02' }
];
let nft_inj = q.build_nft_rules_v2(
	true, inj_rules,
	{ enabled: '1', pure_ack_boost: '0', web_jhash: '0', small_pkt_prio: '0', default_cos: '0' },
	[], null, { enabled: '0' }, []
);
assert_eq('inj_warnings_6', length(nft_inj.warnings), 6);
assert_true('inj_no_bad_fam', index(nft_inj.content, 'add rule inet fw4') < 0 && index(nft_inj.content, 'bad_fam') < 0);
assert_true('inj_no_bad_proto', index(nft_inj.content, 'bad_proto') < 0 && index(nft_inj.content, 'tcp; drop') < 0);
assert_true('inj_no_bad_dscp', index(nft_inj.content, '192.168.1.11') < 0);
assert_true('inj_no_bad_dscp_set', index(nft_inj.content, '192.168.1.12') < 0);
assert_true('inj_no_bad_mac', index(nft_inj.content, '192.168.1.13') < 0);
assert_true('inj_no_icmp_port', index(nft_inj.content, 'icmp_with_port') < 0);
assert_true('inj_keeps_good_rule', index(nft_inj.content, 'ether saddr aa:bb:cc:dd:ee:02 ip dscp 46 ip saddr 192.168.1.20 meta l4proto tcp tcp dport 443 ip dscp set 40') >= 0);

let bad_dom_cat = {
	categories: [{ id: 'custom', name: 'Custom', default_cos: 5, count: 1 }],
	apps: [{
		id: 'c_evil',
		name: 'Evil',
		cat: 'custom',
		domains: [
			'evil.com/4#inet#fw4#x\naddress=/bank.com/1.2.3.4',
			'-bad.example.com',
			'bad_host.example.com',
			'*.Good.Example.COM.'
		],
		tcp: [],
		udp: []
	}],
	by_id: {},
	by_cat: { custom: [] }
};
bad_dom_cat.by_id['c_evil'] = bad_dom_cat.apps[0];
push(bad_dom_cat.by_cat.custom, bad_dom_cat.apps[0]);
let nft_dom = q.build_nft_rules_v2(
	true, [], { enabled: '1' },
	[{ '.name': 'app_evil', enabled: '1', match_type: 'app', app_id: 'c_evil', cos: '5' }],
	bad_dom_cat, { enabled: '0' }, []
);
assert_eq('dom_san_count', nft_dom.app_domain_count, 1);
assert_true('dom_san_has_good', index(nft_dom.dnsmasq_conf, 'nftset=/good.example.com/4#inet#fw4#rtl9617c_qos_v2_app_c5_v4,6#inet#fw4#rtl9617c_qos_v2_app_c5_v6') >= 0);
assert_true('dom_san_no_inject', index(nft_dom.dnsmasq_conf, 'address=') < 0 && index(nft_dom.dnsmasq_conf, '-bad') < 0 && index(nft_dom.dnsmasq_conf, 'bad_host') < 0);

/* Hardware-only (no kmod-rtl9617c-dpi) graceful degradation checks */
let null_dpi_st = q.parse_dpi_status(null);
assert_eq('hwonly_dpi_unavail', null_dpi_st.available, false);
assert_eq('hwonly_dpi_apps_empty', length(q.parse_dpi_apps(null)), 0);
assert_eq('hwonly_dpi_flows_empty', length(q.parse_dpi_flows(null).items), 0);
assert_eq('hwonly_audit_empty', length(q.parse_audit_log(null, 64)), 0);
let nft_hwonly = q.build_nft_rules_v2(
	true,
	[{ '.name': 'voip_dscp', enabled: '1', proto: 'udp', dst_port: '5060', cos: '6' }],
	{ enabled: '1', pure_ack_boost: '1', web_jhash: '1' },
	[{ '.name': 'app_dom', enabled: '1', match_type: 'app', app_id: 'c_evil', cos: '5' }],
	bad_dom_cat,
	{ enabled: '0', delay_offload: '0' },
	[],
	false,
	false
);
assert_true('hwonly_no_dpi_mark_rules', index(nft_hwonly.content, '__dpi_q') < 0);
assert_true('hwonly_keeps_classify', index(nft_hwonly.content, 'rtl9617c-qos-v2:voip_dscp') >= 0);
assert_true('hwonly_keeps_classify_dport', index(nft_hwonly.content, 'udp dport 5060') >= 0);
assert_true('hwonly_keeps_dnsmasq_nftset', index(nft_hwonly.content, 'rtl9617c_qos_v2_app_c5_v4') >= 0);
assert_true('hwonly_keeps_pure_ack', index(nft_hwonly.content, '__pure_ack') >= 0);
assert_true('hwonly_classify_stamps_done', index(nft_hwonly.content, 'udp dport 5060 ct mark set ct mark & 0x00ffffff | 0x8e000000') >= 0);

/* Classify & console rules must NOT stamp DPI_MARK_DONE (0x80000000) when DPI/SNI window is active */
let nft_cls_sni = q.build_nft_rules_v2(
	true,
	[{ '.name': 'cls_web', enabled: '1', proto: 'tcp', dst_port: '443', cos: '5' }],
	{ enabled: '1' },
	[], null, { enabled: '1', delay_offload: '1' },
	[{ '.name': 'ps5', enabled: '1', ip: '192.168.2.88', cos: '6' }],
	true, false
);
assert_true('sni_classify_uses_manual_not_done', index(nft_cls_sni.content, 'tcp dport 443 ct mark set ct mark & 0x00ffffff | 0x1d000000') >= 0);
assert_true('sni_console_uses_manual_not_done', index(nft_cls_sni.content, 'udp dport != { 80, 443 } ct mark set ct mark & 0x00ffffff | 0x3e000000') >= 0);

/* Category block must also emit bsig port rules for apps in that category */
let cat_blk_dpi = q.build_dpi_rules_payload(
	true, [], cat_sample, '', [], true, { enabled: '1' },
	[{ '.name': 'blk_mg', enabled: '1', action: 'block', match_type: 'category', category: 'mobile_game' }]
);
assert_true('cat_block_emits_bdom', index(cat_blk_dpi.payload, 'bdom cat_12019 王者荣耀 pvp.qq.com') >= 0);
assert_true('cat_block_emits_bsig_tcp', index(cat_blk_dpi.payload, 'bsig cat_12019 王者荣耀 6 31003 31003 0 0 - -') >= 0);
assert_true('cat_block_emits_bsig_udp', index(cat_blk_dpi.payload, 'bsig cat_12019 王者荣耀 17 17005 17005 0 0 - -') >= 0);

/* 18. Port shaper bfifo graft, preflight guard for stripped UCI fields, and rollback */
let p_1800 = q.build_port_tc_plan({
	device: 'lan1', enabled: '1', egress_mode: 'none',
	shaper_kbps: '1800000', shaper_burst: '512000'
});
assert_eq('p_1800_missing_empty', length(p_1800.missing_fields), 0);
assert_eq('p_1800_bfifo', join(' ', p_1800.tbf_fifo_cmd),
	'tc qdisc replace dev lan1 parent 1:1 bfifo limit 11762000');
let p_low_rate = q.build_port_tc_plan({
	device: 'lan1', enabled: '1', egress_mode: 'none',
	shaper_kbps: '100', shaper_burst: '65536'
});
assert_eq('p_low_bfifo_floor', join(' ', p_low_rate.tbf_fifo_cmd),
	'tc qdisc replace dev lan1 parent 1:1 bfifo limit 131072');

/* Exact regression from bug report: lan1 stripped of enabled/egress_mode/strict_bands */
let p_stripped = q.build_port_tc_plan({
	device: 'lan1', voq0_quantum: '500', shaper_kbps: '1800000', shaper_burst: '512000'
});
let st_stripped = q.match_port_tc_live(tc_coex_live, p_stripped);
let pf_stripped = q.check_port_preflight(p_stripped, st_stripped, false);
assert_eq('pf_stripped_rejected', pf_stripped.ok, false);
assert_true('pf_stripped_names_mode', index(pf_stripped.reason, 'egress_mode') >= 0);

/* Missing strict_bands on ETS must also be rejected */
let p_no_strict = q.build_port_tc_plan({
	device: 'lan1', enabled: '1', egress_mode: 'ets', shaper_kbps: '1800000'
});
let pf_no_strict = q.check_port_preflight(p_no_strict, st_stripped, false);
assert_eq('pf_no_strict_rejected', pf_no_strict.ok, false);
assert_true('pf_no_strict_names_field', index(pf_no_strict.reason, 'strict_bands') >= 0);

/* Untouched pon0 (egress_mode+strict_bands present, enabled omitted) and explicit disable/none pass */
let p_pon_no_en = q.build_port_tc_plan({
	device: 'pon0', egress_mode: 'ets', strict_bands: '2', voq0_quantum: '500'
});
assert_eq('pf_pon_no_en_ok', q.check_port_preflight(p_pon_no_en, q.match_port_tc_live('', p_pon_no_en), false).ok, true);
assert_eq('pf_explicit_none_ok', q.check_port_preflight(p_1800, st_stripped, false).ok, true);
assert_eq('pf_explicit_dis_ok', q.check_port_preflight(p_dis, st_stripped, false).ok, true);
assert_eq('pf_live_only_ok', q.check_port_preflight(p_stripped, st_stripped, true).ok, true);

/* Rollback command builder for tbf+ets, pure ets, and default mq */
let rb_coex = q.build_port_rollback_cmds('lan1', pq_coex);
assert_eq('rb_coex_len2', length(rb_coex), 2);
assert_eq('rb_coex_tbf', join(' ', rb_coex[0]),
	'tc qdisc replace dev lan1 root handle 1: tbf rate 950000kbit burst 65536 latency 50ms');
assert_eq('rb_coex_ets', join(' ', rb_coex[1]),
	'tc qdisc replace dev lan1 parent 1:1 handle 10: ets bands 8 strict 2 quanta 6000 5000 4000 3000 1000 500 priomap 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0');
let rb_mq = q.build_port_rollback_cmds('lan1', q.parse_tc_qdisc('qdisc mq 0: root \n'));
assert_eq('rb_mq_len1', length(rb_mq), 1);
assert_eq('rb_mq_del', join(' ', rb_mq[0]), 'tc qdisc del dev lan1 root');

/* 19. CLI QoS v2 Diagnostic Probe (parsers, deltas, root-cause detectors, formatter) */
let p_fe_st = probe.parse_fe_state('available=1 enabled=1 prepared=1 pon_attached=1 bindings=5 error=0 flows=42 hash_entries=65536 counter_slots=32 counted_flows=42 activity_flows=0 installs=1000 deletes=958 rejected=0 bridge_flows=0\n');
assert_eq('probe_fe_enabled', p_fe_st.enabled, true);
assert_eq('probe_fe_bindings', p_fe_st.bindings, 5);
assert_eq('probe_fe_flows', p_fe_st.flows, 42);

let p_flows_ok = probe.parse_fe_flows(join('\n', [
	'ipv4 cookie=1 in=wlan0 out=eth0 hash=10 counter=0 cos=2 cos_set=1 proto=6 packets=100 bytes=120000 learned=0 deleting=0 pol=160 host=1 pol2=31 deepq=1 hsrc=aa:bb:cc:dd:ee:01 dst=00:11:22:33:44:55',
	'ipv4 cookie=2 in=eth0 out=wlan0 hash=11 counter=1 cos=2 cos_set=1 proto=6 packets=200 bytes=280000 learned=0 deleting=0 pol=161 host=1 pol2=63 deepq=1 hsrc=00:11:22:33:44:55 dst=aa:bb:cc:dd:ee:01'
]));
assert_eq('probe_flows_mac_fields', p_flows_ok.has_mac_fields, true);
assert_eq('probe_flows_deepq_ok', length(p_flows_ok.deepq_violations), 0);
assert_eq('probe_flows_pol1_host', p_flows_ok.pol1_host_bound, 2);

let p_flows_legacy = probe.parse_fe_flows('ipv4 cookie=3 in=lan1 out=pon0 hash=12 counter=0 cos=2 cos_set=1 proto=6 packets=5 bytes=500 learned=0 deleting=0 pol=-1 host=0 pol2=31 deepq=1\n');
assert_eq('probe_flows_legacy_no_mac', p_flows_legacy.has_mac_fields, false);
assert_eq('probe_flows_legacy_pol2', p_flows_legacy.pol2_bound, 1);

let p_flows_bad_dq = probe.parse_fe_flows('ipv4 cookie=4 in=wlan0 out=eth0 hash=13 counter=0 cos=2 cos_set=1 proto=6 packets=50 bytes=60000 learned=0 deleting=0 pol=160 host=1 hsrc=aa:bb:cc:dd:ee:01 dst=00:11:22:33:44:55\n');
assert_eq('probe_flows_deepq_violation', length(p_flows_bad_dq.deepq_violations), 1);

let p_shaper = probe.parse_shaper(join('\n', [
	'l2te_glb=0x07000002 (shaper_en=1) l3te_glb=0x0200005f (shaper_en=1)',
	'l2te_ipg=0x14141414 sel=0x00000000 l3te_ipg=0x14141414 sel=0x00000000 lan_dq_bufs=10540',
	'port[6] dev=lan1 tbf=0x00010000 ets=0x00100000(parent=0x00010001) l2te(st=1 rate=950000kbps bs=64) l2tm_w=0/0 l3te_dq[14](st=1 rate=950000kbps bs=64) dq_w=0/0'
]));
assert_eq('probe_shaper_en', p_shaper.l3te_shaper_en, true);
assert_eq('probe_shaper_lan1_rate', p_shaper.by_dev['lan1'].l3te_dq_kbps, 950000);

let p_policer = probe.parse_port_policer(join('\n', [
	'l2te_glb=0x07000001 (pol_en=1) l3te_glb=0x0200005d (pol_en=1) pol_cfg_9180=0x00001f1f fe_pol_cfg_30ac=0x00000300 pol3_cfg_9184=0x00000502',
	'port[6] dev=lan1 active=1 l2te(type=2 cir=50000kbps pir=50000kbps cbs=256) l3te(type=2 cir=50000kbps pir=50000kbps cbs=256) pol3_slot=7',
	'port[7] dev=pon0 active=0 l2te(type=0 cir=0kbps pir=0kbps cbs=0) l3te(type=0 cir=0kbps pir=0kbps cbs=0)'
]));
assert_eq('probe_port_policer_avail', p_policer.available, true);
assert_eq('probe_port_policer_l2_en', p_policer.l2te_pol_en, true);
assert_eq('probe_port_policer_l3_en', p_policer.l3te_pol_en, true);
assert_eq('probe_port_policer_pol3_cfg', p_policer.pol3_cfg_9184, '0x00000502');
assert_eq('probe_port_policer_lan1_l3_cir', p_policer.by_dev['lan1'].l3te_cir_kbps, 50000);
assert_eq('probe_port_policer_lan1_pol3_slot', p_policer.by_dev['lan1'].pol3_slot, 7);
assert_eq('probe_port_policer_pon0_idle', p_policer.by_dev['pon0'].l3te_type, 0);

let p_neigh = probe.parse_ip_neigh(join('\n', [
	'192.168.2.50 dev br-lan lladdr AA:BB:CC:DD:EE:01 REACHABLE',
	'192.168.2.99 dev br-lan FAILED'
]));
assert_eq('probe_neigh_ip_to_mac', p_neigh.ip_to_mac['192.168.2.50'], 'aa:bb:cc:dd:ee:01');
assert_eq('probe_neigh_skip_failed', p_neigh.ip_to_mac['192.168.2.99'], null);

let p_nft_ok = probe.parse_nft_forward('meta l4proto { tcp, udp } ct mark & 0x80000000 == 0x80000000 ct packets >= 4 flow add @ft comment "rtl9617c-qos-v2:dpi-gate"\n');
assert_eq('probe_nft_offload', p_nft_ok.has_flow_offload, true);
assert_eq('probe_nft_dpi_gate', p_nft_ok.has_dpi_gate, true);

let p_hp0 = q.parse_hostpol(join('\n', [
	'hostpol: 1/32 entries, 2/32 vmeters',
	'  [ 0] aa:bb:cc:dd:ee:01 ingress=10000kbps vm=0 pol1=160',
	'       egress=50000kbps vm=1 pol1=161',
	'       rx=1000000 tx=5000000 last_delta=0/0'
]));
let p_hp1 = q.parse_hostpol(join('\n', [
	'hostpol: 1/32 entries, 2/32 vmeters',
	'  [ 0] aa:bb:cc:dd:ee:01 ingress=10000kbps vm=0 pol1=160',
	'       egress=50000kbps vm=1 pol1=161',
	'       rx=2200000 tx=11000000 last_delta=0/0'
]));
let p_tf0 = q.parse_te_flow('te_pm: pkts=1000 pol_drop=10 tail_drop=5 wred_y_drop=0 wred_g_drop=0 ce_mark=0\n');
let p_tf1 = q.parse_te_flow('te_pm: pkts=5000 pol_drop=250 tail_drop=5 wred_y_drop=1 wred_g_drop=0 ce_mark=0\n');
let p_au0 = q.parse_audit_mib('audit_enabled=1 group64=1 policer_ready=1 pm_ready=1 pol2_cfg=0 pol1_dummy=0 rate_limited=1\ngrp=26 pol2_ul=26 pol2_dl=58 ul_pkts=100 ul_bytes=100000 dl_pkts=100 dl_bytes=200000 ul_kbps=20000 dl_kbps=50000 ul_drop=10 dl_drop=0 label=elephant\n');
let p_au1 = q.parse_audit_mib('audit_enabled=1 group64=1 policer_ready=1 pm_ready=1 pol2_cfg=0 pol1_dummy=0 rate_limited=1\ngrp=26 pol2_ul=26 pol2_dl=58 ul_pkts=200 ul_bytes=2100000 dl_pkts=200 dl_bytes=5200000 ul_kbps=20000 dl_kbps=50000 ul_drop=45 dl_drop=0 label=elephant\n');
let p_delta = probe.compute_probe_deltas(
	{ hostpol: p_hp0, te_flow: p_tf0, audit_mib: p_au0 },
	{ hostpol: p_hp1, te_flow: p_tf1, audit_mib: p_au1 },
	1.0
);
assert_eq('probe_delta_ul_kbps', p_delta.hosts_by_mac['aa:bb:cc:dd:ee:01'].ul_kbps, 9600);
assert_eq('probe_delta_dl_kbps', p_delta.hosts_by_mac['aa:bb:cc:dd:ee:01'].dl_kbps, 48000);
assert_eq('probe_delta_pol_drop', p_delta.te_pm.pol_drop, 240);
assert_eq('probe_delta_audit_ul_drop', p_delta.audit_by_grp['26'].ul_drop, 35);

let p_ct_ok = probe.parse_conntrack_offload(join('\n', [
	'ipv4     2 tcp      6 src=192.168.2.50 dst=1.2.3.4 sport=50000 dport=443 packets=1000 bytes=1500000 src=1.2.3.4 dst=10.0.0.1 sport=443 dport=50000 packets=2000 bytes=3000000 [HW_OFFLOAD] mark=0 zone=0 use=2',
	'ipv4     2 udp      17 30 src=192.168.2.50 dst=192.168.2.254 sport=40000 dport=53 packets=1 bytes=64 src=192.168.2.254 dst=192.168.2.50 sport=53 dport=40000 packets=1 bytes=128 mark=0 zone=0 use=2'
]), p_neigh.ip_to_mac, { router_ips: { '192.168.2.254': true } });
assert_eq('probe_ct_excludes_router_dns', p_ct_ok.total, 1);
assert_eq('probe_ct_offloaded_count', p_ct_ok.offloaded, 1);

/* 19a. Healthy scenario -> status 'ok' */
let rep_ok = probe.analyze_qos_probe({
	fe_state: p_fe_st,
	fe_flows: p_flows_ok,
	hostpol: p_hp1,
	te_flow: p_tf1,
	audit_mib: p_au1,
	shaper: p_shaper,
	nft_forward: p_nft_ok,
	ct_offload: p_ct_ok,
	neigh: p_neigh,
	tc_qdiscs: { lan1: pq_coex },
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '50000' }],
	uci_ports: [{ enabled: '1', device: 'lan1', shaper_kbps: '950000' }],
	deltas: p_delta,
	target: { ip: '192.168.2.50' }
});
assert_eq('probe_rep_ok_status', rep_ok.status, 'ok');
assert_eq('probe_rep_ok_target_mac', rep_ok.target.mac, 'aa:bb:cc:dd:ee:01');
assert_eq('probe_rep_ok_hosts_len', length(rep_ok.hosts), 1);
assert_eq('probe_rep_ok_ul_bound', rep_ok.hosts[0].ul_bound, 1);
let rep_txt = probe.format_probe_report(rep_ok);
assert_true('probe_fmt_has_header', index(rep_txt, 'RTL9617C QoS v2 Probe [OK]') >= 0);
assert_true('probe_fmt_has_mac', index(rep_txt, 'aa:bb:cc:dd:ee:01') >= 0);

/* 19b. DeepQ bypass regression (wlan0->eth0 pol=160 without deepq=1) -> FAIL */
let rep_dq_fail = probe.analyze_qos_probe({
	fe_state: p_fe_st,
	fe_flows: p_flows_bad_dq,
	hostpol: p_hp1,
	te_flow: p_tf1,
	nft_forward: p_nft_ok,
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '50000' }]
});
assert_eq('probe_rep_dq_fail_status', rep_dq_fail.status, 'fail');
let dq_chk = filter(rep_dq_fail.checks, (c) => c.id == 'deepq_bypass')[0];
assert_eq('probe_rep_dq_check_fail', dq_chk.level, 'fail');
assert_true('probe_rep_dq_names_path', index(dq_chk.detail, 'wlan0->eth0') >= 0);

/* 19c. Unbound UL client flow + rate overshoot -> FAIL */
let p_flows_unbound = probe.parse_fe_flows('ipv4 cookie=5 in=lan1 out=pon0 hash=14 counter=0 cos=2 cos_set=1 proto=6 packets=100 bytes=200000 learned=0 deleting=0 pol=-1 host=0 deepq=1 hsrc=aa:bb:cc:dd:ee:01 dst=00:11:22:33:44:55\n');
let p_hp_over = q.parse_hostpol(join('\n', [
	'hostpol: 1/32 entries, 2/32 vmeters',
	'  [ 0] aa:bb:cc:dd:ee:01 ingress=10000kbps vm=0 pol1=160',
	'       egress=50000kbps vm=1 pol1=161',
	'       rx=11000000 tx=5000000 last_delta=0/0'
]));
let p_delta_over = probe.compute_probe_deltas({ hostpol: p_hp0, te_flow: p_tf0 }, { hostpol: p_hp_over, te_flow: p_tf1 }, 1.0);
let rep_over = probe.analyze_qos_probe({
	fe_state: p_fe_st,
	fe_flows: p_flows_unbound,
	hostpol: p_hp_over,
	te_flow: p_tf1,
	nft_forward: p_nft_ok,
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '50000' }],
	deltas: p_delta_over
});
assert_eq('probe_rep_over_status', rep_over.status, 'fail');
assert_eq('probe_rep_unbound_fail', filter(rep_over.checks, (c) => c.id == 'hostpol_flow_bind')[0].level, 'fail');
assert_eq('probe_rep_overshoot_fail', filter(rep_over.checks, (c) => c.id == 'rate_enforce')[0].level, 'fail');

/* 19d. Proxy / Fake-IP CPU offload bypass -> WARN */
let p_ct_proxy = probe.parse_conntrack_offload(join('\n', [
	'ipv4     2 tcp      6 432000 ESTABLISHED src=192.168.2.50 dst=198.18.0.12 sport=51000 dport=443 packets=800 bytes=1200000 src=192.168.2.254 dst=192.168.2.50 sport=7892 dport=51000 packets=900 bytes=1300000 [ASSURED] mark=0 zone=0 use=2',
	'ipv4     2 tcp      6 432000 ESTABLISHED src=192.168.2.50 dst=198.18.0.15 sport=51001 dport=443 packets=600 bytes=900000 src=192.168.2.254 dst=192.168.2.50 sport=7892 dport=51001 packets=700 bytes=950000 [ASSURED] mark=0 zone=0 use=2'
]), p_neigh.ip_to_mac, { router_ips: { '192.168.2.254': true } });
let p_nft_proxy = probe.parse_nft_forward('ip protocol icmp ip daddr 198.18.0.0/16 reject comment "OpenClash"\nmeta l4proto { tcp, udp } flow add @ft\n');
let rep_proxy = probe.analyze_qos_probe({
	fe_state: p_fe_st,
	fe_flows: p_flows_ok,
	hostpol: p_hp1,
	te_flow: p_tf1,
	nft_forward: p_nft_proxy,
	ct_offload: p_ct_proxy,
	neigh: p_neigh,
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '50000' }]
});
assert_eq('probe_rep_proxy_status', rep_proxy.status, 'warn');
let sw_chk = filter(rep_proxy.checks, (c) => c.id == 'offload_bypass')[0];
assert_eq('probe_rep_proxy_warn', sw_chk.level, 'warn');
assert_true('probe_rep_proxy_fakeip', index(sw_chk.detail, 'fake-ip=2') >= 0);

/* 19e. Port ingress policer diagnostics: L3TE+L2TE pass vs legacy FE warn vs mismatch warn */
let rep_ig_ok = probe.analyze_qos_probe({
	fe_state: p_fe_st,
	fe_flows: p_flows_ok,
	hostpol: p_hp1,
	te_flow: p_tf1,
	shaper: p_shaper,
	port_policer: p_policer,
	nft_forward: p_nft_ok,
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '50000' }],
	uci_ports: [{ enabled: '1', device: 'lan1', shaper_kbps: '950000', ingress_enable: '1', ingress_cir_kbps: '50000' }]
});
assert_eq('probe_ig_ok_status', rep_ig_ok.status, 'ok');
assert_eq('probe_ig_ok_check', filter(rep_ig_ok.checks, (c) => c.id == 'port_ingress_policer')[0].level, 'pass');

let rep_ig_legacy = probe.analyze_qos_probe({
	fe_state: p_fe_st,
	fe_flows: p_flows_ok,
	hostpol: p_hp1,
	te_flow: p_tf1,
	shaper: p_shaper,
	nft_forward: p_nft_ok,
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '50000' }],
	uci_ports: [{ enabled: '1', device: 'lan1', shaper_kbps: '950000', ingress_enable: '1', ingress_cir_kbps: '50000' }]
});
assert_eq('probe_ig_legacy_status', rep_ig_legacy.status, 'warn');
let ig_leg_chk = filter(rep_ig_legacy.checks, (c) => c.id == 'port_ingress_policer')[0];
assert_eq('probe_ig_legacy_warn', ig_leg_chk.level, 'warn');
assert_true('probe_ig_legacy_names_lan1', index(ig_leg_chk.detail, 'lan1') >= 0);

let rep_ig_mismatch = probe.analyze_qos_probe({
	fe_state: p_fe_st,
	fe_flows: p_flows_ok,
	hostpol: p_hp1,
	te_flow: p_tf1,
	shaper: p_shaper,
	port_policer: p_policer,
	nft_forward: p_nft_ok,
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '50000' }],
	uci_ports: [{ enabled: '1', device: 'lan1', shaper_kbps: '950000', ingress_enable: '1', ingress_cir_kbps: '100000' }]
});
assert_eq('probe_ig_mismatch_status', rep_ig_mismatch.status, 'warn');
assert_eq('probe_ig_mismatch_warn', filter(rep_ig_mismatch.checks, (c) => c.id == 'port_ingress_policer')[0].level, 'warn');

/* 19e. FE disabled + UCI host missing in HW + qdisc noop -> FAIL */
let rep_broken = probe.analyze_qos_probe({
	fe_state: probe.parse_fe_state('available=1 enabled=0 prepared=1 pon_attached=1 bindings=0 error=0 flows=0\n'),
	fe_flows: probe.parse_fe_flows(''),
	hostpol: q.parse_hostpol('hostpol: 0/32 entries, 0/32 vmeters\n'),
	nft_forward: probe.parse_nft_forward('type filter hook forward priority filter; policy drop;\n'),
	tc_qdiscs: { lan1: probe.parse_tc_qdisc_probe('qdisc noop 0: dev lan1 root refcnt 2 \n') },
	uci_global: { enabled: '1' },
	uci_hosts: [{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', ingress_kbps: '10000', egress_kbps: '0' }]
});
assert_eq('probe_rep_broken_status', rep_broken.status, 'fail');
assert_eq('probe_rep_fe_fail', filter(rep_broken.checks, (c) => c.id == 'fe_offload')[0].level, 'fail');
assert_eq('probe_rep_fw4_fail', filter(rep_broken.checks, (c) => c.id == 'fw4_flowtable')[0].level, 'fail');
assert_eq('probe_rep_hp_missing_fail', filter(rep_broken.checks, (c) => c.id == 'hostpol_sync')[0].level, 'fail');
assert_eq('probe_rep_noop_fail', filter(rep_broken.checks, (c) => c.id == 'port_qdisc')[0].level, 'fail');

/* 20. WebRTC/P2P Swarm status counters & inbound FullCone DNAT LAN MAC resolution */
let dpi_st_p2p = q.parse_dpi_status(join('\n', [
	'enabled=1',
	'anti_bt=1',
	'bt_hits=15',
	'webrtc_p2p_hits=7',
	'p2p_swarm_hits=6',
	'elephant_hits=4',
	'elephant_max_pkts=7882'
]));
assert_eq('dpi_status_bt_hits', dpi_st_p2p.bt_hits, 15);
assert_eq('dpi_status_webrtc_p2p_hits', dpi_st_p2p.webrtc_p2p_hits, 7);
assert_eq('dpi_status_p2p_swarm_hits', dpi_st_p2p.p2p_swarm_hits, 6);
assert_eq('dpi_status_elephant_max_pkts', dpi_st_p2p.elephant_max_pkts, 7882);

let ct_fullcone = q.parse_conntrack_lines(join('\n', [
	'ipv4     2 udp      17 120 src=36.21.14.165 dst=10.70.55.187 sport=45921 dport=52382 packets=93 bytes=19402 src=192.168.2.130 dst=36.21.14.165 sport=52382 dport=45921 packets=1727 bytes=4220221 [HW_OFFLOAD] mark=3221225472 use=2'
]), {}, { '192.168.2.130': 'b4:96:91:f9:1b:30' }, 50);
assert_eq('ct_fullcone_len', length(ct_fullcone), 1);
assert_eq('ct_fullcone_mac', ct_fullcone[0].mac, 'b4:96:91:f9:1b:30');
assert_true('ct_fullcone_bt', ct_fullcone[0].bt === true);

/* 21. Protocol / Port Hardware Rate Limit & Global UDP Fallback (proto_port) */
let pv_ok = q.validate_custom_port_input('443, 2400-2499, 7700:7799, 443');
assert_eq('pv_ok_valid', pv_ok.ok, true);
assert_eq('pv_ok_len', length(pv_ok.specs), 3);
assert_eq('pv_ok_443_allowed', pv_ok.specs[0].pmin, 443);
assert_eq('pv_ok_canonical', pv_ok.canonical, '443, 2400-2499, 7700-7799');

let pv_empty = q.validate_custom_port_input('');
assert_eq('pv_empty_ok', pv_empty.ok, true);
assert_eq('pv_empty_len', length(pv_empty.specs), 0);

let pv_bad_tok = q.validate_custom_port_input('443, 443abc');
assert_eq('pv_bad_tok_fail', pv_bad_tok.ok, false);
assert_eq('pv_bad_tok_val', pv_bad_tok.invalid, '443abc');

let pv_bad_rng = q.validate_custom_port_input('5000-4000');
assert_eq('pv_bad_rng_fail', pv_bad_rng.ok, false);

let pv_zero = q.validate_custom_port_input('0');
assert_eq('pv_zero_fail', pv_zero.ok, false);

let pp_global_udp = q.normalize_app_limit_rule({
	'.name': 'udp_cap', enabled: '1', action: 'limit', match_type: 'proto_port',
	proto: 'udp', ports: '', ul_kbps: '30000', dl_kbps: '0'
}, cat_sample);
assert_eq('pp_gudp_mt', pp_global_udp.match_type, 'proto_port');
assert_eq('pp_gudp_wildcard', pp_global_udp.wildcard_udp, true);
assert_eq('pp_gudp_name', pp_global_udp.name, 'Global UDP');
assert_eq('pp_gudp_udp_len', length(pp_global_udp.resolved_udp), 1);
assert_eq('pp_gudp_udp_pmin', pp_global_udp.resolved_udp[0].pmin, 0);
assert_eq('pp_gudp_tcp_len', length(pp_global_udp.resolved_tcp), 0);

/* Safety: empty ports with proto=tcp must NOT become wildcard */
let pp_empty_tcp = q.normalize_app_limit_rule({
	'.name': 'bad_tcp', enabled: '1', action: 'limit', match_type: 'proto_port',
	proto: 'tcp', ports: '', ul_kbps: '10000', dl_kbps: '0'
}, cat_sample);
assert_eq('pp_empty_tcp_wildcard', pp_empty_tcp.wildcard_udp, false);
assert_eq('pp_empty_tcp_len', length(pp_empty_tcp.resolved_tcp), 0);

let pp_dpi = q.build_dpi_rules_payload(
	true, [], cat_sample, '', [], true, { enabled: '1' },
	[
		{ '.name': 'udp_cap', enabled: '1', name: 'Global UDP Cap', action: 'limit', match_type: 'proto_port', proto: 'udp', ports: '', ul_kbps: '30000', dl_kbps: '0' },
		{ '.name': 'quic_cap', enabled: '1', name: 'QUIC Cap', action: 'limit', match_type: 'proto_port', proto: 'udp', ports: '443', ul_kbps: '20000', dl_kbps: '50000' },
		{ '.name': 'huya_ports', enabled: '1', name: 'Huya Ports', action: 'limit', match_type: 'proto_port', proto: 'tcp_udp', ports: '2400-2499, 7700-7799', ul_kbps: '5000', dl_kbps: '0' },
		{ '.name': 'blk_udp_9000', enabled: '1', name: 'Block UDP 9000', action: 'block', match_type: 'proto_port', proto: 'udp', ports: '9000-9010' }
	]
);
assert_eq('pp_plan_slots_used', pp_dpi.audit_plan.custom_slots_used, 3);
assert_eq('pp_plan_udp_cap_grp', pp_dpi.audit_plan.limit_to_grp['udp_cap'], 11);
assert_eq('pp_plan_quic_cap_grp', pp_dpi.audit_plan.limit_to_grp['quic_cap'], 12);
assert_eq('pp_plan_huya_grp', pp_dpi.audit_plan.limit_to_grp['huya_ports'], 13);
assert_eq('pp_plan_udp_rate', pp_dpi.audit_plan.rates['11'].ul_kbps, 30000);
assert_eq('pp_plan_quic_dl', pp_dpi.audit_plan.rates['12'].dl_kbps, 50000);
assert_true('pp_payload_gudp_sig', index(pp_dpi.payload, 'sig 255 lim_udp_cap Global_UDP_Cap 17 0 0 0 0 - - 11') >= 0);
assert_true('pp_payload_quic_443', index(pp_dpi.payload, 'sig 255 lim_quic_cap QUIC_Cap 17 443 443 0 0 - - 12') >= 0);
assert_true('pp_payload_huya_tcp', index(pp_dpi.payload, 'sig 255 lim_huya_ports Huya_Ports 6 2400 2499 0 0 - - 13') >= 0);
assert_true('pp_payload_huya_udp', index(pp_dpi.payload, 'sig 255 lim_huya_ports Huya_Ports 17 7700 7799 0 0 - - 13') >= 0);
assert_true('pp_payload_blk_bsig', index(pp_dpi.payload, 'bsig blk_blk_udp_9000 Block_UDP_9000 17 9000 9010 0 0 - - 0') >= 0);
assert_true('pp_plan_has_blocks', pp_dpi.audit_plan.has_blocks === true);

/* Global UDP Block consumes 0 POL2 slots and emits wildcard bsig */
let pp_gudp_blk = q.build_dpi_rules_payload(
	true, [], cat_sample, '', [], true, { enabled: '1' },
	[{ '.name': 'blk_all_udp', enabled: '1', name: 'Block All UDP', action: 'block', match_type: 'proto_port', proto: 'udp', ports: '' }]
);
assert_eq('pp_gudp_blk_zero_slots', pp_gudp_blk.audit_plan.custom_slots_used, 0);
assert_true('pp_gudp_blk_bsig', index(pp_gudp_blk.payload, 'bsig blk_blk_all_udp Block_All_UDP 17 0 0 0 0 - - 0') >= 0);

/* OpenWrt default dnsmasq (no-nftset) vs dnsmasq-full (nftset) detection */
assert_true('qos_dm_nftset_full', q.parse_dnsmasq_nftset_support('Dnsmasq version 2.91\nCompile time options: IPv6 GNU-getopt UBus DHCP no-ipset nftset auth DNSSEC\n'));
assert_true('qos_dm_nftset_basic', !q.parse_dnsmasq_nftset_support('Dnsmasq version 2.91\nCompile time options: IPv6 GNU-getopt UBus DHCP no-ipset no-nftset no-auth\n'));
assert_true('qos_dm_nftset_empty', !q.parse_dnsmasq_nftset_support(''));

/* 22. Expanded DPI slot capacities (24K domains / 16K apps / 2K sigs) & legacy kmod cap fallback */
assert_eq('dpi_cap_dom_const', q.DPI_MAX_DOM_RULES, 24576);
assert_eq('dpi_cap_sig_const', q.DPI_MAX_SIG_RULES, 2048);
assert_eq('dpi_cap_apps_const', q.DPI_MAX_APPS, 16384);
assert_eq('app_cat_max_apps_const', q.APP_CATALOG_MAX_APPS, 16384);

let dpi_st_caps = q.parse_dpi_status(join('\n', [
	'enabled=1',
	'dom_rules=13327',
	'dom_cap=24576',
	'sig_rules=25',
	'sig_cap=2048',
	'apps_count=8434',
	'apps_cap=16384'
]));
assert_eq('dpi_status_dom_cap', dpi_st_caps.dom_cap, 24576);
assert_eq('dpi_status_sig_cap', dpi_st_caps.sig_cap, 2048);
assert_eq('dpi_status_apps_cap', dpi_st_caps.apps_cap, 16384);

let big_apps = [];
let big_by_id = {};
let big_by_cat = { custom: [] };
for (let bi = 0; bi < 1200; bi++) {
	let aid = 'big_' + bi;
	let a = {
		id: aid,
		name: 'BigApp' + bi,
		cat: 'custom',
		domains: [
			`a${bi}.d1.example.org`,
			`a${bi}.d2.example.org`,
			`a${bi}.d3.example.org`,
			`a${bi}.d4.example.org`
		]
	};
	push(big_apps, a);
	big_by_id[aid] = a;
	push(big_by_cat.custom, a);
}
let big_cat = {
	categories: [{ id: 'custom', name: 'Custom', default_cos: 5, count: length(big_apps) }],
	apps: big_apps,
	by_id: big_by_id,
	by_cat: big_by_cat
};
let big_expanded = q.build_dpi_rules_payload(true, [], big_cat, '', [], true, { enabled: '1' }, []);
assert_eq('dpi_big_expanded_doms', big_expanded.dom_count, 4800);
assert_eq('dpi_big_expanded_cap', big_expanded.dom_cap, 24576);

let big_legacy = q.build_dpi_rules_payload(true, [], big_cat, '', [], true, { enabled: '1' }, [], { dom_cap: 4000, sig_cap: 500 });
assert_eq('dpi_big_legacy_doms', big_legacy.dom_count, 4000);
assert_eq('dpi_big_legacy_cap', big_legacy.dom_cap, 4000);

/* 23. Weekly/overnight schedules, scheduled app limits/blocks, and per-device silent blackhole */
let st_ok = q.parse_schedule_time('7:05');
assert_eq('sched_time_norm', st_ok.text, '07:05');
assert_eq('sched_time_mins', st_ok.minutes, 425);
assert_eq('sched_time_bad_hr', q.parse_schedule_time('24:00'), null);
assert_eq('sched_time_bad_min', q.parse_schedule_time('12:60'), null);
assert_eq('sched_time_bad_fmt', q.parse_schedule_time('noon'), null);

let sd_mix = q.parse_schedule_days('sun, 1, wed, 1, 5, 0');
assert_eq('sched_days_text', sd_mix.text, '1,3,5,7');
assert_eq('sched_days_len', length(sd_mix.days), 4);

let sv_off = q.validate_schedule_input({ schedule_enabled: '0', schedule_days: '', schedule_start: 'bad' });
assert_eq('sched_val_off_ok', sv_off.ok, true);
assert_eq('sched_val_off_en', sv_off.schedule.enabled, false);

let sv_nodays = q.validate_schedule_input({ schedule_enabled: '1', schedule_days: '', schedule_start: '22:00', schedule_end: '07:00' });
assert_eq('sched_val_nodays_fail', sv_nodays.ok, false);

let sv_badtm = q.validate_schedule_input({ schedule_enabled: '1', schedule_days: '1,2,3', schedule_start: '25:00', schedule_end: '07:00' });
assert_eq('sched_val_badtm_fail', sv_badtm.ok, false);

let sv_ov = q.validate_schedule_input({ schedule_enabled: '1', schedule_days: '1,2,3,4,5', schedule_start: '22:00', schedule_end: '07:00' });
assert_eq('sched_val_ov_ok', sv_ov.ok, true);
assert_eq('sched_val_ov_flag', sv_ov.schedule.overnight, true);
assert_eq('sched_val_ov_allday', sv_ov.schedule.all_day, false);

/* Same-day schedule: Mon-Fri 08:00-18:00 */
let sc_day = q.normalize_schedule({ schedule_enabled: '1', schedule_days: '1,2,3,4,5', schedule_start: '08:00', schedule_end: '18:00' });
assert_eq('sched_day_mon_0800', q.is_schedule_active(sc_day, { wday: 1, hour: 8, min: 0 }), true);
assert_eq('sched_day_mon_1759', q.is_schedule_active(sc_day, { wday: 1, hour: 17, min: 59 }), true);
assert_eq('sched_day_mon_1800', q.is_schedule_active(sc_day, { wday: 1, hour: 18, min: 0 }), false);
assert_eq('sched_day_sat_1000', q.is_schedule_active(sc_day, { wday: 6, hour: 10, min: 0 }), false);

/* Full-day 24h schedule (start == end) on weekends (Sat/Sun = 6,7 -> wday 6, 0) */
let sc_24h = q.normalize_schedule({ schedule_enabled: '1', schedule_days: '6,7', schedule_start: '00:00', schedule_end: '00:00' });
assert_eq('sched_24h_allday', sc_24h.all_day, true);
assert_eq('sched_24h_sun', q.is_schedule_active(sc_24h, { wday: 0, hour: 15, min: 30 }), true);
assert_eq('sched_24h_mon', q.is_schedule_active(sc_24h, { wday: 1, hour: 15, min: 30 }), false);

/* Overnight cross-midnight schedule: Mon-Fri 22:00-07:00
 *   - Fri 22:30 -> active (Fri is selected)
 *   - Sat 01:30 -> active (spillover from Fri night!)
 *   - Sat 07:00 -> inactive (boundary exclusive)
 *   - Sat 22:30 -> inactive (Sat is not selected)
 *   - Sun 01:30 -> inactive (Sat was not selected)
 *   - Mon 01:30 -> inactive (Sun was not selected)
 *   - Mon 22:00 -> active (Mon is selected) */
let sc_ov = sv_ov.schedule;
assert_eq('sched_ov_fri_2230', q.is_schedule_active(sc_ov, { wday: 5, hour: 22, min: 30 }), true);
assert_eq('sched_ov_sat_0130', q.is_schedule_active(sc_ov, { wday: 6, hour: 1, min: 30 }), true);
assert_eq('sched_ov_sat_0700', q.is_schedule_active(sc_ov, { wday: 6, hour: 7, min: 0 }), false);
assert_eq('sched_ov_sat_2230', q.is_schedule_active(sc_ov, { wday: 6, hour: 22, min: 30 }), false);
assert_eq('sched_ov_sun_0130', q.is_schedule_active(sc_ov, { wday: 0, hour: 1, min: 30 }), false);
assert_eq('sched_ov_mon_0130', q.is_schedule_active(sc_ov, { wday: 1, hour: 1, min: 30 }), false);
assert_eq('sched_ov_mon_2200', q.is_schedule_active(sc_ov, { wday: 1, hour: 22, min: 0 }), true);

/* Scheduled app_limit rules: sleeping rule uses 0 POL2 slots and emits no bdom/dom */
let sched_app_rules = [
	{
		'.name': 'night_limit', enabled: '1', action: 'limit', match_type: 'domain',
		domains: 'nightcap.example.com', ul_kbps: '5000', dl_kbps: '10000',
		schedule_enabled: '1', schedule_days: '1,2,3,4,5', schedule_start: '22:00', schedule_end: '07:00'
	},
	{
		'.name': 'night_block', enabled: '1', action: 'block', match_type: 'domain',
		domains: 'nightblk.example.com',
		schedule_enabled: '1', schedule_days: '1,2,3,4,5', schedule_start: '22:00', schedule_end: '07:00'
	}
];
let tm_day_wed = { wday: 3, hour: 14, min: 0 };
let tm_night_wed = { wday: 3, hour: 23, min: 0 };
let dpi_sched_sleep = q.build_dpi_rules_payload(true, [], cat_sample, '', [], true, { enabled: '1' }, sched_app_rules, { now_tm: tm_day_wed });
assert_eq('app_sched_sleep_slots', dpi_sched_sleep.audit_plan.custom_slots_used, 0);
assert_eq('app_sched_sleep_has_blk', dpi_sched_sleep.audit_plan.has_blocks, false);
assert_true('app_sched_sleep_no_lim', index(dpi_sched_sleep.payload, 'nightcap.example.com') < 0);
assert_true('app_sched_sleep_no_blk', index(dpi_sched_sleep.payload, 'nightblk.example.com') < 0);

let dpi_sched_wake = q.build_dpi_rules_payload(true, [], cat_sample, '', [], true, { enabled: '1' }, sched_app_rules, { now_tm: tm_night_wed });
assert_eq('app_sched_wake_slots', dpi_sched_wake.audit_plan.custom_slots_used, 1);
assert_eq('app_sched_wake_has_blk', dpi_sched_wake.audit_plan.has_blocks, true);
assert_true('app_sched_wake_has_lim', index(dpi_sched_wake.payload, 'nightcap.example.com') >= 0);
assert_true('app_sched_wake_has_blk_dom', index(dpi_sched_wake.payload, 'bdom blk_night_block') >= 0);

/* Per-device rules: limit vs silent block + schedules */
let host_mix = [
	{
		'.name': 'h_cap_day', enabled: '1', name: 'Study PC', mac: 'AA:BB:CC:DD:EE:01',
		action: 'limit', ingress_kbps: '20000', egress_kbps: '50000',
		schedule_enabled: '1', schedule_days: '1,2,3,4,5', schedule_start: '08:00', schedule_end: '18:00'
	},
	{
		'.name': 'h_blk_night', enabled: '1', name: 'Kid iPad', mac: '02:96:17:c0:ff:01',
		action: 'block', ingress_kbps: '99999', egress_kbps: '99999',
		schedule_enabled: '1', schedule_days: '1,2,3,4,5', schedule_start: '22:00', schedule_end: '07:00'
	},
	{
		'.name': 'h_blk_247', enabled: '1', name: 'IoT Cam', mac: '02:96:17:c0:ff:02',
		action: 'block', schedule_enabled: '0'
	},
	{
		'.name': 'h_blk_off', enabled: '0', name: 'Disabled', mac: '02:96:17:c0:ff:03',
		action: 'block', schedule_enabled: '0'
	}
];

let norm_blk = q.normalize_host_rule(host_mix[1], tm_day_wed);
assert_eq('host_norm_action', norm_blk.action, 'block');
assert_eq('host_norm_zero_rates', norm_blk.ingress_kbps + norm_blk.egress_kbps, 0);
assert_eq('host_norm_sleep', norm_blk.schedule_active, false);
assert_eq('host_norm_eff_sleep', norm_blk.effective_active, false);

/* Daytime: h_cap_day active in HostPol, only h_blk_247 active in silent blackhole */
let hd_day = q.build_host_desired(host_mix, tm_day_wed);
assert_eq('host_des_day_len', length(hd_day.ordered), 1);
assert_eq('host_des_day_mac', hd_day.ordered[0].mac, 'aa:bb:cc:dd:ee:01');
assert_eq('host_des_day_vm', hd_day.vmeters_used, 2);

let hb_day = q.build_host_block_plan(true, host_mix, tm_day_wed);
assert_eq('host_blk_day_cnt', hb_day.count, 1);
assert_eq('host_blk_day_mac0', hb_day.macs[0], '02:96:17:c0:ff:02');
assert_true('host_blk_inet_prio', index(hb_day.inet_chain, 'hook prerouting priority -160; policy accept;') >= 0);
assert_true('host_blk_inet_dhcp', index(hb_day.inet_chain, 'udp sport 68 udp dport 67 return') >= 0);
assert_true('host_blk_inet_nd', index(hb_day.inet_chain, 'nd-neighbor-solicit') >= 0);
assert_true('host_blk_inet_drop', index(hb_day.inet_chain, 'ether saddr 02:96:17:c0:ff:02 counter drop comment "rtl9617c-qos-v2:__host_blk_rx_02:96:17:c0:ff:02"') >= 0);
assert_true('host_blk_br_arp', index(hb_day.bridge_table, 'ether type arp return') >= 0);
assert_true('host_blk_br_dhcp', index(hb_day.bridge_table, 'ether type ip udp sport 67 udp dport 68 return') >= 0);
assert_true('host_blk_br_drop', index(hb_day.bridge_table, 'ether daddr 02:96:17:c0:ff:02 counter drop comment "rtl9617c-qos-v2:__host_blk_tx_02:96:17:c0:ff:02"') >= 0);
assert_true('host_blk_no_reject', index(hb_day.inet_chain + hb_day.bridge_table, 'reject') < 0);

/* Nighttime: h_cap_day sleeps (0 HostPol vmeters), BOTH h_blk_night and h_blk_247 active */
let hd_night = q.build_host_desired(host_mix, tm_night_wed);
assert_eq('host_des_night_len', length(hd_night.ordered), 0);
assert_eq('host_des_night_vm', hd_night.vmeters_used, 0);

let hb_night = q.build_host_block_plan(true, host_mix, tm_night_wed);
assert_eq('host_blk_night_cnt', hb_night.count, 2);
assert_true('host_blk_night_set', index(hb_night.inet_chain, '{ 02:96:17:c0:ff:01, 02:96:17:c0:ff:02 }') >= 0);

/* Master QoS disabled -> 0 blocked hosts */
let hb_off = q.build_host_block_plan(false, host_mix, tm_night_wed);
assert_eq('host_blk_master_off', hb_off.count, 0);
assert_eq('host_blk_master_off_inet', hb_off.inet_chain, '');
assert_eq('host_blk_master_off_br', hb_off.bridge_table, '');

/* Host silent-drop counter aggregation across inet prerouting + bridge postrouting + DPI */
let hbc = q.parse_host_block_counters(
	'\t\tether saddr 02:96:17:c0:ff:01 counter packets 120 bytes 15000 drop comment "rtl9617c-qos-v2:__host_blk_rx_02:96:17:c0:ff:01"\n',
	'\t\tether daddr 02:96:17:c0:ff:01 counter packets 45 bytes 32000 drop comment "rtl9617c-qos-v2:__host_blk_tx_02:96:17:c0:ff:01"\n',
	'02:96:17:c0:ff:01\t8\t9600\n'
);
assert_eq('hbc_rx_pkts', hbc.by_mac['02:96:17:c0:ff:01'].rx_pkts, 120);
assert_eq('hbc_tx_pkts', hbc.by_mac['02:96:17:c0:ff:01'].tx_pkts, 45);
assert_eq('hbc_dpi_pkts', hbc.by_mac['02:96:17:c0:ff:01'].dpi_pkts, 8);
assert_eq('hbc_total_pkts', hbc.total_pkts, 173);
assert_eq('hbc_total_bytes', hbc.total_bytes, 56600);

/* Schedule presence and fingerprint transitions */
assert_eq('sched_has_any_true', q.has_any_scheduled_rules(sched_app_rules, []), true);
assert_eq('sched_has_any_host', q.has_any_scheduled_rules([], host_mix), true);
assert_eq('sched_has_any_false', q.has_any_scheduled_rules([], [host_mix[2], host_mix[3]]), false);
let fp_day = q.compute_schedule_fingerprint(true, sched_app_rules, host_mix, tm_day_wed);
let fp_night = q.compute_schedule_fingerprint(true, sched_app_rules, host_mix, tm_night_wed);
assert_true('sched_fp_app_changes', fp_day.app_sig != fp_night.app_sig);
assert_true('sched_fp_host_changes', fp_day.host_sig != fp_night.host_sig);

/* DPI status mac_block_supported & blocked_mac_rules parsing */
let dpi_st_mb = q.parse_dpi_status('enabled=1\nmac_block_supported=1\nblocked_mac_rules=3\n');
assert_eq('dpi_status_mac_blk_sup', dpi_st_mb.mac_block_supported, 1);
assert_eq('dpi_status_blk_mac_cnt', dpi_st_mb.blocked_mac_rules, 3);

/* 24. Inbound WAN-to-LAN FullCone audit events must never pollute LAN device profiles */
let wan_in_evs = q.parse_audit_log(join('\n', [
	'204\t1700000400\t4\t17\t123.121.145.185\t31316\t10.70.72.125\t52866\tb4:96:91:f9:1b:30\t0\tbt_dpi\t25\t-\t-\t-\t705',
	'203\t1700000399\t4\t17\t114.247.113.176\t22222\t10.70.72.125\t52866\t-\t0\tbt_dpi\t25\t-\t-\t-\t690',
	'202\t1700000398\t6\t17\t2408:8234:c16::1\t44444\t2408:8207:7890:3bd0::130\t52866\t-\t0\tbt_dpi\t25\t-\t-\t-\t680',
	'201\t1700000397\t4\t6\t192.168.2.130\t8447\t116.132.235.228\t443\tb4:96:91:f9:1b:30\t4\ttls_sni\t7\tcat_05006\tQQMusic\ty.gtimg.cn\t706'
]), 64);
let wan_ip_to_mac = {
	'192.168.2.130': 'b4:96:91:f9:1b:30',
	'2408:8207:7890:3bd0::130': 'b4:96:91:f9:1b:30'
};
let wan_dir = {
	mac_to_ipv4: { 'b4:96:91:f9:1b:30': '192.168.2.130' },
	ip_to_mac: wan_ip_to_mac,
	aliases: {},
	dhcp_names: {}
};
let wan_profs = q.build_audit_device_profiles(wan_in_evs, [], wan_ip_to_mac, wan_dir);
assert_eq('wan_in_prof_only_lan', length(wan_profs), 1);
assert_eq('wan_in_prof_mac', wan_profs[0].mac, 'b4:96:91:f9:1b:30');
assert_eq('wan_in_prof_ipv4_clean', wan_profs[0].ipv4, '192.168.2.130');
assert_eq('wan_in_prof_ip_clean', wan_profs[0].ip, '192.168.2.130');
assert_eq('wan_in_prof_name_clean', wan_profs[0].display_name, 'Intel Host (.130)');
assert_eq('wan_in_prof_events', wan_profs[0].events, 3);

/* Authoritative mac_to_ipv4 always beats stray public IPv4 in resolve_device_identity */
let id_pub_override = q.resolve_device_identity('b4:96:91:f9:1b:30', '123.121.145.185', {}, wan_dir);
assert_eq('id_pub_override_ipv4', id_pub_override.ipv4, '192.168.2.130');
assert_eq('id_pub_override_name', id_pub_override.name, 'Intel Host (.130)');

/* Visual flow matrix also excludes unmapped public WAN peers */
let wan_vis = q.build_audit_visual_stats(wan_in_evs, wan_ip_to_mac, 1700000450);
assert_eq('wan_vis_only_lan_dev', length(wan_vis.flow_matrix.devices), 1);
assert_eq('wan_vis_dev_ip_clean', wan_vis.flow_matrix.devices[0].ip, '192.168.2.130');

/* 25. Device-aggregated audit log groups & single-device target deduplication */
let agg_evs = q.parse_audit_log(join('\n', [
	'305\t1700000500\t4\t6\t192.168.2.221\t40001\t101.1.1.1\t443\td6:9f:81:28:d6:8e\t5\ttls_sni\t6\tcat_01001\tWeChat\textshort.weixin.qq.com\t900',
	'304\t1700000490\t4\t17\t192.168.2.130\t52866\t111.1.1.1\t30001\tb4:96:91:f9:1b:30\t0\tbt_dpi\t25\t-\t-\t-\t700',
	'303\t1700000480\t4\t17\t192.168.2.130\t52866\t111.1.1.2\t30002\tb4:96:91:f9:1b:30\t0\tbt_dpi\t25\t-\t-\t-\t710',
	'302\t1700000470\t4\t6\t192.168.2.130\t8447\t116.132.235.228\t443\tb4:96:91:f9:1b:30\t4\ttls_sni\t7\tcat_05006\tQQMusic\ty.gtimg.cn\t600',
	'301\t1700000460\t4\t6\t192.168.2.130\t8446\t116.132.235.229\t443\tb4:96:91:f9:1b:30\t4\ttls_sni\t7\tcat_05006\tQQMusic\ty.gtimg.cn\t650'
]), 64);
let agg_flt = q.filter_audit_events(agg_evs, { include_matched: true });
assert_eq('agg_flt_matched_len', length(agg_flt.matched), 5);

let dev_grps = q.build_audit_log_device_groups(agg_flt.matched, { '192.168.2.130': 'b4:96:91:f9:1b:30', '192.168.2.221': 'd6:9f:81:28:d6:8e' }, wan_dir, []);
assert_eq('agg_dev_grps_len', length(dev_grps), 2);
/* Default sort: most recently active device first (d6:9f.. at ts 500 before b4:96.. at ts 490) */
assert_eq('agg_dev_0_mac', dev_grps[0].mac, 'd6:9f:81:28:d6:8e');
assert_eq('agg_dev_0_latest_host', dev_grps[0].latest.host, 'extshort.weixin.qq.com');
assert_eq('agg_dev_1_mac', dev_grps[1].mac, 'b4:96:91:f9:1b:30');
assert_eq('agg_dev_1_events', dev_grps[1].events, 4);
assert_eq('agg_dev_1_uniq_doms', dev_grps[1].unique_domains, 1);
assert_eq('agg_dev_1_src_bt', dev_grps[1].sources.bt_dpi, 2);
assert_eq('agg_dev_1_src_tls', dev_grps[1].sources.tls_sni, 2);

/* Drill-down into b4:96:91:f9:1b:30 collapses 4 events into 2 deduplicated targets */
let dev1_flt = q.filter_audit_events(agg_evs, { device: 'b4:96:91:f9:1b:30', include_matched: true });
assert_eq('agg_dev1_flt_cnt', dev1_flt.total, 4);
let tgt_grps = q.build_audit_log_target_groups(dev1_flt.matched);
assert_eq('agg_tgt_grps_len', length(tgt_grps), 2);
assert_eq('agg_tgt_0_cnt', tgt_grps[0].count, 2);
assert_eq('agg_tgt_0_uniq_ep', tgt_grps[0].unique_endpoints, 2);
assert_eq('agg_tgt_1_uniq_ep', tgt_grps[1].unique_endpoints, 2);

/* Single-device interactive timeline chart buckets & Top-6 swimlanes */
let dev1_tl = q.build_audit_device_timeline(dev1_flt.matched, 1700000500);
assert_eq('agg_tl_total', dev1_tl.total, 4);
assert_eq('agg_tl_buckets', length(dev1_tl.buckets), 24);
assert_eq('agg_tl_lanes', length(dev1_tl.lanes), 2);
let tl_sum = 0;
for (let b in dev1_tl.buckets) tl_sum += b.total;
assert_eq('agg_tl_bucket_sum', tl_sum, 4);
assert_true('agg_tl_lane0_has_bins', length(dev1_tl.lanes[0].bins) >= 1);
assert_true('agg_tl_lane0_has_segs', length(dev1_tl.lanes[0].segments) >= 1);
assert_true('agg_tl_lane0_active_sec', dev1_tl.lanes[0].active_sec >= 1);
/* Verify Gantt session splitting across an idle gap (> merge_gap) */
let gantt_evs = q.parse_audit_log(join('\n', [
	'404\t1700003600\t4\t6\t192.168.2.130\t8004\t1.1.1.1\t443\tb4:96:91:f9:1b:30\t4\ttls_sni\t7\tcat_05006\tQQMusic\ty.gtimg.cn\t500',
	'403\t1700003560\t4\t6\t192.168.2.130\t8003\t1.1.1.1\t443\tb4:96:91:f9:1b:30\t4\ttls_sni\t7\tcat_05006\tQQMusic\ty.gtimg.cn\t500',
	'402\t1700000060\t4\t6\t192.168.2.130\t8002\t1.1.1.1\t443\tb4:96:91:f9:1b:30\t4\ttls_sni\t7\tcat_05006\tQQMusic\ty.gtimg.cn\t500',
	'401\t1700000000\t4\t6\t192.168.2.130\t8001\t1.1.1.1\t443\tb4:96:91:f9:1b:30\t4\ttls_sni\t7\tcat_05006\tQQMusic\ty.gtimg.cn\t500'
]), 64);
let gantt_tl = q.build_audit_device_timeline(gantt_evs, 1700003600);
assert_eq('agg_gantt_split_segs', length(gantt_tl.lanes[0].segments), 2);
assert_eq('agg_gantt_seg0_cnt', gantt_tl.lanes[0].segments[0].count, 2);
assert_eq('agg_gantt_seg1_cnt', gantt_tl.lanes[0].segments[1].count, 2);
assert_eq('agg_gantt_active_sec', gantt_tl.lanes[0].active_sec, 100);
let empty_tl = q.build_audit_device_timeline([], 1700000500);
assert_eq('agg_tl_empty', empty_tl.total, 0);
assert_eq('agg_tl_empty_buckets', length(empty_tl.buckets), 0);

print(`test_qos_v2: ${passed} passed, ${failed} failed\n`);
exit(failed > 0 ? 1 : 0);
