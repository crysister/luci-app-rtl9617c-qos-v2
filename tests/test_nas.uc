#!/usr/bin/ucode
// SPDX-License-Identifier: GPL-2.0-or-later
'use strict';

import { mkdir, open, popen, unlink } from 'fs';
import * as nas from 'rtl9617c.qos_v2_nas';

let passed = 0, failed = 0;
function check(name, cond, detail) {
	if (cond) {
		passed++;
	} else {
		failed++;
		warn(`FAIL [${name}]: ${detail || 'condition false'}\n`);
	}
}

/* 1. Memory-adaptive RAM sizing across 128M / 256M / 512M / 1G boards */
let m128 = nas.detect_memory_profile('MemTotal: 120000 kB\nMemAvailable: 64000 kB\n');
let m256 = nas.detect_memory_profile('MemTotal: 256000 kB\nMemAvailable: 140000 kB\n');
let m1024 = nas.detect_memory_profile('MemTotal: 991336 kB\nMemAvailable: 770756 kB\n');
check('mem_128_safe', m128.safe_max_entries >= 4096 && m128.recommended_entries <= m128.safe_max_entries, sprintf('%J', m128));
check('mem_256_gt_128', m256.safe_max_entries > m128.safe_max_entries, `${m256.safe_max_entries} vs ${m128.safe_max_entries}`);
check('mem_1g_high', m1024.safe_max_entries >= 262144 && m1024.recommended_entries == 65536, sprintf('%J', m1024));
check('est_ram_monotonic', nas.estimate_ram_bytes(65536) > nas.estimate_ram_bytes(32768) && nas.estimate_ram_bytes(32768) > nas.estimate_ram_bytes(4096));

/* 2. WebDAV URL validation */
check('url_http_ip_port', nas.validate_webdav_url('http://192.168.2.104:5005/audit/') == 'http://192.168.2.104:5005/audit');
check('url_https_ipv6', nas.validate_webdav_url('https://[fd00::104]:5006/rtl9617c/audit') == 'https://[fd00::104]:5006/rtl9617c/audit');
check('url_reject_userinfo', nas.validate_webdav_url('http://admin:secret@192.168.2.104:5005/audit') == null);
check('url_reject_traversal', nas.validate_webdav_url('http://192.168.2.104:5005/audit/../etc') == null);
check('url_reject_query', nas.validate_webdav_url('http://192.168.2.104:5005/audit?x=1') == null);
check('url_reject_scheme', nas.validate_webdav_url('ftp://192.168.2.104/audit') == null);
check('url_reject_space', nas.validate_webdav_url('http://192.168.2.104/my audit') == null);

/* 3. Config validation & secret redaction */
let v0 = nas.validate({}, m1024);
check('default_valid', !v0.error && v0.config.enabled === false && v0.config.ram_max_entries == 4096);
let v1 = nas.validate({
	enabled: '1',
	ram_max_entries: '65536',
	url: 'http://192.168.2.104:5005/audit/',
	username: 'nasuser',
	password: 'p"w\\123',
	schedule_mode: 'daily',
	daily_time: '3:30',
	format: 'jsonl_gz',
	subdir_layout: 'monthly',
	retain_days: '90',
	watermark_flush: '1',
	watermark_pct: '85'
}, m1024);
check('valid_full_cfg', !v1.error && v1.config.enabled && v1.config.daily_time == '03:30' && v1.config.url == 'http://192.168.2.104:5005/audit');
let pub = nas.public_config(v1.config);
check('public_redacts_pw', !exists(pub, 'password') && pub.has_password === true);
check('curl_cfg_escapes_pw', index(nas.format_curl_config(v1.config), 'user = "nasuser:p\\"w\\\\123"') >= 0);

let vbad_url = nas.validate({ enabled: '1', url: '' }, m1024);
check('reject_enabled_empty_url', !!vbad_url.error);
let vbad_ram = nas.validate({ ram_max_entries: '100' }, m1024);
check('reject_small_ram', !!vbad_ram.error);
let vbad_time = nas.validate({ daily_time: '25:99' }, m1024);
check('reject_bad_time', !!vbad_time.error);
let vwarn = nas.validate({ ram_max_entries: '524288' }, m128);
check('warn_over_recommended', !vwarn.error && vwarn.warning != null);

/* 4. Schedule calculation */
let t_base = 1765929600;
let nxt_iv = nas.next_schedule_ts({ schedule_mode: 'interval', interval_hours: 6 }, t_base, t_base - 3600);
check('sched_interval', nxt_iv == t_base + 5 * 3600, `got ${nxt_iv}`);
let nxt_day = nas.next_schedule_ts({ schedule_mode: 'daily', daily_time: '03:30' }, t_base, 0);
check('sched_daily_future', nxt_day > t_base && nxt_day <= t_base + 86400);

/* 5. Archive path & formatters */
let tgt_m = nas.build_archive_target(v1.config, 1765940000);
check('target_monthly', match(tgt_m.rel_path, /^[0-9]{4}-[0-9]{2}\/audit-[a-zA-Z0-9_.-]+-[0-9]{8}-[0-9]{6}\.jsonl\.gz$/), tgt_m.rel_path);
let tgt_f = nas.build_archive_target({ ...v1.config, subdir_layout: 'flat', format: 'csv_gz' }, 1765940000);
check('target_flat_csv', match(tgt_f.rel_path, /^audit-[a-zA-Z0-9_.-]+-[0-9]{8}-[0-9]{6}\.csv\.gz$/), tgt_f.rel_path);

let ev = nas.decode('101\t1765940000\t4\t6\t192.168.2.50\t51234\t1.1.1.1\t443\taa:bb:cc:dd:ee:ff\t-2\ttls_sni\t6\tcat_im\tWeChat\tchat.example.com\t1200');
let rec = nas.format_record(v1.config, ev, { 'aa:bb:cc:dd:ee:ff': 'MyPhone' });
check('rec_fields', rec.seq == 101 && rec.cos == -2 && rec.device == 'MyPhone' && rec.category == 'im_chat' && rec.host == 'chat.example.com');
let csv = nas.format_csv_row(rec);
check('csv_block_tag', index(csv, ',BLOCK,1200') >= 0 && index(csv, 'MyPhone') >= 0, csv);

/* 6. WebDAV PROPFIND XML parser & retention expiration (must never match unrelated files) */
let xml = '<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">' +
	'<D:response><D:href>/audit/2025-01/</D:href></D:response>' +
	'<D:response><D:href>/audit/2025-01/audit-PT1500-20250115-033000.jsonl.gz</D:href></D:response>' +
	'<D:response><D:href>/audit/2026-12/audit-PT1500-20261216-033000.jsonl.gz</D:href></D:response>' +
	'<D:response><D:href>/audit/family-photos.zip</D:href></D:response>' +
	'</D:multistatus>';
let items = nas.parse_webdav_hrefs(xml);
check('propfind_count', length(items) == 3, sprintf('%J', items));
check('propfind_skip_unrelated', !length(filter(items, x => x.name == 'family-photos.zip')));
check('expire_old', nas.is_archive_expired(2025, 1, 15, 90, 1797500000) === true);
check('keep_recent', nas.is_archive_expired(2026, 12, 16, 90, 1797500000) === false);
check('keep_forever', nas.is_archive_expired(2020, 1, 1, 0, 1797500000) === false);

/* 7. Extended RAM spool merge (gzipped cold chunk + active.jsonl + proc newest) */
let spdir = ARGV[0];
if (spdir) {
	mkdir(spdir, 0700);
	let raw_old = sprintf('%J\n%J\n',
		{ seq: 1, ts: 1000, family: 4, proto: 6, src: '192.168.2.10', sport: 1000, dst: '8.8.8.8', dport: 443, mac: '', cos: 5, source: 'tls_sni', audit_grp: 6, app_id: '', app_name: '', host: 'old1.test', bytes: 100 },
		{ seq: 2, ts: 1001, family: 4, proto: 6, src: '192.168.2.10', sport: 1001, dst: '8.8.8.8', dport: 443, mac: '', cos: 5, source: 'tls_sni', audit_grp: 6, app_id: '', app_name: '', host: 'old2.test', bytes: 200 }
	);
	let rtmp = spdir + '/tmp.jsonl';
	let f0 = open(rtmp, 'w', 0600); f0.write(raw_old); f0.close();
	let gz = popen(['gzip', '-c', rtmp], 'r');
	let fg = open(spdir + '/seg-000000000001-000000000002-2.jsonl.gz', 'w', 0600);
	fg.write(gz.read('all')); fg.close(); gz.close(); unlink(rtmp);

	let fa = open(spdir + '/active.jsonl', 'w', 0600);
	fa.write(sprintf('%J\n', { seq: 3, ts: 1002, family: 4, proto: 6, src: '192.168.2.10', sport: 1002, dst: '8.8.8.8', dport: 443, mac: '', cos: 5, source: 'tls_sni', audit_grp: 6, app_id: '', app_name: '', host: 'act3.test', bytes: 300 }));
	fa.close();
	let fm = open(spdir + '/active.meta', 'w', 0600);
	fm.write(sprintf('%J', { count: 1, first_seq: 3, last_seq: 3 }));
	fm.close();

	let sp = nas.list_spool_segments(spdir);
	check('spool_counts', sp.total_events == 3 && length(sp.segments) == 1 && sp.active_count == 1, sprintf('%J', sp));

	let proc_evs = [
		{ seq: 4, ts: 1003, family: 4, proto: 6, src: '192.168.2.10', sport: 1003, dst: '8.8.8.8', dport: 443, mac: '', cos: 5, source: 'tls_sni', audit_grp: 6, app_id: '', app_name: '', host: 'new4.test', bytes: 400 },
		{ seq: 3, ts: 1002, family: 4, proto: 6, src: '192.168.2.10', sport: 1002, dst: '8.8.8.8', dport: 443, mac: '', cos: 5, source: 'tls_sni', audit_grp: 6, app_id: '', app_name: '', host: 'act3.test', bytes: 300 }
	];
	let merged = nas.read_extended_audit_events(proc_evs, spdir, 16);
	check('merged_order_dedup', length(merged) == 4 && merged[0].seq == 4 && merged[1].seq == 3 && merged[2].seq == 2 && merged[3].seq == 1, sprintf('%J', map(merged, x => x.seq)));

	/* Cached re-read + since_ts early-stop skips older sealed segments + clear_spool_cache resets */
	let merged_cached = nas.read_extended_audit_events(proc_evs, spdir, 16);
	check('merged_cache_hit', length(merged_cached) == 4 && merged_cached[3].seq == 1, sprintf('%J', map(merged_cached, x => x.seq)));
	let merged_recent = nas.read_extended_audit_events(proc_evs, spdir, 16, { since_ts: 1002 });
	check('merged_since_ts_prunes_old_seg', length(merged_recent) == 2 && merged_recent[0].seq == 4 && merged_recent[1].seq == 3, sprintf('%J', map(merged_recent, x => x.seq)));
	nas.clear_spool_cache();
	let merged_after_clear = nas.read_extended_audit_events(proc_evs, spdir, 16);
	check('merged_after_cache_clear', length(merged_after_clear) == 4 && merged_after_clear[3].seq == 1);
}

print(`test_nas: ${passed} passed, ${failed} failed\n`);
exit(failed ? 1 : 0);
