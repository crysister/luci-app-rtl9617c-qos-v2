'use strict';
import * as am from 'rtl9617c.qos_v2_automon';
import * as q from 'rtl9617c.qos_v2';

let pass = 0, fail = 0;
function eq(name, got, want) {
	if (sprintf('%J', got) == sprintf('%J', want)) pass++;
	else { fail++; printf('FAIL %s: got %J want %J\n', name, got, want); }
}
let mac = (i) => sprintf('aa:bb:cc:00:00:%02x', i);
let rule = (i, auto, en, extra) => ({ '.name': 'r' + i, mac: mac(i), auto: auto ? '1' : null,
	enabled: en ? '1' : '0', action: 'limit', ingress_kbps: '0', egress_kbps: '0', ...(extra || {}) });
let run = (o) => am.plan({ hw_entries: 32, max_auto: 2,
	now_tm: localtime(), online: {}, sections: [], ...o });
let on = (...ids) => { let r = {}; for (let i in ids) r[mac(i)] = ''; return r; };

let p = run({ online: on(1, 2, 3) });
eq('new devices capped', map(p.add, (a) => a.enabled), [true, true, false]);
let two = [rule(1, true, true), rule(2, true, true)];
p = run({ sections: two, online: on(3) });
eq('option off keeps offline', [p.update, p.add[0].enabled], [[], false]);

let many = [];
for (let i = 1; i <= 8; i++) push(many, rule(i, true, true));
let ids = (r) => sort(map(r.update, (u) => u.id));
let base = { sections: many, max_auto: 8, online_only: true };
p = run({ ...base, online: on(9), leased: on(3, 4, 5, 6, 7, 8) });
eq('unleased go first, all at once', [ids(p), p.add[0].enabled], [['r1', 'r2'], true]);
p = run({ ...base, online: on(9, 10, 11), leased: on(3, 4, 5, 6, 7, 8) });
eq('not enough: all non-REACHABLE', length(p.update), 8);
p = run({ ...base, online: on(1, 2, 9), leased: on(3, 4, 5, 6, 7, 8) });
eq('REACHABLE without lease kept', ids(p), ['r3', 'r4', 'r5', 'r6', 'r7', 'r8']);
p = run({ ...base, online: on(1, 2, 3, 4, 5, 6, 7, 8, 9) });
eq('all online: unchanged', p.update, []);
p = run({ ...base });
eq('nobody waiting: unchanged', p.update, []);

let after = map(many, (s, i) => i < 2 ? { ...s, enabled: '0', am_off: '1' } : s);
push(after, rule(9, true, true), rule(10, true, true));
p = run({ ...base, sections: after, online: on(9, 10), leased: on(1, 2) });
eq('free slots not refilled with offline', [p.update, p.add], [[], []]);
p = run({ sections: [rule(1, false, false, { am_off: '1' })], leased: on(1) });
eq('only REACHABLE switched back on', p.update, []);

let cfg = { max_auto: 2, online_only: false };
eq('full: no scan', am.is_idle(two, cfg, localtime()), true);
eq('not full: scan', am.is_idle([two[0]], cfg, localtime()), false);
eq('full with eviction: scan', am.is_idle(two, { ...cfg, online_only: true }, localtime()), false);
eq('over cap: scan', am.is_idle(two, { ...cfg, max_auto: 1 }, localtime()), false);

p = run({ sections: [rule(1, false, true), rule(2, false, true, { keep: '1' })], max_auto: 1, online: on(1, 2) });
eq('user rule yields unless excluded', p.update, [{ id: 'r1', enabled: false }]);
p = run({ sections: [rule(1, false, false)], online: on(1) });
eq('user-off stays off', [p.add, p.update, p.remove], [[], [], []]);
p = run({ sections: [rule(1, false, false, { am_off: '1' })], online: on(1) });
eq('auto-off user rule comes back', p.update, [{ id: 'r1', enabled: true }]);
p = run({ sections: [rule(1, false, true, { keep: '1' }), rule(2, false, true, { keep: '1' }), rule(3, true, true)], max_auto: 1 });
eq('excluded never disabled', p.update, [{ id: 'r3', enabled: false }]);
p = run({ sections: [rule(1, false, false, { am_off: '1', ingress_kbps: '1000' })], online: on(1), hw_vmeters: 1,
	max_auto: 2 });
eq('limiter available', p.update, [{ id: 'r1', enabled: true }]);
p = run({ sections: [rule(2, false, true, { keep: '1', ingress_kbps: '1000' }),
	rule(1, false, false, { am_off: '1', ingress_kbps: '1000' })], online: on(1), hw_vmeters: 1 });
eq('no limiter left', p.update, []);
p = run({ sections: [rule(1, true, true), rule(1, false, true)] });
eq('duplicate auto rule removed', p.remove, ['r1']);
p = run({ sections: [rule(1, false, true, { action: 'block' })], online: on(1) });
eq('blocked device not re-added', p.add, []);

let secs = [];
for (let i = 1; i <= 32; i++) push(secs, rule(i, true, true));
push(secs, rule(40, false, true, { keep: '1' }));
let h = q.build_host_desired(secs, localtime(), { entries_max: 32, vmeters_max: 32 });
eq('excluded rule placed first', [length(h.ordered), h.ordered[0].mac], [32, mac(40)]);
h = q.build_host_desired(secs, localtime(), { entries_max: 16, vmeters_max: 16 });
eq('driver limit honoured', length(h.ordered), 16);

eq('default follows hardware', am.settings(null, 32).max_auto, 32);
eq('settings clamp', am.settings({ max_auto: '32' }, 16).max_auto, 16);

printf('test_automon: %d passed, %d failed\n', pass, fail);
exit(fail ? 1 : 0);
