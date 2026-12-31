// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 coffeelb
/*
 * rtl9617c-connlimit: O(1) bidirectional per-MAC concurrent connection limiter.
 * Protects the RTL9617C 65,536-entry hardware flow table with lockless early
 * drop, IPCT_NEW/IPCT_DESTROY lifecycle, and /proc/rtl9617c_connlimit/stats.
 */

#include <linux/atomic.h>
#include <linux/etherdevice.h>
#include <linux/hash.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/init.h>
#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/notifier.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <net/dst.h>
#include <net/neighbour.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_ecache.h>

#ifndef CONFIG_NF_CONNTRACK_CHAIN_EVENTS
#error "rtl9617c-connlimit requires CONFIG_NF_CONNTRACK_CHAIN_EVENTS"
#endif

#define CL_CLIENT_BUCKETS	256U
#define CL_CLIENT_MAX		1024U
#define CL_CLIENT_IDLE_TIMEOUT	(300UL * HZ)
#define CL_CT_BUCKETS		16384U
#define CL_CT_LOCK_STRIPES	64U
#define CL_MAX_LAN_IFS		4U
#define CL_CONFIG_MAX_SIZE	65536U
#define CL_UNCONFIRMED_TIMEOUT	(2UL * HZ)
#define CL_GC_INTERVAL		(2UL * HZ)

enum cl_mode { CL_MODE_DEFAULT = 0, CL_MODE_LIMIT = 1, CL_MODE_WHITELIST = 2 };
enum cl_proto { CL_PROTO_ALL = 0, CL_PROTO_TCP = 1, CL_PROTO_UDP = 2 };

struct cl_client {
	struct hlist_node node;
	struct rcu_head rcu;
	refcount_t refs;
	u8 mac[ETH_ALEN];
	u8 mode;
	u8 proto;
	u32 limit;
	u32 rule_gen;
	unsigned long last_seen;
	atomic_t active_tcp;
	atomic_t active_udp;
	atomic64_t drops;
};

struct cl_ct_node {
	struct hlist_node node;
	struct list_head pending;
	unsigned long ct_ptr;
	unsigned long created_jiffies;
	struct cl_client *client;
	u8 l4proto;
	bool confirmed;
};

struct cl_lan_ifs {
	u8 cnt;
	char names[CL_MAX_LAN_IFS][IFNAMSIZ];
	struct rcu_head rcu;
};

static bool g_enabled, g_exiting;
static bool g_global_enabled = true, g_exclude_dns = true;
static u8 g_global_proto = CL_PROTO_ALL;
static u32 g_global_limit = 500, g_client_cnt, g_tx_gen;
static struct cl_lan_ifs __rcu *g_lan_ifs;

static DEFINE_MUTEX(g_write_mutex);
static DEFINE_SPINLOCK(g_cfg_lock);
static DEFINE_SPINLOCK(g_client_lock);
static DEFINE_SPINLOCK(g_pending_lock);
static struct hlist_head g_client_ht[CL_CLIENT_BUCKETS];
static struct hlist_head *g_ct_ht;
static spinlock_t g_ct_locks[CL_CT_LOCK_STRIPES];
static struct kmem_cache *g_ct_cache;
static LIST_HEAD(g_pending_list);
static struct delayed_work g_pending_gc_work;
static atomic_t g_tracked_total = ATOMIC_INIT(0);
static atomic64_t g_drops_total = ATOMIC64_INIT(0);
static struct proc_dir_entry *g_proc_dir;

static inline u32 cl_mac_hash(const u8 mac[ETH_ALEN])
{
	return jhash(mac, ETH_ALEN, 0x9617c0deU) & (CL_CLIENT_BUCKETS - 1U);
}

static inline u32 cl_ct_hash(unsigned long key)
{
	return hash_long(key, ilog2(CL_CT_BUCKETS));
}

static inline void cl_client_put(struct cl_client *c)
{
	if (c && refcount_dec_and_test(&c->refs))
		kfree_rcu(c, rcu);
}

static inline int cl_client_active(const struct cl_client *c, u8 proto)
{
	if (proto == CL_PROTO_TCP)
		return atomic_read(&c->active_tcp);
	if (proto == CL_PROTO_UDP)
		return atomic_read(&c->active_udp);
	return atomic_read(&c->active_tcp) + atomic_read(&c->active_udp);
}

static inline int cl_client_inc(struct cl_client *c, u8 l4proto, u8 rproto)
{
	if (l4proto == IPPROTO_TCP) {
		int v = atomic_inc_return(&c->active_tcp);

		return rproto == CL_PROTO_TCP ? v : v + atomic_read(&c->active_udp);
	}
	{
		int v = atomic_inc_return(&c->active_udp);

		return rproto == CL_PROTO_UDP ? v : v + atomic_read(&c->active_tcp);
	}
}

static inline void cl_client_dec(struct cl_client *c, u8 l4proto)
{
	atomic_dec(l4proto == IPPROTO_TCP ? &c->active_tcp : &c->active_udp);
}

static inline bool cl_proto_matches(u8 rproto, u8 l4proto)
{
	if (rproto == CL_PROTO_TCP)
		return l4proto == IPPROTO_TCP;
	if (rproto == CL_PROTO_UDP)
		return l4proto == IPPROTO_UDP;
	return l4proto == IPPROTO_TCP || l4proto == IPPROTO_UDP;
}

/* Must be called with g_ct_locks[stripe] held. */
static void cl_ct_free_locked(struct cl_ct_node *n, bool unlink_pending)
{
	hlist_del(&n->node);
	if (unlink_pending && !n->confirmed) {
		spin_lock_bh(&g_pending_lock);
		list_del_init(&n->pending);
		spin_unlock_bh(&g_pending_lock);
	}
	cl_client_dec(n->client, n->l4proto);
	atomic_dec(&g_tracked_total);
	cl_client_put(n->client);
	kmem_cache_free(g_ct_cache, n);
}

static bool cl_is_lan_if(const struct net_device *dev)
{
	const struct cl_lan_ifs *ifs;
	unsigned int i;
	bool matched = false;

	if (!dev)
		return false;
	rcu_read_lock();
	ifs = rcu_dereference(g_lan_ifs);
	for (i = 0; ifs && i < ifs->cnt; i++) {
		if (!strcmp(dev->name, ifs->names[i])) {
			matched = true;
			break;
		}
	}
	rcu_read_unlock();
	return matched;
}

static struct cl_client *cl_client_find_rcu(const u8 mac[ETH_ALEN])
{
	struct cl_client *c;

	hlist_for_each_entry_rcu(c, &g_client_ht[cl_mac_hash(mac)], node) {
		if (ether_addr_equal(c->mac, mac))
			return c;
	}
	return NULL;
}

static bool cl_client_evict_idle_locked(void)
{
	struct cl_client *c, *oldest = NULL;
	unsigned int i;
	unsigned long now = jiffies;

	for (i = 0; i < CL_CLIENT_BUCKETS; i++) {
		hlist_for_each_entry(c, &g_client_ht[i], node) {
			unsigned long seen = READ_ONCE(c->last_seen);

			if (c->mode != CL_MODE_DEFAULT ||
			    cl_client_active(c, CL_PROTO_ALL) > 0 ||
			    refcount_read(&c->refs) != 1 ||
			    !time_after(now, seen + CL_CLIENT_IDLE_TIMEOUT))
				continue;
			if (!oldest || time_before(seen, READ_ONCE(oldest->last_seen)))
				oldest = c;
		}
	}
	if (!oldest)
		return false;
	hlist_del_rcu(&oldest->node);
	g_client_cnt--;
	cl_client_put(oldest);
	return true;
}

/* Returns a referenced cl_client; caller must call cl_client_put(). */
static struct cl_client *cl_client_get_or_create(const u8 mac[ETH_ALEN], bool force)
{
	struct cl_client *c;
	u32 h = cl_mac_hash(mac);

	rcu_read_lock();
	c = cl_client_find_rcu(mac);
	if (c && !refcount_inc_not_zero(&c->refs))
		c = NULL;
	rcu_read_unlock();
	if (c) {
		WRITE_ONCE(c->last_seen, jiffies);
		return c;
	}

	spin_lock_bh(&g_client_lock);
	hlist_for_each_entry(c, &g_client_ht[h], node) {
		if (ether_addr_equal(c->mac, mac)) {
			refcount_inc(&c->refs);
			WRITE_ONCE(c->last_seen, jiffies);
			spin_unlock_bh(&g_client_lock);
			return c;
		}
	}
	if (!force && g_client_cnt >= CL_CLIENT_MAX && !cl_client_evict_idle_locked()) {
		spin_unlock_bh(&g_client_lock);
		return NULL;
	}
	c = kzalloc(sizeof(*c), GFP_ATOMIC);
	if (c) {
		ether_addr_copy(c->mac, mac);
		c->last_seen = jiffies;
		refcount_set(&c->refs, 2); /* 1 table + 1 caller */
		hlist_add_head_rcu(&c->node, &g_client_ht[h]);
		g_client_cnt++;
	}
	spin_unlock_bh(&g_client_lock);
	return c;
}

static void cl_eval_policy(const struct cl_client *c, u8 l4proto,
			   u32 *out_limit, u8 *out_proto)
{
	u8 mode = c ? READ_ONCE(c->mode) : CL_MODE_DEFAULT;
	u8 rp = CL_PROTO_ALL;
	u32 lim = 0;

	smp_rmb();
	if (mode == CL_MODE_LIMIT) {
		rp = READ_ONCE(c->proto);
		lim = cl_proto_matches(rp, l4proto) ? READ_ONCE(c->limit) : 0;
	} else if (mode == CL_MODE_DEFAULT && READ_ONCE(g_global_enabled)) {
		rp = READ_ONCE(g_global_proto);
		lim = cl_proto_matches(rp, l4proto) ? READ_ONCE(g_global_limit) : 0;
	}
	*out_limit = lim;
	*out_proto = rp;
}

static bool cl_extract_dst_lan_mac(struct sk_buff *skb,
				   const struct net_device *outdev,
				   u8 out_mac[ETH_ALEN])
{
	const struct dst_entry *dst = skb_dst(skb);
	struct neighbour *n;
	bool ok = false;

	if (!outdev || outdev->type != ARPHRD_ETHER || outdev->addr_len != ETH_ALEN ||
	    !dst || !dst->ops || !dst->ops->neigh_lookup)
		return false;
	n = dst_neigh_lookup_skb(dst, skb);
	if (!n)
		return false;
	if ((READ_ONCE(n->nud_state) & NUD_VALID) && n->dev &&
	    n->dev->addr_len == ETH_ALEN) {
		neigh_ha_snapshot(out_mac, n, n->dev);
		ok = is_valid_ether_addr(out_mac);
	}
	neigh_release(n);
	return ok;
}

static bool cl_extract_new(struct sk_buff *skb, const struct nf_hook_state *state,
			   struct nf_conn **out_ct, u8 *out_proto, u8 out_mac[ETH_ALEN])
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	const struct nf_conntrack_tuple *t;
	u8 l4proto;

	if (!READ_ONCE(g_enabled))
		return false;
	smp_rmb();

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || ctinfo != IP_CT_NEW)
		return false;

	t = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	l4proto = t->dst.protonum;
	if ((l4proto != IPPROTO_TCP && l4proto != IPPROTO_UDP) ||
	    (READ_ONCE(g_exclude_dns) && t->dst.u.all == htons(53)))
		return false;

	if (cl_is_lan_if(state->in)) {
		const struct ethhdr *eh;

		if (state->in->type != ARPHRD_ETHER || !skb_mac_header_was_set(skb))
			return false;
		eh = eth_hdr(skb);
		if (!eh || !is_valid_ether_addr(eh->h_source))
			return false;
		ether_addr_copy(out_mac, eh->h_source);
	} else if (!cl_is_lan_if(state->out) ||
		   !cl_extract_dst_lan_mac(skb, state->out, out_mac)) {
		return false;
	}

	*out_ct = ct;
	*out_proto = l4proto;
	return true;
}

/* Hook 1 (early FORWARD): lockless fast drop on new flows once client hits cap. */
static unsigned int cl_forward_early(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	struct nf_conn *ct;
	struct cl_client *c;
	u8 l4proto, rproto = CL_PROTO_ALL, mac[ETH_ALEN];
	u32 lim = 0;

	if (!cl_extract_new(skb, state, &ct, &l4proto, mac))
		return NF_ACCEPT;

	rcu_read_lock();
	c = cl_client_find_rcu(mac);
	if (c) {
		cl_eval_policy(c, l4proto, &lim, &rproto);
		if (lim > 0 && cl_client_active(c, rproto) >= (int)lim) {
			bool known = false;

			if (nf_ct_is_confirmed(ct)) {
				unsigned long key = (unsigned long)ct;
				u32 b = cl_ct_hash(key);
				struct cl_ct_node *n;

				spin_lock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
				hlist_for_each_entry(n, &g_ct_ht[b], node) {
					if (n->ct_ptr == key) {
						known = true;
						break;
					}
				}
				spin_unlock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
			}
			if (!known) {
				atomic64_inc(&c->drops);
				atomic64_inc(&g_drops_total);
				rcu_read_unlock();
				return NF_DROP;
			}
		}
	}
	rcu_read_unlock();
	return NF_ACCEPT;
}

/* Hook 2 (late FORWARD): register ct after fw4/DPI accept so only live flows count. */
static unsigned int cl_forward_commit(void *priv, struct sk_buff *skb,
				      const struct nf_hook_state *state)
{
	struct nf_conn *ct;
	struct cl_client *c;
	struct cl_ct_node *n, *new_node;
	struct hlist_node *tmp;
	unsigned long key;
	bool is_confirmed;
	u8 l4proto, rproto = CL_PROTO_ALL, mac[ETH_ALEN];
	u32 lim = 0, b;

	if (!cl_extract_new(skb, state, &ct, &l4proto, mac) || !nf_ct_ecache_find(ct))
		return NF_ACCEPT;

	c = cl_client_get_or_create(mac, false);
	if (!c)
		return NF_ACCEPT;
	cl_eval_policy(c, l4proto, &lim, &rproto);

	key = (unsigned long)ct;
	b = cl_ct_hash(key);
	is_confirmed = nf_ct_is_confirmed(ct);

	spin_lock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
	hlist_for_each_entry_safe(n, tmp, &g_ct_ht[b], node) {
		if (n->ct_ptr != key)
			continue;
		if (!is_confirmed && !n->confirmed) {
			/* Slab-reused zombie from a prior unconfirmed clash/drop. */
			cl_ct_free_locked(n, true);
			break;
		}
		spin_unlock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
		cl_client_put(c);
		return NF_ACCEPT;
	}

	if (lim > 0 && cl_client_inc(c, l4proto, rproto) > (int)lim) {
		cl_client_dec(c, l4proto);
		atomic64_inc(&c->drops);
		atomic64_inc(&g_drops_total);
		spin_unlock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
		cl_client_put(c);
		return NF_DROP;
	}
	if (lim == 0)
		cl_client_inc(c, l4proto, rproto);

	new_node = kmem_cache_alloc(g_ct_cache, GFP_ATOMIC);
	if (!new_node) {
		cl_client_dec(c, l4proto);
		spin_unlock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
		cl_client_put(c);
		return NF_ACCEPT;
	}
	new_node->ct_ptr = key;
	new_node->created_jiffies = jiffies;
	new_node->client = c; /* transfers caller ref */
	new_node->l4proto = l4proto;
	new_node->confirmed = is_confirmed;
	INIT_LIST_HEAD(&new_node->pending);
	hlist_add_head(&new_node->node, &g_ct_ht[b]);
	if (!is_confirmed) {
		spin_lock_bh(&g_pending_lock);
		list_add_tail(&new_node->pending, &g_pending_list);
		spin_unlock_bh(&g_pending_lock);
	}
	atomic_inc(&g_tracked_total);
	spin_unlock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
	return NF_ACCEPT;
}

static int cl_ct_event(struct notifier_block *nb, unsigned long events, void *ptr)
{
	struct nf_ct_event *item = ptr;
	bool is_destroy = !!(events & (1U << IPCT_DESTROY));
	bool is_new = !is_destroy && (events & (1U << IPCT_NEW));
	struct cl_ct_node *n;
	struct hlist_node *tmp;
	unsigned long key;
	u32 b;

	if ((!is_destroy && !is_new) || !item || !item->ct)
		return NOTIFY_DONE;

	key = (unsigned long)item->ct;
	b = cl_ct_hash(key);
	spin_lock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
	hlist_for_each_entry_safe(n, tmp, &g_ct_ht[b], node) {
		if (n->ct_ptr != key)
			continue;
		if (is_destroy) {
			cl_ct_free_locked(n, true);
		} else if (!n->confirmed) {
			n->confirmed = true;
			spin_lock_bh(&g_pending_lock);
			list_del_init(&n->pending);
			spin_unlock_bh(&g_pending_lock);
		}
		break;
	}
	spin_unlock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
	return NOTIFY_DONE;
}

/* Reap unconfirmed ct nodes dropped/clashed before POSTROUTING confirm. */
static void cl_pending_gc_fn(struct work_struct *work)
{
	unsigned int budget = 256;

	while (budget--) {
		struct cl_ct_node *first, *n;
		struct hlist_node *tmp;
		unsigned long key;
		u32 b;

		spin_lock_bh(&g_pending_lock);
		first = list_first_entry_or_null(&g_pending_list, struct cl_ct_node, pending);
		if (!first || !time_after(jiffies, first->created_jiffies + CL_UNCONFIRMED_TIMEOUT)) {
			spin_unlock_bh(&g_pending_lock);
			break;
		}
		key = first->ct_ptr;
		list_del_init(&first->pending);
		spin_unlock_bh(&g_pending_lock);

		b = cl_ct_hash(key);
		spin_lock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
		hlist_for_each_entry_safe(n, tmp, &g_ct_ht[b], node) {
			if (n->ct_ptr == key && !n->confirmed &&
			    time_after(jiffies, n->created_jiffies + CL_UNCONFIRMED_TIMEOUT)) {
				cl_ct_free_locked(n, false);
				break;
			}
		}
		spin_unlock_bh(&g_ct_locks[b & (CL_CT_LOCK_STRIPES - 1U)]);
	}
	if (!READ_ONCE(g_exiting))
		schedule_delayed_work(&g_pending_gc_work, CL_GC_INTERVAL);
}

static const struct nf_hook_ops cl_hooks[] = {
	{ .hook = cl_forward_early,  .pf = NFPROTO_INET, .hooknum = NF_INET_FORWARD, .priority = NF_IP_PRI_MANGLE + 1 },
	{ .hook = cl_forward_commit, .pf = NFPROTO_INET, .hooknum = NF_INET_FORWARD, .priority = NF_IP_PRI_LAST },
};

static struct notifier_block cl_ct_nb = { .notifier_call = cl_ct_event };

/* --- /proc/rtl9617c_connlimit/stats & config --- */

static int cl_stats_show(struct seq_file *m, void *v)
{
	const struct cl_lan_ifs *ifs;
	unsigned int i;
	struct cl_client *c;

	rcu_read_lock();
	ifs = rcu_dereference(g_lan_ifs);
	seq_printf(m, "enabled=%u global_en=%u global_limit=%u global_proto=%u exclude_dns=%u tracked=%d total_drops=%lld lan_ifs=",
		   READ_ONCE(g_enabled), READ_ONCE(g_global_enabled),
		   READ_ONCE(g_global_limit), READ_ONCE(g_global_proto),
		   READ_ONCE(g_exclude_dns), atomic_read(&g_tracked_total),
		   (long long)atomic64_read(&g_drops_total));
	for (i = 0; ifs && i < ifs->cnt; i++)
		seq_printf(m, "%s%s", i ? "," : "", ifs->names[i]);
	seq_putc(m, '\n');

	for (i = 0; i < CL_CLIENT_BUCKETS; i++) {
		hlist_for_each_entry_rcu(c, &g_client_ht[i], node) {
			u8 mode = READ_ONCE(c->mode), rproto;
			int act;
			long long drp = atomic64_read(&c->drops);

			smp_rmb();
			rproto = READ_ONCE(c->proto);
			act = cl_client_active(c, mode == CL_MODE_LIMIT ? rproto : CL_PROTO_ALL);
			if (mode == CL_MODE_DEFAULT && act <= 0 && drp == 0)
				continue;
			seq_printf(m, "mac=%pM mode=%u limit=%u proto=%u active=%d drops=%lld\n",
				   c->mac, mode, READ_ONCE(c->limit), rproto, act, drp);
		}
	}
	rcu_read_unlock();
	return 0;
}

static int cl_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, cl_stats_show, NULL);
}

static const struct proc_ops cl_stats_ops = {
	.proc_open    = cl_stats_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int cl_set_lan_ifs(const char *csv)
{
	struct cl_lan_ifs *next, *old;
	char buf[64], *cur = buf, *tok;

	next = kzalloc(sizeof(*next), GFP_KERNEL);
	if (!next)
		return -ENOMEM;
	strscpy(buf, csv, sizeof(buf));
	while ((tok = strsep(&cur, ",")) != NULL && next->cnt < CL_MAX_LAN_IFS) {
		if (*tok)
			strscpy(next->names[next->cnt++], tok, IFNAMSIZ);
	}
	if (next->cnt == 0)
		strscpy(next->names[next->cnt++], "br-lan", IFNAMSIZ);

	spin_lock_bh(&g_cfg_lock);
	old = rcu_dereference_protected(g_lan_ifs, lockdep_is_held(&g_cfg_lock));
	rcu_assign_pointer(g_lan_ifs, next);
	spin_unlock_bh(&g_cfg_lock);
	if (old)
		kfree_rcu(old, rcu);
	return 0;
}

static void cl_reset_clients(bool only_stale)
{
	unsigned int i;
	struct cl_client *c;

	spin_lock_bh(&g_client_lock);
	for (i = 0; i < CL_CLIENT_BUCKETS; i++) {
		hlist_for_each_entry(c, &g_client_ht[i], node) {
			if (only_stale && (c->mode == CL_MODE_DEFAULT || c->rule_gen == g_tx_gen))
				continue;
			WRITE_ONCE(c->limit, 0);
			WRITE_ONCE(c->proto, CL_PROTO_ALL);
			smp_wmb();
			WRITE_ONCE(c->mode, CL_MODE_DEFAULT);
		}
	}
	spin_unlock_bh(&g_client_lock);
}

static int cl_parse_line(char *line)
{
	char *p = strim(line);
	unsigned int i;
	struct cl_client *c;

	if (!*p || *p == '#')
		return 0;
	if (!strcmp(p, "begin_rules")) {
		spin_lock_bh(&g_client_lock);
		if (++g_tx_gen == 0)
			g_tx_gen = 1;
		spin_unlock_bh(&g_client_lock);
		return 0;
	}
	if (!strcmp(p, "end_rules") || !strcmp(p, "reset_rules")) {
		cl_reset_clients(p[0] == 'e');
		return 0;
	}
	if (!strcmp(p, "clear_drops")) {
		atomic64_set(&g_drops_total, 0);
		rcu_read_lock();
		for (i = 0; i < CL_CLIENT_BUCKETS; i++) {
			hlist_for_each_entry_rcu(c, &g_client_ht[i], node)
				atomic64_set(&c->drops, 0);
		}
		rcu_read_unlock();
		return 0;
	}
	if (!strncmp(p, "global ", 7)) {
		unsigned int en, gen, glim, gproto, edns;
		char ifs[64] = { 0 };
		int ret;

		if (sscanf(p + 7, "%u %u %u %u %u %63s",
			   &en, &gen, &glim, &gproto, &edns, ifs) < 5 ||
		    gproto > CL_PROTO_UDP || glim > 65535)
			return -EINVAL;
		if (ifs[0] && (ret = cl_set_lan_ifs(ifs)) != 0)
			return ret;
		WRITE_ONCE(g_global_limit, glim);
		WRITE_ONCE(g_global_proto, (u8)gproto);
		WRITE_ONCE(g_exclude_dns, !!edns);
		WRITE_ONCE(g_global_enabled, !!gen);
		smp_wmb();
		WRITE_ONCE(g_enabled, !!en);
		return 0;
	}
	if (!strncmp(p, "rule ", 5)) {
		unsigned int m[ETH_ALEN], mode, lim, proto;
		u8 mac[ETH_ALEN];

		if (sscanf(p + 5, "%x:%x:%x:%x:%x:%x %u %u %u",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5],
			   &mode, &lim, &proto) != 9 ||
		    mode > CL_MODE_WHITELIST || proto > CL_PROTO_UDP || lim > 65535)
			return -EINVAL;
		for (i = 0; i < ETH_ALEN; i++) {
			if (m[i] > 0xff)
				return -EINVAL;
			mac[i] = (u8)m[i];
		}
		c = cl_client_get_or_create(mac, true);
		if (!c)
			return -ENOMEM;
		spin_lock_bh(&g_client_lock);
		WRITE_ONCE(c->limit, mode == CL_MODE_LIMIT ? lim : 0);
		WRITE_ONCE(c->proto, (u8)proto);
		c->rule_gen = g_tx_gen;
		smp_wmb();
		WRITE_ONCE(c->mode, (u8)mode);
		spin_unlock_bh(&g_client_lock);
		cl_client_put(c);
		return 0;
	}
	return -EINVAL;
}

static ssize_t cl_config_write(struct file *file, const char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	char *kbuf, *cur, *line;
	int ret = 0;

	if (count == 0 || count > CL_CONFIG_MAX_SIZE)
		return -EINVAL;
	kbuf = memdup_user_nul(ubuf, count);
	if (IS_ERR(kbuf))
		return PTR_ERR(kbuf);

	mutex_lock(&g_write_mutex);
	cur = kbuf;
	while ((line = strsep(&cur, "\n")) != NULL && (ret = cl_parse_line(line)) == 0)
		;
	mutex_unlock(&g_write_mutex);
	kfree(kbuf);
	return ret ? ret : (ssize_t)count;
}

static const struct proc_ops cl_config_ops = {
	.proc_open    = cl_stats_open,
	.proc_read    = seq_read,
	.proc_write   = cl_config_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static int __init rtl9617c_connlimit_init(void)
{
	unsigned int i;
	int ret;

	for (i = 0; i < CL_CLIENT_BUCKETS; i++)
		INIT_HLIST_HEAD(&g_client_ht[i]);
	for (i = 0; i < CL_CT_LOCK_STRIPES; i++)
		spin_lock_init(&g_ct_locks[i]);
	INIT_DELAYED_WORK(&g_pending_gc_work, cl_pending_gc_fn);

	ret = cl_set_lan_ifs("br-lan");
	if (ret)
		return ret;
	g_ct_ht = kvcalloc(CL_CT_BUCKETS, sizeof(*g_ct_ht), GFP_KERNEL);
	if (!g_ct_ht) {
		ret = -ENOMEM;
		goto err_ifs;
	}
	for (i = 0; i < CL_CT_BUCKETS; i++)
		INIT_HLIST_HEAD(&g_ct_ht[i]);

	g_ct_cache = kmem_cache_create("rtl9617c_cl_ct",
				       sizeof(struct cl_ct_node), 0, 0, NULL);
	if (!g_ct_cache) {
		ret = -ENOMEM;
		goto err_ht;
	}
	g_proc_dir = proc_mkdir("rtl9617c_connlimit", NULL);
	if (!g_proc_dir) {
		ret = -ENOMEM;
		goto err_cache;
	}
	if (!proc_create("stats", 0444, g_proc_dir, &cl_stats_ops) ||
	    !proc_create("config", 0600, g_proc_dir, &cl_config_ops)) {
		ret = -ENOMEM;
		goto err_proc;
	}
	ret = nf_conntrack_register_notifier(&init_net, &cl_ct_nb);
	if (ret)
		goto err_proc;
	ret = nf_register_net_hooks(&init_net, cl_hooks, ARRAY_SIZE(cl_hooks));
	if (ret)
		goto err_notifier;

	schedule_delayed_work(&g_pending_gc_work, CL_GC_INTERVAL);
	pr_info("rtl9617c-connlimit: O(1) bidirectional atomic per-MAC limiter ready\n");
	return 0;

err_notifier:
	nf_conntrack_unregister_notifier(&init_net, &cl_ct_nb);
err_proc:
	remove_proc_subtree("rtl9617c_connlimit", NULL);
err_cache:
	kmem_cache_destroy(g_ct_cache);
err_ht:
	kvfree(g_ct_ht);
err_ifs:
	kfree(rcu_dereference_raw(g_lan_ifs));
	return ret;
}

static void __exit rtl9617c_connlimit_exit(void)
{
	unsigned int i;
	struct cl_ct_node *n;
	struct cl_client *c;
	struct hlist_node *tmp;

	WRITE_ONCE(g_exiting, true);
	nf_unregister_net_hooks(&init_net, cl_hooks, ARRAY_SIZE(cl_hooks));
	nf_conntrack_unregister_notifier(&init_net, &cl_ct_nb);
	remove_proc_subtree("rtl9617c_connlimit", NULL);
	synchronize_rcu();
	cancel_delayed_work_sync(&g_pending_gc_work);

	for (i = 0; i < CL_CT_BUCKETS; i++) {
		hlist_for_each_entry_safe(n, tmp, &g_ct_ht[i], node) {
			hlist_del(&n->node);
			list_del_init(&n->pending);
			cl_client_put(n->client);
			kmem_cache_free(g_ct_cache, n);
		}
	}
	for (i = 0; i < CL_CLIENT_BUCKETS; i++) {
		hlist_for_each_entry_safe(c, tmp, &g_client_ht[i], node) {
			hlist_del(&c->node);
			cl_client_put(c);
		}
	}
	kfree(rcu_dereference_raw(g_lan_ifs));
	rcu_barrier();
	kmem_cache_destroy(g_ct_cache);
	kvfree(g_ct_ht);
}

module_init(rtl9617c_connlimit_init);
module_exit(rtl9617c_connlimit_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("coffeelb");
MODULE_DESCRIPTION("RTL9617C O(1) bidirectional atomic per-MAC connection limiter");
