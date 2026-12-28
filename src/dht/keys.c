/*
 * Copyright (c) 2008, Raphael Manfredi
 *
 *----------------------------------------------------------------------
 * This file is part of gtk-gnutella.
 *
 *  gtk-gnutella is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  gtk-gnutella is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with gtk-gnutella; if not, write to the Free Software
 *  Foundation, Inc.:
 *      51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 *----------------------------------------------------------------------
 */

/**
 * @ingroup dht
 * @file
 *
 * Local key management.
 *
 * This file is managing keys, not the values stored under these keys.
 *
 * Periodically look at our k-closest nodes and determine how many bits
 * we have in common with the furthest node and the closest one we know
 * about in our routing table.  We call that our k-ball.
 *
 * This helps us determine whether we're the ideal target, a replica or a
 * cache node for a given key.
 *
 * This in turns governs how we replicate things: we do it slightly "early" if
 * we're the ideal target, to be the first among our k-closest.  And we try
 * to replicate what we think is cached information (outside our k-ball) a
 * little "late" (hoping that the legitimate replica of the key will do it
 * first, if they think we are in their k-ball).
 *
 * Whether a key falls in our k-ball or not also governs the TTL for all
 * the values stored under that key.  Values in the k-ball will expire normally
 * whereas those outside will expire after an exponentially smaller delay,
 * e.g. each bit of difference could be halving the default TTL (how much will
 * actually depend on the depth of our k-bucket in the tree).
 *
 * NOTE: The above two paragraphs explain how things would work in the context
 * of the original Kademlia design.  In our instantiation for Gnutella, the
 * republishing period was fixed by LimeWire to 30 minutes and the default TTL
 * to 1 hour.  In that context, we're NOT IMPLEMENTING any replication.
 *
 * Finally, we count the amount of requests we receive for each key, over
 * a given period, and compute a "request load", an Exponential Moving
 * Average of the amount of requests per period.  And we track the amount of
 * values are stored under the key, to know when we are "full" for the keys,
 * at which point we will stop accepting new values.
 *
 * @author Raphael Manfredi
 * @date 2008
 */

#include "common.h"

#ifdef I_MATH
#include <math.h>	/* For pow() */
#endif	/* I_MATH */

#include "keys.h"
#include "kuid.h"
#include "knode.h"
#include "publish.h"
#include "routing.h"
#include "stats.h"
#include "storage.h"
#include "values.h"

#include "if/dht/kademlia.h"
#include "if/dht/routing.h"
#include "if/core/settings.h"

#include "if/gnet_property.h"
#include "if/gnet_property_priv.h"

#include "core/gnet_stats.h"

#include "lib/array_util.h"
#include "lib/atoms.h"
#include "lib/bstr.h"
#include "lib/cq.h"
#include "lib/dbmw.h"
#include "lib/dbstore.h"
#include "lib/glib-missing.h"
#include "lib/hikset.h"
#include "lib/log.h"
#include "lib/patricia.h"
#include "lib/pmsg.h"
#include "lib/pslist.h"
#include "lib/str.h"
#include "lib/stringify.h"
#include "lib/thread.h"
#include "lib/tm.h"
#include "lib/walloc.h"

#include "lib/override.h"		/* Must be the last header included */

#define MAX_VALUES		MAX_VALUES_PER_KEY		/* Shortcut for this file */

#define LOAD_PERIOD		60		/**< 1 minute: counts requests/min */
#define LOAD_SMOOTH		0.25f	/**< EMA smoothing factor for load */
#define LOAD_GET_THRESH	5.0		/**< Above that and we're "loaded" */
#define LOAD_STO_THRESH	8.0		/**< Above that and we're "loaded" */
#define KBALL_PERIOD	(2*60)	/**< Update k-ball info every 2 minutes */
#define KBALL_FIRST		60		/**< First k-ball update after 1 minute */

#define KEYS_DB_CACHE_SIZE	512	/**< Amount of keys to keep cached in RAM */
#define KEYS_SYNC_PERIOD	(60*1000)	/**< Sync DB every minute */

#define KEYS_COMPACT_PERIOD	(2 * 3600)	/**< 2 hours */

/**
 * Information about our neighbourhood (k-ball), updated periodically.
 */
static struct kball {
	kuid_t *closest;			/**< KUID of closest node (atom) */
	kuid_t *furthest;			/**< KUID of furthest node (atom) */
	uint8 furthest_bits;		/**< Common bits with furthest node */
	uint8 closest_bits;			/**< Common bits with closest node */
	uint8 theoretical_bits;		/**< Theoretical furthest k-ball frontier */
	uint8 width;				/**< k-ball width, in bits */
	uint8 seeded;				/**< Is the DHT seeded? */
} kball;

/**
 * Operating flags for keys.
 */
enum {
	DHT_KEY_F_CACHED	= 1 << 0	/**< Key outside our k-ball => cached */
};

enum keyinfo_magic { KEYINFO_MAGIC = 0x79d4de97U };

/**
 * Information about a key we're keeping in core.
 */
struct keyinfo {
	enum keyinfo_magic magic;
	kuid_t *kuid;				/**< The key (atom) */
	float get_req_load;			/**< EMA of # of (read) requests per period */
	float store_req_load;		/**< EMA of # of (store) requests per period */
	time_t next_expire;			/**< Earliest expiration of a value */
	uint32 get_requests;		/**< # of get requests received in period */
	uint32 store_requests;		/**< # of store requests received in period */
	uint8 common_bits;			/**< Leading bits shared with our KUID */
	uint8 values;				/**< Amount of values stored under key */
	uint8 flags;				/**< Operating flags */
};

static inline void
keyinfo_check(const struct keyinfo *ki)
{
	g_assert(ki);
	g_assert(KEYINFO_MAGIC == ki->magic);
}

/**
 * Information about a key that is stored to disk and not kept in memory.
 * The structure is serialized first, not written as-is.
 *
 * Indices in the three arrays match, that is creators[i] and dbkeys[i] are
 * related: the first is the KUID of the node that publishes the value,
 * the second is the allocated key used within our DB backend to access
 * values (see values.c).
 *
 * The expire[] array tracks a copy of the value expiration time, which is
 * also held in the value database.  It's also a consistency check and
 * a mandatory warning is emitted when a mismatch occurs, indicating a
 * corruption.
 */
struct keydata {
	uint8 values;					/**< Amount of values stored */
	kuid_t creators[MAX_VALUES];	/**< Secondary keys (sorted numerically) */
	uint64 dbkeys[MAX_VALUES];		/**< Associated SDBM keys for values */
	time_t expire[MAX_VALUES];		/**< Value expiration times */
};

/**
 * Hashtable holding information about all the keys we're storing.
 */
static hikset_t *keys;		/**< KUID => struct keyinfo */

/**
 * DBM wrapper to store keydata.
 */
static dbmw_t *db_keydata;
static char db_keybase[] = "dht_keys";
static char db_keywhat[] = "DHT key data";

static cevent_t *kball_ev;		/**< Event for periodic k-ball update */
static cperiodic_t *keys_periodic_ev;
static cperiodic_t *keys_sync_ev;
static cperiodic_t *keys_compact_ev;

/**
 * Decimation factor to adjust expiration time depending on the distance
 * in bits from the furthest node in the k-ball.
 *
 * If the external frontier of the k-ball is F and a key has X bits in common
 * with our KUID, with X < F, then the decimation is 1.2^(F-X).
 *
 * The following table pre-computes all the possible powers.
 */
static double decimation_factor[KUID_RAW_BITSIZE];

#define KEYS_DECIMATION_BASE 	1.2		/* Base for exponential decimation */
#define KEYS_KEYDATA_VERSION	1		/* Serialization version number */

static void keys_periodic_kball(cqueue_t *cq, void *obj);

/**
 * @return TRUE if key is stored here.
 */
bool
keys_exists(const kuid_t *key)
{
	return hikset_contains(keys, key);
}

/**
 * @return whether key is "store-loaded", i.e. if we are getting too many
 * STORE requests for it.
 */
bool
keys_is_store_loaded(const kuid_t *id)
{
	struct keyinfo *ki;

	g_assert(id);

	ki = hikset_lookup(keys, id);
	if (ki == NULL)
		return FALSE;

	if (ki->store_req_load >= LOAD_STO_THRESH)
		return TRUE;

	/*
	 * Look whether the current amount of store requests is sufficient to
	 * bring the EMA above the threshold at the next update.
	 */

	if (ki->store_requests) {
		float limit = LOAD_STO_THRESH / LOAD_SMOOTH -
			(1.0 - LOAD_SMOOTH) / LOAD_SMOOTH * ki->store_req_load;

		if (1.0 * ki->store_requests > limit)
			return TRUE;
	}

	return FALSE;
}

/**
 * Are the amount of common leading bits sufficient to fall into our k-ball?
 */
static inline bool
bits_within_kball(size_t common_bits)
{
	/*
	 * Until we get notified that the DHT is seeded, it is difficult to
	 * determine accurately the external frontier of our k-ball.
	 * Assume everything is close enough to our KUID.
	 */

	if (!kball.seeded)
		return TRUE;

	return common_bits > kball.furthest_bits;
}

/**
 * Is a key ID within the range of our k-ball?
 */
bool
keys_within_kball(const kuid_t *id)
{
	/*
	 * Until we get notified that the DHT is seeded (i.e. that we looked up
	 * our own KUID in the DHT), it is difficult to determine accurately the
	 * external frontier of our k-ball.
	 */

	if (!kball.seeded)
		return TRUE;			/* Assume close enough to our KUID */

	return kuid_common_prefix(id, get_our_kuid()) > kball.furthest_bits;
}

/**
 * Is a key ID foreign?
 *
 * A key is foreign if it does not fall into our space, i.e. it does not
 * have any common leading bits with our KUID.
 */
bool
keys_is_foreign(const kuid_t *id)
{
	return 0 == kuid_common_prefix(id, get_our_kuid());
}

/**
 * Is a key ID nearby our KUID?
 *
 * A key is "nearby" until it has less common leading bits with our KUID
 * than the external frontier of our k-ball minus the k-ball radius.
 */
bool
keys_is_nearby(const kuid_t *id)
{
	size_t common_bits;
	uint8 radius;

	/*
	 * Until we get notified that the DHT is seeded (i.e. that we looked up
	 * our own KUID in the DHT), it is difficult to determine accurately the
	 * external frontier of our k-ball.
	 */

	if (!kball.seeded)
		return TRUE;			/* Assume close enough to our KUID */

	common_bits = kuid_common_prefix(id, get_our_kuid());
	radius = 1 + (kball.closest_bits - kball.furthest_bits) / 2;

	if (kball.furthest_bits < radius)
		return common_bits > 0;

	return common_bits > UNSIGNED(kball.furthest_bits - radius);
}

/**
 * Copy keydata from the database into caller-owned storage.
 *
 * The record is locked only while making the copy, so the caller may
 * safely access other databases or re-enter the keys layer afterwards.
 * Keydata contains no pointers requiring a deep copy.
 *
 * @param id	the KUID of the key
 * @param kd	where to copy the keydata
 *
 * @return TRUE if the keydata could be retrieved.
 */
static bool
get_keydata(const kuid_t *id, struct keydata *kd)
{
	const struct keydata *data;
	size_t length;
	bool ioerr;

	data = dbmw_read_lock(db_keydata, id, &length);
	if (data != NULL) {
		g_assert(length == sizeof *kd);
		*kd = *data;
		dbmw_key_unlock(db_keydata, id);
		return TRUE;
	}

	ioerr = errno != 0 && dbmw_get_ioerr(db_keydata) != 0;
	dbmw_key_unlock(db_keydata, id);	/* Locked even on failure */

	if (ioerr) {
		s_warning_once_per(LOG_PERIOD_MINUTE,
			"DBMW \"%s\" I/O error, bad things could happen...",
			dbmw_name(db_keydata));
	} else {
		s_warning_once_per(LOG_PERIOD_SECOND,
			"key %s exists but was not found in DBMW \"%s\"",
			kuid_to_hex_string(id), dbmw_name(db_keydata));
	}

	return FALSE;
}

/**
 * Store caller-owned keydata in the database.
 *
 * Only the main thread modifies DHT records, which is why the copy
 * does not need to be kept locked between retrieval and write-back.
 * Lock the DBMW for just the unconditional write, without looking up
 * the key again.
 */
static void
write_keydata(const kuid_t *id, struct keydata *kd)
{
	dbmw_lock(db_keydata);
	dbmw_write(db_keydata, id, PTRLEN(kd));
	dbmw_unlock(db_keydata);
}

/**
 * Find secondary key in the set of values held for the key.
 *
 * @param kd		keydata for the primary key
 * @param skey		secondary key to locate
 *
 * @return index of the key in the creators array if found, -1 otherwise
 */
static int
lookup_secondary_idx(const struct keydata *kd, const kuid_t *skey)
{
	g_assert(kd);
	g_assert(skey);

#define GET_ITEM(i)		&kd->creators[i]
#define FOUND(i)		return i

	/* Perform a binary search to find the index where "skey" lies */
	BINARY_SEARCH(const kuid_t *, skey, kd->values, kuid_cmp, GET_ITEM, FOUND);

#undef FOUND
#undef GET_ITEM

	return -1;		/* Not found */
}

/**
 * Find secondary key in the set of values held for the key.
 *
 * @param kd		keydata for the primary key
 * @param skey		secondary key to locate
 *
 * @return 64-bit DB key for the value if found, 0 if key was not found.
 */
static uint64
lookup_secondary(const struct keydata *kd, const kuid_t *skey)
{
	g_assert(kd);
	g_assert(skey);

#define GET_ITEM(i)		&kd->creators[i]
#define FOUND(i)		return kd->dbkeys[i]

	/* Perform a binary search to find the 64-bit DB key */
	BINARY_SEARCH(const kuid_t *, skey, kd->values, kuid_cmp, GET_ITEM, FOUND);

#undef FOUND
#undef GET_ITEM

	return 0;		/* Not found */
}

/**
 * Reclaim key info and data.  The key may still hold values when we
 * discard inconsistent keydata.
 *
 * When called from a removal iterator, let the iterator remove the entry
 * from the set instead of modifying it here.
 *
 * @param ki			the keyinfo to reclaim
 * @param can_remove	whether to remove from the `keys' set
 */
static void
keys_reclaim(struct keyinfo *ki, bool can_remove)
{
	keyinfo_check(ki);

	if (GNET_PROPERTY(dht_storage_debug) > 2)
		g_debug("DHT STORE key %s reclaimed", kuid_to_hex_string(ki->kuid));

	/*
	 * Keep the reclaimed KUID for deferred deletion.  If called from an
	 * iterator, the entry is still in the set until the callback returns.
	 * The deletion job will not be submitted from within this traversal.
	 */

	dht_storage_retire_key(ki->kuid);

	if (can_remove) {
		bool found;
		g_assert(hikset_lookup(keys, ki->kuid) == ki);
		found = hikset_remove(keys, ki->kuid);
		g_assert(found);
	}

	gnet_stats_dec_general(GNR_DHT_KEYS_HELD);
	if (ki->flags & DHT_KEY_F_CACHED)
		gnet_stats_dec_general(GNR_DHT_CACHED_KEYS_HELD);

	kuid_atom_free_null(&ki->kuid);
	ki->magic = 0;
	WFREE(ki);
}

/**
 * Reclaim a key left empty by a background expiration candidate, from
 * the main-thread reclamation callout only.  Unlike on-demand expiration,
 * no caller can still be using its keyinfo here.  Reclaim as the old
 * periodic sweep would, within the same bounded batch as the value, so
 * large scans do not leave a burst of empty keys for the next load update.
 */
void
keys_reclaim_empty(const kuid_t *id)
{
	struct keyinfo *ki = hikset_lookup(keys, id);

	if (ki != NULL) {
		keyinfo_check(ki);
		if (0 == ki->values)
			keys_reclaim(ki, TRUE);
	}
}

/**
 * See whether we can expire values stored under the key.
 *
 * @param ki			the key to check
 * @param now			current time
 * @param can_remove	whether we can remove the key from the set ourselves
 *
 * @return TRUE if OK, FALSE if keyinfo was reclaimed due to inconsistency.
 */
static bool
keys_expire_values(struct keyinfo *ki, time_t now, bool can_remove)
{
	struct keydata kd;
	int i;
	int expired = 0;
	time_t next_expire = TIME_T_MAX;
	const char *reason = NULL;
	char buf[80];

	if (!get_keydata(ki->kuid, &kd)) {
		reason = "cannot retrieve associated keydata";
		goto discard_key;
	}

	if (kd.values != ki->values) {
		str_bprintf(ARYLEN(buf), "expected %u value%s, has %u in keydata",
			PLURAL(ki->values), kd.values);
		reason = buf;
		goto discard_key;
	}

	for (i = 0; i < kd.values; i++) {
		uint64 dbkey = kd.dbkeys[i];
		time_t expire = kd.expire[i];

		if (
			delta_time(now, expire) >= 0 &&
			values_has_expired(dbkey, now, &expire)		/* Updates `expire' */
		) {
			expired++;

			/*
			 * A mismatch indicates a severe database corruption, hence
			 * we use a mandatory warning.
			 */

			if (kd.expire[i] != expire) {
				g_warning("DHT KEYS mismatching expire time for value #%d in %s"
					" (held %u, should have been %u)",
					i, kuid_to_hex_string(ki->kuid),
					(uint) kd.expire[i], (uint) expire);
			}
		} else {
			next_expire = MIN(expire, next_expire);
		}
	}

	if (GNET_PROPERTY(dht_storage_debug) > 3)
		g_debug("DHT STORE key %s has %d expired value%s out of %d",
			kuid_to_hex_string(ki->kuid), PLURAL(expired),
			ki->values);

	if (next_expire != TIME_T_MAX)
		ki->next_expire = next_expire;	/* Next check, if values remain */

	/*
	 * Reclaim expired values, which will call keys_remove_value() for each
	 * value that has expired.
	 */

	values_reclaim_expired();
	keyinfo_check(ki);		/* Keyinfo reclaim is asynchronous */
	return TRUE;			/* OK */

discard_key:
	/*
	 * Get rid of the key since we have a missing / corrupted keydata.
	 */

	g_warning("DHT KEYS discarding corrupted key %s (%u value%s): %s",
		kuid_to_hex_string(ki->kuid), PLURAL(ki->values),
		reason);

	keys_reclaim(ki, can_remove);
	return FALSE;
}

/**
 * Get key status (full and loaded boolean attributes).
 *
 * @param id			the key
 * @param full			where we write whether key is full
 * @param loaded		where we write whether key is loaded (too many requests)
 * @param can_expire	where we can expire values from key
 */
void
keys_get_status(const kuid_t *id, bool *full, bool *loaded, bool can_expire)
{
	struct keyinfo *ki;

	g_assert(id);
	g_assert(full);
	g_assert(loaded);

	*full = FALSE;
	*loaded = FALSE;

	ki = hikset_lookup(keys, id);
	if (ki == NULL)
		return;

	keyinfo_check(ki);

	if (GNET_PROPERTY(dht_storage_debug) > 1) {
		g_debug("DHT STORE key %s holds %d/%d value%s, "
			"load avg: get = %g [%s], store = %g [%s], expire in %s",
			kuid_to_hex_string(id), ki->values, MAX_VALUES, plural(ki->values),
			(int) (ki->get_req_load * 100) / 100.0,
			ki->get_req_load >= LOAD_GET_THRESH ? "LOADED" : "OK",
			(int) (ki->store_req_load * 100) / 100.0,
			ki->store_req_load >= LOAD_STO_THRESH ? "LOADED" : "OK",
			compact_time(delta_time(ki->next_expire, tm_time())));
	}

	if (ki->get_req_load >= LOAD_GET_THRESH) {
		*loaded = TRUE;
	} else if (ki->get_requests) {
		float limit = LOAD_GET_THRESH / LOAD_SMOOTH -
			(1.0 - LOAD_SMOOTH) / LOAD_SMOOTH * ki->get_req_load;

		/*
		 * Look whether the current amount of get requests is sufficient to
		 * bring the EMA above the threshold at the next update.
		 */

		if (1.0 * ki->get_requests > limit)
			*loaded = TRUE;
	}

	/*
	 * Check whether we reached the expiration time of one of the values held.
	 * Try to expire values before answering.
	 *
	 * NB: even if all the values are collected from the key, deletion of the
	 * `ki' structure will not happen immediately: this is done asynchronously
	 * to avoid disabling a `ki' within a call chain using it.
	 */

	if (can_expire) {
		time_t now = tm_time();

		if (now >= ki->next_expire) {
			if (!keys_expire_values(ki, now, TRUE))
				return;		/* Key info reclaimed */
		}
	}

	if (ki->values >= MAX_VALUES)
		*full = TRUE;
}

/**
 * Check whether key already holds data from the creator.
 *
 * @param id		the primary key
 * @param cid		the secondary key (creator's id)
 * @param store		whether to increment the store request count
 *
 * @return 64-bit DB key for the value if it does, 0 if key either does not
 * exist yet or does not hold data from the creator.
 */
uint64
keys_has(const kuid_t *id, const kuid_t *cid, bool store)
{
	struct keyinfo *ki;
	struct keydata kd;
	uint64 dbkey;

	ki = hikset_lookup(keys, id);
	if (ki == NULL)
		return 0;

	if (store)
		ki->store_requests++;

	if (!get_keydata(id, &kd))
		return 0;

	g_assert_log(ki->values == kd.values,
		"ki->values=%u, kd->values=%u", ki->values, kd.values);

	dbkey = lookup_secondary(&kd, cid);

	if (GNET_PROPERTY(dht_storage_debug) > 15) {
		g_debug("DHT lookup secondary for %s/%s => dbkey %s",
			kuid_to_hex_string(id), kuid_to_hex_string2(cid),
			uint64_to_string(dbkey));
	}

	return dbkey;
}

/**
 * Remove value from a key, discarding the association between the creator ID
 * and the 64-bit DB key.
 *
 * Only detach the value if the association still matches the supplied
 * primary key, creator and DB key.  An expiration candidate may have
 * become stale since it was collected.
 *
 * The main thread is the sole writer of the key association and its
 * keyinfo.  No value or raw data DBMW is locked here.
 *
 * @param id		the primary key
 * @param cid		the secondary key (creator's ID)
 * @param dbkey		the 64-bit DB key expected under the secondary key
 *
 * @return TRUE if the association was removed, FALSE if it no longer
 * matches or the keydata could not be retrieved.
 */
bool
keys_remove_value(const kuid_t *id, const kuid_t *cid, uint64 dbkey)
{
	struct keyinfo *ki;
	struct keydata kd;
	int idx;

	ki = hikset_lookup(keys, id);

	if (NULL == ki || !get_keydata(id, &kd))
		return FALSE;

	g_assert(kd.values <= MAX_VALUES);
	g_assert_log(ki->values == kd.values,
		"ki->values=%u, kd->values=%u", ki->values, kd.values);

	idx = lookup_secondary_idx(&kd, cid);

	if (idx < 0)
		return FALSE;

	g_assert(idx < kd.values);
	if (dbkey != kd.dbkeys[idx])
		return FALSE;

	ARRAY_REMOVE(kd.creators, idx, kd.values);
	ARRAY_REMOVE(kd.dbkeys,   idx, kd.values);
	ARRAY_REMOVE(kd.expire,   idx, kd.values);

	/*
	 * We do not synchronously delete empty keys.
	 *
	 * This lets us optimize the nominal case whereby a key loses all its
	 * values due to a STORE request causing a lifetime check.  But the
	 * STORE will precisely insert back another value.
	 *
	 * Hence lazy expiration also gives us the opportunity to further exploit
	 * caching in memory, the keyinfo being held there as a "cached" value.
	 *
	 * Reclaiming of dead keys happens during periodic key load computation.
	 */

	kd.values--;
	ki->values--;

	/*
	 * Recompute next expiration time.
	 */

	ki->next_expire = TIME_T_MAX;

	for (idx = 0; idx < ki->values; idx++) {
		ki->next_expire = MIN(ki->next_expire, kd.expire[idx]);
	}

	write_keydata(id, &kd);

	if (GNET_PROPERTY(dht_storage_debug) > 2) {
		g_debug("DHT STORE key %s now holds only %d/%d value%s, expire in %s",
			kuid_to_hex_string(id), ki->values, MAX_VALUES, plural(ki->values),
			compact_time(delta_time(ki->next_expire, tm_time())));
	}

	return TRUE;
}

/**
 * A value held under the key was updated and has a new expiration time.
 *
 * @param id		the primary key (existing already)
 * @param cid		the secondary key (creator's ID)
 * @param expire	expiration time for the value
 */
void
keys_update_value(const kuid_t *id, const kuid_t *cid, time_t expire)
{
	struct keyinfo *ki;
	struct keydata kd;

	ki = hikset_lookup(keys, id);
	g_assert(ki != NULL);

	ki->next_expire = MIN(ki->next_expire, expire);
	if (get_keydata(id, &kd)) {
		int low = 0, high = ki->values - 1;
		bool found = FALSE;

		while (low <= high) {
			int mid = (low + high) / 2;
			int c;

			g_assert(mid >= 0 && mid < ki->values);

			c = kuid_cmp(&kd.creators[mid], cid);

			if G_UNLIKELY(0 == c) {
				kd.expire[mid] = expire;
				found = TRUE;
				break;
			} else if (c < 0) {
				low = mid + 1;
			} else {
				high = mid - 1;		/* -1 OK since low and high are signed */
			}
		}

		if (found) {
			int i;

			/*
			 * Keep the earliest expiration accurate even when republishing
			 * extends it: an obsolete deadline could trigger a full scan.
			 */
			if (kd.values == ki->values) {
				g_assert(kd.values <= MAX_VALUES);
				ki->next_expire = TIME_T_MAX;
				for (i = 0; i < kd.values; i++)
					ki->next_expire = MIN(ki->next_expire, kd.expire[i]);
			}

			write_keydata(id, &kd);
		} else if (GNET_PROPERTY(dht_keys_debug)) {
			g_warning("DHT KEYS %s(): creator %s not found under %s",
				G_STRFUNC, kuid_to_hex_string(cid), kuid_to_hex_string2(id));
		}
	}
}

/**
 * Allocate keyinfo.
 *
 * @param kuid		the key's KUID
 * @param common	common bits with our KUID
 */
static struct keyinfo *
allocate_keyinfo(const kuid_t *kuid, size_t common)
{
	struct keyinfo *ki;

	WALLOC0(ki);
	ki->magic = KEYINFO_MAGIC;
	ki->kuid = kuid_get_atom(kuid);
	ki->common_bits = common & 0xff;

	return ki;
}

/**
 * Add value to a key, recording the new association between the KUID of the
 * creator (secondary key) and the 64-bit DB key under which the value is
 * stored.
 *
 * @param id		the primary key (may not exist yet)
 * @param cid		the secondary key (creator's ID)
 * @param dbkey		the 64-bit DB key
 * @param expire	expiration time for the value
 */
void
keys_add_value(const kuid_t *id, const kuid_t *cid,
	uint64 dbkey, time_t expire)
{
	struct keyinfo *ki;
	struct keydata kd;
	bool new_key;

	ki = hikset_lookup(keys, id);
	new_key = NULL == ki;

	/*
	 * If we're storing the first value under a key, we do not have any
	 * keyinfo structure yet.
	 */

	if (NULL == ki) {
		size_t common;
		bool in_kball;

		common = kuid_common_prefix(get_our_kuid(), id);
		in_kball = bits_within_kball(common);

		if (GNET_PROPERTY(dht_storage_debug) > 5) {
			g_debug("DHT STORE new %s %s (%zu common bit%s) with creator %s",
				in_kball ? "key" : "cached key",
				kuid_to_hex_string(id), PLURAL(common),
				kuid_to_hex_string2(cid));
		}

		ki = allocate_keyinfo(id, common);
		ki->next_expire = expire;
		ki->flags = in_kball ? 0 : DHT_KEY_F_CACHED;

		hikset_insert_key(keys, &ki->kuid);

		ZERO(&kd);
		kd.creators[0] = *cid;				/* struct copy */
		kd.dbkeys[0] = dbkey;
		kd.expire[0] = expire;

		gnet_stats_inc_general(GNR_DHT_KEYS_HELD);
		if (!in_kball)
			gnet_stats_inc_general(GNR_DHT_CACHED_KEYS_HELD);
	} else {
		int low = 0;
		int high = ki->values - 1;

		if (!get_keydata(id, &kd))
			return;

		g_assert(kd.values < MAX_VALUES);
		g_assert_log(ki->values == kd.values,
			"ki->values=%u, kd->values=%u", ki->values, kd.values);

		if (GNET_PROPERTY(dht_storage_debug) > 5) {
			g_debug("DHT STORE existing key %s (%u common bit%s) "
				"has new creator %s",
				kuid_to_hex_string(id), PLURAL(ki->common_bits),
				kuid_to_hex_string2(cid));
		}

		/*
		 * Keys are collected asynchronously, so it is possible that
		 * the key structure still exists, yet holds no values.  If this
		 * happens, then we win because we spared the useless deletion of
		 * the key structure to recreate it a little bit later.
		 */

		if (0 == kd.values)
			goto empty;

		/*
		 * Insert KUID of creator in array, which must be kept sorted.
		 * We perform a binary insertion.
		 */

		while (low <= high) {
			int mid = (low + high) / 2;
			int c;

			g_assert(mid >= 0 && mid < ki->values);

			c = kuid_cmp(&kd.creators[mid], cid);

			if G_UNLIKELY(0 == c)
				g_error("new creator KUID %s must not already be present",
					kuid_to_hex_string(cid));
			else if (c < 0)
				low = mid + 1;
			else
				high = mid - 1;		/* -1 OK since low and high are signed */
		}

		/* Make room for inserting new item at `low' */

		ARRAY_FIXED_MAKEROOM(kd.creators, low, kd.values);
		ARRAY_FIXED_MAKEROOM(kd.dbkeys,   low, kd.values);
		ARRAY_FIXED_MAKEROOM(kd.expire,   low, kd.values);

		/* FALL THROUGH */

	empty:
		/* Insert new item at `low' */

		kd.creators[low] = *cid;			/* struct copy */
		kd.dbkeys[low] = dbkey;
		kd.expire[low] = expire;

		ki->next_expire = MIN(ki->next_expire, expire);
	}

	kd.values++;
	ki->values++;

	write_keydata(id, &kd);

	if (GNET_PROPERTY(dht_storage_debug) > 2)
		g_debug("DHT STORE %s key %s now holds %d/%d value%s",
			new_key ? "new" : "existing",
			kuid_to_hex_string(id), ki->values, MAX_VALUES, plural(ki->values));
}

/**
 * Fill supplied value vector with all the DHT values we have under the key.
 *
 * This is an internal call, not the result of an external query, so no
 * statistics are updated.
 *
 * @param id				the primary key of the value
 * @param valvec			value vector where results are stored
 * @param valcnt			size of value vector
 *
 * @return amount of values filled into valvec.  The values are dynamically
 * created and must be freed by caller through dht_value_free().
 */
int
keys_get_all(const kuid_t *id, dht_value_t **valvec, int valcnt)
{
	struct keyinfo *ki;
	struct keydata kd;
	int i;
	int vcnt = valcnt;
	dht_value_t **vvec = valvec;

	g_assert(valvec);
	g_assert(valcnt > 0);

	ki = hikset_lookup(keys, id);
	if (ki == NULL)
		return 0;

	/*
	 * During values_get(), we may recurse back to keys_remove_value()
	 * via delete_valuedata_at_key(), in case we detect that the
	 * database is corrupted.
	 *
	 * The local keydata copy lets us keep iterating over memory we
	 * control when this happens.
	 */

	if (!get_keydata(id, &kd))			/* DB failure */
		return 0;

	for (i = 0; i < kd.values && vcnt > 0; i++) {
		uint64 dbkey = kd.dbkeys[i];
		dht_value_t *v;

		g_assert(0 != dbkey);

		v = values_get(dbkey, DHT_VT_ANY);
		if (v == NULL)
			continue;

		g_assert(kuid_eq(dht_value_key(v), id));

		*vvec++ = v;
		vcnt--;
	}

	return vvec - valvec;		/* Amount of entries filled */
}

/**
 * Fill supplied value vector with the DHT values we have under the key that
 * match the specifications: among those bearing the specified secondary keys
 * (or all of them if no secondary keys are supplied), return only those with
 * the proper DHT value type.
 *
 * @param id				the primary key of the value
 * @param type				type of DHT value they want
 * @param secondary			optional secondary keys
 * @param secondary_count	amount of secondary keys supplied
 * @param valvec			value vector where results are stored
 * @param valcnt			size of value vector
 * @param loadptr			where to write the average request load for key
 * @param cached			if non-NULL, filled with whether key was cached
 *
 * @return amount of values filled into valvec.  The values are dynamically
 * created and must be freed by caller through dht_value_free().
 */
int
keys_get(const kuid_t *id, dht_value_type_t type,
	kuid_t **secondary, int secondary_count, dht_value_t **valvec, int valcnt,
	float *loadptr, bool *cached)
{
	struct keyinfo *ki;
	struct keydata kd;
	int i;
	int vcnt = valcnt;
	dht_value_t **vvec = valvec;

	g_assert(secondary_count == 0 || secondary != NULL);
	g_assert(valvec);
	g_assert(valcnt > 0);
	g_assert(loadptr);

	ki = hikset_lookup(keys, id);

	g_assert(ki);	/* If called, we know the key exists */

	if (GNET_PROPERTY(dht_storage_debug) > 5)
		g_debug("DHT FETCH key %s (load = %g, current reqs = %u) type %s"
			" with %d secondary key%s",
			kuid_to_hex_string(id), ki->get_req_load, ki->get_requests,
			dht_value_type_to_string(type),
			PLURAL(secondary_count));

	*loadptr = ki->get_req_load;
	ki->get_requests++;

	/*
	 * During values_get(), we may recurse back to keys_remove_value()
	 * via delete_valuedata_at_key(), in case we detect that the
	 * database is corrupted.
	 *
	 * The local keydata copy lets us keep iterating over memory we
	 * control when this happens.
	 */

	if (!get_keydata(id, &kd))			/* DB failure */
		return 0;

	/*
	 * If secondary keys were requested, lookup them up and make sure
	 * they have the right DHT type (or skip them).
	 */

	for (i = 0; i < secondary_count && vcnt > 0; i++) {
		uint64 dbkey = lookup_secondary(&kd, secondary[i]);
		dht_value_t *v;

		if (0 == dbkey)
			continue;

		v = values_get(dbkey, type);
		if (v == NULL)
			continue;

		g_assert(kuid_eq(dht_value_key(v), id));

		if (GNET_PROPERTY(dht_storage_debug) > 5)
			g_debug("DHT FETCH key %s via secondary key %s has matching %s",
				kuid_to_hex_string(id), kuid_to_hex_string2(secondary[i]),
				dht_value_to_string(v));

		*vvec++ = v;
		vcnt--;
	}

	/*
	 * Don't count secondary-key fetches in the local hit stats: in order to
	 * be able to get these fetches, we must have initially provided the
	 * list of these keys, and thus we have already traversed the code below
	 * for that fetch, which accounted the hit already.
	 */

	if (secondary_count) {
		int n = vvec - valvec;		/* Amount of entries filled */

		gnet_stats_count_general(GNR_DHT_CLAIMED_SECONDARY_KEYS, n);
		if (ki->flags & DHT_KEY_F_CACHED)
			gnet_stats_count_general(GNR_DHT_CLAIMED_CACHED_SECONDARY_KEYS, n);

		goto done;
	}

	/*
	 * No secondary keys specified.  Look them all up.
	 */

	for (i = 0; i < kd.values && vcnt > 0; i++) {
		uint64 dbkey = kd.dbkeys[i];
		dht_value_t *v;

		g_assert(0 != dbkey);

		v = values_get(dbkey, type);
		if (v == NULL)
			continue;

		g_assert(kuid_eq(dht_value_key(v), id));

		if (GNET_PROPERTY(dht_storage_debug) > 5)
			g_debug("DHT FETCH key %s has matching %s",
				kuid_to_hex_string(id), dht_value_to_string(v));

		*vvec++ = v;
		vcnt--;
	}

	/*
	 * Stats update: we count all the hits, plus successful hits on keys
	 * that do not fall within our k-ball, i.e. keys for which we act as
	 * a "cache".  Note that our k-ball frontier can evolve through time,
	 * so we rely on the DHT_KEY_F_CACHED flag, positionned at creation time.
	 */

	if (vvec != valvec) {
		gnet_stats_inc_general(GNR_DHT_FETCH_LOCAL_HITS);
		if (ki->flags & DHT_KEY_F_CACHED)
			gnet_stats_inc_general(GNR_DHT_FETCH_LOCAL_CACHED_HITS);
	}

done:
	if (cached)
		*cached = (ki->flags & DHT_KEY_F_CACHED) ? TRUE : FALSE;

	return vvec - valvec;		/* Amount of entries filled */
}

/**
 * Serialization routine for keydata.
 */
static void
serialize_keydata(pmsg_t *mb, const void *data)
{
	const struct keydata *kd = data;
	int i;

	g_assert(kd->values <= MAX_VALUES);

	pmsg_write_u8(mb, KEYS_KEYDATA_VERSION);
	pmsg_write_u8(mb, kd->values);

	for (i = 0; i < kd->values; i++) {
		pmsg_write(mb, VARLEN(kd->creators[i]));
		pmsg_write(mb, VARLEN(kd->dbkeys[i]));
		pmsg_write_time(mb, kd->expire[i]);
	}
}

/**
 * Deserialization routine for keydata.
 */
static void
deserialize_keydata(bstr_t *bs, void *valptr, size_t len)
{
	struct keydata *kd = valptr;
	int i;
	uint8 version;

	g_assert(sizeof *kd == len);

	/*
	 * Early returns will cause DBMW to complain that the value could not
	 * be deserialized properly.  We do not log anything here.
	 */

	if (!bstr_read_u8(bs, &version))
		return;

	if (!bstr_read_u8(bs, &kd->values))
		return;

	if (kd->values > N_ITEMS(kd->creators))
		return;

	STATIC_ASSERT(N_ITEMS(kd->creators) == N_ITEMS(kd->dbkeys));
	STATIC_ASSERT(N_ITEMS(kd->creators) == N_ITEMS(kd->expire));

	for (i = 0; i < kd->values; i++) {
		bstr_read(bs, VARLEN(kd->creators[i]));
		bstr_read(bs, VARLEN(kd->dbkeys[i]));
		bstr_read_time(bs, &kd->expire[i]);
	}
}

static void
install_periodic_kball(int period)
{
	kball_ev = cq_main_insert(period * 1000, keys_periodic_kball, NULL);
}

/**
 * Context used by keys_update_load().
 */
struct load_ctx {
	size_t values;
	time_t now;
	bool scan;					/**< Use background expiration */
	bool due;					/**< At least one key is due */
};

/**
 * Hashtable iterator to update key's request load.
 *
 * @return TRUE if the key item holds no value and must be removed.
 */
static bool
keys_update_load(void *val, void *u)
{
	struct keyinfo *ki = val;
	struct load_ctx *ctx = u;

	keyinfo_check(ki);

	/*
	 * For an SDBM-backed V database, only note whether an expiration
	 * scan is needed.  Keep the selective expiration path for RAM maps.
	 */

	if (ctx->now >= ki->next_expire) {
		if (ctx->scan)
			ctx->due = TRUE;
		else if (!keys_expire_values(ki, ctx->now, FALSE))
			return TRUE;		/* ki was freed, delete entry */
	}

	/*
	 * Collection of empty keys happens in a separate check because we also
	 * call keys_expire_values() when we get a STORE request, so we can
	 * have empty keys already when we reach this place.
	 */

	if (0 == ki->values) {
		keys_reclaim(ki, FALSE);
		return TRUE;			/* Entry deleted */
	}

	/*
	 * Compute EMA of get and store requests.
	 */

	ki->get_req_load = LOAD_SMOOTH * ki->get_requests +
		(1 - LOAD_SMOOTH) * ki->get_req_load;
	ki->get_requests = 0;

	ki->store_req_load = LOAD_SMOOTH * ki->store_requests +
		(1 - LOAD_SMOOTH) * ki->store_req_load;
	ki->store_requests = 0;

	ctx->values += ki->values;	/* For sanity checks */

	return FALSE;				/* Node is kept */
}

/**
 * Callout queue periodic event for request load updates.
 * Also reclaims dead keys holding no values and requests a background
 * scan if any remaining key is due for expiration.
 */
static bool
keys_periodic_load(void *unused_obj)
{
	struct load_ctx ctx;

	(void) unused_obj;

	ZERO(&ctx);
	ctx.now = tm_time();
	ctx.scan = dht_storage_ready() && values_storage_can_scan();
	/*
	 * Do not let a deletion worker examine a keyinfo which the callback
	 * has freed but the removal iterator has not yet unlinked.
	 */
	hikset_lock(keys);
	hikset_foreach_remove(keys, keys_update_load, &ctx);
	hikset_unlock(keys);

	if (ctx.scan && ctx.due)
		dht_storage_scan_schedule();

	g_assert_log(values_count() == ctx.values,
		"values_count()=%zu, ctx.values=%zu", values_count(), ctx.values);

	if (GNET_PROPERTY(dht_storage_debug)) {
		size_t keys_count = hikset_count(keys);
		g_debug("DHT holding %zu value%s spread over %zu key%s",
			PLURAL(ctx.values), PLURAL(keys_count));
	}

	return TRUE;		/* Keep calling */
}

/**
 * Update k-ball information.
 */
void
keys_update_kball(void)
{
	kuid_t *our_kuid = get_our_kuid();
	knode_t **kvec;
	int kcnt;
	patricia_t *pt;
	int i;

	WALLOC_ARRAY(kvec, KDA_K);
	kcnt = dht_fill_closest(our_kuid, kvec, KDA_K, NULL, TRUE);
	kball.seeded = TRUE;

	/*
	 * If we know of no alive nodes yet, request any node we have in the
	 * routing table, even "zombies".  If we get less than KDA_K of these,
	 * we definitively know not enough about the DHT structure yet!
	 */

	if (0 == kcnt) {
		kcnt = dht_fill_closest(our_kuid, kvec, KDA_K, NULL, FALSE);
		if (kcnt < KDA_K)
			kball.seeded = FALSE;
	}

	pt = patricia_create(KUID_RAW_BITSIZE);

	for (i = 0; i < kcnt; i++) {
		knode_t *kn = kvec[i];
		patricia_insert(pt, kn->id, kn);
	}

	if (patricia_count(pt)) {
		knode_t *furthest = patricia_furthest(pt, our_kuid);
		knode_t *closest = patricia_closest(pt, our_kuid);
		size_t fbits;
		size_t cbits;

		kuid_atom_change(&kball.furthest, furthest->id);
		kuid_atom_change(&kball.closest, closest->id);

		fbits = kuid_common_prefix(kball.furthest, our_kuid);
		cbits = kuid_common_prefix(kball.closest, our_kuid);

		g_assert(fbits <= cbits);
		g_assert(cbits <= KUID_RAW_BITSIZE);

		if (GNET_PROPERTY(dht_debug)) {
			uint8 width = cbits - fbits;

			g_debug("DHT %sk-ball %s %u bit%s (was %u-bit wide)",
				kball.seeded ? "" : "(not seeded yet) ",
				width == kball.width ? "remained at" :
				width > kball.width ? "expanded to" : "shrunk to",
				PLURAL(width), kball.width);
			g_debug("DHT k-ball closest (%zu common bit%s) is %s",
				PLURAL(cbits), knode_to_string(closest));
			g_debug("DHT k-ball furthest (%zu common bit%s) is %s",
				PLURAL(fbits), knode_to_string(furthest));
		}

		STATIC_ASSERT(KUID_RAW_BITSIZE < 256);

		kball.furthest_bits = fbits & 0xff;
		kball.closest_bits = cbits & 0xff;
		kball.width = (cbits - fbits) & 0xff;
		kball.theoretical_bits = dht_get_kball_furthest() & 0xff;

		gnet_stats_set_general(GNR_DHT_KBALL_FURTHEST, kball.furthest_bits);
		gnet_stats_set_general(GNR_DHT_KBALL_CLOSEST, kball.closest_bits);
	}

	WFREE_ARRAY(kvec, KDA_K);
	patricia_destroy(pt);
}

/**
 * @return key decimation factor for expiration
 */
double
keys_decimation_factor(const kuid_t *key)
{
	size_t common;
	int delta;
	uint8 frontier;

	common = kuid_common_prefix(get_our_kuid(), key);

	/*
	 * The furthest frontier is important because it determines whether
	 * we need to apply timing decimation on published keys.
	 * Relying solely on the exploration of our subtree is not enough
	 * since there can be some aberration in the vincinity of our KUID.
	 *
	 * Correct it with the theoretical furthest bit value, determined
	 * from the estimated DHT size, putting the frontier as further away
	 * as possible.
	 */

	frontier = MIN(kball.furthest_bits, kball.theoretical_bits);

	/*
	 * If key falls within our k-ball, no decimation.
	 */

	if (common >= frontier || !kball.seeded)
		return 1.0;

	delta = kball.furthest_bits - common;

	g_assert(delta > 0 && UNSIGNED(delta) < N_ITEMS(decimation_factor));

	return decimation_factor[delta];
}

/**
 * Callout queue callback for k-ball updates.
 */
static void
keys_periodic_kball(cqueue_t *cq, void *unused_obj)
{
	(void) unused_obj;

	cq_zero(cq, &kball_ev);
	install_periodic_kball(KBALL_PERIOD);
	keys_update_kball();
}

static void keys_free_kv(void *val, void *u_x);

/**
 * Free a key index and the keyinfo entries it owns.
 */
void
keys_storage_free_index(hikset_t **set)
{
	if (*set != NULL) {
		hikset_foreach(*set, keys_free_kv, NULL);
		hikset_free_null(set);
	}
}

enum keys_recovery_magic { KEYS_RECOVERY_MAGIC = 0x7d1ef2c1U };

/**
 * Key index and quota accounting prepared by the startup worker.
 */
struct keys_recovery {
	enum keys_recovery_magic magic;
	hikset_t *index;
	struct values_recovery *values;
};

static inline void
keys_recovery_check(const struct keys_recovery *r)
{
	g_assert(r != NULL);
	g_assert(KEYS_RECOVERY_MAGIC == r->magic);
}

/**
 * Dispose of a private recovery result, possibly only partially built.
 */
void
keys_recovery_free(struct keys_recovery **rp)
{
	struct keys_recovery *r = *rp;

	if (NULL == r)
		return;

	keys_recovery_check(r);
	keys_storage_free_index(&r->index);
	values_recovery_free(&r->values);
	r->magic = 0;
	WFREE(r);
	*rp = NULL;
}

struct keys_recovery_context {
	const dht_storage_t *storage;
	const kuid_t *our_kuid;
	dbmw_t *dw;
	const struct values_storage *vs;
	struct keys_recovery *recovery;
	uint64 dbkey_limit;
	time_t now;
	bool ok;
	size_t removed;		/**< K deletions accepted by DBMW */
	size_t expired;		/**< Associations expired according to K */
	size_t dropped;		/**< Other rejected associations */
};

/**
 * Recover one key and its still valid associations.  Leave healthy
 * keydata untouched: only rewrite a key if some of its values were
 * removed or their expiration time needed correcting.
 *
 * The snapshot key is independent from the DBMW cache, and no DBMW
 * lock is held when checking the two value databases.
 */
static void
keys_recovery_key(void *key, void *arg)
{
	struct keys_recovery_context *ctx = arg;
	const kuid_t *id = key;
	const struct keydata *data;
	struct keydata old, kd;
	struct keyinfo *ki;
	time_t next_expire = TIME_T_MAX;
	size_t len;
	unsigned i;
	bool changed = FALSE;

	if (!ctx->ok)
		return;

	if (!dht_storage_starting(ctx->storage)) {
		ctx->ok = FALSE;
		return;
	}

	data = dbmw_read_lock(ctx->dw, id, &len);
	if (NULL == data) {
		bool failed = dbmw_get_ioerr(ctx->dw) != 0 ||
			(errno != 0 && EINVAL != errno);

		dbmw_key_unlock(ctx->dw, id);	/* Locked even on failure */
		if (failed) {
			ctx->ok = FALSE;
			return;
		}
		goto remove;
	}

	if (len != sizeof old || data->values > MAX_VALUES) {
		dbmw_key_unlock(ctx->dw, id);
		goto remove;
	}

	old = *data;
	dbmw_key_unlock(ctx->dw, id);
	ZERO(&kd);

	for (i = 0; i < old.values; i++) {
		uint64 dbkey = old.dbkeys[i];
		enum values_recovery_status status;
		time_t expire;

		if (0 == dbkey || dbkey >= ctx->dbkey_limit) {
			ctx->dropped++;
			continue;
		}

		if (delta_time(ctx->now, old.expire[i]) >= 0) {
			ctx->expired++;
			continue;
		}

		/* Creator IDs must be unique and sorted within a key. */

		if (
			kd.values != 0 &&
			kuid_cmp(&kd.creators[kd.values - 1], &old.creators[i]) >= 0
		) {
			ctx->dropped++;
			continue;
		}

		status = values_recovery_retain(ctx->recovery->values, ctx->vs,
			id, &old.creators[i], dbkey, ctx->now, &expire);

		if (DHT_RECOVERY_ERROR == status) {
			ctx->ok = FALSE;
			return;
		}

		if (DHT_RECOVERY_DROP == status) {
			ctx->dropped++;
			continue;
		}

		if (expire != old.expire[i]) {
			g_warning("DHT KEYS expiration mismatch for key %s, DB key %s",
				kuid_to_hex_string(id), uint64_to_string(dbkey));
			changed = TRUE;
		}

		kd.creators[kd.values] = old.creators[i];
		kd.dbkeys[kd.values] = dbkey;
		kd.expire[kd.values++] = expire;
		next_expire = MIN(next_expire, expire);
	}

	if (0 == kd.values)
		goto remove;

	if (changed || kd.values != old.values) {
		dbmw_lock(ctx->dw);
		dbmw_write(ctx->dw, id, VARLEN(kd));
		ctx->ok = 0 == dbmw_get_ioerr(ctx->dw);
		dbmw_unlock(ctx->dw);
		if (!ctx->ok)
			return;
	}

	ki = allocate_keyinfo(id, kuid_common_prefix(ctx->our_kuid, id));
	ki->values = kd.values;
	ki->next_expire = next_expire;
	hikset_insert_key(ctx->recovery->index, &ki->kuid);
	return;

remove:
	dbmw_lock(ctx->dw);
	dbmw_delete(ctx->dw, id);
	ctx->ok = 0 == dbmw_get_ioerr(ctx->dw);
	dbmw_unlock(ctx->dw);
	if (ctx->ok)
		ctx->removed++;
}

/**
 * Recover a private store before making it available to the main thread.
 * First reconcile the key database and build the complete set of values
 * to retain.  Only then can we safely purge unreferenced V/R records.
 *
 * On I/O failure, retry startup instead of purging data based on a
 * partial scan.  Nothing in this routine refers to the live DHT store.
 * The caller owns the recovery result, even on failure.
 */
bool
keys_recovery_run(const dht_storage_t *storage, const kuid_t *our_kuid,
	dbmw_t *dw, const struct values_storage *vs, uint64 limit,
	struct keys_recovery **rp)
{
	struct keys_recovery_context ctx;
	struct keys_recovery *r;
	pslist_t *list;

	g_assert(NULL == *rp);

	WALLOC0(r);
	r->magic = KEYS_RECOVERY_MAGIC;
	*rp = r;
	r->index = hikset_create(
		offsetof(struct keyinfo, kuid), HASH_KEY_FIXED, KUID_RAW_SIZE);
	r->values = values_recovery_create();

	ctx.storage = storage;
	ctx.our_kuid = our_kuid;
	ctx.dw = dw;
	ctx.vs = vs;
	ctx.recovery = r;
	ctx.dbkey_limit = limit;
	ctx.now = tm_time();
	ctx.ok = TRUE;
	ctx.removed = ctx.expired = ctx.dropped = 0;

	if (GNET_PROPERTY(dht_storage_debug) > 1)
		g_debug("DHT storage reconciling persisted keys and values");

	list = dbmw_all_keys(dw);
	if (NULL == list && errno != 0)
		return FALSE;

	pslist_foreach(list, keys_recovery_key, &ctx);
	dbmw_free_all_keys(dw, list);

	DHT_STATS_ADD(recovery_key_removals, ctx.removed);
	DHT_STATS_ADD(recovery_associations_expired, ctx.expired);
	DHT_STATS_ADD(recovery_associations_dropped, ctx.dropped);

	if (
		!ctx.ok || !dht_storage_starting(storage) ||
		dbmw_sync(dw, DBMW_SYNC_CACHE | DBMW_SYNC_MAP) < 0 ||
		dbmw_get_ioerr(dw) != 0 ||
		dbmw_dirty_count(dw) != 0 || dbmw_lost_writes(dw) != 0 ||
		hikset_count(r->index) != dbmw_count(dw) ||
		dbmw_get_ioerr(dw) != 0
	)
		return FALSE;

	return values_recovery_finish(r->values, vs);
}

/**
 * Transfer recovered key information and value accounting to the main
 * thread, replacing the empty in-core index.
 */
void
keys_recovery_adopt(struct keys_recovery **rp)
{
	struct keys_recovery *r = *rp;

	keys_recovery_check(r);
	g_assert(r->index != NULL);
	g_assert(0 == hikset_count(keys));

	keys_storage_free_index(&keys);
	keys = r->index;
	hikset_thread_safe(keys);
	r->index = NULL;
	values_recovery_adopt(&r->values);
	keys_recovery_free(rp);
	gnet_stats_set_general(GNR_DHT_KEYS_HELD, hikset_count(keys));
	gnet_stats_set_general(GNR_DHT_CACHED_KEYS_HELD, 0);
}

/**
 * Periodic DB synchronization.
 */
static bool
keys_sync(void *unused_obj)
{
	(void) unused_obj;

	dht_storage_sync();

	return TRUE;		/* Keep calling */
}

/**
 * Periodic DB compaction.
 */
static bool
keys_compact(void *unused_obj)
{
	(void) unused_obj;

	dht_storage_compact(db_keydata);

	return TRUE;		/* Keep calling */
}

/**
 * Open the key database, independently from the live database pointer.
 * A NULL directory requests an empty, temporary in-core database.
 * Mark the DBMW thread-safe before any DHT access to its cache.
 * Return NULL on failure to open the persisted database.
 */
dbmw_t *
keys_storage_open(const char *dir, bool incore)
{
	dbstore_kv_t kv = { KUID_RAW_SIZE, NULL, sizeof(struct keydata), 0 };
	dbstore_packing_t packing =
		{ serialize_keydata, deserialize_keydata, NULL };
	dbmw_t *dw;

	if (NULL == dir) {
		dw = dbstore_create(db_keywhat, NULL, db_keybase,
			kv, packing, KEYS_DB_CACHE_SIZE, kuid_hash, kuid_eq, TRUE);
	} else {
		dw = dbstore_open_strict(db_keywhat, dir, db_keybase,
			kv, packing, KEYS_DB_CACHE_SIZE, kuid_hash, kuid_eq, incore);
	}

	if (dw != NULL)
		dbmw_thread_safe(dw);
	return dw;
}

/**
 * Discard the persisted key database before creating a new superblock.
 */
bool
keys_storage_reset(const char *dir)
{
	return dbstore_reset(dir, db_keybase);
}

/**
 * Install the recovered key database in the main thread.
 */
void
keys_storage_adopt(dbmw_t *dw)
{
	g_assert(thread_is_main());

	dbmw_unref(&db_keydata);
	db_keydata = dw;
}

/**
 * Close a detached key database, persisting it when a directory is supplied.
 */
void
keys_storage_close(dbmw_t **dw, const char *dir)
{
	if (dir != NULL) {
		dbstore_close(*dw, dir, db_keybase);
		*dw = NULL;
	} else {
		dbmw_unref(dw);
	}
}

/**
 * @return the number of keys held in the main-thread index.
 */
size_t
keys_storage_count(void)
{
	return hikset_count(keys);
}

/**
 * Give the storage session ownership of the adopted key index.
 *
 * Its ownership is transferred to the storage session on adoption,
 * and it stays alive until all queued K deletions have finished.
 */
hikset_t *
keys_storage_index(void)
{
	g_assert(thread_is_main());
	return keys;
}

/**
 * Initialize local key management.
 */
void G_COLD
keys_init(void)
{
	size_t i;

	g_assert(NULL == keys_periodic_ev);
	g_assert(NULL == keys);
	g_assert(NULL == db_keydata);

	keys_periodic_ev = cq_periodic_main_add(LOAD_PERIOD * 1000,
		keys_periodic_load, NULL);

	keys = hikset_create(
		offsetof(struct keyinfo, kuid), HASH_KEY_FIXED, KUID_RAW_SIZE);
	hikset_thread_safe(keys);
	install_periodic_kball(KBALL_FIRST);

	db_keydata = keys_storage_open(NULL, TRUE);

	for (i = 0; i < N_ITEMS(decimation_factor); i++)
		decimation_factor[i] = pow(KEYS_DECIMATION_BASE, i);

	values_init();
	dht_storage_init();
	keys_sync_ev = cq_periodic_main_add(KEYS_SYNC_PERIOD, keys_sync, NULL);

	keys_compact_ev = cq_periodic_main_add(KEYS_COMPACT_PERIOD * 1000,
		keys_compact, NULL);
}

/**
 * Context for keys_offload_prepare().
 */
struct offload_context {
	const kuid_t *our_kuid;			/**< Our KUID */
	const kuid_t *remote_kuid;		/**< Remote node's KUID */
	patricia_t *kclosest;			/**< Our k-closest alive nodes */
	pslist_t *found;				/**< Target keys found */
	unsigned count;					/**< How many keys we found */
};

/**
 * Hashtable iterator to determine which keys are closer to a particular
 * KUID than we are and for which we are the closest among our k-closest
 * nodes.
 */
static void
keys_offload_prepare(void *val, void *data)
{
	const kuid_t *id;
	struct keyinfo *ki = val;
	struct offload_context *ctx = data;

	id = ki->kuid;

	if (!bits_within_kball(ki->common_bits))
		return;		/* Key not in our k-ball, cached probably */

	if (kuid_cmp3(id, ctx->remote_kuid, ctx->our_kuid) >= 0)
		return;		/* Remote KUID is farther away from id than ourselves */

	/*
	 * Remote KUID is closer, but are we the closest among our k-closest nodes?
	 */

	if (patricia_closest(ctx->kclosest, id) == ctx->our_kuid) {
		ctx->found = pslist_prepend_const(ctx->found, id);
		ctx->count++;
	}
}

/*
 * Offload keys to remote node, as appropriate.
 *
 * Firstly we only consider remote nodes whose KUID falls within our k-ball.
 *
 * Secondly, we are only considering remote nodes that end-up being in our
 * routing table (i.e. ones which are close enough to us to get room in the
 * table, which also means they're not firewalled nor going to shutdown soon).
 * This is normally ensured by our caller.
 *
 * Thirdly, we are only going to consider keys closer to the node than we are
 * and for which we are the closest among our k-closest nodes, to avoid too
 * many redundant STORE operations.
 */
void
keys_offload(const knode_t *kn)
{
	struct offload_context ctx;
	unsigned n;
	knode_t *kclosest[KDA_K];		/* Our known k-closest nodes */
	bool debug;

	knode_check(kn);

	if (kn->flags & (KNODE_F_FIREWALLED | KNODE_F_SHUTDOWNING))
		return;

	if G_UNLIKELY(NULL == keys)
		return;							/* Key layer already shutdown */

	if (
		!dht_bootstrapped() ||			/* Not bootstrapped */
		!keys_within_kball(kn->id) ||	/* Node KUID outside our k-ball */
		0 == hikset_count(keys)			/* No keys held */
	)
		return;

	debug = GNET_PROPERTY(dht_storage_debug) > 1 ||
			GNET_PROPERTY(dht_publish_debug) > 1;

	if (debug)
		g_debug("DHT preparing key offloading to %s", knode_to_string(kn));

	gnet_stats_inc_general(GNR_DHT_KEY_OFFLOADING_CHECKS);

	ctx.our_kuid = get_our_kuid();
	ctx.remote_kuid = kn->id;
	ctx.found = NULL;
	ctx.count = 0;

	/*
	 * We need to have KDA_K closest known alive neighbours in order to
	 * be able to select proper keys to offload.
	 *
	 * Note that we make sure to NOT include the new node in our k-closest set
	 * since it would always be closer than ourselves to keys we wish to
	 * offload to it...
	 */

	n = dht_fill_closest(ctx.our_kuid, kclosest,
			N_ITEMS(kclosest), ctx.remote_kuid, TRUE);

	if (n < N_ITEMS(kclosest)) {
		if (debug)
			g_warning("DHT got only %u closest alive nodes, cannot offload", n);
		return;
	}

	/*
	 * Prepare a PATRICIA containing the ID of our k-closest alive nodes
	 * plus ourselves.
	 */

	ctx.kclosest = patricia_create(KUID_RAW_BITSIZE);
	for (n = 0; n < N_ITEMS(kclosest); n++) {
		patricia_insert(ctx.kclosest, kclosest[n]->id, kclosest[n]->id);
	}
	patricia_insert(ctx.kclosest, ctx.our_kuid, ctx.our_kuid);

	/*
	 * Select offloading candidate keys.
	 */

	hikset_foreach(keys, keys_offload_prepare, &ctx);
	patricia_destroy(ctx.kclosest);

	if (debug) {
		g_debug("DHT found %u/%zu offloading candidate%s",
			ctx.count, hikset_count(keys), plural(ctx.count));
	}

	if (ctx.count)
		publish_offload(kn, ctx.found);

	pslist_free_null(&ctx.found);
}

/**
 * Hashtable iterator to free the items held in `keys'.
 */
static void
keys_free_kv(void *val, void *u_x)
{
	struct keyinfo *ki = val;

	(void) u_x;

	keyinfo_check(ki);

	kuid_atom_free_null(&ki->kuid);
	WFREE(ki);
}

/**
 * Close local key management.  The storage session persists the detached
 * databases in the DBSTORE worker.
 */
void G_COLD
keys_close(void)
{
	dht_storage_t *storage;
	struct values_storage vs;

	/*
	 * The active index belongs to the storage session and will be freed
	 * after its last K deletion.  Only a temporary index stays here.
	 */
	if (dht_storage_ready())
		keys = NULL;

	values_storage_detach(&vs);
	storage = dht_storage_close(&db_keydata, &vs);
	values_close();

	keys_storage_free_index(&keys);

	kuid_atom_free_null(&kball.furthest);
	kuid_atom_free_null(&kball.closest);

	gnet_stats_set_general(GNR_DHT_KEYS_HELD, 0);
	gnet_stats_set_general(GNR_DHT_CACHED_KEYS_HELD, 0);

	cq_cancel(&kball_ev);
	cq_periodic_remove(&keys_periodic_ev);
	cq_periodic_remove(&keys_sync_ev);
	cq_periodic_remove(&keys_compact_ev);

	dht_storage_unref(storage);	/* No more main-thread handles */
}

/* vi: set ts=4 sw=4 cindent: */
