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
#include "values.h"

#include "if/dht/kademlia.h"
#include "if/dht/routing.h"
#include "if/core/settings.h"

#include "if/gnet_property.h"
#include "if/gnet_property_priv.h"

#include "core/gnet_stats.h"

#include "lib/array_util.h"
#include "lib/atoms.h"
#include "lib/bg.h"
#include "lib/bstr.h"
#include "lib/compat_misc.h"
#include "lib/compat_pio.h"
#include "lib/cq.h"
#include "lib/crash.h"
#include "lib/crc.h"
#include "lib/dbmw.h"
#include "lib/dbstore.h"
#include "lib/endian.h"
#include "lib/fd.h"
#include "lib/file.h"
#include "lib/glib-missing.h"
#include "lib/halloc.h"
#include "lib/hikset.h"
#include "lib/hstrfn.h"
#include "lib/jq.h"
#include "lib/log.h"
#include "lib/path.h"
#include "lib/patricia.h"
#include "lib/pmsg.h"
#include "lib/pslist.h"
#include "lib/spinlock.h"
#include "lib/str.h"
#include "lib/stringify.h"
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

static void keys_scan_schedule(void);

/*
 * DHT superblock version 1 (64 bytes, network byte order):
 *
 *   0..7    magic
 *   8..11   format version
 *  12..15   file length
 *  16..39   reservation slot 0 (uint64 high, uint64 seconds,
 *           uint32 nanoseconds, uint32 CRC32)
 *  40..63   reservation slot 1 (same format)
 *
 * The exclusive high-water mark is the larger slot.  The latest slot is
 * never overwritten when extending the reservation; only the older slot
 * is updated.  On restart we skip every ID covered by either reservation.
 * If only one slot is valid, we can repair the other by conservatively
 * skipping one reservation.  An invalid header or two invalid or
 * inconsistent slots require discarding all three persisted databases.
 */
/* The reservation quantum is part of the version-1 format. */
#define DHT_DBKEY_RESERVE	4096U
#define DHT_DBKEY_LOW		1024U
#define DHT_SB_VERSION		1U
#define DHT_SB_HEADER_SIZE	16
#define DHT_SB_SLOT_SIZE	24
#define DHT_SB_CRC32		0xffffffffU	/**< Initial CRC32 value */
#define DHT_SB_SIZE			(DHT_SB_HEADER_SIZE + 2 * DHT_SB_SLOT_SIZE)

/**
 * Serialized reservation slot.  Each field is a fixed-size byte array,
 * not a native-endian integer.  Access using the matching peek/poke routines.
 */
struct dht_superblock_slot {
	uint8 high[8];			/**< Exclusive allocation limit */
	uint8 seconds[8];		/**< Write time, seconds since epoch */
	uint8 nanoseconds[4];	/**< Fraction of a second */
	uint8 crc[4];			/**< CRC32 of all preceding slot bytes */
};

/**
 * Serialized superblock.  The byte-array fields specify the on-disk
 * representation independently of the host's integer representation.
 */
struct dht_superblock_disk {
	uint8 magic[8];
	uint8 version[4];
	uint8 length[4];
	struct dht_superblock_slot slots[2];
};

static const uint8 dht_superblock_magic[] = {
	'G', 'T', 'K', 'G', 'D', 'H', 'T', 0
};

enum superblock_status {
	DHT_SB_ERROR,			/**< Cannot read, retry */
	DHT_SB_INVALID,			/**< Cannot recover, discard DHT storage */
	DHT_SB_RECOVER,			/**< One slot valid, repair the other */
	DHT_SB_VALID			/**< Both slots valid */
};
enum superblock_state {
	DHT_SB_STARTING,			/**< Opening or recovering the store */
	DHT_SB_OPENED,				/**< Ready for main-thread adoption */
	DHT_SB_ACTIVE,				/**< Store adopted */
	DHT_SB_CLOSED				/**< No further publication allowed */
};

/**
 * Key index and quota accounting prepared by the startup worker.
 */
struct keys_recovery {
	hikset_t *index;
	struct values_recovery *values;
};

enum dht_sb_magic { DHT_SUPERBLOCK_MAGIC = 0x0c04e102 };

/**
 * DHT storage session, with ownership shared by the main thread and jq jobs.
 * The lock protects state, references, range, database pointers and
 * the recovery and scan handoffs.  Each worker owns its results until
 * it hands them off to the main thread.
 * The path, local KUID and storage configuration are immutable.
 * Never hold the lock across an I/O operation or a DBMW call.
 */
struct dht_superblock {
	enum dht_sb_magic magic;		/**< Magic number */
	char *dir;
	char *path;
	bool incore;
	kuid_t our_kuid;					/**< Local KUID at session creation */
	enum superblock_state state;
	unsigned refs;
	uint64 next;					/**< Next DB key to allocate */
	uint64 high;					/**< Synchronized exclusive limit */
	unsigned slot;					/**< Slot holding high */
	dbmw_t *keys;					/**< Unpublished or closing key database */
	struct values_storage values;	/**< Unpublished or closing V/R */
	struct keys_recovery recovery;	/**< Unpublished key index and quotas */
	struct values_scan *scan;	/**< Scan in progress or to reclaim */
	bgtask_t *scan_task;		/**< Main-thread reclamation task */
	bool scan_running;			/**< Worker still owns scan data / V ref */
};

static inline void
dht_superblock_check(const struct dht_superblock * const sb)
{
	g_assert(sb != NULL);
	g_assert(DHT_SUPERBLOCK_MAGIC == sb->magic);
}

/**
 * Give a textual representation of the superblock state.
 */
static const char *
keys_superblock_state_to_string(enum superblock_state state)
{
	switch (state) {
	case DHT_SB_STARTING:	return "starting";
	case DHT_SB_OPENED:		return "opened";
	case DHT_SB_ACTIVE:		return "active";
	case DHT_SB_CLOSED:		return "closed";
	}

	return "unknown";
}

/**
 * Log the new superblock state.
 *
 * Call after releasing dht_sb_lck, passing the state we just set rather
 * than reading it back: another thread may already have changed it.
 */
static void
keys_superblock_log_state(const struct dht_superblock *sb,
	enum superblock_state state)
{
	dht_superblock_check(sb);

	if (GNET_PROPERTY(dht_storage_debug)) {
		g_debug("DHT superblock state: %s (session=%p)",
			keys_superblock_state_to_string(state), (const void *) sb);
	}
}

static spinlock_t dht_sb_lck = SPINLOCK_INIT;
static struct dht_superblock *dht_sb;

/*
 * Only this session can access the superblock and persistent K/V/R
 * databases.  It may be closed, with asynchronous work still pending.
 * This is a non-owning pointer, protected by dht_sb_lck, cleared only
 * upon final release.
 */
static struct dht_superblock *dht_sb_owner;
static cperiodic_t *dht_sb_ev;
static bool keys_db_active;			/**< Main thread only */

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

	dbmw_lock(db_keydata);
	dbmw_delete(db_keydata, ki->kuid);
	dbmw_unlock(db_keydata);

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
	ctx.scan = keys_db_active && values_storage_can_scan();
	hikset_foreach_remove(keys, keys_update_load, &ctx);

	if (ctx.scan && ctx.due)
		keys_scan_schedule();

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
static void
keys_free_index(hikset_t **set)
{
	if (*set != NULL) {
		hikset_foreach(*set, keys_free_kv, NULL);
		hikset_free_null(set);
	}
}

/**
 * Dispose of a private recovery result, possibly only partially built.
 */
static void
keys_recovery_clear(struct keys_recovery *r)
{
	keys_free_index(&r->index);
	values_recovery_free(&r->values);
}

/**
 * Has the DHT been closed whilst the startup job was running?
 */
static bool
keys_recovery_active(const struct dht_superblock *sb)
{
	bool active;

	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	active = DHT_SB_STARTING == sb->state;
	spinunlock(&dht_sb_lck);

	return active;
}

struct keys_recovery_context {
	struct dht_superblock *sb;
	dbmw_t *dw;
	const struct values_storage *vs;
	struct keys_recovery *recovery;
	uint64 dbkey_limit;
	time_t now;
	bool ok;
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

	if (!keys_recovery_active(ctx->sb)) {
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

		if (
			0 == dbkey || dbkey >= ctx->dbkey_limit ||
			delta_time(ctx->now, old.expire[i]) >= 0
		)
			continue;

		/* Creator IDs must be unique and sorted within a key. */

		if (
			kd.values != 0 &&
			kuid_cmp(&kd.creators[kd.values - 1], &old.creators[i]) >= 0
		)
			continue;

		status = values_recovery_retain(ctx->recovery->values, ctx->vs,
			id, &old.creators[i], dbkey, ctx->now, &expire);

		if (DHT_RECOVERY_ERROR == status) {
			ctx->ok = FALSE;
			return;
		}

		if (DHT_RECOVERY_DROP == status)
			continue;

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

	ki = allocate_keyinfo(id, kuid_common_prefix(&ctx->sb->our_kuid, id));
	ki->values = kd.values;
	ki->next_expire = next_expire;
	hikset_insert_key(ctx->recovery->index, &ki->kuid);
	return;

remove:
	dbmw_lock(ctx->dw);
	dbmw_delete(ctx->dw, id);
	ctx->ok = 0 == dbmw_get_ioerr(ctx->dw);
	dbmw_unlock(ctx->dw);
}

/**
 * Recover a private store before making it available to the main thread.
 * First reconcile the key database and build the complete set of values
 * to retain.  Only then can we safely purge unreferenced V/R records.
 *
 * On I/O failure, retry startup instead of purging data based on a
 * partial scan.  Nothing in this routine refers to the live DHT store.
 */
static bool
keys_recovery_run(struct dht_superblock *sb, dbmw_t *dw,
	const struct values_storage *vs, uint64 limit, struct keys_recovery *r)
{
	struct keys_recovery_context ctx;
	pslist_t *list;

	r->index = hikset_create(
		offsetof(struct keyinfo, kuid), HASH_KEY_FIXED, KUID_RAW_SIZE);
	r->values = values_recovery_create();

	ctx.sb = sb;
	ctx.dw = dw;
	ctx.vs = vs;
	ctx.recovery = r;
	ctx.dbkey_limit = limit;
	ctx.now = tm_time();
	ctx.ok = TRUE;

	if (GNET_PROPERTY(dht_storage_debug) > 1)
		g_debug("DHT storage reconciling persisted keys and values");

	list = dbmw_all_keys(dw);
	if (NULL == list && errno != 0)
		return FALSE;

	pslist_foreach(list, keys_recovery_key, &ctx);
	dbmw_free_all_keys(dw, list);

	if (
		!ctx.ok || !keys_recovery_active(sb) ||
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
static void
keys_recovery_adopt(struct keys_recovery *r)
{
	g_assert(r->index != NULL);
	g_assert(0 == hikset_count(keys));

	keys_free_index(&keys);
	keys = r->index;
	r->index = NULL;
	values_recovery_adopt(&r->values);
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

	dbstore_sync_flush(db_keydata);
	values_sync();

	return TRUE;		/* Keep calling */
}

/**
 * Periodic DB compaction.
 */
static bool
keys_compact(void *unused_obj)
{
	(void) unused_obj;

	keys_storage_compact(db_keydata);

	return TRUE;		/* Keep calling */
}

/**
 * Return whether local DHT storage has been restored in the main thread.
 * Until then, lookups see an empty store and STORE requests are rejected.
 */
bool
keys_storage_ready(void)
{
	return keys_db_active;
}

/**
 * Is persistent storage still owned by a DHT session?
 *
 * After keys_close(), an owner can remain until outstanding storage jobs
 * and reclamation tasks have released their references.
 */
bool
keys_storage_pending(void)
{
	bool pending;

	spinlock(&dht_sb_lck);
	pending = dht_sb_owner != NULL;
	spinunlock(&dht_sb_lck);

	return pending;
}

/**
 * Open the key database, independently from the live database pointer.
 * A NULL directory requests an empty, temporary in-core database.
 * Mark the DBMW thread-safe before any DHT access to its cache.
 * Return NULL on failure to open the persisted database.
 */
static dbmw_t *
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
 * Compute the CRC32 over the serialized limit and timestamp, excluding
 * the CRC32 field itself.  The byte order is that of the on-disk slot.
 */
static uint32
keys_superblock_crc(const struct dht_superblock_slot *slot)
{
	return crc32_update(DHT_SB_CRC32, slot,
		offsetof(struct dht_superblock_slot, crc));
}

/**
 * Encode an exclusive allocation limit and the current wall-clock time
 * into a serialized slot, then protect the whole payload with a CRC32.
 * The timestamp is for diagnostics, not reservation ordering.
 */
static void
keys_superblock_encode(struct dht_superblock_slot *slot, uint64 high)
{
	tm_nano_t now;

	tm_precise_time(&now);

	/* The on-disk timestamp is unsigned, use zero before the epoch. */
	if (now.tv_sec < 0)
		ZERO(&now);

	poke_be64(slot->high, high);
	poke_be64(slot->seconds, (uint64) now.tv_sec);
	poke_be32(slot->nanoseconds, (uint32) now.tv_nsec);
	poke_be32(slot->crc, keys_superblock_crc(slot));
}

/**
 * Decode a reservation slot, checking its CRC32, timestamp and allocation
 * alignment.  Zero is reserved as an invalid ID; reservations start at 1.
 * Clock adjustments cannot invalidate otherwise consistent reservations.
 */
static bool
keys_superblock_decode(const struct dht_superblock_slot *slot, uint64 *high)
{
	uint64 h = peek_be64(slot->high);

	if (peek_be32(slot->crc) != keys_superblock_crc(slot))
		return FALSE;

	if (
		0 == h ||
		0 != (h - 1) % DHT_DBKEY_RESERVE ||
		peek_be32(slot->nanoseconds) >= 1000000000U
	)
		return FALSE;

	*high = h;
	return TRUE;
}

/**
 * Encode the complete initial superblock, including its version and size.
 * The layout checks ensure that the serialized structures have exactly
 * the byte offsets and sizes specified by version 1 of the file format.
 */
static void
keys_superblock_encode_file(struct dht_superblock_disk *disk, uint64 high)
{
	STATIC_ASSERT(sizeof disk->magic == sizeof dht_superblock_magic);
	STATIC_ASSERT(offsetof(struct dht_superblock_disk, version) == 8);
	STATIC_ASSERT(offsetof(struct dht_superblock_disk, length) == 12);
	STATIC_ASSERT(offsetof(struct dht_superblock_disk, slots) ==
		DHT_SB_HEADER_SIZE);
	STATIC_ASSERT(offsetof(struct dht_superblock_slot, seconds) == 8);
	STATIC_ASSERT(offsetof(struct dht_superblock_slot, nanoseconds) == 16);
	STATIC_ASSERT(offsetof(struct dht_superblock_slot, crc) == 20);
	STATIC_ASSERT(sizeof disk->slots[0] == DHT_SB_SLOT_SIZE);
	STATIC_ASSERT(sizeof *disk == DHT_SB_SIZE);

	memcpy(disk->magic, dht_superblock_magic, sizeof disk->magic);
	poke_be32(disk->version, DHT_SB_VERSION);
	poke_be32(disk->length, (uint32) sizeof *disk);
	keys_superblock_encode(&disk->slots[0], 1);
	keys_superblock_encode(&disk->slots[1], high);
}

/**
 * Validate the versioned superblock and identify the newest valid slot.
 *
 * With two valid slots, their limits must be exactly one reservation
 * apart.  The larger limit determines their order, irrespective of
 * timestamps (which may go backwards when the clock is adjusted).
 *
 * If only one slot is valid, return its limit and index, requesting
 * repair.  The invalid slot may have held a limit one reservation
 * higher, so the caller must skip that range before allocating any IDs.
 */
static enum superblock_status
keys_superblock_decode_file(const struct dht_superblock_disk *disk,
	uint64 *high, unsigned *slot)
{
	uint64 h[2];
	bool valid[2];
	unsigned latest;

	if (
		0 != memcmp(disk->magic, dht_superblock_magic,
			sizeof disk->magic) ||
		DHT_SB_VERSION != peek_be32(disk->version) ||
		sizeof *disk != peek_be32(disk->length)
	)
		return DHT_SB_INVALID;

	valid[0] = keys_superblock_decode(&disk->slots[0], &h[0]);
	valid[1] = keys_superblock_decode(&disk->slots[1], &h[1]);

	if (!valid[0] && !valid[1])
		return DHT_SB_INVALID;

	if (valid[0] && valid[1]) {
		latest = h[1] > h[0] ? 1 : 0;
		if (h[latest] - h[1 - latest] != DHT_DBKEY_RESERVE)
			return DHT_SB_INVALID;
	} else {
		latest = valid[1] ? 1 : 0;
	}

	*high = h[latest];
	*slot = latest;
	return valid[0] && valid[1] ? DHT_SB_VALID : DHT_SB_RECOVER;
}

/**
 * Read the small superblock in the background.  Distinguish a valid or
 * recoverable record from an absent or unusable one (discard storage)
 * and an I/O error (retry without destroying the databases).
 */
static enum superblock_status
keys_superblock_read(const char *path, uint64 *high, unsigned *slot)
{
	struct dht_superblock_disk disk;
	filestat_t st;
	enum superblock_status status = DHT_SB_ERROR;
	ssize_t n;
	int fd, error;

	fd = file_open(path, O_RDONLY, 0);
	if (-1 == fd)
		return ENOENT == errno ? DHT_SB_INVALID : DHT_SB_ERROR;

	if (-1 == fstat(fd, &st))
		goto done;

	if (!S_ISREG(st.st_mode) || st.st_size != (fileoffset_t) sizeof disk) {
		status = DHT_SB_INVALID;
		goto done;
	}

	n = compat_pread(fd, &disk, sizeof disk, 0);
	if ((ssize_t) sizeof disk != n) {
		if (n >= 0)
			errno = EIO;
		goto done;
	}

	status = keys_superblock_decode_file(&disk, high, slot);

	if (GNET_PROPERTY(dht_storage_debug)) {
		if (DHT_SB_INVALID == status)
			g_debug("DHT superblock at %s flagged as invalid", path);
		else {
			const struct dht_superblock_slot *s = &disk.slots[*slot];
			uint64 secs = peek_be64(s->seconds);

			g_debug("DHT superblock at %s: %s slot=%u, high=%s, "
				"written at %s.%09u (%s ago)",
				path, DHT_SB_RECOVER == status ? "surviving" : "latest",
				*slot, uint64_to_gstring(*high),
				uint64_to_string(secs),
				peek_be32(s->nanoseconds),
				compact_time(delta_time(tm_time(), secs)));
		}
	}

done:
	error = errno;
	if (
		-1 == fd_close(&fd) &&
		(DHT_SB_VALID == status || DHT_SB_RECOVER == status)
	)
		return DHT_SB_ERROR;

	if (DHT_SB_ERROR == status)
		errno = error ? error : EIO;

	return status;
}

/**
 * Synchronize directory entries during store initialization.
 *
 * In particular, a valid new superblock must not survive the loss of the
 * directory changes made while discarding its predecessor's databases.
 * On Windows, directory descriptors cannot be synchronized this way.
 * There we rely on the platform's file synchronization guarantees.
 *
 * Only called from the background job.
 */
static bool
keys_superblock_sync_dir(const char *dir)
{
	int fd, error;
	bool ok;

	if (is_running_on_mingw())
		return TRUE;

	fd = open(dir, O_RDONLY);
	if (-1 == fd)
		return FALSE;

	fd_set_close_on_exec(fd);
	ok = 0 == fd_fsync(fd);
	error = errno;
	if (-1 == fd_close(&fd) && ok)
		return FALSE;

	if (!ok)
		errno = error;

	return ok;
}

/**
 * Write and synchronize the superblock or one of its reservation slots.
 * The file has a fixed format and length.  The latest acknowledged slot
 * is not overwritten while reserving the next range.
 *
 * A failed or partial write (including a failed synchronization) does not
 * authorize the new range.  A retry rewrites the same slot and same limit.
 * All persistence I/O takes place in the background job.
 */
static bool
keys_superblock_write(const char *path, uint64 high, unsigned slot, bool create)
{
	struct dht_superblock_disk disk;
	const void *data;
	size_t len;
	fileoffset_t offset;
	ssize_t n;
	int flags = O_RDWR, fd, error;
	bool ok = FALSE;

	g_assert(slot < N_ITEMS(disk.slots));

	if (create) {
		g_assert(1 == slot);
		g_assert(1 + DHT_DBKEY_RESERVE == high);

		flags |= O_CREAT | O_TRUNC;
		keys_superblock_encode_file(&disk, high);
		data = &disk;
		len = sizeof disk;
		offset = 0;
	} else {
		keys_superblock_encode(&disk.slots[slot], high);
		data = &disk.slots[slot];
		len = sizeof disk.slots[slot];
		offset = offsetof(struct dht_superblock_disk, slots) + slot * len;
	}

	fd = file_open(path, flags, S_IRUSR | S_IWUSR);
	if (-1 == fd)
		return FALSE;

	n = compat_pwrite(fd, data, len, offset);
	if ((ssize_t) len == n) {
		ok = 0 == fd_fdatasync(fd);
	} else if (n >= 0) {
		errno = EIO;
	}

	error = errno;
	if (-1 == fd_close(&fd) && ok)
		return FALSE;

	if (!ok)
		errno = error ? error : EIO;

	return ok;
}

/**
 * Reserve the next range of DB keys, retaining the current reservation on
 * I/O failure.  Never wrap the allocator even when the store is empty.
 *
 * The caller supplies the last acknowledged slot and high-water mark;
 * they are updated only after successful synchronization.
 */
static bool
keys_superblock_reserve(const char *path, uint64 *high, unsigned *slot)
{
	uint64 next;
	unsigned slot_n = *slot;

	g_assert(slot_n <= 1U);

	if (*high > (uint64) -1 - DHT_DBKEY_RESERVE) {
		errno = EOVERFLOW;
		return FALSE;
	}

	next = *high + DHT_DBKEY_RESERVE;
	if (!keys_superblock_write(path, next, 1 - slot_n, FALSE))
		return FALSE;

	*slot = 1 - slot_n;		/* This alternates slots between 0 and 1 */
	*high = next;
	return TRUE;
}

/**
 * Open and reconcile the persistent store in the background, reserving
 * an initial range.
 *
 * The databases are private to this job until publication.  If the allocator
 * metadata is invalid or absent, the old stores must first be durably
 * discarded before the databases are opened.
 * Never perform a maximum-ID scan to initialize the allocator.
 */
static void
keys_superblock_start(struct dht_superblock *sb)
{
	enum superblock_status status;
	struct values_storage vs;
	struct keys_recovery recovery;
	dbmw_t *kd;
	uint64 start, high;
	unsigned slot;

	dht_superblock_check(sb);

	status = keys_superblock_read(sb->path, &high, &slot);
	if (DHT_SB_ERROR == status)
		goto failed;

	if (DHT_SB_INVALID == status) {
		s_warning("DHT superblock missing or invalid: "
			"discarding persisted storage");

		if (
			!dbstore_reset(sb->dir, db_keybase) ||
			!values_storage_reset(sb->dir) ||
			!keys_superblock_sync_dir(sb->dir)
		)
			goto failed;

		start = 1;
		high = 1 + DHT_DBKEY_RESERVE;
		slot = 1;

		if (!keys_superblock_write(sb->path, high, slot, TRUE))
			goto failed;
		if (!keys_superblock_sync_dir(sb->dir))
			goto failed;
	} else {
		/*
		 * A previous attempt may have created the file but not yet
		 * synchronized its directory.  Do so before making IDs usable.
		 */
		if (!keys_superblock_sync_dir(sb->dir))
			goto failed;

		if (DHT_SB_RECOVER == status) {
			/*
			 * The invalid slot may have been the last acknowledged
			 * reservation.  Discard that entire range by reserving
			 * it again, without making its IDs available.
			 *
			 * Only once this repair has been synchronized may we
			 * overwrite the surviving slot for the next reservation.
			 * On repair failure, retry startup without touching the
			 * three databases.
			 */

			if (!keys_superblock_reserve(sb->path, &high, &slot))
				goto failed;

			s_warning("DHT superblock repaired slot=%u, high=%s: "
				"skipping one reservation", slot, uint64_to_gstring(high));
		}

		start = high;
		if (!keys_superblock_reserve(sb->path, &high, &slot)) {
			s_warning("DHT cannot reserve DB keys: %m");
			/* Existing values can still be restored and updated. */
		}
	}

	ZERO(&vs);
	ZERO(&recovery);
	kd = keys_storage_open(sb->dir, sb->incore);
	values_storage_open(&vs, sb->dir, sb->incore);

	if (NULL == kd || NULL == vs.value || NULL == vs.raw)
		goto recovery_failed;

	if (1 != start && !keys_recovery_run(sb, kd, &vs, start, &recovery))
		goto recovery_failed;

	/*
	 * Publish the private databases, index, accounting and range together.
	 * Do not touch the objects again after the handoff.
	 */

	spinlock(&dht_sb_lck);
	if (DHT_SB_STARTING == sb->state) {
		sb->keys = kd;
		sb->values = vs;
		sb->recovery = recovery;
		sb->next = start;
		sb->high = high;
		sb->slot = slot;
		sb->state = DHT_SB_OPENED;
		kd = NULL;
		ZERO(&vs);
		ZERO(&recovery);
	}
	spinunlock(&dht_sb_lck);

	if (NULL == kd) {
		keys_superblock_log_state(sb, DHT_SB_OPENED);
	} else if (GNET_PROPERTY(dht_storage_debug) > 1) {
		g_debug("DHT storage closed during startup (session=%p)", (void *) sb);
	}

discard:
	keys_recovery_clear(&recovery);
	dbmw_unref(&kd);
	values_storage_discard(&vs);
	return;

recovery_failed:
	if (keys_recovery_active(sb))
		s_warning("DHT cannot reconcile persisted storage, will retry");
	goto discard;

failed:
	s_warning("DHT cannot initialize superblock at \"%s\": %m", sb->path);
}

/**
 * Background allocator job.  Once startup has completed, it deals with
 * the superblock only and never accesses a live DHT database.
 *
 * jq deduplicates jobs with the same function and superblock argument.
 * No allocator lock is held during an I/O operation.
 */
static void *
keys_superblock_job(void *arg)
{
	struct dht_superblock *sb = arg;
	enum superblock_state state;
	uint64 old_high, high, next;
	unsigned slot;

	dht_superblock_check(sb);
	g_assert(!thread_is_main());	/* Runs in another thread */

	spinlock(&dht_sb_lck);
	g_assert(dht_sb_owner == sb);
	state = sb->state;
	old_high = high = sb->high;
	slot = sb->slot;
	next = sb->next;
	spinunlock(&dht_sb_lck);

	if (DHT_SB_STARTING == state) {
		keys_superblock_start(sb);
	} else if (DHT_SB_ACTIVE == state) {
		if (keys_superblock_reserve(sb->path, &high, &slot)) {
			spinlock(&dht_sb_lck);
			if (DHT_SB_ACTIVE == sb->state) {
				sb->high = high;
				sb->slot = slot;
			}
			spinunlock(&dht_sb_lck);

			if (GNET_PROPERTY(dht_storage_debug)) {
				size_t left = (size_t) (old_high - next);
				g_debug("DHT superblock reserved new DB keys (slot=%u, high=%s)"
					": had only %zu DB key%s left",
					slot, uint64_to_gstring(high), PLURAL(left));
			}
		} else {
			s_warning_once_per(LOG_PERIOD_MINUTE,
				"DHT cannot reserve new DB keys (slot=%u, high=%s): %m",
				slot, uint64_to_gstring(high));
		}
	}

	return NULL;
}

/**
 * Close detached K/V/R handles, with persistence when a directory is
 * supplied.  There must be no outstanding DBMW users of these handles.
 * This can run in a storage worker after a close-time handoff.
 */
static void
keys_storage_close(dbmw_t **kd, struct values_storage *vs, const char *dir)
{
	values_storage_close(vs, dir);
	if (dir != NULL) {
		dbstore_close(*kd, dir, db_keybase);
		*kd = NULL;
	} else {
		dbmw_unref(kd);
	}
}

/**
 * Release one reference to the storage session.  The main thread
 * retains its reference until all its database handles are closed or
 * handed to a storage worker.  Each accepted job retains a reference
 * until its completion callback or the end of the task it hands over to.
 *
 * Any still-unpublished databases are discarded, not saved.  Only after
 * all such handles have been released can another session open the
 * persistent files, even when the DHT was already re-enabled.
 */
static void
keys_superblock_unref(struct dht_superblock *sb)
{
	bool last;

	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	g_assert(sb->refs > 0);
	last = 0 == --sb->refs;
	if (last) {
		g_assert(DHT_SB_CLOSED == sb->state);
		g_assert(NULL == sb->scan);
		g_assert(NULL == sb->scan_task);
		g_assert(!sb->scan_running);
	}
	spinunlock(&dht_sb_lck);

	if (last) {
		bool owner;

		keys_recovery_clear(&sb->recovery);
		dbmw_unref(&sb->keys);
		values_storage_discard(&sb->values);

		spinlock(&dht_sb_lck);
		owner = dht_sb_owner == sb;
		if (owner)
			dht_sb_owner = NULL;
		spinunlock(&dht_sb_lck);

		if (owner && GNET_PROPERTY(dht_storage_debug))
			g_debug("DHT storage session %p released", (void *) sb);

		HFREE_NULL(sb->dir);
		HFREE_NULL(sb->path);
		sb->magic = 0;
		WFREE(sb);
	}
}

/**
 * Release the storage session reference after jq has removed the job identity.
 * No particular notification thread is required.
 */
static void
keys_superblock_done(void *unused, void *arg)
{
	(void) unused;
	keys_superblock_unref(arg);
}

/**
 * Run the value expiration scan in the DBSTORE worker.  The scan operates
 * only on its own V reference, not on any live keyinfo or database globals.
 *
 * Drop that reference before handing the result back to the main thread.
 * If the session was closed while the scan was outstanding, the main
 * thread will have handed over the original K/V/R handles instead.  In
 * that case discard the candidates and persist/close those handles here.
 * The session reference is held until jq notifies completion, when it
 * can be handed over to the main-thread reclamation task.
 */
static void *
keys_scan_job(void *arg)
{
	struct dht_superblock *sb = arg;
	struct values_scan *scan;
	struct values_storage vs;
	dbmw_t *kd = NULL;
	bool active, closed;

	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	g_assert(dht_sb_owner == sb);
	g_assert(sb->scan_running);
	scan = sb->scan;
	active = DHT_SB_ACTIVE == sb->state;
	spinunlock(&dht_sb_lck);

	values_scan_run(scan, active);

	spinlock(&dht_sb_lck);
	sb->scan_running = FALSE;
	closed = DHT_SB_CLOSED == sb->state;
	if (closed) {
		kd = sb->keys;
		vs = sb->values;
		sb->keys = NULL;
		ZERO(&sb->values);
		sb->scan = NULL;
	}
	spinunlock(&dht_sb_lck);

	if (closed) {
		values_scan_free(scan);
		g_assert(kd != NULL);
		if (GNET_PROPERTY(dht_storage_debug))
			g_debug("DHT storage closing asynchronously (session=%p)",
				(void *) sb);
		keys_storage_close(&kd, &vs, sb->dir);
	}

	return NULL;
}

/**
 * Reclaim candidates on the main background scheduler, with one tick per
 * DB key reconsidered.  The scheduler adapts the slice to the measured
 * cost.
 *
 * Never use the live databases if the session has been closed: cancellation
 * of a task need not always be synchronous.
 */
static bgret_t
keys_scan_step(bgtask_t *bt, void *arg, int ticks)
{
	struct dht_superblock *sb = arg;
	struct values_scan *scan;
	bool active, done;
	int used = 0;

	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	g_assert(sb->scan_task == bt);
	g_assert(!sb->scan_running);
	active = DHT_SB_ACTIVE == sb->state;
	scan = sb->scan;
	spinunlock(&dht_sb_lck);

	if (!active) {
		bg_task_ticks_used(bt, 0);
		return BGR_DONE;
	}

	g_assert(dht_sb == sb);
	done = values_scan_reclaim(scan, ticks, &used);
	bg_task_ticks_used(bt, used);
	return done ? BGR_DONE : BGR_MORE;
}

/**
 * Discard a completed scan, either when its reclamation task ends or
 * when task creation was refused.  The caller owns a session reference
 * and the worker has already released its DBMW reference.
 */
static void
keys_scan_discard(struct dht_superblock *sb, bgtask_t *bt)
{
	struct values_scan *scan;

	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	g_assert(!sb->scan_running);
	g_assert(sb->scan_task == bt);
	scan = sb->scan;
	sb->scan = NULL;
	sb->scan_task = NULL;
	spinunlock(&dht_sb_lck);

	values_scan_free(scan);
}

/**
 * Release the candidate vector on normal completion, cancellation or
 * scheduler shutdown.  No live database or keyinfo is accessed here.
 */
static void
keys_scan_task_done(bgtask_t *bt, void *arg, bgstatus_t status, void *unused)
{
	(void) status;
	(void) unused;
	keys_scan_discard(arg, bt);
}

/**
 * Release the session reference handed to the task by the job completion
 * callback.  The scheduler calls this after keys_scan_task_done().
 */
static void
keys_scan_task_free(void *arg)
{
	keys_superblock_unref(arg);
}

/**
 * The thread pool posts job completion back to the submitting thread,
 * which is the main thread here.  jq has already removed the job identity
 * and the worker has released its DBMW reference.
 *
 * If the session is still active, hand its scan results and the job's
 * session reference to a task on the main background scheduler.  Keep the
 * scan attached to the session until the task ends to provide back-pressure.
 * If the session was closed in the meantime, no task must be started.
 */
static void
keys_scan_done(void *unused, void *arg)
{
	struct dht_superblock *sb = arg;
	bool active;

	(void) unused;
	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	g_assert(!sb->scan_running);
	active = DHT_SB_ACTIVE == sb->state;
	spinunlock(&dht_sb_lck);

	if (active) {
		bgstep_cb_t step = keys_scan_step;
		bgtask_t *bt;

		g_assert(dht_sb == sb);
		bt = bg_task_create_stopped(NULL, "DHT expiration reclamation",
			&step, 1, sb, keys_scan_task_free, keys_scan_task_done, NULL);

		if (bt != NULL) {
			spinlock(&dht_sb_lck);
			g_assert(sb->scan != NULL);
			g_assert(NULL == sb->scan_task);
			sb->scan_task = bt;
			spinunlock(&dht_sb_lck);

			bg_task_run(bt);
			return;		/* Task now owns the job's session reference */
		}

		/* The background scheduler has already shut down. */
		keys_scan_discard(sb, NULL);
	}

	keys_superblock_unref(sb);
}

/**
 * Request a background scan of the active SDBM-backed value DBMW.
 *
 * Only one candidate vector may be outstanding, including the time spent
 * consuming results.
 *
 * The jq layer still deduplicates jobs with the session as the
 * stable job argument.
 *
 * A rejected submission leaves ownership unchanged.
 */
static void
keys_scan_schedule(void)
{
	struct dht_superblock *sb = dht_sb;
	struct values_scan *scan;
	bool busy;

	dht_superblock_check(sb);
	g_assert(keys_db_active);

	spinlock(&dht_sb_lck);
	g_assert(DHT_SB_ACTIVE == sb->state);
	g_assert(dht_sb_owner == sb);
	busy = sb->scan != NULL;
	spinunlock(&dht_sb_lck);

	if (busy)
		return;

	scan = values_scan_create();

	spinlock(&dht_sb_lck);
	g_assert(NULL == sb->scan);
	sb->scan = scan;
	sb->scan_running = TRUE;
	sb->refs++;
	spinunlock(&dht_sb_lck);

	if (
		!jq_insert_full(dbstore_job_queue(), keys_scan_job, sb,
			keys_scan_done, sb)
	) {
		spinlock(&dht_sb_lck);
		sb->scan = NULL;
		sb->scan_running = FALSE;
		spinunlock(&dht_sb_lck);
		values_scan_free(scan);
		keys_superblock_unref(sb);
	} else if (GNET_PROPERTY(dht_storage_debug) > 1) {
		g_debug("DHT storage expiration scan queued (session=%p)",
			(void *) sb);
	}
}

/**
 * Launch an SDBM compaction for an adopted database.
 *
 * Keep the storage session alive until the compaction has released its
 * SDBM reference, even if the main thread closes its DBMW meanwhile.
 * This prevents a new session from opening the same files too early.
 *
 * Only called from the main thread.  Temporary startup DBMWs do not
 * require compaction.  A refused submission has not consumed the
 * reference and will not notify us.
 */
void
keys_storage_compact(const dbmw_t *dw)
{
	struct dht_superblock *sb = dht_sb;
	bool active;

	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	active = DHT_SB_ACTIVE == sb->state;
	if (active) {
		g_assert(dht_sb_owner == sb);
		sb->refs++;
	}
	spinunlock(&dht_sb_lck);

	if (!active)
		return;

	if (!dbstore_compact_background_full(dw, keys_superblock_done, sb)) {
		keys_superblock_unref(sb);
	} else if (GNET_PROPERTY(dht_storage_debug) > 1) {
		g_debug("DHT storage compaction queued for \"%s\" (session=%p)",
			dbmw_name(dw), (void *) sb);
	}
}

/**
 * Submit an allocator job if the store has not been opened yet or the
 * reserved range is low.  Acquire exclusive ownership of the persistent
 * storage before scheduling the first startup job.  If a previous DHT
 * session still owns it, the next main callout will retry.
 *
 * The queue itself prevents duplicate jobs.  A refused submission has
 * not consumed the reference, nor does it release storage ownership.
 */
static void
keys_superblock_schedule(struct dht_superblock *sb)
{
	bool need;

	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	if (DHT_SB_STARTING == sb->state && NULL == dht_sb_owner)
		dht_sb_owner = sb;

	need = sb == dht_sb_owner &&
		(DHT_SB_STARTING == sb->state ||
			(DHT_SB_ACTIVE == sb->state &&
				sb->high - sb->next <= DHT_DBKEY_LOW &&
				sb->high <= (uint64) -1 - DHT_DBKEY_RESERVE));
	if (need)
		sb->refs++;
	spinunlock(&dht_sb_lck);

	/*
	 * Enqueue asynchronoous job.
	 *
	 * This is more prioritary than background DBSTORE work (like recompacting
	 * databases), hence we use the main job queue, which has a different
	 * underlying thread pool, with possibly more threads available.
	 */

	if (
		need &&
		!jq_insert_full(jq_main(), keys_superblock_job,
			sb, keys_superblock_done, sb)
	)
		keys_superblock_unref(sb);
}

/**
 * Obtain a DB key for a new value from the already synchronized range.
 * Never wait for a reservation.  Trigger replenishment before exhaustion.
 *
 * @return the new DB key, or 0 if no key can currently be allocated.
 */
uint64
keys_allocate_dbkey(void)
{
	struct dht_superblock *sb = dht_sb;
	uint64 key = 0;
	bool refill;

	g_assert(keys_db_active);
	dht_superblock_check(sb);

	spinlock(&dht_sb_lck);
	g_assert(DHT_SB_ACTIVE == sb->state);
	if (sb->next < sb->high)
		key = sb->next++;
	refill = sb->high - sb->next == DHT_DBKEY_LOW;
	spinunlock(&dht_sb_lck);

	if (refill)
		keys_superblock_schedule(sb);

	return key;
}

/**
 * Main-thread handoff of the privately recovered store.  The startup
 * job has already built its index and quota accounting, so only pointers
 * and statistics need updating here.
 *
 * Also retry failed initialization or reservation jobs periodically,
 * without requiring another incoming STORE.
 */
static bool
keys_superblock_periodic(void *unused)
{
	struct dht_superblock *sb = dht_sb;
	struct values_storage vs;
	struct keys_recovery recovery;
	dbmw_t *kd = NULL;
	uint64 start = 0;

	dht_superblock_check(sb);
	g_assert(thread_is_main());	/* Only main thread can change db_keydata */

	(void) unused;
	ZERO(&vs);
	ZERO(&recovery);

	spinlock(&dht_sb_lck);
	if (DHT_SB_OPENED == sb->state) {
		kd = sb->keys;
		vs = sb->values;
		recovery = sb->recovery;
		sb->keys = NULL;
		ZERO(&sb->values);
		ZERO(&sb->recovery);
		start = sb->next;
		sb->state = DHT_SB_ACTIVE;
	}
	spinunlock(&dht_sb_lck);

	if (kd != NULL) {
		dbmw_t *value = vs.value, *raw = vs.raw;

		keys_superblock_log_state(sb, DHT_SB_ACTIVE);
		dbmw_unref(&db_keydata);
		db_keydata = kd;
		values_storage_adopt(&vs);
		/*
		 * A newly initialized superblock was committed only after all
		 * three databases were discarded.  There is nothing to restore.
		 */
		if (1 != start) {
			keys_recovery_adopt(&recovery);
		} else {
			gnet_stats_set_general(GNR_DHT_KEYS_HELD, 0);
			gnet_stats_set_general(GNR_DHT_VALUES_HELD, 0);
			gnet_stats_set_general(GNR_DHT_CACHED_KEYS_HELD, 0);
		}
		keys_db_active = TRUE;

		if (1 != start && !crash_was_restarted()) {
			keys_storage_compact(raw);
			keys_storage_compact(value);
			keys_storage_compact(kd);
		}

		if (GNET_PROPERTY(dht_storage_debug)) {
			size_t nkeys = hikset_count(keys);
			size_t nvalues = values_count();

			g_debug("DHT storage ready: %zu value%s spread over %zu key%s",
				PLURAL(nvalues), PLURAL(nkeys));
		}

		if (GNET_PROPERTY(dht_values_debug)) {
			g_debug("DHT VALUES first allocated value DB-key will be %s",
				uint64_to_string(start));
		}
	}

	keys_superblock_schedule(sb);
	return TRUE;
}

/**
 * Begin a new allocator session with an asynchronous startup job.
 * The copied configuration belongs to the session, not to settings or
 * to the main thread's lifetime.
 */
static void
keys_superblock_init(void)
{
	struct dht_superblock *sb;

	g_assert(NULL == dht_sb);
	g_assert(NULL == dht_sb_ev);
	g_assert(!keys_db_active);

	WALLOC0(sb);
	sb->magic = DHT_SUPERBLOCK_MAGIC;
	sb->refs = 1;
	sb->dir = h_strdup(settings_dht_db_dir());
	sb->path = make_pathname(sb->dir, "dht_superblock");
	sb->incore = GNET_PROPERTY(dht_storage_in_memory);
	sb->our_kuid = *get_our_kuid();
	sb->state = DHT_SB_STARTING;
	dht_sb = sb;

	keys_superblock_log_state(sb, DHT_SB_STARTING);

	dht_sb_ev = cq_periodic_main_add(1000, keys_superblock_periodic, NULL);
	keys_superblock_schedule(sb);
}

/**
 * Close the storage session without waiting for a job.  A running allocator
 * job may finish reserving IDs, but cannot publish them to a closed session.
 *
 * If a DBMW scan is outstanding, atomically hand the original K/V/R handles
 * to that worker, which will close them after releasing its own reference.
 * Otherwise the main thread retains the handles and can close as before.
 * A completed candidate vector is no longer useful: cancel the reclamation
 * task if it owns the vector, otherwise discard the vector ourselves.
 *
 * @return the main thread's session reference, to be released only after
 * all its database handles have been closed or handed over.
 */
static struct dht_superblock *
keys_superblock_close(dbmw_t **kd, struct values_storage *vs)
{
	struct dht_superblock *sb = dht_sb;
	struct values_scan *scan = NULL;
	bgtask_t *bt = NULL;

	dht_superblock_check(sb);

	cq_periodic_remove(&dht_sb_ev);

	spinlock(&dht_sb_lck);
	if (sb->scan_running) {
		g_assert(DHT_SB_ACTIVE == sb->state);
		g_assert(NULL == sb->keys);
		g_assert(NULL == sb->values.value && NULL == sb->values.raw);
		sb->keys = *kd;
		sb->values = *vs;
		*kd = NULL;
		ZERO(vs);
	} else if (sb->scan_task != NULL) {
		bt = sb->scan_task;	/* The task will dispose of its own scan */
	} else {
		scan = sb->scan;
		sb->scan = NULL;
	}
	sb->state = DHT_SB_CLOSED;
	spinunlock(&dht_sb_lck);

	keys_superblock_log_state(sb, DHT_SB_CLOSED);

	dht_sb = NULL;
	keys_db_active = FALSE;

	if (bt != NULL)
		bg_task_cancel(bt);

	values_scan_free(scan);

	return sb;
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
	install_periodic_kball(KBALL_FIRST);

	db_keydata = keys_storage_open(NULL, TRUE);

	for (i = 0; i < N_ITEMS(decimation_factor); i++)
		decimation_factor[i] = pow(KEYS_DECIMATION_BASE, i);

	values_init();
	keys_superblock_init();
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
 * Close local key management.  Persistence is handed to the DBSTORE
 * worker when an expiration scan is outstanding; otherwise close as before.
 */
void G_COLD
keys_close(void)
{
	bool persist = keys_db_active;
	struct dht_superblock *sb;
	struct values_storage vs;

	values_storage_detach(&vs);
	sb = keys_superblock_close(&db_keydata, &vs);
	dht_superblock_check(sb);

	if (GNET_PROPERTY(dht_storage_debug)) {
		g_debug("DHT storage closing (session=%p%s)", (void *) sb,
			NULL == db_keydata && persist ? ", deferred to worker" : "");
	}

	/* The scan worker may already own the three database handles. */
	keys_storage_close(&db_keydata, &vs, persist ? sb->dir : NULL);
	values_close();

	keys_free_index(&keys);

	kuid_atom_free_null(&kball.furthest);
	kuid_atom_free_null(&kball.closest);

	gnet_stats_set_general(GNR_DHT_KEYS_HELD, 0);
	gnet_stats_set_general(GNR_DHT_CACHED_KEYS_HELD, 0);

	cq_cancel(&kball_ev);
	cq_periodic_remove(&keys_periodic_ev);
	cq_periodic_remove(&keys_sync_ev);
	cq_periodic_remove(&keys_compact_ev);

	keys_superblock_unref(sb);	/* No more main-thread handles */
}

/* vi: set ts=4 sw=4 cindent: */
