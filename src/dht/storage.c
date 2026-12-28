/*
 * Copyright (c) 2026, Raphael Manfredi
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
 * DHT storage sessions and asynchronous maintenance.
 *
 * Storage is split into three files known as K/V/R:
 *
 * - K: the keys published. Each key references data in V/R through a DB key.
 * - V: the values published (metadata only).
 * - R: the raw data associated  with a value.
 *
 * Both V/R files are indexed by the same DB key, a 64-bit value whose
 * range is managed by the DHT superblock. That way, upon restart, we do
 * not need to scan the already allocated DB keys to start generating new
 * DB keys.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#include "common.h"

#include "storage.h"
#include "keys.h"
#include "routing.h"
#include "stats.h"
#include "superblock.h"
#include "values.h"

#include "if/core/settings.h"
#include "if/dht/dht.h"
#include "if/gnet_property.h"
#include "if/gnet_property_priv.h"

#include "core/gnet_stats.h"

#include "lib/atoms.h"
#include "lib/bg.h"
#include "lib/cq.h"
#include "lib/crash.h"
#include "lib/dbmw.h"
#include "lib/dbstore.h"
#include "lib/halloc.h"
#include "lib/hashing.h"
#include "lib/hstrfn.h"
#include "lib/hset.h"
#include "lib/jq.h"
#include "lib/log.h"
#include "lib/path.h"
#include "lib/spinlock.h"
#include "lib/stringify.h"
#include "lib/thread.h"
#include "lib/tm.h"
#include "lib/walloc.h"

#include "lib/override.h"		/* Must be the last header included */

#define DHT_DBKEY_LOW		1024U
#define DHT_DELETE_BATCH	256U	/**< Bound main-thread completion work */
#define DHT_DELETE_SLICE	16U		/**< Max records per cache lock */

enum dht_storage_state {
	DHT_STORAGE_STARTING,			/**< Opening or recovering the store */
	DHT_STORAGE_OPENED,				/**< Ready for main-thread adoption */
	DHT_STORAGE_ACTIVE,				/**< Store adopted */
	DHT_STORAGE_CLOSED				/**< No further publication allowed */
};

enum dht_storage_magic { DHT_STORAGE_MAGIC = 0x0c04e102 };

enum dht_retirement_target {
	DHT_RETIRE_K = 1U << 0,
	DHT_RETIRE_V = 1U << 1,
	DHT_RETIRE_R = 1U << 2
};

/**
 * A detached value (V/R) or reclaimed key (K), awaiting deletion.
 *
 * The main thread collects these entries into a list, which it hands
 * over to the DBSTORE worker for deletion.  The worker records whether
 * the deletion succeeded before returning the list to the main thread.
 */
struct dht_retirement {
	struct dht_retirement *next;
	bool is_key;			/**< KUID instead of DB key */
	bool deleted;			/**< No further deletion required */
	bool skipped;			/**< KUID has been published again */
	unsigned failed;		/**< Databases requiring a retry */
	union {
		uint64 dbkey;
		kuid_t kuid;
	} u;
};

/**
 * DHT storage session, with ownership shared by the main thread and jq jobs.
 *
 * The lock protects state, references, range, database pointers and
 * the recovery and scan handoffs.  Each worker owns its results until
 * it hands them off to the main thread.
 *
 * Once opened, the session owns the original K/V/R references.  The
 * main thread uses those handles until close.  The adopted key index
 * is shared until close and then retained by the session for pending
 * K deletions.  All background access to adopted databases is through the single-worker DBSTORE queue;
 * the allocator job only accesses the superblock once active.
 * The close job is queued behind all such database work.
 *
 * The path, local KUID and storage configuration are immutable.
 * The retirement lists and retired-ID set are main-thread owned, except
 * for a submitted batch which is owned by its worker until notification.
 * At close the unsubmitted list is transferred to the close job.
 * Never hold the lock across an I/O operation or a DBMW call.
 */
struct dht_storage {
	enum dht_storage_magic magic;		/**< Magic number */
	enum dht_storage_state state;		/**< Logical DHT storage state */
	char *dir;
	char *path;
	bool incore;
	kuid_t our_kuid;					/**< Local KUID at session creation */
	uint64 next;					/**< Next DB key to allocate */
	uint64 high;					/**< Synchronized exclusive limit */
	unsigned slot;					/**< Slot holding high */
	tm_t opened;					/**< Time of startup publication */
	unsigned refs;					/**< Reference count */
	dbmw_t *keys;					/**< Original K database reference */
	hikset_t *index;				/**< Adopted key index, shared with main */
	struct values_storage values;	/**< Original V/R references */
	bool persist;					/**< Adopted databases must be saved */
	struct keys_recovery *recovery;	/**< Unpublished key index and quotas */
	struct values_scan *scan;		/**< Scan in progress or to reclaim */
	bgtask_t *scan_task;			/**< Main-thread reclamation task */
	bool scan_running;				/**< Worker still owns scan data / V ref */

	/* Main-thread retirement bookkeeping, transferred at close. */
	hset_t *retired;				/**< DB keys not yet confirmed deleted */
	struct dht_retirement *deletes;	/**< Unsubmitted deletions */
	struct dht_retirement *retry;	/**< Failed deletions */
	struct dht_retirement *retry_tail;	/**< Last failed deletion */
	struct dht_retirement *deleting;	/**< Batch owned by DBSTORE job */
	cevent_t *delete_ev;				/**< Deferred batch submission */
};

static inline void
dht_storage_check(const dht_storage_t * const ds)
{
	g_assert(ds != NULL);
	g_assert(DHT_STORAGE_MAGIC == ds->magic);
}

/**
 * Give a textual representation of the storage state.
 */
static const char *
dht_storage_state_to_string(enum dht_storage_state state)
{
	switch (state) {
	case DHT_STORAGE_STARTING:	return "starting";
	case DHT_STORAGE_OPENED:		return "opened";
	case DHT_STORAGE_ACTIVE:		return "active";
	case DHT_STORAGE_CLOSED:		return "closed";
	}

	return "unknown";
}

/**
 * Log the new storage state.
 *
 * Call after releasing dht_st_lck, passing the state we just set rather
 * than reading it back: another thread may already have changed it.
 */
static void
dht_storage_log_state(const dht_storage_t *ds,
	enum dht_storage_state state)
{
	dht_storage_check(ds);

	if (GNET_PROPERTY(dht_storage_debug)) {
		g_debug("DHT storage state: %s (session=%p)",
			dht_storage_state_to_string(state), ds);
	}
}

static spinlock_t dht_st_lck = SPINLOCK_INIT;
static dht_storage_t *dht_st;

/*
 * Only this session can access the superblock and persistent K/V/R
 * databases.  It may be closed, with asynchronous work still pending.
 * This is a non-owning pointer, protected by dht_st_lck, cleared only
 * upon final release.
 */
static dht_storage_t *dht_st_owner;
static cperiodic_t *dht_st_ev;
static bool dht_st_active;			/**< Main thread only */

/**
 * Return whether local DHT storage has been restored in the main thread.
 * Until then, lookups see an empty store and STORE requests are rejected.
 */
bool
dht_storage_ready(void)
{
	return dht_st_active;
}

/**
 * Is persistent storage still owned by a DHT session?
 *
 * After keys_close(), an owner can remain until outstanding storage jobs
 * and reclamation tasks have released their references.
 */
bool
dht_storage_pending(void)
{
	bool pending;

	spinlock(&dht_st_lck);
	pending = dht_st_owner != NULL;
	spinunlock(&dht_st_lck);

	return pending;
}

/**
 * Is the storage session still starting?
 */
bool
dht_storage_starting(const dht_storage_t *ds)
{
	bool active;

	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	active = DHT_STORAGE_STARTING == ds->state;
	spinunlock(&dht_st_lck);

	return active;
}

/**
 * Extend a durable DB key reservation and account for its outcome.
 * This is used both at startup and for later replenishment.
 */
static bool
dht_storage_reserve(const char *path, uint64 *high, unsigned *slot)
{
	bool ok;
	int saved_errno;
	tm_t begin;

	DHT_STATS_INC(dbkey_reserve_attempts);
	tm_current_time(&begin);
	ok = dht_superblock_reserve(path, high, slot);
	saved_errno = errno;
	DHT_STATS_ADD(dbkey_reserve_time_us, dht_stats_elapsed_us(&begin));
	if (!ok)
		DHT_STATS_INC(dbkey_reserve_failed);
	errno = saved_errno;

	return ok;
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
dht_storage_start(dht_storage_t *ds)
{
	enum superblock_status status;
	struct values_storage vs;
	struct keys_recovery *recovery;
	dbmw_t *kd;
	uint64 start, high;
	unsigned slot;
	tm_t begin, phase, opened;
	bool ok;

	dht_storage_check(ds);
	DHT_STATS_INC(startup_attempts);
	tm_current_time(&begin);

	status = dht_superblock_read(ds->path, &high, &slot);
	if (DHT_SB_ERROR == status) {
		DHT_STATS_INC(superblock_read_errors);
		goto failed;
	}

	if (DHT_SB_INVALID == status) {
		DHT_STATS_INC(superblock_invalid);
		s_warning("DHT superblock missing or invalid: "
			"discarding persisted storage");

		if (
			!keys_storage_reset(ds->dir) ||
			!values_storage_reset(ds->dir) ||
			!dht_superblock_sync_dir(ds->dir)
		)
			goto failed;

		start = 1;

		if (!dht_superblock_create(ds->path, &high, &slot))
			goto failed;
		if (!dht_superblock_sync_dir(ds->dir))
			goto failed;
		DHT_STATS_INC(superblock_created);
	} else {
		/*
		 * A previous attempt may have created the file but not yet
		 * synchronized its directory.  Do so before making IDs usable.
		 */
		if (!dht_superblock_sync_dir(ds->dir))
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

			if (!dht_storage_reserve(ds->path, &high, &slot))
				goto failed;

			DHT_STATS_INC(superblock_repaired);
			s_warning("DHT superblock repaired slot=%u, high=%s: "
				"skipping one reservation", slot, uint64_to_gstring(high));
		}

		start = high;
		if (!dht_storage_reserve(ds->path, &high, &slot)) {
			s_warning("DHT cannot reserve DB keys: %m");
			/* Existing values can still be restored and updated. */
		}
	}

	ZERO(&vs);
	recovery = NULL;
	DHT_STATS_INC(startup_db_opens);
	tm_current_time(&phase);
	kd = keys_storage_open(ds->dir, ds->incore);
	values_storage_open(&vs, ds->dir, ds->incore);
	DHT_STATS_ADD(startup_db_open_us, dht_stats_elapsed_us(&phase));

	if (NULL == kd || NULL == vs.value || NULL == vs.raw)
		goto recovery_failed;

	if (1 != start) {
		DHT_STATS_INC(startup_reconciliations);
		tm_current_time(&phase);
		ok = keys_recovery_run(ds, &ds->our_kuid, kd, &vs, start, &recovery);
		DHT_STATS_ADD(startup_reconcile_us, dht_stats_elapsed_us(&phase));
		if (!ok)
			goto recovery_failed;
	}

	/*
	 * Publish the private databases, index, accounting and range together.
	 * Do not touch the objects again after the handoff.
	 */

	tm_current_time(&opened);
	spinlock(&dht_st_lck);
	if (DHT_STORAGE_STARTING == ds->state) {
		ds->opened = opened;
		ds->keys = kd;
		ds->values = vs;
		ds->recovery = recovery;
		ds->next = start;
		ds->high = high;
		ds->slot = slot;
		ds->state = DHT_STORAGE_OPENED;
		kd = NULL;
		ZERO(&vs);
		recovery = NULL;
	}
	spinunlock(&dht_st_lck);

	if (NULL == kd) {
		DHT_STATS_INC(startup_opened);
		dht_storage_log_state(ds, DHT_STORAGE_OPENED);
	} else {
		DHT_STATS_INC(startup_cancelled);
		if (GNET_PROPERTY(dht_storage_debug) > 1)
			g_debug("DHT storage closed during startup (session=%p)", ds);
	}

discard:
	keys_recovery_free(&recovery);
	dbmw_unref(&kd);
	values_storage_discard(&vs);
	DHT_STATS_ADD(startup_worker_us, dht_stats_elapsed_us(&begin));
	return;

recovery_failed:
	if (dht_storage_starting(ds)) {
		DHT_STATS_INC(startup_failed);
		s_warning("DHT cannot reconcile persisted storage, will retry");
	} else {
		DHT_STATS_INC(startup_cancelled);
	}
	goto discard;

failed:
	s_warning("DHT cannot initialize superblock at \"%s\": %m", ds->path);
	DHT_STATS_INC(startup_failed);
	DHT_STATS_ADD(startup_worker_us, dht_stats_elapsed_us(&begin));
}

/**
 * Background allocator job.  Once startup has completed, it deals with
 * the superblock only and never accesses a live DHT database.
 *
 * jq deduplicates jobs with the same function and storage session argument.
 * No allocator lock is held during an I/O operation.
 */
static void *
dht_storage_job(void *arg)
{
	dht_storage_t *ds = arg;
	enum dht_storage_state state;
	uint64 old_high, high, next;
	unsigned slot;

	dht_storage_check(ds);
	g_assert(!thread_is_main());	/* Runs in another thread */

	spinlock(&dht_st_lck);
	g_assert(dht_st_owner == ds);
	state = ds->state;
	old_high = high = ds->high;
	slot = ds->slot;
	next = ds->next;
	spinunlock(&dht_st_lck);

	if (DHT_STORAGE_STARTING == state) {
		dht_storage_start(ds);
	} else if (DHT_STORAGE_ACTIVE == state) {
		if (dht_storage_reserve(ds->path, &high, &slot)) {
			spinlock(&dht_st_lck);
			if (DHT_STORAGE_ACTIVE == ds->state) {
				ds->high = high;
				ds->slot = slot;
			}
			spinunlock(&dht_st_lck);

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
 * Target at most half the effective DBMW cache for a round of deletions.
 * Keep using the actual capacity, including for a one-entry cache.
 */
static size_t
dht_storage_delete_limit(const dbmw_t *dw)
{
	return MAX((size_t) 1, dbmw_cache_size(dw) / 2);
}

/**
 * Bound the amount of work done per cache lock, independently of the
 * configured cache size.
 */
static size_t
dht_storage_cache_slice(const dbmw_t *dw)
{
	return MIN(dht_storage_delete_limit(dw), (size_t) DHT_DELETE_SLICE);
}

/**
 * Admit a slice of deletions without DBMAP access or dirty eviction.
 *
 * For K, the HIKSET lock protects the membership check and the cache
 * mutation together.  A new publication inserts its keyinfo before
 * writing K.  If it wins the index lock, skip the retirement; otherwise
 * its subsequent DBMW write supersedes the pending deletion.
 *
 * Lock order: index, then K.  With V/R we only need the one DBMW lock.
 * A busy key is left for the next maintenance pass.  On cache pressure
 * stop before consuming the current item, so it can be tried again
 * after flushing, with a fresh membership check in the K case.
 *
 * @return the number of items consumed (including skips and busy keys).
 */
static size_t
dht_storage_delete_admit(dht_storage_t *ds, dbmw_t *dw,
	enum dht_retirement_target target, struct dht_retirement * const *items,
	size_t count, size_t *admitted)
{
	bool keys = DHT_RETIRE_K == target;
	size_t i, busy = 0;

	if (keys)
		hikset_lock(ds->index);
	dbmw_lock(dw);

	for (i = 0; i < count; i++) {
		struct dht_retirement *v = items[i];
		const void *key;

		if (keys) {
			if (hikset_contains(ds->index, &v->u.kuid)) {
				v->skipped = TRUE;
				continue;
			}
			key = &v->u.kuid;
		} else {
			key = &v->u.dbkey;
		}

		if (dbmw_delete_deferred(dw, key)) {
			(*admitted)++;
		} else if (EAGAIN == errno) {
			break;		/* No clean cache slot available */
		} else {
			g_assert(EBUSY == errno);
			v->failed |= target;
			busy++;
		}
	}

	dbmw_unlock(dw);
	if (keys)
		hikset_unlock(ds->index);

	DHT_STATS_ADD(retirement_busy_entries, busy);

	return i;
}

/**
 * Keep the selected retirements for another maintenance pass.
 * Republished keys need no further deletion, whatever the flush result.
 */
static void
dht_storage_delete_failed(struct dht_retirement * const *items,
	size_t count, enum dht_retirement_target target)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (!items[i]->skipped)
			items[i]->failed |= target;
	}
}

/**
 * Flush admitted deletions with neither the HIKSET nor the DBMW locked.
 *
 * Only flush deletions unless cache pressure requires flushing ordinary
 * dirty entries as well.  DBMAP synchronization is left to the periodic
 * sync job.  If the cache flush fails, or dirty eviction lost an update
 * in the meantime, conservatively retain this round for retry.  A loss
 * may actually relate to a different record; it cannot be attributed
 * to a particular retirement.
 */
static bool
dht_storage_delete_flush(dbmw_t *dw, enum dht_retirement_target target,
	struct dht_retirement * const *items, size_t count, uint64 lost, bool all)
{
	ssize_t n;
	int flags = DBMW_SYNC_CACHE;

	if (!all)
		flags |= DBMW_DELETED_ONLY;

	n = dbmw_sync_sliced(dw, flags, dht_storage_cache_slice(dw));

	if (-1 == n) {
		s_warning("DHT storage could not flush DBMW \"%s\": %m",
			dbmw_name(dw));
	} else if (GNET_PROPERTY(dht_storage_debug) > 2) {
		g_debug("DHT storage flushed %zu entr%s in DBMW \"%s\" (%s)",
			(size_t) n, plural_y(n), dbmw_name(dw),
			all ? "cache pressure" : "deletions only");
	}

	if (lost != dbmw_lost_writes(dw)) {
		s_warning("DHT storage lost writes whilst deleting from DBMW \"%s\"",
			dbmw_name(dw));
		n = -1;
	}

	if (-1 == n) {
		DHT_STATS_INC(retirement_flush_failed);
		dht_storage_delete_failed(items, count, target);
		return FALSE;
	}

	return TRUE;
}

/**
 * Process a cache-sized round of retirements using short admission locks.
 *
 * If admission runs out of clean slots, release all locks and flush
 * the cache before retrying the blocked item.  Give up on that round
 * if a retry makes no progress, or the flush itself fails: a persistent
 * I/O error or user lock must not keep the worker spinning.
 */
static void
dht_storage_delete_round(dht_storage_t *ds, dbmw_t *dw,
	enum dht_retirement_target target, struct dht_retirement * const *items,
	size_t count)
{
	size_t i = 0, first = 0, admitted = 0;
	size_t slice = dht_storage_cache_slice(dw);
	uint64 lost = dbmw_lost_writes(dw);
	bool retried = FALSE;

	while (i < count) {
		size_t n = MIN(slice, count - i);
		size_t done = dht_storage_delete_admit(ds, dw, target,
			&items[i], n, &admitted);

		i += done;

		if (done == n) {
			retried = FALSE;
			if (i < count)
				thread_yield();
			continue;
		}

		DHT_STATS_INC(retirement_cache_pressure);
		if (GNET_PROPERTY(dht_storage_debug) > 3)
			g_debug("DHT storage DBMW \"%s\" cache pressure (%zu of %zu)",
				dbmw_name(dw), i, count);

		/*
		 * A full cache flush is needed if live dirty values are
		 * occupying the slots needed for admission.
		 */
		if (
			(retried && 0 == done) ||
			!dht_storage_delete_flush(dw, target,
				&items[first], i - first, lost, TRUE)
		) {
			dht_storage_delete_failed(&items[i], count - i, target);
			return;
		}

		first = i;
		admitted = 0;
		lost = dbmw_lost_writes(dw);
		retried = TRUE;
	}

	if (admitted != 0)
		dht_storage_delete_flush(dw, target,
			&items[first], count - first, lost, FALSE);
}

/**
 * Retire the records belonging to one database, in rounds of at most
 * half its cache capacity.  The job-size limit also bounds the local
 * pointer array (and applies when draining a longer list at close).
 * Selecting the relevant items does not require either lock.
 */
static void
dht_storage_delete_database(dht_storage_t *ds, dbmw_t *dw,
	enum dht_retirement_target target, struct dht_retirement *list)
{
	struct dht_retirement *items[DHT_DELETE_BATCH];
	size_t limit = MIN(N_ITEMS(items), dht_storage_delete_limit(dw));
	size_t count = 0;
	struct dht_retirement *v;
	bool keys = DHT_RETIRE_K == target;

	for (v = list; v != NULL; v = v->next) {
		if (keys != v->is_key)
			continue;

		items[count++] = v;
		if (count == limit) {
			dht_storage_delete_round(ds, dw, target, items, count);
			count = 0;
		}
	}

	if (count != 0)
		dht_storage_delete_round(ds, dw, target, items, count);
}

/**
 * Delete a batch of retired values and keys.  Process each database
 * separately: no DBMW locks are nested, and K never holds its HIKSET
 * lock during disk access.  Both V and R must succeed for a value.
 */
static void
dht_storage_delete_batch(dht_storage_t *ds, struct dht_retirement *list)
{
	struct dht_retirement *v;
	size_t values = 0, keys = 0, skipped = 0, failed = 0;
	tm_t begin;

	DHT_STATS_INC(retirement_batches);
	tm_current_time(&begin);

	for (v = list; v != NULL; v = v->next) {
		v->failed = 0;
		v->skipped = FALSE;
	}

	dht_storage_delete_database(ds, ds->values.raw, DHT_RETIRE_R, list);
	dht_storage_delete_database(ds, ds->values.value, DHT_RETIRE_V, list);
	dht_storage_delete_database(ds, ds->keys, DHT_RETIRE_K, list);

	for (v = list; v != NULL; v = v->next) {
		v->deleted = 0 == v->failed;

		if (!v->deleted)
			failed++;
		else if (v->skipped)
			skipped++;
		else if (v->is_key)
			keys++;
		else
			values++;

		if (v->is_key) {
			if (GNET_PROPERTY(dht_storage_debug) > 3)
				g_debug("DHT storage deletion of key %s: %s",
					kuid_to_hex_string(&v->u.kuid),
					v->skipped ? "published again" :
					v->deleted ? "gone" : "retry");
		} else if (GNET_PROPERTY(dht_storage_debug) > 4) {
			g_debug("DHT storage deletion of DB key %s: R=%s, V=%s",
				uint64_to_string(v->u.dbkey),
				v->failed & DHT_RETIRE_R ? "retry" : "gone",
				v->failed & DHT_RETIRE_V ? "retry" : "gone");
		}
	}

	DHT_STATS_ADD(retirement_values_deleted, values);
	DHT_STATS_ADD(retirement_keys_deleted, keys);
	DHT_STATS_ADD(retirement_keys_republished, skipped);
	DHT_STATS_ADD(retirement_failed_attempts, failed);
	DHT_STATS_ADD(retirement_time_us, dht_stats_elapsed_us(&begin));

	if (failed)
		s_warning("DHT storage could not process %zu retirement%s "
			"(session=%p)", PLURAL(failed), ds);

	if (
		GNET_PROPERTY(dht_storage_debug) > 1 ||
		(GNET_PROPERTY(dht_storage_debug) && values + keys >= 64)
	) {
		/*
		 * Emit a failed deletions only when there are actual failures
		 *
		 * This helps setups where the logfilter is used to color messages
		 * in red when the word "failed" appears.
		 */
		if (failed != 0) {
			g_debug("DHT storage deleted %zu retired value%s and %zu key%s, "
				"%zu republished, %zu failed (session=%p)",
				PLURAL(values), PLURAL(keys), skipped, failed, ds);
		} else {
			g_debug("DHT storage deleted %zu retired value%s and %zu key%s, "
				"%zu republished (session=%p)",
				PLURAL(values), PLURAL(keys), skipped, ds);
		}
	}
}

/**
 * Include failed deletions in the next maintenance pass.
 * Do not repeatedly retry a failing record while fresh work is pending.
 */
static void
dht_storage_delete_retry(dht_storage_t *ds)
{
	if (ds->retry != NULL) {
		ds->retry_tail->next = ds->deletes;
		ds->deletes = ds->retry;
		ds->retry = ds->retry_tail = NULL;
	}
}

/**
 * Finish deletions not yet submitted when the DHT was closed.
 *
 * The main thread no longer appends to this list and all the earlier
 * DBSTORE jobs have finished.  Startup recovery can dispose of any
 * records that could not be removed at close.
 */
static void
dht_storage_delete_pending(dht_storage_t *ds)
{
	struct dht_retirement *v, *next;

	dht_storage_delete_retry(ds);

	if (NULL == ds->deletes)
		return;

	if (GNET_PROPERTY(dht_storage_debug))
		g_debug("DHT storage processing pending deletions at close "
			"(session=%p)", ds);

	dht_storage_delete_batch(ds, ds->deletes);

	for (v = ds->deletes; v != NULL; v = next) {
		next = v->next;
		WFREE(v);
	}
	ds->deletes = NULL;
}

/**
 * Release one retired DB-key atom from the set.
 */
static void
dht_storage_free_dbkey(const void *key, void *unused)
{
	(void) unused;
	atom_uint64_free(key);
}

/**
 * Close detached K/V/R handles, with persistence when a directory is
 * supplied.  There must be no outstanding DBMW users of these handles.
 * This can run in a storage worker after a close-time handoff.
 */
static void
dht_storage_close_databases(dbmw_t **kd, struct values_storage *vs,
	const char *dir)
{
	values_storage_close(vs, dir);
	keys_storage_close(kd, dir);
}

/**
 * Release the session's database handles and any unadopted recovery data.
 *
 * Called by the close job, after all preceding DBSTORE jobs have finished
 * accessing these databases.  If that job could not be queued, the last
 * session reference performs the cleanup instead, when no users remain.
 * Only adopted databases are persisted.
 */
static void
dht_storage_dispose(dht_storage_t *ds)
{
	dht_storage_check(ds);

	keys_recovery_free(&ds->recovery);
	dht_storage_delete_pending(ds);
	/* A closed session's retired IDs are no longer consulted. */
	if (ds->retired != NULL) {
		hset_foreach(ds->retired, dht_storage_free_dbkey, NULL);
		hset_free_null(&ds->retired);
	}
	dht_storage_close_databases(&ds->keys, &ds->values,
		ds->persist ? ds->dir : NULL);
	keys_storage_free_index(&ds->index);
}

/**
 * Release one reference to the storage session.  The main thread
 * retains its reference until all its database handles are detached
 * and its logical state has been cleaned up.  Each accepted job retains
 * a reference until its completion callback or the end of the task it
 * hands over to.
 *
 * Only after the close job and all outstanding users have finished can
 * another session open the persistent files.
 */
void
dht_storage_unref(dht_storage_t *ds)
{
	bool last;

	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	g_assert(ds->refs > 0);
	last = 0 == --ds->refs;
	if (last) {
		g_assert(DHT_STORAGE_CLOSED == ds->state);
		g_assert(NULL == ds->scan);
		g_assert(NULL == ds->scan_task);
		g_assert(!ds->scan_running);
	}
	spinunlock(&dht_st_lck);

	if (last) {
		bool owner;

		/* In the normal case the close job has released these already. */
		dht_storage_dispose(ds);
		g_assert(NULL == ds->deleting);
		g_assert(NULL == ds->delete_ev);

		spinlock(&dht_st_lck);
		owner = dht_st_owner == ds;
		if (owner)
			dht_st_owner = NULL;
		spinunlock(&dht_st_lck);

		if (owner && GNET_PROPERTY(dht_storage_debug))
			g_debug("DHT storage session %p released", ds);

		HFREE_NULL(ds->dir);
		HFREE_NULL(ds->path);
		ds->magic = 0;
		WFREE(ds);
		DHT_STATS_INC(sessions_released);
	}
}

/**
 * Release the storage session reference after jq has removed the job identity.
 * No particular notification thread is required.
 */
static void
dht_storage_done(void *unused, void *arg)
{
	(void) unused;
	dht_storage_unref(arg);
}

/**
 * Close the session's databases in the DBSTORE worker.
 *
 * The main thread is no longer using them and the single-worker queue
 * has finished all previously submitted database work for this session.
 * The completion callback releases the close job's session reference.
 */
static void *
dht_storage_close_job(void *arg)
{
	dht_storage_t *ds = arg;

	dht_storage_check(ds);
	g_assert(!thread_is_main());
	g_assert(DHT_STORAGE_CLOSED == ds->state);

	if (GNET_PROPERTY(dht_storage_debug))
		g_debug("DHT storage closing asynchronously (session=%p)", ds);

	DHT_STATS_INC(close_jobs_run);
	dht_storage_dispose(ds);
	return NULL;
}

/**
 * Run the value expiration scan in the DBSTORE worker.  The scan operates
 * only on its own V reference, not on any live keyinfo or database globals.
 *
 * Drop that reference before handing the result back to the main thread.
 * If the session was closed while the scan was outstanding, discard the
 * candidates.  The separate close job follows us in the same queue.
 * The session reference is held until jq notifies completion, when it
 * can be handed over to the main-thread reclamation task.
 */
static void *
dht_storage_scan_job(void *arg)
{
	dht_storage_t *ds = arg;
	struct values_scan *scan;
	bool active, closed;

	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	g_assert(dht_st_owner == ds);
	g_assert(ds->scan_running);
	scan = ds->scan;
	active = DHT_STORAGE_ACTIVE == ds->state;
	spinunlock(&dht_st_lck);

	values_scan_run(scan, active);

	spinlock(&dht_st_lck);
	ds->scan_running = FALSE;
	closed = DHT_STORAGE_CLOSED == ds->state;
	if (closed)
		ds->scan = NULL;
	spinunlock(&dht_st_lck);

	if (closed)
		values_scan_free(scan);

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
dht_storage_scan_step(bgtask_t *bt, void *arg, int ticks)
{
	dht_storage_t *ds = arg;
	struct values_scan *scan;
	bool active, done;
	int used = 0;

	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	g_assert(ds->scan_task == bt);
	g_assert(!ds->scan_running);
	active = DHT_STORAGE_ACTIVE == ds->state;
	scan = ds->scan;
	spinunlock(&dht_st_lck);

	if (!active) {
		bg_task_ticks_used(bt, 0);
		return BGR_DONE;
	}

	g_assert(dht_st == ds);
	done = values_scan_reclaim(scan, ticks, &used);
	DHT_STATS_INC(scan_reclaim_slices);
	if (done)
		DHT_STATS_INC(scan_reclaim_completed);
	bg_task_ticks_used(bt, used);
	return done ? BGR_DONE : BGR_MORE;
}

/**
 * Discard a completed scan, either when its reclamation task ends or
 * when task creation was refused.  The caller owns a session reference
 * and the worker has already released its DBMW reference.
 */
static void
dht_storage_scan_discard(dht_storage_t *ds, bgtask_t *bt)
{
	struct values_scan *scan;

	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	g_assert(!ds->scan_running);
	g_assert(ds->scan_task == bt);
	scan = ds->scan;
	ds->scan = NULL;
	ds->scan_task = NULL;
	spinunlock(&dht_st_lck);

	values_scan_free(scan);
}

/**
 * Release the candidate vector on normal completion, cancellation or
 * scheduler shutdown.  No live database or keyinfo is accessed here.
 */
static void
dht_storage_scan_task_done(bgtask_t *bt, void *arg,
	bgstatus_t status, void *unused)
{
	(void) status;
	(void) unused;
	dht_storage_scan_discard(arg, bt);
}

/**
 * Release the session reference handed to the task by the job completion
 * callback.  The scheduler calls this after dht_storage_scan_task_done().
 */
static void
dht_storage_scan_task_free(void *arg)
{
	dht_storage_unref(arg);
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
dht_storage_scan_done(void *unused, void *arg)
{
	dht_storage_t *ds = arg;
	bool active;

	(void) unused;
	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	g_assert(!ds->scan_running);
	active = DHT_STORAGE_ACTIVE == ds->state;
	spinunlock(&dht_st_lck);

	if (active) {
		bgstep_cb_t step = dht_storage_scan_step;
		bgtask_t *bt;

		g_assert(dht_st == ds);
		bt = bg_task_create_stopped(NULL, "DHT expiration reclamation",
			&step, 1, ds, dht_storage_scan_task_free,
			dht_storage_scan_task_done, NULL);

		if (bt != NULL) {
			spinlock(&dht_st_lck);
			g_assert(ds->scan != NULL);
			g_assert(NULL == ds->scan_task);
			ds->scan_task = bt;
			spinunlock(&dht_st_lck);

			bg_task_run(bt);
			return;		/* Task now owns the job's session reference */
		}

		/* The background scheduler has already shut down. */
		dht_storage_scan_discard(ds, NULL);
	}

	dht_storage_unref(ds);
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
void
dht_storage_scan_schedule(void)
{
	dht_storage_t *ds = dht_st;
	struct values_scan *scan;
	bool busy;

	dht_storage_check(ds);
	g_assert(dht_st_active);

	spinlock(&dht_st_lck);
	g_assert(DHT_STORAGE_ACTIVE == ds->state);
	g_assert(dht_st_owner == ds);
	busy = ds->scan != NULL;
	spinunlock(&dht_st_lck);

	if (busy) {
		DHT_STATS_INC(scan_busy);
		return;
	}

	scan = values_scan_create();

	spinlock(&dht_st_lck);
	g_assert(NULL == ds->scan);
	ds->scan = scan;
	ds->scan_running = TRUE;
	ds->refs++;
	spinunlock(&dht_st_lck);

	if (
		!jq_insert_full(dbstore_job_queue(), dht_storage_scan_job, ds,
			dht_storage_scan_done, ds)
	) {
		spinlock(&dht_st_lck);
		ds->scan = NULL;
		ds->scan_running = FALSE;
		spinunlock(&dht_st_lck);
		DHT_STATS_INC(scan_refused);
		values_scan_free(scan);
		dht_storage_unref(ds);
	} else {
		DHT_STATS_INC(scan_queued);
		if (GNET_PROPERTY(dht_storage_debug) > 1) {
			g_debug("DHT storage expiration scan queued (session=%p)", ds);
		}
	}
}

/**
 * Count the completion notification, regardless of the rebuild result.
 * DBSTORE does not return the result through its notification.
 */
static void
dht_storage_compact_done(void *unused, void *arg)
{
	DHT_STATS_INC(compaction_completed);
	dht_storage_done(unused, arg);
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
dht_storage_compact(const dbmw_t *dw)
{
	dht_storage_t *ds = dht_st;
	bool active;

	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	active = DHT_STORAGE_ACTIVE == ds->state;
	if (active) {
		g_assert(dht_st_owner == ds);
		ds->refs++;
	}
	spinunlock(&dht_st_lck);

	if (!active)
		return;

	if (!dbstore_compact_background_full(dw, dht_storage_compact_done, ds)) {
		DHT_STATS_INC(compaction_not_queued);
		dht_storage_unref(ds);
	} else {
		DHT_STATS_INC(compaction_queued);
		if (GNET_PROPERTY(dht_storage_debug) > 1) {
			g_debug("DHT storage compaction queued for \"%s\" (session=%p)",
				dbmw_name(dw), ds);
		}
	}
}

static void dht_storage_delete_submit(dht_storage_t *ds);

/**
 * Physically remove the submitted batch, even if the session has been
 * logically closed.  The close job follows this one in the same queue.
 */
static void *
dht_storage_delete_job(void *arg)
{
	dht_storage_t *ds = arg;

	dht_storage_check(ds);
	g_assert(!thread_is_main());
	dht_storage_delete_batch(ds, ds->deleting);
	return NULL;
}

/**
 * Forget successfully deleted IDs, or retain failed deletions for
 * another attempt.  Keep the retired IDs visible to the main thread
 * until this notification, not just until the worker finishes.
 *
 * A newly collected batch may be submitted now.  Do not immediately
 * retry failures: the next periodic sync will do so.  Once closed,
 * never enqueue more work on the old databases.
 */
static void
dht_storage_delete_done(void *unused, void *arg)
{
	dht_storage_t *ds = arg;
	struct dht_retirement *v, *next;
	bool active, more;

	(void) unused;
	dht_storage_check(ds);
	g_assert(thread_is_main());

	active = dht_st == ds && dht_st_active;
	more = active && ds->deletes != NULL;

	for (v = ds->deleting; v != NULL; v = next) {
		next = v->next;

		if (!v->deleted && active) {
			v->next = ds->retry;
			ds->retry = v;
			if (NULL == ds->retry_tail)
				ds->retry_tail = v;
		} else {
			/* At close, the set is handed over to the close job. */
			if (active && !v->is_key) {
				const void *key;
				bool found;

				found = hset_contains_extended(ds->retired, &v->u.dbkey, &key);
				g_assert(found);
				hset_remove(ds->retired, &v->u.dbkey);
				atom_uint64_free(key);
			}
			WFREE(v);
		}
	}
	ds->deleting = NULL;

	if (more)
		dht_storage_delete_submit(ds);

	dht_storage_unref(ds);
}

/**
 * Hand the accumulated retirements over to the DBSTORE queue.
 *
 * One bounded batch at a time is sufficient.  If a batch is already
 * in flight, leave new entries for its completion callback.  Bounding
 * the batch also bounds the main-thread completion work.  Queue refusal
 * leaves the list available for a later submission or for close.
 */
static void
dht_storage_delete_submit(dht_storage_t *ds)
{
	struct dht_retirement *tail;
	unsigned n;

	dht_storage_check(ds);
	g_assert(thread_is_main());
	g_assert(dht_st == ds && dht_st_active);

	cq_cancel(&ds->delete_ev);

	if (ds->deleting != NULL || NULL == ds->deletes)
		return;

	ds->deleting = ds->deletes;
	tail = ds->deleting;
	for (n = 1; n < DHT_DELETE_BATCH && tail->next != NULL; n++)
		tail = tail->next;
	ds->deletes = tail->next;
	tail->next = NULL;

	spinlock(&dht_st_lck);
	ds->refs++;
	spinunlock(&dht_st_lck);

	if (
		!jq_insert_full(dbstore_job_queue(), dht_storage_delete_job,
			ds, dht_storage_delete_done, ds)
	) {
		tail->next = ds->deletes;
		ds->deletes = ds->deleting;
		ds->deleting = NULL;
		DHT_STATS_INC(retirement_job_refused);
		s_warning("DHT storage deletion job refused (session=%p)", ds);
		dht_storage_unref(ds);
	} else if (GNET_PROPERTY(dht_storage_debug) > 2) {
		g_debug("DHT storage deletion batch of %u queued (session=%p)", n, ds);
	}
}

/**
 * Submit accumulated retirements outside the key/value traversal which
 * discovered them.  No periodic polling is needed.
 */
static void
dht_storage_delete_event(cqueue_t *cq, void *arg)
{
	dht_storage_t *ds = arg;

	dht_storage_check(ds);
	cq_zero(cq, &ds->delete_ev);
	dht_storage_delete_submit(ds);
}

/**
 * Collect a retirement for batch deletion.  The one-shot event runs
 * after the current traversal, when all reclaimed keys have actually
 * been removed from the key index.
 */
static void
dht_storage_retire(dht_storage_t *ds, struct dht_retirement *v)
{
	v->next = ds->deletes;
	ds->deletes = v;

	if (NULL == ds->deleting && NULL == ds->delete_ev)
		ds->delete_ev = cq_main_insert(1, dht_storage_delete_event, ds);
}

/**
 * Record a DB key which the main thread has logically detached.
 *
 * Until the worker confirms its removal, even a stale keydata copy
 * must not be allowed to read or rewrite the retired value.
 */
void
dht_storage_retire_value(uint64 dbkey)
{
	dht_storage_t *ds = dht_st;
	struct dht_retirement *v;

	dht_storage_check(ds);
	g_assert(thread_is_main());
	g_assert(dht_st_active);
	g_assert(dbkey != 0);

	if (NULL == ds->retired)
		ds->retired = hset_create_any(uint64_hash, NULL, uint64_eq);

	g_assert(!hset_contains(ds->retired, &dbkey));
	hset_insert(ds->retired, atom_uint64_get(&dbkey));

	WALLOC0(v);
	v->u.dbkey = dbkey;
	dht_storage_retire(ds, v);
	DHT_STATS_INC(retired_values);

	if (GNET_PROPERTY(dht_storage_debug) > 4)
		g_debug("DHT storage retired DB key %s", uint64_to_string(dbkey));
}

/**
 * Record a reclaimed KUID by value, not by reference to keyinfo.
 *
 * A removal iterator may not yet have removed the entry from the
 * key index.  Submission is deferred until the main thread is back
 * in its scheduler, and the worker checks for republishing.
 */
void
dht_storage_retire_key(const kuid_t *id)
{
	dht_storage_t *ds = dht_st;
	struct dht_retirement *v;

	dht_storage_check(ds);
	g_assert(thread_is_main());
	g_assert(dht_st_active);

	WALLOC0(v);
	v->is_key = TRUE;
	v->u.kuid = *id;		/* Struct copy */
	dht_storage_retire(ds, v);
	DHT_STATS_INC(retired_keys);
}

/**
 * Is this DB key already detached, but not confirmed deleted yet?
 * Only the main thread consults or modifies the retired-ID set.
 */
bool
dht_storage_value_retired(uint64 dbkey)
{
	g_assert(thread_is_main());

	return dht_st != NULL && dht_st->retired != NULL &&
		hset_contains(dht_st->retired, &dbkey);
}

/**
 * Upper bound on the number of detached records still present in V/R.
 * Some may already have been deleted, with notification still pending.
 */
size_t
dht_storage_retired_count(void)
{
	g_assert(thread_is_main());

	return dht_st != NULL && dht_st->retired != NULL ?
		hset_count(dht_st->retired) : 0;
}

/**
 * Flush the DBMW and SDBM caches in the DBSTORE worker.
 *
 * The session retains the original handles and its close job follows us
 * in the same queue.  If already closed, let that job do the final flush
 * and persistence.  Never hold the session lock while accessing a DBMW.
 */
static void *
dht_storage_sync_job(void *arg)
{
	dht_storage_t *ds = arg;
	dbmw_t *kd = NULL;
	struct values_storage vs;

	dht_storage_check(ds);
	g_assert(!thread_is_main());

	spinlock(&dht_st_lck);
	if (DHT_STORAGE_ACTIVE == ds->state) {
		kd = ds->keys;
		vs = ds->values;
	}
	spinunlock(&dht_st_lck);

	if (kd != NULL) {
		tm_t begin;

		g_assert(vs.value != NULL && vs.raw != NULL);
		DHT_STATS_INC(sync_runs);
		tm_current_time(&begin);
		dbstore_sync_flush_sliced(kd, dht_storage_cache_slice(kd));
		dbstore_sync_flush_sliced(vs.value, dht_storage_cache_slice(vs.value));
		dbstore_sync_flush_sliced(vs.raw, dht_storage_cache_slice(vs.raw));
		DHT_STATS_ADD(sync_time_us, dht_stats_elapsed_us(&begin));
	}

	return NULL;
}

/**
 * Request synchronization of the adopted databases.
 *
 * Only the main thread schedules this job.  The queue rejects duplicates
 * for the same session, which can occur if synchronization or compaction
 * takes longer than the callout period.
 */
void
dht_storage_sync(void)
{
	dht_storage_t *ds = dht_st;

	dht_storage_check(ds);
	g_assert(thread_is_main());

	if (!dht_st_active)
		return;

	/* Retry unsubmitted or failed retirements before flushing. */
	dht_storage_delete_retry(ds);
	dht_storage_delete_submit(ds);

	spinlock(&dht_st_lck);
	g_assert(DHT_STORAGE_ACTIVE == ds->state);
	g_assert(dht_st_owner == ds);
	ds->refs++;
	spinunlock(&dht_st_lck);

	if (
		!jq_insert_full(dbstore_job_queue(), dht_storage_sync_job,
			ds, dht_storage_done, ds)
	) {
		DHT_STATS_INC(sync_refused);
		dht_storage_unref(ds);
	} else {
		DHT_STATS_INC(sync_queued);
		if (GNET_PROPERTY(dht_storage_debug) > 1) {
			g_debug("DHT storage synchronization queued (session=%p)", ds);
		}
	}
}

/**
 * Submit an allocator job if the store has not been opened yet or the
 * reserved range is low.  Acquire exclusive ownership of the persistent
 * storage before scheduling the first startup job.  If a previous DHT
 * session still owns it, the next startup callout will retry.
 *
 * The queue itself prevents duplicate jobs.  A refused submission has
 * not consumed the reference, nor does it release storage ownership.
 */
static void
dht_storage_schedule(dht_storage_t *ds)
{
	bool need;

	dht_storage_check(ds);

	spinlock(&dht_st_lck);

	if (DHT_STORAGE_STARTING == ds->state && NULL == dht_st_owner)
		dht_st_owner = ds;

	need = ds == dht_st_owner && (
	 	DHT_STORAGE_STARTING == ds->state ||
		(
		 	DHT_STORAGE_ACTIVE == ds->state &&
			ds->high - ds->next <= DHT_DBKEY_LOW &&
			dht_superblock_can_reserve(ds->high)
		)
	);

	if (need)
		ds->refs++;

	spinunlock(&dht_st_lck);

	/*
	 * Allocator jobs take priority over background DBSTORE work (such as
	 * database compaction), hence we use the main job queue, which has
	 * a separate thread pool.
	 */

	if (
		need &&
		!jq_insert_full(jq_main(), dht_storage_job, ds, dht_storage_done, ds)
	) {
		DHT_STATS_INC(dbkey_job_refused);
		dht_storage_unref(ds);
	}
}

/**
 * Obtain a DB key for a new value from the already synchronized range.
 * Never wait for a reservation.  Trigger replenishment before exhaustion
 * and retry on subsequent allocation attempts if the range remains low.
 *
 * @return the new DB key, or 0 if no key can currently be allocated.
 */
uint64
dht_storage_allocate_dbkey(void)
{
	dht_storage_t *ds = dht_st;
	uint64 key = 0;
	bool refill;

	g_assert(dht_st_active);
	dht_storage_check(ds);

	spinlock(&dht_st_lck);
	g_assert(DHT_STORAGE_ACTIVE == ds->state);
	if (ds->next < ds->high)
		key = ds->next++;
	refill = ds->high - ds->next <= DHT_DBKEY_LOW;
	spinunlock(&dht_st_lck);

	if (key != 0)
		DHT_STATS_INC(dbkeys_allocated);
	else
		DHT_STATS_INC(dbkey_allocation_failed);

	if (refill)
		dht_storage_schedule(ds);

	return key;
}

/**
 * Main-thread handoff of the privately recovered store.  The startup
 * job has already built its index and quota accounting, so only pointers
 * and statistics need updating here.
 *
 * Retry failed initialization jobs and wait for any previous session to
 * release persistent storage.  Stop polling once the store is adopted:
 * subsequent reservations are driven by DB key allocation.
 */
static bool
dht_storage_periodic(void *unused)
{
	dht_storage_t *ds = dht_st;
	struct values_storage vs;
	struct keys_recovery *recovery;
	dbmw_t *kd = NULL;
	uint64 start = 0;

	dht_storage_check(ds);
	g_assert(thread_is_main());	/* Only the main thread can adopt storage */
	g_assert(!dht_st_active);

	(void) unused;
	ZERO(&vs);
	recovery = NULL;

	spinlock(&dht_st_lck);
	if (DHT_STORAGE_OPENED == ds->state) {
		kd = ds->keys;
		vs = ds->values;
		recovery = ds->recovery;
		/* Keep the original handles in the session until close. */
		ds->recovery = NULL;
		start = ds->next;
		ds->state = DHT_STORAGE_ACTIVE;
	}
	spinunlock(&dht_st_lck);

	if (kd != NULL) {
		/* First transition to the DHT_STORAGE_ACTIVE state */
		dbmw_t *value = vs.value, *raw = vs.raw;

		DHT_STATS_ADD(startup_adopt_delay_us,
			dht_stats_elapsed_us(&ds->opened));
		dht_storage_log_state(ds, DHT_STORAGE_ACTIVE);
		keys_storage_adopt(kd);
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
		ds->index = keys_storage_index();
		dht_st_active = TRUE;
		DHT_STATS_INC(startup_adopted);
		DHT_STATS_ADD(recovery_keys_retained, keys_storage_count());
		DHT_STATS_ADD(recovery_values_retained, values_count());

		if (1 != start && !crash_was_restarted()) {
			dht_storage_compact(raw);
			dht_storage_compact(value);
			dht_storage_compact(kd);
		}

		if (GNET_PROPERTY(dht_storage_debug)) {
			size_t nkeys = keys_storage_count();
			size_t nvalues = values_count();

			g_debug("DHT storage ready: %zu value%s spread over %zu key%s",
				PLURAL(nvalues), PLURAL(nkeys));
		}

		if (GNET_PROPERTY(dht_values_debug)) {
			g_debug("DHT VALUES first allocated value DB-key will be %s",
				uint64_to_string(start));
		}

		dht_st_ev = NULL;
		return FALSE;	/* No more polling once active */
	}

	dht_storage_schedule(ds);
	return TRUE;
}

/**
 * Begin a new allocator session with an asynchronous startup job.
 * The copied configuration belongs to the session, not to settings or
 * to the main thread's lifetime.
 */
void
dht_storage_init(void)
{
	dht_storage_t *ds;

	g_assert(NULL == dht_st);
	g_assert(NULL == dht_st_ev);
	g_assert(!dht_st_active);

	WALLOC0(ds);
	ds->magic = DHT_STORAGE_MAGIC;
	ds->refs = 1;
	ds->dir = h_strdup(settings_dht_db_dir());
	ds->path = make_pathname(ds->dir, "dht_superblock");
	ds->incore = GNET_PROPERTY(dht_storage_in_memory);
	ds->our_kuid = *get_our_kuid();
	ds->state = DHT_STORAGE_STARTING;
	dht_st = ds;
	DHT_STATS_INC(sessions_started);

	dht_storage_log_state(ds, DHT_STORAGE_STARTING);

	dht_st_ev = cq_periodic_main_add(1000, dht_storage_periodic, NULL);
	dht_storage_schedule(ds);
}

/**
 * Close the storage session without waiting for a job.
 *
 * Detach the main thread from the adopted databases and queue their
 * close after all outstanding DBSTORE work.  If recovery was published
 * but not adopted, discard the recovered databases in that job instead.
 * A startup job that has not published yet still owns its private data.
 *
 * A completed candidate vector is no longer useful: cancel the reclamation
 * task if it owns the vector, otherwise discard the vector ourselves.
 *
 * @return the main thread's session reference, to be released after
 * completing the key and value management cleanup.
 */
dht_storage_t *
dht_storage_close(dbmw_t **kd, struct values_storage *vs)
{
	dht_storage_t *ds = dht_st;
	struct values_scan *scan = NULL;
	bgtask_t *bt = NULL;
	bool close;

	dht_storage_check(ds);

	cq_periodic_remove(&dht_st_ev);
	cq_cancel(&ds->delete_ev);

	spinlock(&dht_st_lck);
	if (DHT_STORAGE_ACTIVE == ds->state) {
		g_assert(dht_st_active);
		g_assert(ds->keys == *kd);
		g_assert(ds->values.value == vs->value);
		g_assert(ds->values.raw == vs->raw);
		ds->persist = TRUE;
		*kd = NULL;
		ZERO(vs);
	}
	if (ds->scan_task != NULL) {
		bt = ds->scan_task;	/* The task will dispose of its own scan */
	} else if (!ds->scan_running) {
		scan = ds->scan;
		ds->scan = NULL;
	}
	ds->state = DHT_STORAGE_CLOSED;

	close = ds->keys != NULL;
	if (close)
		ds->refs++;		/* Reference for the close job */

	spinunlock(&dht_st_lck);

	DHT_STATS_INC(sessions_closed);
	dht_storage_log_state(ds, DHT_STORAGE_CLOSED);

	dht_st = NULL;
	dht_st_active = FALSE;

	if (bt != NULL)
		bg_task_cancel(bt);

	values_scan_free(scan);

	/* Only the empty, temporary RAM databases can remain here. */
	dht_storage_close_databases(kd, vs, NULL);

	if (close) {
		if (
			!jq_insert_full(dbstore_job_queue(), dht_storage_close_job,
				ds, dht_storage_done, ds)
		) {
			DHT_STATS_INC(close_job_refused);
			/* Only the last reference can safely close the databases. */
			s_warning("DHT storage close job refused (session=%p)", ds);
			dht_storage_unref(ds);
		}
	}

	return ds;
}

/* vi: set ts=4 sw=4 cindent: */
