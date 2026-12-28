/*
 * Copyright (c) 2008-2009, 2014-2015 Raphael Manfredi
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
 * @ingroup lib
 * @file
 *
 * DBM wrapper for transparent serialization / deserialization
 * of data structures and cache management.
 *
 * This DBM wrapping layer (DBMW) sits on top of the DBMAP layer, which in
 * turn abstracts a DB interface that can be backed by a hash table in RAM or
 * a DBM on disk.
 *
 * Through DBMW, one can access serialized data structures directly, without
 * having to manually deserialize the data.  Likewise, data structures are
 * serialized before being written to the underlying DBMAP layer.
 *
 * The non-concurrent version of the access API is merely (with simplified
 * signatures):
 *
 *     dbmw_read(key)        -- get data structure associated with key
 *     dbmw_write(key, val)  -- store data structure val associated with key
 *     dbmw_delete(key)      -- delete key
 *     dbmw_exists(key)      -- check whether key is present
 *
 * Without serialization, dbmw_write(dw, key, NULL, 0) stores an empty
 * value.  Reads and iterator callbacks report NULL and a length of zero
 * for that value.  Use dbmw_exists() to test for key presence.  With
 * serialization, even an empty byte stream is passed to the unpacker.
 *
 * There are also high-level iterators to invoke callbacks on all the items
 * present in the database:
 *
 *     dbmw_foreach(cb, arg)
 *     dbmw_foreach_remove(cbr, arg)
 *
 * Loose iterators are also supported, to be run in parallel threads so that
 * regular processing is not blocked.  The "all" parameter specifies whether
 * we want to enforce traversal of all pairs.
 *
 *     dbmw_loose_foreach(all, cb, arg)
 *     dbmw_loose_foreach_remove(all, cbr, arg)
 *
 * When yielding a thread-safe DBMW descriptor to another thread, it is
 * critical to properly account the extra referencing made through the
 * usual reference counting calls:
 *
 *     dbmw_ref()             -- take a new reference to the DBMW object
 *     dbmw_unref()           -- clear reference to the DBMW object
 *
 * Because deserialized values returned via dbmw_read() are directly pointing
 * to the cached version, where they can be modified directly in-cache and
 * written back via dbmw_write(), the API needs to be modifed for concurrency.
 *
 * When DBMW is marked as thread-safe, the simple dbmw_read() and dbmw_write()
 * calls are dangerous and generate a loud warning when called, unless the
 * database lock was obtained first thanks to:
 *
 *     dbmw_lock()            -- get lock on cache (exclusivity)
 *     dbmw_unlock()          -- release lock on cache
 *
 * If a data is supposed to be read, possibly modified and then written back,
 * one must use:
 *
 *     dbmw_read_lock(key)            -- get locked cached version of value
 *     <read, modify value>
 *     dbmw_write_unlock(key, val)    -- writes value, then unlock key
 *     dbmw_write_locked(key, val)    -- writes locked value, keep it locked
 *     dbmw_delete_unlock(key)        -- delete key, then unlock it
 *
 * To simply read the (cached) data, making sure they remain consistent whilst
 * we peruse them, use:
 *
 *     dbmw_read_lock(key)            -- get locked cached version of value
 *     <read, DO NOT modify value>
 *     dbmw_key_unlock(key)           -- unlock the key, no write
 *
 *     dbmw_exists_lock(key)          -- check presence, always lock the key
 *     dbmw_write_unlock(key, val)    -- create key/value, unlock
 *
 * Both locking lookups acquire one user lock even on I/O error.  Check
 * errno immediately on FALSE or NULL.  On error, use dbmw_key_unlock()
 * unless an unconditional replacement is intended.
 *
 * To simplify code that knows it will read the value and never write it back,
 * one can use:
 *
 *     dbmw_read_private(key)         -- get thread-private version of value
 *
 * That value will be automatically reclaimed the next time a private read
 * is made (even for the same key, since then we get the most up-to-date copy
 * of the value) or when the DBMW layer is destroyed.  Attempting to issue a
 * dbmw_write() on that value will be trapped and cause a fatal error when
 * the DBMW layer is flagged for thread-safety.
 *
 * Using dbmw_read_private() avoids having to lock the cache and does not
 * require (nor expects) a call to dbmw_key_unlock() later.
 *
 * To prevent mistakes, a CRC32 of the serialized cached value is computed and
 * checked each time the data is accessed to make sure it has not been
 * accidentally tampered with (e.g. by getting a read-locked value, unlocking
 * it and then modifying it in-place).  This is only done when the DBMW layer
 * was flagged for thread-safety.
 *
 * I/O ERRORS
 *
 *     dbmw_get_ioerr(dw)    -- current thread's I/O error code, or zero
 *     dbmw_has_ioerr(dw)    -- shared I/O error flag
 *     dbmw_strerror(dw)     -- text of the last shared I/O error
 *
 * On a thread-safe DBMW each update to the shared I/O status also updates
 * the calling thread's status for that database.  Other threads cannot
 * clear it.  Use english_strerror() on the code returned by dbmw_get_ioerr()
 * to report the same error.  A separate spinlock protects both diagnostics,
 * without waiting for DBMAP accesses.  Reading the status leaves it unchanged.
 * A cache hit that performs no I/O leaves it unchanged as well.
 *
 * DEFERRED WRITES
 *
 * DBMW may defer writes and deletions.  Several changes to the same key
 * can therefore result in a single update to the underlying DBMAP.
 *
 *     dbmw_lost_writes()    -- cumulative number of discarded failed writes
 *     dbmw_dirty_count()    -- number of keys awaiting write-back
 *     dbmw_cache_size()     -- effective cache capacity
 *
 * dbmw_delete_deferred() admits a logical deletion without DBMAP access
 * or dirty eviction, refusing when the target is busy or no clean slot
 * is available.  dbmw_sync_sliced() is a non-strict cache flush which
 * releases the cache lock between bounded sets of keys.
 *
 * The loss and dirty counters include deletions.  A failed flush leaves the
 * key dirty if DBMW can retry it.  Only when the update is abandoned is it
 * counted as lost.
 * Reading either counter leaves it unchanged.
 *
 * To check a batch of updates, save dbmw_lost_writes(dw) before starting.
 * After releasing all user locks, call
 *
 *     dbmw_sync(dw, DBMW_SYNC_CACHE | DBMW_SYNC_MAP)
 *
 * Check for a non-negative result, an unchanged loss count and a zero
 * dirty count.  A successful sync can skip busy entries, and a previous
 * eviction may already have lost an update.
 *
 * These are separate observations covering the entire DBMW object.
 * Quiesce other writers to check a particular batch.  The counters cannot
 * certify that a specific value reached stable storage.
 *
 * DEADLOCK PREVENTION
 *
 * Take the cache lock before entering a DBMAP iterator that holds its
 * own lock across callbacks.  A writer may already hold the cache lock
 * and the serialization mutex whilst waiting for DBMAP.  A cache read
 * lock alone would still allow a concurrent flush to hold that mutex.
 *
 * Strict iteration therefore owns the cache write lock for both passes.
 * For loose iteration DBMAP requests the same lock only when it must
 * call us with the underlying database locked.  SDBM does this a page
 * at a time, including when a page has been restarted too often.
 * Ordinary loose callbacks enter DBMW with the database unlocked.
 *
 * Callbacks must not re-enter the database being traversed or wait for
 * another thread to access it.  In particular, skip foreign user locks.
 *
 * On a read request for instance, we check the DBMW cache. If the key is not
 * present, we have to release the cache read lock, and lookup the DBMAP.
 * When we get the result, we need to write lock the cache and insert the read
 * value... unless it already exists due to a concurrent read, at which time we
 * want to simply discard the value we got since the cache is necessarily more
 * up-to-date than the DB due to the DBMW layer being the sole accessor to the
 * DBMAP.
 *
 * @author Raphael Manfredi
 * @date 2008-2009, 2014-2015
 */

#include "common.h"

/*
 * Debugging options.
 */

/**
 * When DBMW_CRC32_FRAMES is set, the stackframe used to compute the CRC32 of
 * the cached entry is preserved.
 *
 * This lets us provide additional context when a "stale value" is detected,
 * namely a cached entry that has been altered from userland outside of lock
 * protection boundaries.
 */
#if 0
#define DBMW_CRC32_FRAMES
#endif

#include "dbmw.h"

#include "atomic.h"
#include "bstr.h"
#include "buf.h"
#include "crc.h"
#include "dbmap.h"
#include "debug.h"
#include "hashing.h"
#include "hashlist.h"
#include "log.h"
#include "map.h"
#include "misc.h"				/* For english_strerror() */
#include "mutex.h"
#include "pmsg.h"
#include "pow2.h"
#include "pslist.h"
#include "rwlock.h"
#include "spinlock.h"
#include "stacktrace.h"
#include "stringify.h"
#include "thread.h"
#include "usrlock.h"
#include "walloc.h"
#include "xmalloc.h"
#include "zalloc.h"

#include "override.h"			/* Must be the last header included */

#define DBMW_CACHE	128			/**< Default amount of items to cache */
#define DBMW_SYNC_SLICE	16		/**< Cache flush slice for loose iterations */
#define DBMW_CRC32	0xffffffff	/**< Initial CRC32 value */

enum dbmw_magic          { DBMW_MAGIC = 0x28e7e7d2 };
enum dbmw_threaded_magic { DBMW_THREADED_MAGIC = 0x2eea5355 };

/**
 * Thread-private returned values.
 *
 * These are the result of dbmw_read_private() calls and are meant to be lazily
 * collected at the next call from the same thread.
 */
struct dbmw_returns {
	void *data;					/**< Value data */
	size_t len;					/**< Length of data */
};

struct dbmw_io_status {
	uint64 generation;			/**< Distinguish successive users of a small ID */
	int error;					/**< Zero when the I/O error flag is clear */
};

/**
 * Thread-safe extensions to the DBM wrapper.
 */
struct dbmw_threaded {
	enum dbmw_threaded_magic magic;
	int refcnt;					/**< Reference count */
	int map_active;				/**< Lookups and counts outside the cache lock */
	int traversals;				/**< Active iterations and stores */
	pmsg_t *mb;					/**< Message block used for CRC32 computation */
	rwlock_t cache_lock;		/**< R/W lock for the DBMW cache */
	mutex_t lock;				/**< DBMW object lock */
	spinlock_t io_lck;			/**< I/O error status lock */
	struct dbmw_returns *ret;	/**< Array of per-thread returned values */
	struct dbmw_io_status *errors;	/**< Allocated on the first I/O error */
};

static inline void
dbmw_threaded_check(const struct dbmw_threaded *dmt)
{
	g_assert(dmt != NULL);
	g_assert(DBMW_THREADED_MAGIC == dmt->magic);
}

/**
 * Our DBM wrapper.
 */
struct dbmw {
	enum dbmw_magic magic;
	dbmap_t *dm;				/**< Underlying database manager */
	const char *name;			/**< DB name, for logging */
	pmsg_t *mb;					/**< Message block used for serialization */
	bstr_t *bs;					/**< Binary stream used for deserialization */
	hash_list_t *keys;			/**< LRU list of keys cached */
	map_t *values;				/**< Map of values cached */
	AU64(r_access);				/**< Number of read accesses */
	AU64(w_access);				/**< Number of write accesses */
	AU64(r_hits);				/**< Number of read cache hits */
	AU64(w_hits);				/**< Number of write cache hits */
	AU64(lost_flush);			/**< Failed writes and deletions discarded */
	AU64(spurious_access);		/**< Spurious DBMAP accesses */
	size_t key_size;			/**< Size of keys (constant or maximum) */
	dbmap_keylen_t key_len;		/**< Optional, computes actual key length */
	size_t value_size;			/**< Maximum size of values (structure) */
	size_t value_data_size;		/**< Maximum size of values (serialized form) */
	size_t max_cached;			/**< Max amount of items to cache */
	size_t ndirty;				/**< Number of dirty cache entries */
	ssize_t cached;				/**< Known net change to the DBMAP count */
	size_t unknown;				/**< Dirty keys of unknown DBMAP presence */
	uint64 count_gen;			/**< Detect changes during a count */
	uint64 remove_gen;			/**< Locked removals during unlocked lookups */
	dbmw_serialize_t pack;		/**< Serialization routine for values */
	dbmw_deserialize_t unpack;	/**< Deserialization routine for values */
	dbmw_free_t valfree;		/**< Free routine for deserialized values */
	const dbg_config_t *dbg;	/**< Optional debugging */
	dbg_config_t *dbmap_dbg;	/**< Object created for DBMAP debugging */
	struct dbmw_threaded *mt;	/**< Multi-threaded extension */
	int error;					/**< Last errno value */
	uint8 ioerr;				/**< Had I/O error */
	uint8 is_volatile;			/**< Whether database dies when map dies */
	uint8 setting_volatile;		/**< Volatility change in progress */
	uint8 iterating;			/**< Within strict iteration */
};

static inline void
dbmw_check(const dbmw_t *dw)
{
	g_assert(dw != NULL);
	g_assert(DBMW_MAGIC == dw->magic);
}

/**
 * Loose iterating levels.
 */
enum dbmw_itertype {
	DBMW_ITER_STRICT = 0,		/**< Strict iteration */
	DBMW_ITER_LOOSE_ALL,		/**< Loose iteration, but with all keys */
	DBMW_ITER_LOOSE_RELAX,		/**< Relaxed loose, may skip entries */
};

/**
 * Lock the DBMW object, if flagged thread-safe.
 */
#define DBMW_LOCK(d) G_STMT_START {			\
	if ((d)->mt != NULL) {					\
		dbmw_threaded_check((d)->mt);		\
		mutex_lock(&(d)->mt->lock);			\
	}										\
} G_STMT_END

/**
 * Unlock the DBMW object, if flagged thread-safe.
 */
#define DBMW_UNLOCK(d) G_STMT_START {		\
	if ((d)->mt != NULL) {					\
		dbmw_threaded_check((d)->mt);		\
		mutex_unlock(&(d)->mt->lock);		\
	}										\
} G_STMT_END

/**
 * Assert that the DBMW object is locked if flagged thread-safe.
 */
#define assert_dbmw_is_locked(d) G_STMT_START {		\
	if ((d)->mt != NULL) {							\
		dbmw_threaded_check((d)->mt);				\
		assert_mutex_is_owned(&(d)->mt->lock);		\
	}												\
} G_STMT_END

/**
 * Read-lock the cache, if DBMW was flagged thread-safe.
 */
#define DBMW_READ_LOCK(d) G_STMT_START {	\
	if ((d)->mt != NULL) {					\
		dbmw_threaded_check((d)->mt);		\
		rwlock_rlock(&(d)->mt->cache_lock);	\
	}										\
} G_STMT_END

/**
 * Read-unlock the cache, if DBMW was flagged thread-safe.
 */
#define DBMW_READ_UNLOCK(d) G_STMT_START {		\
	if ((d)->mt != NULL) {						\
		dbmw_threaded_check((d)->mt);			\
		rwlock_runlock(&(d)->mt->cache_lock);	\
	}											\
} G_STMT_END

/**
 * Write-lock the cache, if DBMW was flagged thread-safe.
 */
#define DBMW_WRITE_LOCK(d) G_STMT_START {	\
	if ((d)->mt != NULL) {					\
		dbmw_threaded_check((d)->mt);		\
		rwlock_wlock(&(d)->mt->cache_lock);	\
	}										\
} G_STMT_END

/**
 * Write-unlock the cache, if DBMW was flagged thread-safe.
 */
#define DBMW_WRITE_UNLOCK(d) G_STMT_START {		\
	if ((d)->mt != NULL) {						\
		dbmw_threaded_check((d)->mt);			\
		rwlock_wunlock(&(d)->mt->cache_lock);	\
	}											\
} G_STMT_END

/**
 * Lock the read or write cache lock, if DBMW was flagged thread-safe.
 */
#define DBMW_RW_LOCK(d,wr) G_STMT_START {		\
	if ((d)->mt != NULL) {						\
		dbmw_threaded_check((d)->mt);			\
		if (wr)									\
			rwlock_wlock(&(d)->mt->cache_lock);	\
		else									\
			rwlock_rlock(&(d)->mt->cache_lock);	\
	}											\
} G_STMT_END

/**
 * Unlock the read or write cache lock, if DBMW was flagged thread-safe.
 */
#define DBMW_RW_UNLOCK(d,wr) G_STMT_START {			\
	if ((d)->mt != NULL) {							\
		dbmw_threaded_check((d)->mt);				\
		if (wr)										\
			rwlock_wunlock(&(d)->mt->cache_lock);	\
		else										\
			rwlock_runlock(&(d)->mt->cache_lock);	\
	}												\
} G_STMT_END

/**
 * Try to upgrade the read-lock into a write-lock, when DBMW is thread-safe.
 *
 * @return TRUE if lock was upgraded, or we're not running in thread-safe mode.
 */
static inline bool
DBMW_UPGRADE_LOCK_TRY(dbmw_t *dw)
{
	if (dw->mt != NULL) {
		dbmw_threaded_check(dw->mt);
		return rwlock_upgrade(&dw->mt->cache_lock);
	}

	return TRUE;
}

/**
 * Downgrade a write-lock into a read-lock, when DBMW is thread-safe.
 */
static inline void
DBMW_DOWNGRADE_LOCK(dbmw_t *dw)
{
	if (dw->mt != NULL) {
		dbmw_threaded_check(dw->mt);
		rwlock_downgrade(&dw->mt->cache_lock);
	}
}

/**
 * Is the DBMW write-locked?
 *
 * @return TRUE if the write-lock is held, or if we're not running in
 * thread-safe mode.
 */
static inline bool
DBMW_IS_WRITE_LOCKED(const dbmw_t *dw)
{
	if (dw->mt != NULL) {
		dbmw_threaded_check(dw->mt);
		return rwlock_is_owned(&dw->mt->cache_lock);
	}

	return TRUE;
}

/**
 * Assert that the cache lock is owned, when DBMW was flagged thread-safe.
 */
#define dbmw_assert_is_locked(d) G_STMT_START {			\
	if ((d)->mt != NULL) {								\
		dbmw_threaded_check((d)->mt);					\
		assert_rwlock_is_owned(&(d)->mt->cache_lock);	\
	}													\
} G_STMT_END

/*
 * A lookup may still be about to publish a result fetched before a copy
 * or clear.  Register readers before dropping the cache lock.  Exclusive
 * operations check the counter without waiting for it to reach zero,
 * since completion may itself require the cache lock.
 */
static inline void
dbmw_map_enter(const dbmw_t *dw)
{
	if (dw->mt != NULL) {
		g_assert(rwlock_is_used(&dw->mt->cache_lock));
		atomic_int_inc(&dw->mt->map_active);
	}
}

static inline void
dbmw_map_leave(const dbmw_t *dw)
{
	if (dw->mt != NULL)
		atomic_int_dec(&dw->mt->map_active);
}

/*
 * An iterator may call back into DBMW or remove keys directly in DBMAP.
 * Register traversals (including stores) under a brief write lock so
 * none can start once a snapshot holds the read lock.  The iterator
 * takes the cache lock separately for the duration it needs.
 */
static inline void
dbmw_traversal_begin(const dbmw_t *dw)
{
	if (dw->mt != NULL) {
		DBMW_WRITE_LOCK(dw);
		atomic_int_inc(&dw->mt->traversals);
		DBMW_WRITE_UNLOCK(dw);
	}
}

static inline void
dbmw_traversal_end(const dbmw_t *dw)
{
	if (dw->mt != NULL)
		atomic_int_dec(&dw->mt->traversals);
}

/* Presence in DBMAP, independent of the logical state in the cache. */
enum dbmw_presence {
	DBMW_KEY_UNKNOWN,			/* Blind write, failed lookup or failed write */
	DBMW_KEY_MISSING,
	DBMW_KEY_PRESENT
};

/**
 * A cached entry (deserialized value). 
 *
 * For compaction reason, we use a 32-bit value to store the length of the
 * data, not a size_t because we know we will never handle values that are
 * larger than 2^32 bytes through a DB that can be backed by SDBM.  This lets
 * us nicely align the cached structure on both 32 and 64-bit architectures
 * without wasting trailing bytes for padding.
 *
 * A clean item found in the DB has dirty=FALSE, absent=FALSE.
 * A dirty item (new or modified) has dirty=TRUE, absent=FALSE.
 * An item that does not exist has dirty=FALSE, absent=TRUE.
 * A deleted item has dirty=TRUE, absent=TRUE.
 *
 * An entry can be present and its value still unloaded (when only an existence
 * check on the key was performed, for instance).  Such an entry is clean,
 * has no data and no valid CRC.  A loaded value can also have zero length.
 * An unloaded entry with UNKNOWN presence holds a user lock after a
 * failed lookup.  Neither presence nor absence can be inferred from it.
 * Once unlocked it is reusable like any other clean cache entry.
 */
struct cached {
	void *data;				/**< Value data */
	uint32 len;				/**< Length of data */
	/* Next uint32 is a bit field */
	uint32 dirty:1;			/**< Whether entry is dirty */
	uint32 absent:1;		/**< Whether key is logically absent */
	uint32 presence:2;		/**< enum dbmw_presence in the underlying map */
	uint32 unloaded:1;		/**< Whether value is still unloaded in cache */
	uint32 traversed:1;		/**< Whether entry was traversed by iteration */
	uint32 skipped:1;		/**< Whether entry was skipped by iteration */
	uint32 removable:1;		/**< Entry must be removed after iteration? */
	uint32 mt:1;			/**< Has multi-threaded extension */
};

/**
 * A cached entry (deserialized value) for multi-threaded DBMW access.
 *
 * Structures of this form always have cached.mt = TRUE but are mostly
 * given as "struct cached".
 *
 * There is no per-entry lock: we instead use an array of spinlocks indexed
 * by a hash of the structure address to avoid bloat on each cached entry.
 */
struct cached_threaded {
	struct cached cached;		/**< The common part */
#ifdef DBMW_CRC32_FRAMES
	const struct stackatom *cf;	/**< Call frame at CRC32 computation time */
#endif
	usrlock_t *ulock;			/**< User lock to control the entry */
	uint32 crc32;				/**< The CRC32 of the serialized form */
	uint32 last_bad_crc32;		/**< Last bad reported CRC32 */
	time_t ctime;				/**< CRC32 computation time */
};

/**
 * To avoid embedding a spinlock in each cached_threaded structure and
 * at the same time avoid too much lock contention between separate entries,
 * we use an array of spinlocks to create the critical sections.
 *
 * The actual spinlock to use is obtained by hashing the structure pointer and
 * then indexing within the array.
 */
static spinlock_t dbmw_cached_locks[] = {
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 4 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 8 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 12 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 16 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 20 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 24 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 28 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 32 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 36 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 40 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 44 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 48 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 52 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 56 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 60 */
	SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT, SPINLOCK_INIT,	/* 64 */
};

#define DBMW_CACHED_HASH_MASK	(N_ITEMS(dbmw_cached_locks) - 1)

/**
 * Get spinlock to use based on the cached entry address.
 */
static inline spinlock_t *
dbmw_get_cached_lock(const struct cached_threaded * const ct)
{
	STATIC_ASSERT(IS_POWER_OF_2(DBMW_CACHED_HASH_MASK + 1));

	return &dbmw_cached_locks[pointer_hash_fast(ct) & DBMW_CACHED_HASH_MASK];
}

#define CACHED_LOCK(x)			spinlock(dbmw_get_cached_lock(x))
#define CACHED_UNLOCK(x)		spinunlock(dbmw_get_cached_lock(x))
#define CACHED_IS_LOCKED(x)		spinlock_is_held(dbmw_get_cached_lock(x))

/**
 * Cast a "struct cached *" to a "struct cached_threaded *" structure.
 *
 * @return NULL if the structure was not a multi-threaded version.
 */
static inline struct cached_threaded *
dbmw_cast_to_cached_threaded(const struct cached *c)
{
	if (!c->mt)
		return NULL;

	return (struct cached_threaded *) c;
}

/**
 * Computes key length.
 */
static inline size_t
dbmw_keylen(const dbmw_t *dw, const void *key)
{
	if (NULL == dw->key_len) {
		return dw->key_size;
	} else {
		size_t len = (*dw->key_len)(key);
		g_assert(len <= dw->key_size);
		return len;
	}
}

/*
 * The multi-threaded extension is installed before sharing the object
 * and remains there until destruction.  No DBMW lock is needed to test
 * for its presence.
 */
static inline void
dbmw_io_lock(const dbmw_t *dw)
{
	if (dw->mt != NULL)
		spinlock(&dw->mt->io_lck);
}

static inline void
dbmw_io_unlock(const dbmw_t *dw)
{
	if (dw->mt != NULL)
		spinunlock(&dw->mt->io_lck);
}

/**
 * Record the shared and thread-private I/O status without acquiring the
 * cache lock or the DBMW mutex.  Preserve the last shared error code for
 * dbmw_strerror() after success.
 *
 * The diagnostic array is allocated lazily on the first error.  Do not
 * allocate or free it whilst holding the spinlock.
 */
static void
dbmw_set_ioerr(dbmw_t *dw, int error)
{
	struct dbmw_threaded *dmt = dw->mt;
	struct dbmw_io_status *errors = NULL;
	int saved_errno = errno;
	unsigned stid = 0;
	uint64 gen = 0;

	if (dmt != NULL) {
		stid = thread_small_id();
		if (error)
			gen = thread_generation();
	}

	dbmw_io_lock(dw);

	if (dmt != NULL && error && NULL == dmt->errors) {
		dbmw_io_unlock(dw);
		WALLOC0_ARRAY(errors, THREAD_MAX);
		dbmw_io_lock(dw);

		/* Another thread may have allocated the array in the meantime. */
		if (NULL == dmt->errors) {
			dmt->errors = errors;
			errors = NULL;
		}
	}

	dw->ioerr = 0 != error;
	if (error)
		dw->error = error;

	if (dmt != NULL && dmt->errors != NULL) {
		struct dbmw_io_status *s = &dmt->errors[stid];

		if (error)
			s->generation = gen;
		s->error = error;
	}

	dbmw_io_unlock(dw);

	if (errors != NULL)
		WFREE_ARRAY_NULL(errors, THREAD_MAX);

	errno = saved_errno;
}

/*
 * The DBMAP operation is complete and a different thread may already
 * have replaced its shared status.  Use the caller's saved code.
 */
static inline int
dbmw_record_map_ioerr(dbmw_t *dw)
{
	int error = dbmap_get_ioerr(dw->dm);

	dbmw_set_ioerr(dw, error);
	return error;
}

/**
 * @return the calling thread's last recorded I/O status on this DBMW,
 * or the shared status when the DBMW is not thread-safe.  Zero means
 * no I/O error.  This call neither clears the status nor changes errno.
 */
int
dbmw_get_ioerr(const dbmw_t *dw)
{
	const struct dbmw_threaded *dmt;
	int saved_errno = errno;
	int error = 0;
	unsigned stid = 0;
	uint64 gen = 0;

	dbmw_check(dw);
	dmt = dw->mt;

	if (dmt != NULL) {
		stid = thread_small_id();
		gen = thread_generation();
	}

	dbmw_io_lock(dw);
	if (NULL == dmt) {
		error = dw->ioerr ? dw->error : 0;
	} else if (dmt->errors != NULL) {
		const struct dbmw_io_status *s = &dmt->errors[stid];

		if (s->error && s->generation == gen)
			error = s->error;
	}
	dbmw_io_unlock(dw);

	errno = saved_errno;
	return error;
}

/**
 * Check the shared I/O error flag.  Another thread can change it before
 * the next call.  Use errno where the operation documents its meaning.
 */
bool
dbmw_has_ioerr(const dbmw_t *dw)
{
	bool ioerr;

	dbmw_check(dw);

	dbmw_io_lock(dw);
	ioerr = dw->ioerr;
	dbmw_io_unlock(dw);

	return ioerr;
}

/**
 * @return the cumulative number of failed updates discarded since creation.
 * A later successful operation does not reset this counter.
 */
uint64
dbmw_lost_writes(const dbmw_t *dw)
{
	dbmw_check(dw);

	return AU64_VALUE(&dw->lost_flush);
}

/**
 * @return the effective cache capacity, as a number of entries.
 *
 * The capacity is set at creation and does not change.  The actual
 * occupancy may temporarily exceed it when entries are user-locked.
 */
size_t
dbmw_cache_size(const dbmw_t *dw)
{
	dbmw_check(dw);

	return dw->max_cached;
}

/**
 * @return the number of dirty cache entries, including pending deletions
 * and busy entries.  No attempt is made to flush them.
 */
size_t
dbmw_dirty_count(const dbmw_t *dw)
{
	size_t count;

	dbmw_check(dw);

	/* A concurrent sync can change ndirty under the cache read lock. */
	DBMW_READ_LOCK(dw);
	DBMW_LOCK(dw);
	count = dw->ndirty;
	DBMW_UNLOCK(dw);
	DBMW_READ_UNLOCK(dw);

	return count;
}

/**
 * Error string for last error.
 */
const char *
dbmw_strerror(const dbmw_t *dw)
{
	int error;

	dbmw_check(dw);

	dbmw_io_lock(dw);
	error = dw->error;
	dbmw_io_unlock(dw);

	return english_strerror(error);
}

/**
 * @return type of underlying map.
 */
enum dbmap_type
dbmw_map_type(const dbmw_t *dw)
{
	dbmw_check(dw);

	return dbmap_type(dw->dm);
}

/**
 * @return the underlying DBMAP layer.
 */
const dbmap_t *
dbmw_map(const dbmw_t *dw)
{
	dbmw_check(dw);

	return dw->dm;
}

/**
 * Get the modification time of the underlying DBMAP.
 *
 * This does not flush the DBMW cache, so unflushed mutations are not
 * reflected in the result.  Leave synchronization to the DBMAP layer:
 * there is no need to acquire the cache lock to inspect its metadata.
 *
 * @return TRUE on success, FALSE with errno set on error.  On failure,
 * the supplied time is left untouched.
 */
bool
dbmw_mtime(const dbmw_t *dw, time_t *mtime)
{
	dbmw_check(dw);

	return dbmap_mtime(dw->dm, mtime);
}

/**
 * @return name of DBMW.
 */
const char *
dbmw_name(const dbmw_t *dw)
{
	dbmw_check(dw);

	return dw->name;
}

/**
 * Add or withdraw a dirty entry's contribution.  A creation counts as +1,
 * a deletion as -1 and a replacement as 0.  An uncached write need not
 * probe DBMAP: defer that work until a count is actually requested.
 *
 * Requires the cache write lock, or the cache read lock and DBMW mutex
 * during write-back.  No DBMAP access here.
 */
static void
dbmw_account(dbmw_t *dw, const struct cached *entry, int direction)
{
	g_assert(1 == direction || -1 == direction);

	if (!entry->dirty)
		return;

	if (direction > 0) {
		dw->ndirty++;
	} else {
		g_assert(dw->ndirty != 0);
		dw->ndirty--;
	}

	if (DBMW_KEY_UNKNOWN == entry->presence) {
		if (direction > 0) {
			dw->unknown++;
		} else {
			g_assert(dw->unknown != 0);
			dw->unknown--;
		}
	} else {
		int delta = !entry->absent - (DBMW_KEY_PRESENT == entry->presence);

		if (0 == delta)
			return;
		dw->cached += direction * delta;
	}
	dw->count_gen++;
}

/*
 * SDBM can change its key count before reporting a failed write or
 * deletion.  Keep the logical value dirty and let dbmw_count() determine
 * whether the key is still in DBMAP.  Do not probe a failing DB here.
 *
 * Even an already UNKNOWN key must advance count_gen: a concurrent
 * count may have probed the key just before this write changed the map.
 * The same locking requirements as for dbmw_account() apply.
 */
static void
dbmw_forget_presence(dbmw_t *dw, struct cached *entry)
{
	g_assert(entry->dirty);

	dbmw_account(dw, entry, -1);
	entry->presence = DBMW_KEY_UNKNOWN;
	dbmw_account(dw, entry, +1);
}

struct dbmw_count_key {
	void *key;
	bool present;
};

struct dbmw_count_ctx {
	dbmw_t *dw;
	struct dbmw_count_key *keys;
	size_t n;
};

/**
 * Map iterator collecting keys with unresolved backing presence.
 *
 * The cache read lock and the DBMW mutex are held, so the set of dirty
 * entries of unknown presence and its size (dw->unknown) are stable.
 * Copy the keys themselves, not the cache entries, since the latter may
 * change or disappear while consulting DBMAP.
 */
static void
dbmw_count_collect(void *key, void *value, void *data)
{
	const struct cached *entry = value;
	struct dbmw_count_ctx *ctx = data;

	if (entry->dirty && DBMW_KEY_UNKNOWN == entry->presence) {
		g_assert(ctx->n < ctx->dw->unknown);
		ctx->keys[ctx->n++].key = wcopy(key, dbmw_keylen(ctx->dw, key));
	}
}

/**
 * Capture the generation and keys needed to resolve the count adjustment.
 *
 * The cache read lock and DBMW mutex must both be held.  The context has
 * been initialized with an empty key array.  Allocate space for exactly
 * the unresolved dirty keys, if any; known adjustments need no probes.
 *
 * @return the generation against which the snapshot must be validated.
 */
static uint64
dbmw_count_snapshot(struct dbmw_count_ctx *ctx)
{
	dbmw_t *dw = ctx->dw;
	uint64 gen = dw->count_gen;

	if (dw->unknown != 0) {
		WALLOC0_ARRAY(ctx->keys, dw->unknown);
		map_foreach(dw->values, dbmw_count_collect, ctx);
		g_assert(ctx->n == dw->unknown);
	}

	return gen;
}

/**
 * Probe the backing map for the presence of the copied keys, then count
 * the physical keys in DBMAP, even if a presence probe fails.
 *
 * No cache lock or DBMW mutex acquired by dbmw_count() is held here:
 * the copied keys remain valid independently of concurrent cache changes.
 * Stop on the first presence-probe I/O error; the caller will ignore the
 * unresolved adjustments in that case.
 *
 * @param ctx		snapshot to populate with the observed presence
 * @param error	where to record the first probe error, or zero
 *
 * @return the number of keys reported by DBMAP.
 */
static size_t
dbmw_count_probe(struct dbmw_count_ctx *ctx, int *error)
{
	dbmw_t *dw = ctx->dw;
	size_t i;

	*error = 0;

	for (i = 0; i < ctx->n; i++) {
		errno = 0;
		ctx->keys[i].present =
			booleanize(dbmap_contains(dw->dm, ctx->keys[i].key));
		*error = dbmap_get_ioerr(dw->dm);
		if G_UNLIKELY(*error)
			break;
	}

	return dbmap_count(dw->dm);
}

/**
 * Reconcile a successfully probed snapshot with the logical cache state.
 *
 * The caller must hold the cache lock and the DBMW mutex and must have
 * verified that the generation has not changed.  The snapshot keys must
 * still be dirty and unresolved.  For each, the net change is the logical
 * presence in cache minus the observed physical presence in DBMAP.
 *
 * If publish is TRUE, the cache must be write-locked: transfer each
 * unresolved adjustment into the known accounting by recording the
 * observed presence.  Otherwise only compute the adjustment for this call.
 *
 * @param ctx		successfully probed and validated snapshot
 * @param delta	known net adjustment, captured before publication
 * @param publish	whether to update the cached presence information
 *
 * @return the net adjustment including the successfully probed keys.
 */
static ssize_t
dbmw_count_reconcile(const struct dbmw_count_ctx *ctx, ssize_t delta,
	bool publish)
{
	dbmw_t *dw = ctx->dw;
	size_t i;

	for (i = 0; i < ctx->n; i++) {
		const struct dbmw_count_key *k = &ctx->keys[i];
		struct cached *entry = map_lookup(dw->values, k->key);

		g_assert(entry != NULL && entry->dirty);
		g_assert(DBMW_KEY_UNKNOWN == entry->presence);
		delta += !entry->absent - k->present;
		if (publish) {
			dbmw_account(dw, entry, -1);
			entry->presence = k->present ?
				DBMW_KEY_PRESENT : DBMW_KEY_MISSING;
			dbmw_account(dw, entry, +1);
		}
	}

	return delta;
}

/**
 * Release the snapshot's copied keys and key array.
 *
 * The cache locks acquired by dbmw_count() are no longer held.  Nothing
 * in the snapshot is owned by the cache, so disposal needs no cache lock.
 * This is done for every attempt, including an invalidated snapshot.
 */
static void
dbmw_count_dispose(struct dbmw_count_ctx *ctx)
{
	dbmw_t *dw = ctx->dw;
	size_t i;

	for (i = 0; i < ctx->n; i++) {
		void *key = ctx->keys[i].key;

		wfree(key, dbmw_keylen(dw, key));
	}
	if (ctx->keys != NULL)
		WFREE_ARRAY_NULL(ctx->keys, ctx->n);
}

/**
 * Count logical keys without flushing values or waiting for their user locks.
 * Copy only unresolved keys, since the cache can change during DBMAP calls.
 * Retry if a flush or edit changed the adjustment in the meantime.
 * On I/O error, dbmw_has_ioerr() is set and the result includes only
 * known adjustments.  Unresolved keys will be probed again next time.
 */
size_t
dbmw_count(dbmw_t *dw)
{
	struct dbmw_count_ctx ctx;
	size_t count;
	ssize_t delta;
	bool retry;

	dbmw_check(dw);

	do {
		uint64 gen;
		bool publish;
		int error;

		/* Capture the unresolved keys and register the unlocked lookup. */
		ZERO(&ctx);
		ctx.dw = dw;
		DBMW_READ_LOCK(dw);
		DBMW_LOCK(dw);
		gen = dbmw_count_snapshot(&ctx);
		DBMW_UNLOCK(dw);
		dbmw_map_enter(dw);
		DBMW_READ_UNLOCK(dw);

		count = dbmw_count_probe(&ctx, &error);

		/* If the upgrade fails, use the result just for this call. */
		DBMW_READ_LOCK(dw);
		dbmw_map_leave(dw);
		publish = ctx.n != 0 && !error && DBMW_UPGRADE_LOCK_TRY(dw);
		DBMW_LOCK(dw);

		/*
		 * A changed generation means the observed presence may no longer
		 * correspond to the current adjustment.  Discard and try again.
		 */

		retry = gen != dw->count_gen;
		delta = dw->cached;

		/* Keep unresolved keys for retry on I/O error. */
		if (!retry && ctx.n != 0)
			dbmw_set_ioerr(dw, error);
		if (!retry && !error)
			delta = dbmw_count_reconcile(&ctx, delta, publish);

		DBMW_UNLOCK(dw);
		DBMW_RW_UNLOCK(dw, publish);

		dbmw_count_dispose(&ctx);
	} while (retry);

	if (delta < 0)
		return count >= (size_t) -delta ? count - (size_t) -delta : 0;
	return count + (size_t) delta;
}

/**
 * @return human-readable name of DBMW iteration type.
 */
static const char *
dbmw_itertype_str(const enum dbmw_itertype type)
{
	switch (type) {
	case DBMW_ITER_STRICT:		return "strict";
	case DBMW_ITER_LOOSE_ALL:	return "loose";
	case DBMW_ITER_LOOSE_RELAX:	return "relaxed";
	}

	return "UNKNOWN";
}

/**
 * Create a new DBM wrapper over already created DB map.
 *
 * If value_data_size is 0, the length for value_size is used.
 *
 * @param dm				The database (already opened)
 * @param name				Database name, for logs
 * @param value_size		Maximum value size, in bytes (structure)
 * @param value_data_size	Maximum value size, in bytes (serialized form)
 * @param pack				Serialization routine for values
 * @param unpack			Deserialization routine for values
 * @param valfree			Free routine for value (or NULL if none needed)
 * @param cache_size		Amount of items to cache (0 = no cache, 1 = default)
 * @param hash_func			Key hash function
 * @param eq_func			Key equality test function
 *
 * If serialization and deserialization routines are NULL pointers, data
 * will be stored and retrieved as-is.  In that case, they must be both
 * NULL.
 */
dbmw_t *
dbmw_create(dbmap_t *dm, const char *name,
	size_t value_size, size_t value_data_size,
	dbmw_serialize_t pack, dbmw_deserialize_t unpack, dbmw_free_t valfree,
	size_t cache_size, hash_fn_t hash_func, eq_fn_t eq_func)
{
	dbmw_t *dw;

	g_assert(pack == NULL || value_size != 0);
	g_assert((pack != NULL) == (unpack != NULL));
	g_assert(valfree == NULL || unpack != NULL);
	g_assert(dm != NULL);

	WALLOC0(dw);
	dw->magic = DBMW_MAGIC;
	dw->dm = dm;
	dw->name = name;

	dw->key_size = dbmap_key_size(dm);
	dw->key_len = dbmap_key_length(dm);
	dw->value_size = value_size;
	dw->value_data_size = 0 == value_data_size ? value_size : value_data_size;

	/* Make sure we do not violate the SDBM constraint */
	g_assert(sdbm_is_storable(dw->key_size, dw->value_data_size));

	/*
	 * There must be a serialization routine if the serialized length is not
	 * the same as the structure length.
	 */
	g_assert(dw->value_size == dw->value_data_size || pack != NULL);

	/*
	 * For a small amount of items, a PATRICIA tree is more efficient
	 * than a hash table although it uses more memory.
	 */

	if (
		NULL == dw->key_len &&
		dw->key_size * 8 <= PATRICIA_MAXBITS &&
		cache_size <= DBMW_CACHE
	) {
		dw->values = map_create_patricia(dw->key_size * 8);
	} else {
		dw->values = map_create_hash(hash_func, eq_func);
	}

	dw->keys = hash_list_new(hash_func, eq_func);
	dw->pack = pack;
	dw->unpack = unpack;
	dw->valfree = valfree;

	/*
	 * If a serialization routine is provided, we'll also have a need for
	 * deserialization.  Allocate the message in/out streams.
	 *
	 * We're allocating one more byte than necessary to be able to check
	 * whether serialization stays within the imposed boundaries.
	 */

	if (dw->pack != NULL) {
		dw->bs = bstr_create();
		dw->mb = pmsg_new(PMSG_P_DATA, NULL, dw->value_data_size + 1);
	}

	/*
	 * If cache_size is zero, we won't cache anything but the latest
	 * value requested, in deserialized form.  If modified, it will be
	 * written back immediately.
	 *
	 * If cache_size is one, use the default (DBMW_CACHE).
	 *
	 * Any other value is used as-is.
	 */

	if (0 == cache_size)
		dw->max_cached = 1;		/* No cache, only keep latest around */
	else if (cache_size == 1)
		dw->max_cached = DBMW_CACHE;
	else
		dw->max_cached = cache_size;

	if (common_dbg)
		s_debug("DBMW created \"%s\" with %s back-end "
			"(max cached = %zu, key=%zu bytes, value=%zu bytes, "
			"%zu max serialized)",
			dw->name, dbmw_map_type(dw) == DBMAP_SDBM ? "sdbm" : "map",
			dw->max_cached, dw->key_size, dw->value_size, dw->value_data_size);

	return dw;
}

/**
 * Mark the DBMW wrapper as thread-safe.
 *
 * This means one can then safely share the DBMW wrapper object between threads
 * and keep the underlying database consistent.
 */
void
dbmw_thread_safe(dbmw_t *dw)
{
	struct dbmw_threaded *mt;

	dbmw_check(dw);

	if G_UNLIKELY(dw->mt != NULL) {
		s_carp("%s(): spurious call ignored", G_STRFUNC);
		return;
	}

	g_assert_log(0 == map_count(dw->values),
		"%s(): must be called before being used (cache count is %zu)",
		G_STRFUNC, map_count(dw->values));

	WALLOC0(dw->mt);
	mt = dw->mt;
	mt->magic = DBMW_THREADED_MAGIC;
	mt->refcnt = 1;
	if (dw->pack != NULL)
		mt->mb = pmsg_new(PMSG_P_DATA, NULL, dw->value_data_size + 1);
	rwlock_init(&mt->cache_lock);
	mutex_init(&mt->lock);
	spinlock_init(&mt->io_lck);

	dbmap_thread_safe(dw->dm);
}

/**
 * Grab the cache write-lock to perform updates atomically.
 *
 * It is possible to lock the database several times as long as each locking
 * is paired with a corresponding unlocking in the execution flow.
 *
 * The DBMW layer must have been marked thread-safe already.
 */
void
dbmw_lock(dbmw_t *dw)
{
	dbmw_check(dw);
	g_assert_log(dw->mt != NULL,
		"%s(): DBMW \"%s\" not marked thread-safe", G_STRFUNC, dw->name);

	DBMW_WRITE_LOCK(dw);
}

/**
 * Release the cache write-lock.
 *
 * The DBMW layer must have been marked thread-safe already and locked by
 * the calling thread.
 */
void
dbmw_unlock(dbmw_t *dw)
{
	dbmw_check(dw);
	g_assert_log(dw->mt != NULL,
		"%s(): DBMW \"%s\" not marked thread-safe", G_STRFUNC, dw->name);

	DBMW_WRITE_UNLOCK(dw);
}

/**
 * Report that the computed CRC32 for the cached entry is bad.
 *
 * @param dw		the DBMW object to which the cached entry belongs
 * @param key		the key in the database for which we have a cached entry
 * @param ct		the cached (threaded) entry with known CRC32
 * @param crc32		the computed CRC32 that is mismatching with the known one
 * @param caller	the name of the calling routine we want to log
 */
void
dbmw_report_bad_crc32(const dbmw_t *dw, const void *key,
	struct cached_threaded *ct, uint32 crc32, const char *caller)
{
	bool first = ct->crc32 == ct->last_bad_crc32;

	g_assert(CACHED_IS_LOCKED(ct));

	ct->last_bad_crc32 = crc32;

	/* Don't s_carp() as this is asynchronous wrt data change */
	s_critical("%s(): DBMW \"%s\" concurrent %sdata tampering "
		"detected for cached entry %p in last %s, CRC32=0x%x",
		caller, dw->name, first ? "" : "additional ", ct,
		compact_time(delta_time(tm_time(), ct->ctime)), crc32);

#ifdef DBMW_CRC32_FRAMES
	s_warning("%s(): CRC32 computed from:", caller);
	stacktrace_atom_decorate(stderr, ct->cf,
		STACKTRACE_F_ORIGIN | STACKTRACE_F_SOURCE);
#endif	/* DBMW_CRC32_FRAMES */

	if (dbg_ds_debugging(dw->dbg, 1, DBG_DSF_ALL)) {
		struct cached *entry = &ct->cached;
		dbg_ds_log(dw->dbg, dw, "%s(): %s key=%s "
			"(CRC32=0x%x, expected 0x%x, computed %s ago)",
			caller, entry->dirty ? "dirty" : "clean",
			dbg_ds_keystr(dw->dbg, key, (size_t) -1),
			crc32, ct->crc32,
			compact_time(delta_time(tm_time(), ct->ctime)));
	}
}

/**
 * Lock cached entry from userland.
 *
 * @attention
 * We must hold at least the read lock on the DBMW cache.  If we are holding
 * the write lock, the cache must be in a consistent state because the write
 * lock will be released if we have to wait for the user lock on the entry.
 *
 * @param dw		the DBMW object
 * @param c			the (multi-threaded) cached entry to lock
 * @param wlocked	whether the DBMW object is write-locked already
 */
static void
dbmw_entry_lock(const dbmw_t *dw, struct cached *c, bool wlocked)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

	dbmw_threaded_check(dw->mt);
	g_assert(rwlock_is_used(&dw->mt->cache_lock));	/* At least read-locked */
	g_assert(ct != NULL);							/* Is multi-threaded */
	g_assert(!wlocked || rwlock_is_owned(&dw->mt->cache_lock));

	/*
	 * The user lock protecting the cached entry is created atomically
	 * if not already present.
	 *
	 * We use recursive locks to allow a user thread to freely call routines
	 * that will request a lock on the record without having to bother whether
	 * it already owns the lock.  The purpose of the user lock is to grant
	 * the thread exclusive access (i.e. provides the mutex semantics).  This
	 * naturally requires that the thread properly unlocks each lock it takes.
	 */

	switch (usrlock_recursive_create_lock(&ct->ulock)) {
	case USRLOCK_OK:
		break;
	case USRLOCK_DEADLOCK:
		/*
		 * This is a deadlock among all the held user locks that would happen
		 * if we were to call usrlock_wait(), based on the user locks that
		 * this thread already owns.
		 */
		s_error("%s(): deadlock condition detected", G_STRFUNC);
	case USRLOCK_WAIT:
		/*
		 * Before waiting on the user lock, we need to release all the locks
		 * we are holding and we will grab them again afterwards.
		 * This routine must therefore be called with a consistent DBMW cache
		 * and not in the middle of an update operation.
		 *
		 * NOTA BENE: we cannot create deadlocks here by releasing our lock,
		 * waiting for the user lock, and grabbing our lock again because
		 * low-level locks and user locks are not in the same "space".  All
		 * user locks are long-lasting and when we wait for a user lock we
		 * are not holding any low-level lock.
		 */

		DBMW_RW_UNLOCK(dw, wlocked);

		/* The r/w lock must be the only lock we had upon entry */
		thread_assert_no_locks(G_STRFUNC);

		usrlock_wait();			/* Wait for the lock */

		/*
		 * Now that we got the user lock on the cached entry, regrab the cache
		 * lock we had upon entry.
		 */

		DBMW_RW_LOCK(dw, wlocked);
		break;
	}
}

/**
 * Unlock cached entry (userland lock).
 */
static void
dbmw_entry_unlock(const dbmw_t *dw, struct cached *c)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

	dbmw_threaded_check(dw->mt);
	g_assert(rwlock_is_used(&dw->mt->cache_lock));	/* At least read-locked */
	g_assert(ct != NULL);

	usrlock_unlock(ct->ulock);
}

/**
 * Unlock cached entry (userland lock), if locked by thread.
 */
static void
dbmw_entry_unlock_if_needed(const dbmw_t *dw, struct cached *c)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

	dbmw_threaded_check(dw->mt);
	g_assert(rwlock_is_used(&dw->mt->cache_lock));	/* At least read-locked */
	g_assert(ct != NULL);

	if (ct->ulock != NULL && usrlock_is_owned(ct->ulock))
		usrlock_unlock(ct->ulock);
}

/**
 * Check whether cached entry is locked from userland.
 */
static bool
dbmw_entry_is_user_locked(const struct cached *c)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

    return ct != NULL && ct->ulock != NULL &&
        usrlock_is_held(ct->ulock);
}

/**
 * Check whether cached entry is owned by this thread from userland.
 */
static bool
dbmw_entry_is_user_owned(const struct cached *c)
{
    struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

    return ct != NULL && ct->ulock != NULL &&
        usrlock_is_owned(ct->ulock);
}

/**
 * Check whether cached entry is either locked or currently waiting for a lock.
 */
static bool
dbmw_entry_is_busy(const struct cached *c)
{
    struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

    return ct != NULL && ct->ulock != NULL &&
        usrlock_is_busy(ct->ulock);
}

/**
 * Check whether cached entry is free (unlocked) or owned (locked) by thread.
 */
static bool
dbmw_entry_is_free_or_owned(const struct cached *c)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

	if (NULL == ct || NULL == ct->ulock)
		return TRUE;		/* Not locked */

	return !usrlock_is_held(ct->ulock) || usrlock_is_owned(ct->ulock);
}

/**
 * @return "unlockable", "free", "owned" or "locked by ..." depending on
 * cached entry.
 */
static const char *
dbmw_entry_state(const struct cached *c)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

	if (NULL == ct || NULL == ct->ulock)
		return "unlockable";

	if (usrlock_is_held(ct->ulock)) {
		if (usrlock_is_owned(ct->ulock)) {
			return "owned";
		} else {
			buf_t *b = buf_private(G_STRFUNC, 80);

			buf_printf(b, "locked by %s",
				thread_id_name(usrlock_owner(ct->ulock)));

			return buf_data(b);
		}
	}

	return "free";
}

/**
 * Serialize value if necessary.
 *
 * On entry, the DBMW object must be locked to guarantee exclusive access
 * on the serialization buffer.
 *
 * @param dw		the DBMW object
 * @param mb		the message block to use for serialization
 * @param entry		the cached entry holding the value
 * @param dptr		datum pointer to update with serialized value
 * @param caller	calling routine, for error logging
 *
 * @return TRUE if OK and ``dptr'' was properly updated.
 */
static bool
dbmw_serialize(const dbmw_t *dw, pmsg_t *mb, const struct cached *entry,
	dbmap_datum_t *dptr, const char *caller)
{
	dbmw_check(dw);
	assert_dbmw_is_locked(dw);
	g_assert(entry != NULL);
	g_assert(!entry->unloaded);
	g_assert(dptr != NULL);

	/*
	 * Serialize value into our reused message block if a
	 * serialization routine was provided.
	 */

	if (dw->pack != NULL) {
		pmsg_reset(mb);
		(*dw->pack)(mb, entry->data);

		dptr->data = deconstify_pointer(pmsg_start(mb));
		dptr->len  = pmsg_size(mb);

		/*
		 * We allocated the message block one byte larger than the
		 * maximum size, in order to detect unexpected serialization
		 * overflows.
		 */

		if G_UNLIKELY(dptr->len > dw->value_data_size) {
			/* Don't s_carp() as this is asynchronous wrt data change */
			s_critical("%s(): DBMW \"%s\" serialization overflow in %s()",
					caller, dw->name, stacktrace_function_name(dw->pack));
			return FALSE;
		}
	} else {
		dptr->data = entry->data;
		dptr->len = entry->len;
	}

	return TRUE;
}

enum dbmw_writeback {
	DBMW_WB_IMMEDIATE,		/* Temporary, never counted in the cache */
	DBMW_WB_CACHED,			/* Eviction or full sync */
	DBMW_WB_DELETED			/* Sync pending deletions only */
};

/**
 * Prepare the serialized datum for a write-back.
 *
 * The DBMW mutex is held, as is the cached entry lock when threaded.
 * On ESTALE, return the computed CRC32 for reporting after releasing
 * the DBMW mutex.
 *
 * @return zero on success, ERANGE on serialization failure, or ESTALE
 * if the serialized value does not match the cached CRC32.
 */
static int
dbmw_write_back_prepare(dbmw_t *dw, const struct cached *value,
	const struct cached_threaded *ct, dbmap_datum_t *dval, uint32 *crc32,
	const char *caller)
{
	if (value->absent) {
		/* Key not present, value is null item */
		dval->data = NULL;
		dval->len = 0;
		return 0;
	}

	if (!dbmw_serialize(dw, dw->mb, value, dval, caller))
		return ERANGE;			/* Serialization too large */

	/*
	 * Do not flush a threaded cached value that has been tampered with.
	 */

	if (ct != NULL) {
		*crc32 = crc32_update(DBMW_CRC32, dval->data, dval->len);

		if G_UNLIKELY(*crc32 != ct->crc32)
			return ESTALE;
	}

	return 0;
}

/**
 * Perform the DBMAP operation and settle the dirty entry's accounting.
 *
 * The DBMW mutex is held, as is the cached entry lock when threaded.
 * The serialized datum must remain valid until DBMAP has consumed it.
 *
 * @return zero on success, EIO on I/O error, or EFAULT on other errors
 * from the DBMAP layer.
 */
static int
dbmw_write_back_commit(dbmw_t *dw, const void *key, struct cached *value,
	const dbmap_datum_t *dval, enum dbmw_writeback mode, int *ioerr,
	const char *caller)
{
	int error, saved_errno, status = 0;
	bool ok;

	/*
	 * If cached entry is absent, delete the key.
	 * Otherwise store the serialized value.
	 *
	 * Dirty bit is cleared on success.
	 */

	if (
		dbg_ds_debugging(dw->dbg, 1,
			DBG_DSF_CACHING | DBG_DSF_UPDATE | DBG_DSF_INSERT | DBG_DSF_DELETE)
	) {
		dbg_ds_log(dw->dbg, dw, "%s: %s dirty value (%zu byte%s) key=%s",
			caller, value->absent ? "deleting" : "flushing",
			dval->len, plural(dval->len),
			dbg_ds_keystr(dw->dbg, key, (size_t) -1));
	}

	errno = 0;
	ok = value->absent ?
		dbmap_remove(dw->dm, key) : dbmap_insert(dw->dm, key, *dval);
	saved_errno = errno;
	error = dbmap_get_ioerr(dw->dm);
	dbmw_set_ioerr(dw, error);
	if (ioerr != NULL)
		*ioerr = error;

	if (!ok && mode != DBMW_WB_IMMEDIATE)
		dbmw_forget_presence(dw, value);

	if (ok) {
		/* Retire this adjustment only after the DBMAP operation succeeds. */
		if (mode != DBMW_WB_IMMEDIATE)
			dbmw_account(dw, value, -1);
		value->presence = value->absent ? DBMW_KEY_MISSING : DBMW_KEY_PRESENT;
		value->dirty = FALSE;
	} else if (error) {
		s_warning("DBMW \"%s\" I/O error whilst %s dirty entry: %s",
			dw->name, value->absent ? "deleting" : "flushing",
			english_strerror(error));
		status = EIO;
	} else {
		s_warning("DBMW \"%s\" error whilst %s dirty entry: %s",
			dw->name, value->absent ? "deleting" : "flushing",
			english_strerror(saved_errno ? saved_errno : EFAULT));
		status = EFAULT;
	}

	return status;
}

/**
 * Write back cached value to disk.
 *
 * If ioerr is supplied, record the underlying I/O error there.  Keep
 * the EIO return code distinct from EBUSY even when DBMAP reports EBUSY.
 *
 * @return 0 on success, an error code otherwise: EIO on I/O error, EBUSY if
 * the entry was skipped, ERANGE on serialization error,
 * EFAULT on other errors from the DBMAP layer, ESTALE for corrupted data.
 */
static int
dbmw_write_back(dbmw_t *dw, const void *key, struct cached *value,
	enum dbmw_writeback mode, int *ioerr)
{
	dbmap_datum_t dval;
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(value);
	uint32 crc32 = 0;
	int status;

	/*
	 * Need to lock the cache entry if it's a thread-protected one since
	 * we're going to verify its CRC32 value and we need exclusive access
	 * to the data between the time it is serialized up to the time it
	 * is being verified.
	 *
	 * Moreover, we want to avoid flushing to disk data that would be
	 * in the process of being modified possibly by another thread, since
	 * it could result in flushing inconsistent entries.
	 */

	if (ct != NULL)
		CACHED_LOCK(ct);

	/* Concurrent syncs share the cache read lock.  Test dirty here. */
	if (
		!value->dirty ||
		(DBMW_WB_DELETED == mode && !value->absent) ||
		dbmw_entry_is_busy(value)
	) {
		if (ct != NULL)
			CACHED_UNLOCK(ct);
		return EBUSY;
	}

	/*
	 * Enter critical section to:
	 * - ensure exclusive access to dw->mb, if needed
	 * - update the necessary dw fields.
	 *
	 * It will last until we are done with writing to the DBMAP.
	 */

	DBMW_LOCK(dw);

	status = dbmw_write_back_prepare(dw, value, ct, &dval, &crc32, G_STRFUNC);
	if (0 == status) {
		status = dbmw_write_back_commit(dw, key, value, &dval, mode,
			ioerr, G_STRFUNC);
	}

	DBMW_UNLOCK(dw);

	/* Report a bad CRC32 with only the cached entry lock held. */
	if G_UNLIKELY(ESTALE == status)
		dbmw_report_bad_crc32(dw, key, ct, crc32, G_STRFUNC);

	if (ct != NULL)
		CACHED_UNLOCK(ct);

	return status;
}

/**
 * Free memory used to hold the value in the cache.
 *
 * If a free routine was registered, it is invoked on the value to cleanup
 * any dynamically allocated structure created during the value deserialization
 * and which is still referenced by the value.
 *
 * When ``reclaim'' is FALSE, the value free routine is invoked on the
 * old value to reclaim value-specific allocations, but the value arena
 * is not freed and can be reused.
 */
static void
dbmw_free_value(const dbmw_t *dw, struct cached *cv, bool reclaim)
{
	dbmw_assert_is_locked(dw);
	g_assert_log(dbmw_entry_is_free_or_owned(cv),
		"%s(): cached entry %p is %s", G_STRFUNC, cv, dbmw_entry_state(cv));

	if (cv->len) {
		if (dw->valfree != NULL)
			(*dw->valfree)(cv->data, cv->len);
		if (reclaim) {
			wfree(cv->data, cv->len);
			cv->len = 0;
			cv->data = NULL;
		}
	}
}

/**
 * Allocate a polymorphic "struct cached" entry.
 */
static struct cached *
dbmw_alloc_cached(bool threaded)
{
	struct cached *c;

	if (threaded) {
		struct cached_threaded *ct;

		WALLOC0(ct);
		c = &ct->cached;
		c->mt = TRUE;
	} else {
		WALLOC0(c);
	}

	return c;
}

/**
 * Free the polymorphic "struct cached" entry.
 */
static void
dbmw_free_cached(struct cached *c)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(c);

	if (NULL == ct) {
		WFREE(c);
	} else {
		g_assert(!dbmw_entry_is_busy(c));
		usrlock_destroy_null(&ct->ulock);
		WFREE(ct);
	}
}

/**
 * Invoked when we detect a flush error for a dirty value.
 *
 * @param dw		the DBMW object
 * @param error		the error code reported by dbmw_write_back()
 * @param is_lost	whether a data loss will occur
 * @param caller	name of the routine calling us
 */
static void
dbmw_flush_error(dbmw_t *dw, int error, bool is_lost, const char *caller)
{
	if (is_lost)
		AU64_INC(&dw->lost_flush);

	if (is_lost) {
		s_critical("%s(): DBMW \"%s\" lost dirty value on bad flush: %s (%s)",
			caller, dw->name, symbolic_errno(error), g_strerror(error));
	} else {
		s_warning("%s(): DBMW \"%s\" unable to flush value: %s (%s)",
			caller, dw->name, symbolic_errno(error), g_strerror(error));
	}
}

/**
 * Remove cached entry for key, optionally disposing of the whole structure.
 * Cached entry is flushed if it was dirty and flush is set.
 *
 * @return the reusable cached entry if dispose was FALSE and the key was
 * indeed cached, NULL otherwise.
 */
static struct cached *
dbmw_remove_entry(dbmw_t *dw, const void *key, bool dispose, bool flush)
{
	struct cached *old;
	void *old_key;
	bool found;

	dbmw_assert_is_locked(dw);

	found = map_lookup_extended(dw->values, key, &old_key, (void *) &old);

	if (!found)
		return NULL;

	/*
	 * We cannot remove a user-locked entry: the thread that got the lock
	 * expects full exclusive access to the value referenced by that entry
	 * and we cannot flush it (it's in the process of being modified, possibly)
	 * nor dispose of it (that would create memory corruption as the locking
	 * thread updates the memory).
	 *
	 * Because we own the write-lock on the cache, no user can come in and lock
	 * the entry, until we release the write-lock, hence we are protected.
	 */

	g_assert(old != NULL);
	g_assert(!dbmw_entry_is_busy(old));

	if (dbg_ds_debugging(dw->dbg, 3, DBG_DSF_CACHING)) {
		dbg_ds_log(dw->dbg, dw, "%s: %s key=%s (%s)",
			G_STRFUNC, old->dirty ? "dirty" : "clean",
			dbg_ds_keystr(dw->dbg, key, (size_t) -1),
			flush ? "flushing" : " discarding");
	}

	if (old->dirty && flush) {
		int error = dbmw_write_back(dw, key, old, DBMW_WB_CACHED, NULL);

		if G_UNLIKELY(error != 0)
			dbmw_flush_error(dw, error, TRUE, G_STRFUNC);
	}

	/*
	 * A lookup may have read the backing value before this deletion.
	 * Once the negative entry is gone it can no longer mask that result.
	 */
	if (old->absent)
		dw->remove_gen++;

	/* Discard any remaining adjustment, including a failed eviction flush. */
	dbmw_account(dw, old, -1);
	hash_list_remove(dw->keys, key);
	map_remove(dw->values, key);
	wfree(old_key, dbmw_keylen(dw, old_key));

	old->removable = FALSE;
	old->skipped = FALSE;

	if (!dispose)
		return old;

	/*
	 * Dispose of the cache structure.
	 */

	dbmw_free_value(dw, old, TRUE);
	dbmw_free_cached(old);

	return NULL;
}

/**
 * Compute the CRC32 of the data held in the cached entry (which is locked).
 */
static uint32
dbmw_cached_crc32(const dbmw_t *dw, const struct cached *entry)
{
	dbmap_datum_t dval;
	uint32 crc32;

	dbmw_threaded_check(dw->mt);
	g_assert(entry->mt);

	DBMW_LOCK(dw);		/* Get exclusive access on the message block */

	if (!dbmw_serialize(dw, dw->mt->mb, entry, &dval, G_STRFUNC)) {
		/* Will compute CRC32 of the expanded data only */
		dval.data = entry->data;
		dval.len = entry->len;
	}

	crc32 = crc32_update(DBMW_CRC32, dval.data, dval.len);

	DBMW_UNLOCK(dw);

	return crc32;
}

/**
 * Compute the CRC32 of the cached entry when running multi-threaded.
 */
static void
dbmw_update_crc32_entry(const dbmw_t *dw, const struct cached *entry)
{
	if (dw->mt != NULL) {
		struct cached_threaded *ct = dbmw_cast_to_cached_threaded(entry);

		g_assert(ct != NULL);		/* Entry is really a cached_threaded */

		CACHED_LOCK(ct);

		ct->crc32 = ct->last_bad_crc32 = dbmw_cached_crc32(dw, entry);
		ct->ctime = tm_time();

#ifdef DBMW_CRC32_FRAMES
		{
			struct stacktrace t;

			stacktrace_get_offset(&t, 1);	/* Remove ourselves from trace */
			ct->cf = stacktrace_get_atom(&t);
		}
#endif	/* DBMW_CRC32_FRAMES */

		CACHED_UNLOCK(ct);
	}
}

/**
 * Verify the CRC32 of the cached entry when running multi-threaded.
 *
 * @param dw		the DBMW object
 * @param key		the key for which we're checking the value (logging purpose)
 * @param entry		the cached entry we wish to check
 * @param locked	whether cached entry is already locked
 */
static void
dbmw_verify_crc32_entry(const dbmw_t *dw,
	const void *key, const struct cached *entry, bool locked)
{
	if (dw->mt != NULL) {
		struct cached_threaded *ct = dbmw_cast_to_cached_threaded(entry);
		uint32 crc32;

		g_assert(ct != NULL);

		if (!locked)
			CACHED_LOCK(ct);

		if G_UNLIKELY(entry->absent || entry->unloaded) {
			if (!locked)
				CACHED_UNLOCK(ct);
			return;
		}

		crc32 = dbmw_cached_crc32(dw, entry);

		if G_UNLIKELY(ct->crc32 != crc32 && crc32 != ct->last_bad_crc32)
			dbmw_report_bad_crc32(dw, key, ct, crc32, G_STRFUNC);

		if (!locked)
			CACHED_UNLOCK(ct);
	}
}

/**
 * Make room for one more key with the cache write-locked.
 *
 * Prefer clean entries in LRU order, including negative and unloaded
 * entries.  Only flush dirty entries when no eligible clean entry remains.
 * In particular, avoid scanning the whole list for each insertion when
 * every entry is dirty.  With clean_only, reclaim only clean, unpinned
 * entries and never flush a dirty one.  If the cache is over capacity,
 * we may reclaim excess clean entries but still be unable to admit a key.
 *
 * The cache can exceed its limit when all entries are busy.  Reclaim any
 * excess on the next allocation, as far as the user locks permit.
 *
 * @return the last victim for reuse if requested and available, else NULL.
 */
static struct cached *
dbmw_make_room(dbmw_t *dw, bool reuse, bool clean_only)
{
	size_t count = hash_list_length(dw->keys);
	unsigned pass;

	dbmw_assert_is_locked(dw);
	g_assert(dw->max_cached != 0);
	g_assert(count >= dw->max_cached);
	g_assert(dw->ndirty <= count);

	for (pass = 0; pass < (clean_only ? 1U : 2U); pass++) {
		void *key, *next;

		if (0 == pass && dw->ndirty == count)
			continue;
		if (1 == pass && 0 == dw->ndirty)
			break;

		for (key = hash_list_head(dw->keys); key != NULL; key = next) {
			struct cached *c = map_lookup(dw->values, key);

			g_assert(c != NULL);
			next = hash_list_next(dw->keys, key);

			if (0 == pass && c->dirty)
				continue;
			if (dbmw_entry_is_busy(c))
				continue;

			if (count == dw->max_cached)
				return dbmw_remove_entry(dw, key, !reuse, TRUE);

			(void) dbmw_remove_entry(dw, key, TRUE, TRUE);
			count--;
		}
	}

	return NULL;
}

/**
 * Allocate a new entry in the cache to hold the deserialized value.
 *
 * @param dw		the DBM wrapper
 * @param key		key we want a cache entry for
 * @param filled	optionally, a new cache entry already filled with the data
 * @param clean_only	whether to refuse dirty eviction and cache overflow
 *
 * @attention
 * An older cache entry structure can be returned, and it will still
 * point to the previous data.  Caller should normally invoke dbmw_fill_entry()
 * immediately to make sure these stale data are not associated wrongly
 * with the new key, or supply his own filled structure directly.
 *
 * @return a cache entry object that can be filled with the value, or NULL
 * if clean_only and there was no room without a dirty eviction.
 */
static struct cached *
dbmw_allocate_entry_internal(dbmw_t *dw, const void *key,
	struct cached *filled, bool clean_only)
{
	struct cached *entry = NULL;
	void *saved_key;

	dbmw_assert_is_locked(dw);

	g_assert(!clean_only || NULL == filled);
	g_assert(!hash_list_contains(dw->keys, key));
	g_assert(!map_contains(dw->values, key));
	g_assert(!filled || (!filled->len == !filled->data));
	g_assert(!filled || !filled->unloaded ||
		(!filled->absent && !filled->dirty && NULL == filled->data &&
			0 != dw->value_size));

	saved_key = wcopy(key, dbmw_keylen(dw, key));

	if (hash_list_length(dw->keys) >= dw->max_cached) {
		entry = dbmw_make_room(dw, NULL == filled, clean_only);
		if (clean_only && NULL == entry) {
			wfree(saved_key, dbmw_keylen(dw, saved_key));
			return NULL;
		}
	}

	if (filled != NULL) {
		entry = filled;
		entry->presence = entry->absent ? DBMW_KEY_MISSING : DBMW_KEY_PRESENT;
	} else {
		if (NULL == entry)
			entry = dbmw_alloc_cached(dw->mt != NULL);

		/* A recycled slot has no prior knowledge about its new key. */
		entry->dirty = FALSE;
		entry->presence = DBMW_KEY_UNKNOWN;
	}

	/*
	 * If we are running multi-threaded, the cached entry is flagged as
	 * being multi-threaded and we need to compute its CRC32 to detect
	 * unwanted concurrent tampering of the cached data.
	 */

	if (filled != NULL && !filled->absent && !filled->unloaded && filled->mt)
		dbmw_update_crc32_entry(dw, entry);

	/*
	 * Add entry into cache.
	 */

	g_assert(entry != NULL);

	hash_list_append(dw->keys, saved_key);
	map_insert(dw->values, saved_key, entry);

	return entry;
}

/**
 * Allocate a cache entry, allowing dirty eviction as usual.
 */
static struct cached *
dbmw_allocate_entry(dbmw_t *dw, const void *key, struct cached *filled)
{
	return dbmw_allocate_entry_internal(dw, key, filled, FALSE);
}

/**
 * Record a deferred write or deletion.  A zero-length value is distinct
 * from a deletion and also needs a valid CRC when thread-safe.
 */
static void
dbmw_fill_entry(dbmw_t *dw,
	struct cached *entry, void *value, size_t length, bool absent)
{
	dbmw_assert_is_locked(dw);
	g_assert(!absent || (NULL == value && 0 == length));

	/*
	 * For memory compaction reasons, the "len" field of a cached
	 * entry is an uint32, therefore we assert here that the actual
	 * data length can fit within an uint32.
	 */

	STATIC_ASSERT(sizeof(entry->len) == sizeof(uint32));

	g_assert(length <= MAX_INT_VAL(uint32));

	/*
	 * Try to reuse old entry arena if same size.
	 *
	 * Also handle case where value points to the cached entry data, since
	 * that is likely to be the case when invoked from dbmw_write() (they
	 * issued a dbmw_read() before and changed the deserialized value from
	 * the cache).
	 */

	if (length != (size_t) entry->len) {
		void *arena = NULL;

		if (length)
			arena = wcopy(value, length);
		dbmw_free_value(dw, entry, TRUE);
		entry->data = arena;
		entry->len = length;
	} else if (value != entry->data && length) {
		dbmw_free_value(dw, entry, FALSE);
		memcpy(entry->data, value, length);
	}

	/*
	 * No need to take the mutex on the entry to modify these flags: the
	 * cache is write-locked and we're performing a "write" operation by
	 * filling the entry with value coming from userland: the write-lock
	 * ensures only one thread at a time can perform this operation on
	 * the given entry.
	 */

	dbmw_account(dw, entry, -1);
	entry->dirty = TRUE;
	entry->absent = absent;
	entry->unloaded = FALSE;
	dbmw_account(dw, entry, +1);

	g_assert(!entry->len == !entry->data);

	/*
	 * If we are running multi-threaded, the cached entry is flagged as
	 * being multi-threaded and we need to compute its CRC32 to detect
	 * unwanted concurrent tampering of the cached data.
	 */

	if (!absent && (entry->data != NULL || NULL == dw->pack))
		dbmw_update_crc32_entry(dw, entry);
}

/**
 * Map iterator to reset traversed/removable flags on cached entries before
 * iterating on the database.
 */
static void
cache_reset_before_traversal(void *u_key, void *value, void *u_data)
{
	struct cached *entry = value;

	(void) u_key;
	(void) u_data;

	entry->traversed = entry->absent;	/* Do not traverse "absent" entries */
	entry->removable = FALSE;
	entry->skipped = FALSE;
}

/**
 * Structure used as context by dbmw_foreach_*trampoline().
 */
struct foreach_ctx {
	union {
		dbmw_cb_t cb;
		dbmw_cbr_t cbr;
		void *any;			/* For logging the function pointer */
	} u;
	void *arg;
	dbmw_t *dw;
	bool map_pass;			/* Strict removal in DBMAP, not the cache pass */
	void *remove_key;		/* Cache-owned key protected by the write lock */
};

/**
 * Structure used to iterate on the cached entries that were not traversed.
 */
struct cache_foreach_ctx {
	struct foreach_ctx *foreach;
	union {
		dbmap_cb_t cb;
		dbmap_cbr_t cbr;
	} u;
	unsigned removing:1;	/* Union discriminant */
	unsigned incomplete:1;	/* DBMAP may have skipped unreadable items */
	unsigned warned_clean_key:1;	/* Did we warn during cache traversal? */
	size_t removed;			/* Counts cached entries that are removed */
	size_t cached;			/* Counts cached entries not present in dbmap */
	size_t locked;			/* Counts skipped cached entries (were locked) */
};

/**
 * Map iterator to traverse cached entries that were not already flagged
 * as being traversed, invoking the supplied trampoline callback.
 */
static void
cache_finish_traversal(void *key, void *value, void *data)
{
	struct cached *entry = value;
	struct cache_foreach_ctx *fctx = data;
	dbmap_datum_t d;

	if (entry->traversed)
		return;

#define dw	fctx->foreach->dw

	if (dbg_ds_debugging(dw->dbg, 3, DBG_DSF_ITERATOR)) {
		dbg_ds_log(dw->dbg, dw, "%s: traversing cached %s key=%s%s",
			G_STRFUNC, entry->dirty ? "dirty" : "clean",
			dbg_ds_keystr(dw->dbg, key, (size_t) -1),
			entry->absent ? " (absent)" : "");
	}

	if (entry->absent)
		return;				/* Entry not there, just caching it is missing */

	/*
	 * If we skipped an entry which was locked, we account for it but there
	 * is no way it could have been unlocked already: we have the write-lock
	 * on the cache!
	 */

	if (entry->skipped) {
		fctx->locked++;
		return;
	}

	/* Only the DBMAP pass can supply a value for an unloaded entry. */
	if (entry->unloaded)
		return;

	/*
	 * Only prune cache-only keys here.  After an incomplete traversal,
	 * an unvisited blind write might still have an older copy in DBMAP.
	 */
	if (fctx->removing &&
		(!entry->dirty || DBMW_KEY_PRESENT == entry->presence ||
		 (fctx->incomplete && DBMW_KEY_UNKNOWN == entry->presence))
	)
		return;

	/*
	 * We should not be traversing a clean entry at this stage: if the entry
	 * is clean, it means it was flushed to the database, and we should
	 * have traversed it already.  Loudly warn, but process anyway!
	 */

	if (!entry->dirty && !fctx->warned_clean_key) {
		fctx->warned_clean_key = TRUE;
		s_critical("%s(): DBMW \"%s\" "
			"iterating via %s over a clean key in cache",
			G_STRFUNC, dw->name,
			stacktrace_routine_name(fctx->foreach->u.any, FALSE));
	}

#undef dw

	d.data = entry->data;
	d.len = entry->len;

	/*
	 * Mark removals for the next pass.  The counts here are traversal
	 * statistics only.  Withdraw an entry's adjustment when discarding it.
	 */

	if (fctx->removing) {
		if ((*fctx->u.cbr)(key, &d, fctx->foreach)) {
			fctx->removed++;	/* Item removed in cache_free_removable() */
			entry->removable = TRUE;
		} else {
			fctx->cached++;
		}
	} else {
		(*fctx->u.cb)(key, &d, fctx->foreach);
		fctx->cached++;
	}
}

/**
 * Map iterator to free cached entries that have been marked as removable.
 */
static bool
cache_free_removable(void *key, void *value, void *data)
{
	dbmw_t *dw = data;
	struct cached *entry = value;

	dbmw_check(dw);
	g_assert(!entry->len == !entry->data);

	if (!entry->removable || dbmw_entry_is_busy(entry))
		return FALSE;

	dbmw_account(dw, entry, -1);
	dbmw_free_value(dw, entry, TRUE);
	hash_list_remove(dw->keys, key);
	wfree(key, dbmw_keylen(dw, key));
	dbmw_free_cached(entry);

	return TRUE;
}

/**
 * Context for flushes.
 */
struct flush_context {
	dbmw_t *dw;
	ssize_t amount;
	int error;				/**< First failure during this traversal */
	int ioerr;				/**< First I/O error, if any */
	unsigned deleted_only:1;
};

/**
 * Map iterator to flush dirty cached entries.
 */
static void
dbmw_flush_dirty(void *key, void *value, void *data)
{
	struct flush_context *ctx = data;
	int error, ioerr = 0;

	error = dbmw_write_back(ctx->dw, key, value,
		ctx->deleted_only ? DBMW_WB_DELETED : DBMW_WB_CACHED, &ioerr);

	if (0 == error) {
		ctx->amount++;
		/* The requested write succeeded but an LRU flush may have failed. */
		if (ioerr && 0 == ctx->ioerr)
			ctx->ioerr = ioerr;
	} else if (error != EBUSY) {
		if (ioerr) {
			if (0 == ctx->ioerr)
				ctx->ioerr = ioerr;
			error = ioerr;
		}
		if (0 == ctx->error)
			ctx->error = error;
		dbmw_flush_error(ctx->dw, error, FALSE, G_STRFUNC);
	}
}

/**
 * Snapshot of dirty keys to consider in a sliced synchronization.
 * Never retain pointers to cache entries across a cache unlock.
 */
struct dbmw_flush_keys {
	dbmw_t *dw;
	void **keys;
	size_t capacity;
	size_t count;
	bool deleted_only;
};

/**
 * Copy a dirty key matching the synchronization mode.
 * Both the cache read lock and the DBMW mutex are held.
 */
static void
dbmw_flush_collect(void *key, void *value, void *arg)
{
	const struct cached *entry = value;
	struct dbmw_flush_keys *ks = arg;

	if (entry->dirty && (!ks->deleted_only || entry->absent)) {
		g_assert(ks->count < ks->capacity);
		ks->keys[ks->count++] = wcopy(key, dbmw_keylen(ks->dw, key));
	}
}

/**
 * Snapshot the dirty keys without accessing DBMAP.  The mutex protects
 * the dirty flags and count against concurrent cache synchronization.
 */
static void
dbmw_flush_snapshot(struct dbmw_flush_keys *ks)
{
	dbmw_t *dw = ks->dw;

	DBMW_READ_LOCK(dw);
	DBMW_LOCK(dw);

	ks->capacity = dw->ndirty;
	if (ks->capacity != 0) {
		WALLOC0_ARRAY(ks->keys, ks->capacity);
		map_foreach(dw->values, dbmw_flush_collect, ks);
	}

	DBMW_UNLOCK(dw);
	DBMW_READ_UNLOCK(dw);
}

/**
 * Flush the dirty-key snapshot in slices, releasing the cache read lock
 * between them.  Re-look up each key: it may have been evicted or
 * overwritten since we collected it.  In deleted-only mode, a new value
 * written in the meantime must not be deleted.
 *
 * Bound the number of keys considered per lock acquisition, including
 * failures and busy entries.  Each snapshot key is considered once,
 * so a failing entry cannot starve the rest of the cache.
 */
static void
dbmw_flush_sliced(struct flush_context *ctx, size_t slice)
{
	dbmw_t *dw = ctx->dw;
	struct dbmw_flush_keys ks;
	size_t i = 0;

	ZERO(&ks);
	ks.dw = dw;
	ks.deleted_only = ctx->deleted_only;
	dbmw_flush_snapshot(&ks);

	while (i < ks.count) {
		size_t end = i + MIN(slice, ks.count - i);

		DBMW_READ_LOCK(dw);

		for (; i < end; i++) {
			void *key = ks.keys[i];
			struct cached *entry = map_lookup(dw->values, key);

			if (entry != NULL)
				dbmw_flush_dirty(key, entry, ctx);
		}

		DBMW_READ_UNLOCK(dw);
		if (dw->mt != NULL && i < ks.count)
			thread_yield();
	}

	for (i = 0; i < ks.count; i++) {
		void *key = ks.keys[i];

		wfree(key, dbmw_keylen(dw, key));
	}

	if (ks.keys != NULL)
		WFREE_ARRAY_NULL(ks.keys, ks.capacity);
}

/**
 * Flush the local cache, either under one read lock (as required during
 * strict operations) or using a loose snapshot with bounded read locks.
 */
static void
dbmw_flush_cache(struct flush_context *ctx, size_t slice)
{
	dbmw_t *dw = ctx->dw;

	if (slice != 0) {
		dbmw_flush_sliced(ctx, slice);
	} else {
		DBMW_READ_LOCK(dw);
		map_foreach(dw->values, dbmw_flush_dirty, ctx);
		DBMW_READ_UNLOCK(dw);
	}
}

/**
 * Synchronize the requested layers and preserve the first error,
 * independently of the cache traversal method.
 */
static ssize_t
dbmw_sync_internal(dbmw_t *dw, int which, size_t slice)
{
	ssize_t amount = 0;
	size_t pages = 0, values = 0;
	int error = 0, ioerr = 0;

	dbmw_check(dw);

	if (which & DBMW_SYNC_CACHE) {
		struct flush_context ctx;

		ctx.dw = dw;
		ctx.error = ctx.ioerr = 0;
		ctx.deleted_only = booleanize(which & DBMW_DELETED_ONLY);
		ctx.amount = 0;

		if (dbg_ds_debugging(dw->dbg, 6, DBG_DSF_CACHING)) {
			dbg_ds_log(dw->dbg, dw, "%s: syncing cache%s",
				G_STRFUNC, ctx.deleted_only ? " (deleted only)" : "");
		}

		dbmw_flush_cache(&ctx, slice);

		amount += ctx.amount;
		values = ctx.amount;
		error = ctx.error;
		ioerr = ctx.ioerr;
	}
	if (which & DBMW_SYNC_MAP) {
		ssize_t ret;

		if (dbg_ds_debugging(dw->dbg, 6, DBG_DSF_CACHING))
			dbg_ds_log(dw->dbg, dw, "%s: syncing map", G_STRFUNC);

		errno = 0;
		ret = dbmap_sync(dw->dm);
		if (-1 == ret) {
			int map_error = errno ? errno : EIO;

			if (0 == ioerr)
				ioerr = map_error;
			if (0 == error)
				error = map_error;
		} else {
			if (0 == ioerr)
				ioerr = dbmap_get_ioerr(dw->dm);
			amount += ret;
			pages = ret;
		}
	}

	if (dbg_ds_debugging(dw->dbg, 5, DBG_DSF_CACHING)) {
		dbg_ds_log(dw->dbg, dw, "%s: %s (flushed %zu value%s, %zu page%s)",
			G_STRFUNC, error ? "FAILED" : "OK",
			PLURAL(values), PLURAL(pages));
	}

	/* A later successful write may have cleared an earlier I/O error. */
	dbmw_set_ioerr(dw, ioerr);

	if (error) {
		errno = error;
		return -1;
	}
	return amount;
}

/**
 * Synchronize dirty values.
 *
 * The ``which'' argument is a bitfield indicating the set of things to
 * synchronize:
 *
 * DBMW_SYNC_CACHE requests that dirty values from the local DBMW cache
 * be flushed to the DB map layer immediately.
 *
 * DBMW_SYNC_MAP requests that the DB map layer be flushed, if it is backed
 * by disk data.
 *
 * If DBMW_DELETED_ONLY is specified along with DBMW_SYNC_CACHE, only the
 * dirty values that are marked as pending deletion are flushed.
 *
 * Busy entries are skipped.  After a failure we still try the remaining
 * entries and the requested map sync.
 *
 * @return number of values and pages flushed, or -1 with errno set to
 * the first error encountered.  The first I/O error is also recorded
 * in the DBMW object.
 */
ssize_t
dbmw_sync(dbmw_t *dw, int which)
{
	return dbmw_sync_internal(dw, which, 0);
}

/**
 * Synchronize with at most slice cached keys considered per acquisition
 * of the cache read lock.  Same flags and return convention as dbmw_sync().
 *
 * The caller must not already hold the cache lock.  A snapshot of dirty
 * keys is taken without I/O, then each slice is processed independently.
 *
 * Between slices give waiting threads a chance to acquire the lock.
 * Concurrent writes may be missed or supersede snapshot entries, and
 * busy or failing entries remain dirty.  This is not a strict flush
 * barrier.  DBMW_SYNC_MAP, if requested, still synchronizes DBMAP as
 * a single operation.
 */
ssize_t
dbmw_sync_sliced(dbmw_t *dw, int which, size_t slice)
{
	dbmw_check(dw);
	g_assert(slice != 0);
	g_assert_log(NULL == dw->mt || !DBMW_IS_WRITE_LOCKED(dw),
		"%s(): DBMW \"%s\" already write-locked", G_STRFUNC, dw->name);

	return dbmw_sync_internal(dw, which, slice);
}

/**
 * Attempt to shrink DB size.
 *
 * @return TRUE if successful (not implying that anything was actually shrunk).
 */
bool
dbmw_shrink(dbmw_t *dw)
{
	dbmw_check(dw);

	return dbmap_shrink(dw->dm);
}

/*
 * Borrow a write lock already owned by the caller.  Another thread may
 * be copying in the opposite direction, so never block here.  The caller
 * must release any lock we acquired, even on failure.
 */
static bool
dbmw_exclusive_try(dbmw_t *dw, bool *acquired)
{
	*acquired = FALSE;
	if (NULL == dw->mt)
		return TRUE;

	if (!DBMW_IS_WRITE_LOCKED(dw)) {
		if (!rwlock_wlock_try(&dw->mt->cache_lock))
			return FALSE;
		*acquired = TRUE;
	}

	return 0 == atomic_int_get(&dw->mt->map_active) &&
		0 == atomic_int_get(&dw->mt->traversals);
}

/*
 * A snapshot allows lookups and other snapshots.  As with
 * dbmw_exclusive_try(), never wait for the other end of a copy and
 * release any acquired lock even if a traversal is already in progress.
 */
static bool
dbmw_snapshot_try(dbmw_t *dw, bool *acquired)
{
	*acquired = FALSE;
	if (NULL == dw->mt)
		return TRUE;

	if (!DBMW_IS_WRITE_LOCKED(dw)) {
		if (!rwlock_rlock_try(&dw->mt->cache_lock))
			return FALSE;
		*acquired = TRUE;
	}

	return 0 == atomic_int_get(&dw->mt->traversals);
}

/**
 * Flush pending updates before working directly on the underlying map.
 * A successful sync can still have skipped busy dirty entries.
 */
static bool
dbmw_flush_cache_checked(dbmw_t *dw)
{
	int error;

	if (-1 == dbmw_sync(dw, DBMW_SYNC_CACHE))
		return FALSE;

	/* A page evicted during a successful update may have failed to flush. */
	error = dbmw_get_ioerr(dw);
	if (error) {
		errno = error;
		return FALSE;
	}

	if (0 != dbmw_dirty_count(dw)) {
		errno = EBUSY;
		return FALSE;
	}

	return TRUE;
}

/**
 * Rebuild the database on disk after flushing all pending updates.
 *
 * @return TRUE on success, FALSE on failure.  EBUSY indicates contention
 * or a dirty entry that could not be flushed because it was busy.
 */
bool
dbmw_rebuild(dbmw_t *dw)
{
	bool acquired, ok = FALSE;
	int error = EBUSY;

	dbmw_check(dw);

	/*
	 * Keep the cache write-locked through the rebuild.  An iterator
	 * already inside DBMAP may need this lock to finish its callback,
	 * so refuse to start while such an operation is in progress.
	 */

	if (dbmw_exclusive_try(dw, &acquired)) {
		if (dbmw_flush_cache_checked(dw)) {
			errno = 0;
			ok = dbmap_rebuild(dw->dm);
		}
		if (!ok)
			error = errno ? errno : EIO;
	}

	if (acquired)
		DBMW_WRITE_UNLOCK(dw);
	if (!ok)
		errno = error;

	return ok;
}

/**
 * Warn if the caller is not performing some processing in a separate thread.
 *
 * @param dw		the DBMW object on which async operation is attempted
 * @param caller	calling routine, for logging
 * @param what		operation being attempted
 */
static void
dbmw_warn_if_not_separate(
	const dbmw_t *dw, const char *caller, const char *what)
{
	dbmw_check(dw);

	if (NULL == dw->mt) {
		s_carp("%s(): %s thread-unsafe DBMW \"%s\"",
			caller, what, dbmw_name(dw));
	} else if (1 == atomic_int_get(&dw->mt->refcnt)) {
		s_carp("%s(): %s single-referenced DBMW \"%s\"",
			caller, what, dbmw_name(dw));
	}
}

/**
 * Attempt to rebuild the DB on disk, asynchronously.
 *
 * This call is made in a thread and other threads will be able to access
 * and modify the DB concurrently, thereby avoiding application freeze whilst
 * a large DB is being rebuilt.
 *
 * Only one asynchronous rebuild can happen at a given time, other attempts
 * will report an error.
 *
 * @return TRUE if successful.
 */
bool
dbmw_rebuild_async(dbmw_t *dw)
{
	dbmw_check(dw);
	dbmw_warn_if_not_separate(dw, G_STRFUNC, "asynchronously rebuilding");

	/*
	 * There is no need to flush the cache: dirty entries that are only held
	 * in memory will be flushed when needed, concurrently to the rebuild
	 * operation.  But there is a chance these could be deleted before being
	 * flushed.  So we avoid doing useless work, knowing that flushing will
	 * only be done if required for an entry.
	 */

	return dbmap_rebuild_async(dw->dm);
}

/**
 * Same as dbmw_rebuild_async() but with statistics collection on traversal.
 */
bool
dbmw_rebuild_async_stats(dbmw_t *dw, struct sdbm_loose_stats *stats)
{
	dbmw_check(dw);
	dbmw_warn_if_not_separate(dw, G_STRFUNC, "asynchronously rebuilding");

	return dbmap_rebuild_async_stats(dw->dm, stats);
}

/**
 * Wrapper to the user-supplied deserialization routine for values.
 *
 * @param dw		the DBM wrapper object
 * @param src		where data to be serialized starts
 * @param len		length of ``src'' in bytes
 * @param valptr	where deserialization should be done
 *
 * @return TRUE if deserialization was OK.
 */
static bool
dbmw_deserialize(const dbmw_t *dw, const void *src, size_t len, void *valptr)
{
	bool success = TRUE;

	DBMW_LOCK(dw);		/* Get exclusive access to binary stream */

	bstr_reset(dw->bs, src, len, BSTR_F_ERROR);
	(*dw->unpack)(dw->bs, valptr, dw->value_size);

	if (bstr_has_error(dw->bs))
		goto error;
	else if (bstr_unread_size(dw->bs)) {
		/*
		 * Something is wrong, we're not deserializing the right data?
		 * Let bstr_error() report the error (caller to check returned value).
		 */
		bstr_trailing_error(dw->bs);
		goto error;
	}

done:
	DBMW_UNLOCK(dw);
	return success;

error:
	s_critical("%s(): DBMW \"%s\" deserialization error in %s(): %s",
		G_STRFUNC, dw->name, stacktrace_function_name(dw->unpack),
		bstr_error(dw->bs));

	success = FALSE;
	goto done;
}

/**
 * Deserialize a DBMAP value into the current thread's return slot.
 *
 * Reuse the fixed-size container if one exists, releasing the allocations
 * owned by its previous value before decoding.  On deserialization failure
 * discard the incomplete container without invoking the value free routine.
 *
 * The caller has secured the thread-private return array and the raw datum
 * as required by dbmw_thread_value().
 *
 * @return the deserialized value, or NULL for a zero-sized value or failure.
 */
static void *
dbmw_thread_value_unpack(dbmw_t *dw, struct dbmw_returns *r,
	const dbmap_datum_t *raw, size_t *lenptr)
{
	if G_LIKELY(r->len != 0) {
		g_assert(r->len == dw->value_size);

		/*
		 * Free data allocated during the deserialization of the previous
		 * value -- we're not freeing the container structure r->data,
		 * since this is the place we're going to reuse for the main
		 * value structure.  We only need to dispose of the allocated
		 * data pointed at by that structure.
		 */

		if (dw->valfree != NULL)
			(*dw->valfree)(r->data, r->len);
	} else {
		if (dw->value_size != 0) {
			r->data = walloc(dw->value_size);
			r->len = dw->value_size;
		} else {
			r->data = NULL;
			r->len = 0;
		}
	}

	if (!dbmw_deserialize(dw, raw->data, raw->len, r->data)) {
		/*
		 * As in dbmw_read_load(), discard the container without
		 * calling valfree() on an incompletely decoded value.  Leave
		 * the slot empty for the next private read or DBMW teardown.
		 */

		if (r->len != 0) {
			WFREE_NULL(r->data, r->len);
			r->len = 0;
		}
		if (lenptr != NULL)
			*lenptr = 0;
		return NULL;
	}

	if (lenptr != NULL)
		*lenptr = dw->value_size;

	return r->data;
}

/**
 * Copy a raw DBMAP value into the current thread's return slot.
 *
 * Reuse the storage when its length matches, otherwise resize it,
 * including releasing all storage for a zero-length value.
 *
 * The caller has secured the thread-private return array and the raw datum
 * as required by dbmw_thread_value().
 *
 * @return the copied value, or NULL for a zero-length value.
 */
static void *
dbmw_thread_value_raw(const dbmw_t *dw, struct dbmw_returns *r,
	const dbmap_datum_t *raw, size_t *lenptr)
{
	g_assert(dw->value_size >= raw->len);

	if (r->len != raw->len) {
		if (r->len != 0)
			WFREE_NULL(r->data, r->len);
		r->len = raw->len;
		if (raw->len != 0)
			r->data = walloc(raw->len);
	}

	g_assert(r->len == raw->len);

	if (r->len != 0)
		memcpy(r->data, raw->data, r->len);

	if (lenptr != NULL)
		*lenptr = r->len;

	return r->data;
}

/**
 * Compute a thread-private value from the raw DB value.
 *
 * The value is stored in the DBMW object on a per-thread basis and is reclaimed
 * each time a new value is requested by the thread (lazy collection), or when
 * the DBMW object is destroyed.
 *
 * @param dw		the DBMW object
 * @param raw		the raw database bits
 * @param lenptr	if non-NULL, writes length of (deserialized) value
 */
static void *
dbmw_thread_value(dbmw_t *dw, const dbmap_datum_t *raw, size_t *lenptr)
{
	unsigned stid = thread_small_id();
	struct dbmw_threaded *dmt = dw->mt;
	struct dbmw_returns *r;

	dbmw_threaded_check(dmt);
	g_assert(raw != NULL);

	/*
	 * On a cache hit we hold the cache read lock and the object mutex.
	 * On a miss we hold the cache write lock.  Either way only one
	 * thread can initialize the array, and writers cannot inspect it
	 * until we release the cache lock.
	 */

	g_assert(rwlock_is_used(&dmt->cache_lock));
	if (!DBMW_IS_WRITE_LOCKED(dw))
		assert_dbmw_is_locked(dw);

	if G_UNLIKELY(NULL == dmt->ret)
		WALLOC0_ARRAY(dmt->ret, THREAD_MAX);

	r = &dmt->ret[stid];

	if (dw->unpack != NULL)
		return dbmw_thread_value_unpack(dw, r, raw, lenptr);

	return dbmw_thread_value_raw(dw, r, raw, lenptr);
}

/**
 * Check whether a value address is that of a thread-private one returned for
 * the current thread.  Hold the cache write lock across the check since
 * the first private read may still be allocating the array.
 *
 * @return TRUE if address is the one returned to the current thread.
 */
static bool
dbmw_is_thread_value(const dbmw_t *dw, void *value)
{
	struct dbmw_threaded *dmt = dw->mt;

	if (dmt != NULL) {
		struct dbmw_returns *r;
		unsigned stid = thread_small_id();

		dbmw_threaded_check(dmt);
		dbmw_assert_is_locked(dw);

		if (NULL == dmt->ret)
			return FALSE;			/* Thread-private value array not allocated */

		r = &dmt->ret[stid];
		return value != NULL && value == r->data;
	}

	return FALSE;
}

/**
 * Write data to disk immediately.  On failure, an existing cache entry
 * takes ownership of the new value for a later flush.
 *
 * @return TRUE on success, in which case the caller discards the entry.
 */
static bool
dbmw_write_immediately(dbmw_t *dw, const void *key, void *value, size_t length,
	struct cached *entry)
{
	struct cached tmp;
	int error;

	dbmw_assert_is_locked(dw);

	ZERO(&tmp);

	tmp.data = value;
	tmp.len = length;
	tmp.dirty = TRUE;
	tmp.absent = FALSE;

	error = dbmw_write_back(dw, key, &tmp, DBMW_WB_IMMEDIATE, NULL);

	if G_UNLIKELY(error != 0) {
		if (entry != NULL) {
			/*
			 * The new value supersedes even a pending deletion.  Keep it
			 * dirty, including when it was modified in place.
			 */

			dbmw_fill_entry(dw, entry, value, length, FALSE);
			/* Only these failures reached DBMAP, using tmp above. */
			if (EIO == error || EFAULT == error)
				dbmw_forget_presence(dw, entry);
			hash_list_moveto_tail(dw->keys, key);
			dbmw_flush_error(dw, error, FALSE, G_STRFUNC);
			return FALSE;
		}
		dbmw_flush_error(dw, error, TRUE, G_STRFUNC);
	}

	/*
	 * When writing back the pointer returned by dbmw_read(), the cache
	 * still owns the value.  Removing the entry will invoke valfree().
	 */

	if (entry != NULL && value == entry->data)
		return TRUE;

	/*
	 * This is a new value not referenced by the cache, hence it needs to
	 * be freed through the registered value cleanup callback.
	 */

	if (length && dw->valfree != NULL)
		(*dw->valfree)(value, length);

	return 0 == error;
}

/**
 * Write immediately without creating a cache entry.  On success any
 * existing entry is discarded.  On failure an existing entry retains the
 * new value for retry and its cleanup is deferred until replacement or
 * removal.  Otherwise the value cleanup callback runs before returning.
 *
 * No user lock may be held or pending on this key, even by the caller.
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param value		the start of the value in memory
 * @param length	length of the value
 */
void
dbmw_write_nocache(dbmw_t *dw, const void *key, void *value, size_t length)
{
	struct cached *entry;

	dbmw_check(dw);
	g_assert(key);
	g_assert(length <= dw->value_size);
	g_assert(length || value == NULL);
	g_assert(length == 0 || value);

	DBMW_WRITE_LOCK(dw);
	g_assert_log(!dbmw_is_thread_value(dw, value),
		"%s(): cannot write a private value", G_STRFUNC);

	entry = map_lookup(dw->values, key);

	if G_UNLIKELY(entry != NULL && dbmw_entry_is_busy(entry)) {
		const struct cached_threaded *ct = dbmw_cast_to_cached_threaded(entry);
		size_t n = dbmw_keylen(dw, key);
		unsigned owner = usrlock_owner(ct->ulock);

		/*
		 * Despite the entry appearing busy, "owner" may end-up being
		 * THREAD_INVALID if there is no lock granted yet (i.e. there is a
		 * thread that started to request the lock but it was not granted
		 * to it yet).
		 */

		s_error("%s(): DBMW \"%s\" write to busy key=%s (%zu bytes) "
			"by %s, entry=%p usrlock=%p owner=%s caller depth=%zu "
			"dirty=%u absent=%u unloaded=%u old length=%zu new length=%zu",
			G_STRFUNC, dw->name, data_hex_str(key, n), n,
			thread_name(), entry, ct->ulock,
			owner != THREAD_INVALID ? thread_id_name(owner) : "none (pending)",
			usrlock_depth(ct->ulock), (unsigned) entry->dirty,
			(unsigned) entry->absent, (unsigned) entry->unloaded,
			(size_t) entry->len, length);
	}

	/*
	 * The data allocation model of DBMW allows one to issue a dbmw_read(),
	 * modify the actual value we got and immediately request a write of that
	 * same data.
	 *
	 * Therefore, we must remove the cached entry only after flushing its value.
	 */

	if (dbmw_write_immediately(dw, key, value, length, entry) && entry != NULL)
		(void) dbmw_remove_entry(dw, key, TRUE, FALSE);

	DBMW_WRITE_UNLOCK(dw);
}

/**
 * Look up the cache entry for a write or deletion.
 *
 * The cache is write-locked.  When the operation requires a user lock,
 * check that the entry exists and that the caller owns its lock.  Log
 * and account for a hit on an existing dirty entry before modifying it.
 *
 * @param dw			the DBMW object
 * @param key			the key being modified
 * @param require_lock	whether the caller must own the entry's user lock
 * @param dbg_flags		operation-specific debugging flags
 * @param api			public API name for the ownership diagnostics
 * @param caller		calling routine for diagnostics
 *
 * @return the existing cache entry, or NULL if the key is not cached.
 */
static struct cached *
dbmw_mutation_lookup(dbmw_t *dw, const void *key, bool require_lock,
	uint dbg_flags, const char *api, const char *caller)
{
	struct cached *entry = map_lookup(dw->values, key);

	/*
	 * User-locked records cannot be removed from the cache, so an
	 * operation requiring a user lock must find the entry there.
	 */

	g_assert_log(!require_lock || entry != NULL,
		"%s(): value must be cached to call %s()", caller, api);

	if (entry != NULL) {
		struct cached_threaded *ct = dbmw_cast_to_cached_threaded(entry);

		g_assert_log(!require_lock || dbmw_entry_is_user_owned(entry),
			"%s(): thread must own the lock to call %s(), "
			"owner is %s, current thread is %s",
			caller, api, thread_id_name(usrlock_owner(ct->ulock)),
			thread_name());

		if (dbg_ds_debugging(dw->dbg, 2, DBG_DSF_CACHING | dbg_flags)) {
			dbg_ds_log(dw->dbg, dw, "%s: %s key=%s%s",
				caller, entry->dirty ? "dirty" : "clean",
				dbg_ds_keystr(dw->dbg, key, (size_t) -1),
				entry->absent ? " (was absent)" : "");
		}

		if (entry->dirty)
			AU64_INC(&dw->w_hits);
	}

	return entry;
}

/**
 * Finish a write or deletion of an already cached key.
 *
 * The cache is write-locked.  Move the key to the end of the LRU list
 * and, if requested, release one level of its user lock.
 *
 * An entry requiring a user unlock was already threaded at lookup time
 * and cannot have been replaced by a threaded extension during the write.
 */
static void
dbmw_mutation_done(dbmw_t *dw, const void *key, struct cached *entry,
	bool unlock)
{
	hash_list_moveto_tail(dw->keys, key);

	if (unlock) {
		struct cached_threaded *ct = dbmw_cast_to_cached_threaded(entry);

		usrlock_unlock(ct->ulock);
	}
}

/**
 * Flags for dbmw_write_internal().
 */
#define DBMW_WRITE_F_UNLOCK	(1U << 0)	/**< Requests a value unlock */
#define DBMW_WRITE_F_LOCKED	(1U << 1)	/**< Value must be locked */

#define DBMW_WRITE_F_MT		(DBMW_WRITE_F_UNLOCK | DBMW_WRITE_F_LOCKED)

/**
 * Write value to the database file, possibly caching it and deferring write.
 *
 * Any registered value cleanup callback will be invoked right after the value
 * is written to disk (for immediated writes) or removed from the cache (for
 * deferred writes).
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param value		the start of the value in memory
 * @param length	length of the value
 * @param flags		operating flags
 * @param api		external API routine, for logging
 */
static void
dbmw_write_internal(dbmw_t *dw,
	const void *key, void *value, size_t length, uint flags, const char *api)
{
	struct cached *entry;

	dbmw_check(dw);
	g_assert(key);
	g_assert(length <= dw->value_size);
	g_assert(length || value == NULL);
	g_assert(length == 0 || value);

	AU64_INC(&dw->w_access);
	DBMW_WRITE_LOCK(dw);
	g_assert_log(!dbmw_is_thread_value(dw, value),
		"%s(): cannot write a private value", G_STRFUNC);

	entry = dbmw_mutation_lookup(dw, key, 0 != (flags & DBMW_WRITE_F_MT),
		DBG_DSF_UPDATE, api, G_STRFUNC);

	if (entry != NULL) {
		if (entry->absent) {
			/*
			 * We need an extended cached entry if we are configured for
			 * thread-safety.  Up to now, we were caching a missing key, hence
			 * we did not require an extension since there was no data and
			 * therefore no CRC32 to cache.
			 */

			if (dw->mt != NULL && !entry->mt) {
				struct cached *c = dbmw_alloc_cached(TRUE);

				*c = *entry;		/* Struct copy */
				c->mt = TRUE;
				map_replace(dw->values, key, c);
				dbmw_free_cached(entry);
				entry = c;
			}
		}

		dbmw_fill_entry(dw, entry, value, length, FALSE);
		dbmw_mutation_done(dw, key, entry,
			0 != (flags & DBMW_WRITE_F_UNLOCK));

	} else if (dw->max_cached > 1) {
		if (dbg_ds_debugging(dw->dbg, 2, DBG_DSF_CACHING | DBG_DSF_UPDATE)) {
			dbg_ds_log(dw->dbg, dw, "%s: deferring key=%s",
				G_STRFUNC, dbg_ds_keystr(dw->dbg, key, (size_t) -1));
		}

		entry = dbmw_allocate_entry(dw, key, NULL);
		dbmw_fill_entry(dw, entry, value, length, FALSE);
	} else {
		if (dbg_ds_debugging(dw->dbg, 2, DBG_DSF_CACHING | DBG_DSF_UPDATE)) {
			dbg_ds_log(dw->dbg, dw, "%s: writing key=%s",
				G_STRFUNC, dbg_ds_keystr(dw->dbg, key, (size_t) -1));
		}

		/* Keep the cache locked until write-back releases the mutex. */
		(void) dbmw_write_immediately(dw, key, value, length, NULL);
	}

	DBMW_WRITE_UNLOCK(dw);
}

/**
 * Write value to the database file, possibly caching it and deferring write.
 *
 * Any registered value cleanup callback will be invoked right after the value
 * is written to disk (for immediated writes) or removed from the cache (for
 * deferred writes).
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param value		the start of the value in memory
 * @param length	length of the value
 */
void
dbmw_write(dbmw_t *dw, const void *key, void *value, size_t length)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has been configured for thread-safety, one must not
	 * call dbmw_write() directly unless the DB is locked (write-locked,
	 * to guarantee exclusive access).
	 */

	if G_UNLIKELY(!DBMW_IS_WRITE_LOCKED(dw)) {
		s_carp_once("%s(): should not be called on thread-safe "
			"DBMW \"%s\" unlocked", G_STRFUNC, dw->name);
	}

	return dbmw_write_internal(dw, key, value, length, 0, G_STRFUNC);
}

/**
 * Write value to the database file, possibly caching it and deferring write.
 *
 * Any registered value cleanup callback will be invoked right after the value
 * is written to disk (for immediated writes) or removed from the cache (for
 * deferred writes).
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param value		the start of the value in memory
 * @param length	length of the value
 */
void
dbmw_write_unlock(dbmw_t *dw, const void *key, void *value, size_t length)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has not been configured for thread-safety, remap
	 * the call to dbmw_write() but warn them.
	 */

	if G_UNLIKELY(NULL == dw->mt) {
		s_carp_once("%s(): DBMW \"%s\" not thread-safe, calling dbmw_write()",
			G_STRFUNC, dw->name);
		return dbmw_write(dw, key, value, length);
	}

	/*
	 * Continuing here means we are dealing with a multi-threaded DBMW.
	 */

	return dbmw_write_internal(dw, key, value, length,
		DBMW_WRITE_F_UNLOCK, G_STRFUNC);
}

/**
 * Write value to the database file, possibly caching it and deferring write.
 *
 * Any registered value cleanup callback will be invoked right after the value
 * is written to disk (for immediated writes) or removed from the cache (for
 * deferred writes).
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param value		the start of the value in memory
 * @param length	length of the value
 */
void
dbmw_write_locked(dbmw_t *dw, const void *key, void *value, size_t length)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has not been configured for thread-safety, remap
	 * the call to dbmw_write() but warn them.
	 */

	if G_UNLIKELY(NULL == dw->mt) {
		s_carp_once("%s(): DBMW \"%s\" not thread-safe, calling dbmw_write()",
			G_STRFUNC, dw->name);
		return dbmw_write(dw, key, value, length);
	}

	/*
	 * Continuing here means we are dealing with a multi-threaded DBMW.
	 */

	return dbmw_write_internal(dw, key, value, length,
		DBMW_WRITE_F_LOCKED, G_STRFUNC);
}

/**
 * Unlock key that was locked via a dbmw_read_lock(), even if key was not
 * present and that call returned NULL.
 *
 * To make userland code easier to write, we do not enforce that the key be
 * locked by the thread: the semantics of the call is such that it will unlock
 * the key as long as it was locked by the thread, silently doing nothing if
 * the key was not locked.
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 */
void
dbmw_key_unlock(dbmw_t *dw, const void *key)
{
	struct cached *entry;

	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has not been configured for thread-safety, warn them.
	 */

	if G_UNLIKELY(NULL == dw->mt) {
		s_carp_once("%s(): DBMW \"%s\" not thread-safe, ignoring!",
			G_STRFUNC, dw->name);
		return;
	}

	/*
	 * Continuing here means we are dealing with a multi-threaded DBMW.
	 */

	DBMW_READ_LOCK(dw);

	entry = map_lookup(dw->values, key);

	if (entry != NULL)
		dbmw_entry_unlock_if_needed(dw, entry);

	DBMW_READ_UNLOCK(dw);
}

/*
 * The first lookup failed, but the caller still needs a lock on the key.
 * Use the same UNKNOWN presence as a blind write.  Leave the entry clean
 * until the caller supplies a value, so it has no effect on dbmw_count().
 */
static void
dbmw_lock_unknown(dbmw_t *dw, const void *key)
{
	struct cached *entry;

	dbmw_assert_is_locked(dw);
	g_assert(dw->mt != NULL);

	entry = dbmw_allocate_entry(dw, key, NULL);
	dbmw_free_value(dw, entry, TRUE);	/* May have recycled a slot */
	entry->absent = FALSE;
	entry->unloaded = TRUE;
	dbmw_entry_lock(dw, entry, TRUE);
}

/**
 * Read value from underlying DBMAP.
 *
 * @param dw		the DBM wrapper
 * @param key		the requested key
 * @param dp		where datum is written back
 *
 * @return zero on success or an errno value on I/O error (logged).
 */
static int
dbmw_dbm_read(dbmw_t *dw, const void *key, dbmap_datum_t *dp)
{
	int error;

	dbmw_check(dw);
	g_assert(key != NULL);
	g_assert(dp != NULL);

	errno = 0;
	*dp = dbmap_lookup(dw->dm, key);
	error = dbmw_record_map_ioerr(dw);

	if (error) {
		s_warning_once_per(LOG_PERIOD_SECOND,
			"DBMW \"%s\" I/O error whilst reading entry: %s",
			dw->name, english_strerror(error));
	}

	return error;
}

/**
 * Flags for dbmw_read_internal().
 */
#define DBMW_READ_F_PRIVATE	(1U << 0)	/**< Requests a private read */
#define DBMW_READ_F_LOCK	(1U << 1)	/**< Requests a cache record lock */

/**
 * Read an already loaded cached entry.
 *
 * The cache is read-locked on entry and unlocked upon return.  If a
 * user lock was requested, it has already been taken on the entry.
 */
static void *
dbmw_read_cached(dbmw_t *dw, const void *key, struct cached *entry,
	size_t *lenptr, uint flags, const char *caller)
{
	struct cached_threaded *ct = dbmw_cast_to_cached_threaded(entry);
	dbmap_datum_t dval;
	void *result;
	bool ok;

	if (ct != NULL)
		CACHED_LOCK(ct);

	if (0 == (flags & DBMW_READ_F_PRIVATE) || entry->absent) {
		if (lenptr != NULL)
			*lenptr = entry->len;

		if (!entry->absent)
			dbmw_verify_crc32_entry(dw, key, entry, ct != NULL);

		if (ct != NULL) {
			/*
			 * If we have a cached threaded entry that is being read via
			 * a plain dbmw_read() call and ends up being locked by another
			 * thread, we need to warn them.
			 *
			 * Then, to avoid the thread getting inconsistent data, we
			 * need to act as if it had requested a private read.
			 */

			if (
				0 == (flags & DBMW_READ_F_LOCK) &&
				ct->ulock != NULL && usrlock_is_held(ct->ulock) &&
				!usrlock_is_owned(ct->ulock)
			) {
				flags |= DBMW_READ_F_PRIVATE;
				s_carp_once("%s(): DBMW \"%s\" "
					"getting already locked key by %s",
					caller, dw->name,
					thread_id_name(usrlock_owner(ct->ulock)));
				goto read_private;
			}

			CACHED_UNLOCK(ct);
		}

		result = entry->data;
		DBMW_READ_UNLOCK(dw);
		AU64_INC(&dw->r_hits);		/* It was a hit! */

		if (NULL == result && (flags & DBMW_READ_F_LOCK))
			errno = 0;
		return result;
	}

read_private:

	/*
	 * Continuing here with a found cached entry means we're doing a
	 * private read (and therefore we're not attempting to lock
	 * the cached entry).
	 */

	g_assert_log(flags & DBMW_READ_F_PRIVATE, "flags=0x%x", flags);
	g_assert_log(!(flags & DBMW_READ_F_LOCK), "flags=0x%x", flags);
	g_assert_log(ct != NULL,
		"%s(): non multi-threaded entry in thread-safe DBMW", caller);
	g_assert(dw->mt != NULL);

	/*
	 * Entry is cached and not absent (or was locked by another thread).
	 *
	 * We need to user-lock the entry to be able to get an exclusive
	 * access, then we'll serialize the cached value and deserialize
	 * a private copy for the requesting thread.
	 */

	CACHED_UNLOCK(ct);

	dbmw_entry_lock(dw, entry, FALSE);

	/* The previous owner may have deleted the value whilst we waited. */
	if (entry->absent) {
		dbmw_entry_unlock(dw, entry);
		goto null;
	}

	DBMW_LOCK(dw);

	ok = dbmw_serialize(dw, dw->mb, entry, &dval, caller);

	/*
	 * Whilst the value is user-locked, we have full exclusive
	 * access to the data hence verify its CRC32 to make sure
	 * the record has not been accidentally tampered with.
	 */

	if (ok) {
		uint32 crc32 = crc32_update(DBMW_CRC32, dval.data, dval.len);

		if G_UNLIKELY(crc32 != ct->crc32) {
			dbmw_report_bad_crc32(dw, key, ct, crc32, caller);
			ok = FALSE;
		}
	}

	dbmw_entry_unlock(dw, entry);

	if (!ok) {
		DBMW_UNLOCK(dw);
		goto null;
	}

	result = dbmw_thread_value(dw, &dval, lenptr);
	DBMW_UNLOCK(dw);

	if (dbg_ds_debugging(dw->dbg, 5, DBG_DSF_CACHING)) {
		dbg_ds_log(dw->dbg, dw, "%s: reusing cached for %s key=%s",
			caller, entry->dirty ? "dirty" : "clean",
			dbg_ds_keystr(dw->dbg, key, (size_t) -1));
	}

	DBMW_READ_UNLOCK(dw);
	AU64_INC(&dw->r_hits);		/* It was a hit (no I/O done) */

	return result;

null:
	if (lenptr != NULL)
		*lenptr = 0;

	DBMW_READ_UNLOCK(dw);
	return NULL;
}

/**
 * Install a new clean cache entry recording that a key is absent.
 *
 * The cache is write-locked and the key is not cached yet.  This routine
 * does not take a user lock: the caller decides whether one is needed.
 *
 * @return the newly installed cache entry.
 */
static struct cached *
dbmw_cache_absent(dbmw_t *dw, const void *key, const char *caller)
{
	struct cached *entry = dbmw_alloc_cached(dw->mt != NULL);

	entry->absent = TRUE;
	(void) dbmw_allocate_entry(dw, key, entry);

	if (dbg_ds_debugging(dw->dbg, 2, DBG_DSF_CACHING)) {
		dbg_ds_log(dw->dbg, dw, "%s: cached absent key=%s",
			caller, dbg_ds_keystr(dw->dbg, key, (size_t) -1));
	}

	return entry;
}

/**
 * Record a negative lookup from DBMAP.
 *
 * The cache is write-locked.  A non-NULL entry is the pinned unloaded
 * entry being fetched.
 */
static void
dbmw_read_absent(dbmw_t *dw, const void *key, struct cached *entry,
	uint flags, const char *caller)
{
	if (entry != NULL) {
		entry->unloaded = FALSE;
		entry->absent = TRUE;
		entry->presence = DBMW_KEY_MISSING;
	} else if (0 == dw->value_size || (flags & DBMW_READ_F_LOCK)) {
		entry = dbmw_cache_absent(dw, key, caller);

		/*
		 * There should be no contention here since we just allocated
		 * a new cached entry.
		 */

		if (flags & DBMW_READ_F_LOCK)
			dbmw_entry_lock(dw, entry, TRUE);
	}
}

/**
 * Decode and cache a value fetched from DBMAP.
 *
 * The cache is write-locked.  A non-NULL entry is the pinned unloaded
 * entry being fetched, which must be filled in place.
 *
 * @return the loaded cache entry, or NULL on deserialization failure.
 */
static struct cached *
dbmw_read_load(dbmw_t *dw, const void *key, struct cached *entry,
	const dbmap_datum_t *dval, uint flags, const char *caller)
{
	bool pending = entry != NULL;
	void *data;
	size_t len;

	if (pending)
		entry->presence = DBMW_KEY_PRESENT;

	/*
	 * Decode before publishing the value.  On failure an existing entry
	 * stays unloaded and the next read can try again.
	 */

	if (dw->unpack != NULL) {
		len = dw->value_size;
		data = walloc(len);

		if (!dbmw_deserialize(dw, dval->data, dval->len, data)) {
			/* Not calling value free routine on deserialization failures */
			wfree(data, len);

			/*
			 * DBMAP found the key.  Preserve the caller's lock even
			 * though we could not decode the value.  A pending entry
			 * is already locked and must not be locked a second time.
			 */

			if (!pending && (flags & DBMW_READ_F_LOCK)) {
				entry = dbmw_alloc_cached(TRUE);
				entry->unloaded = TRUE;
				dbmw_entry_lock(dw, entry, TRUE);
				(void) dbmw_allocate_entry(dw, key, entry);
			}
			return NULL;
		}
	} else {
		g_assert(dw->value_size >= dval->len);
		len = dval->len;
		data = len ? wcopy(dval->data, len) : NULL;
	}

	g_assert((len != 0) == (data != NULL));
	g_assert(len <= MAX_INT_VAL(uint32));

	if (NULL == entry)
		entry = dbmw_alloc_cached(dw->mt != NULL);

	entry->data = data;
	entry->len = len;

	if (pending) {
		entry->unloaded = FALSE;
		dbmw_update_crc32_entry(dw, entry);
	} else {
		if (flags & DBMW_READ_F_LOCK)
			dbmw_entry_lock(dw, entry, TRUE);
		(void) dbmw_allocate_entry(dw, key, entry);
	}

	if (dbg_ds_debugging(dw->dbg, 4, DBG_DSF_CACHING)) {
		dbg_ds_log(dw->dbg, dw, "%s: cached %s key=%s%s",
			caller, entry->dirty ? "dirty" : "clean",
			dbg_ds_keystr(dw->dbg, key, (size_t) -1),
			entry->absent ? " (absent)" : "");
	}

	return entry;
}

/**
 * Read value from database file, returning a pointer to the allocated
 * deserialized data.
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param lenptr	if non-NULL, writes length of (deserialized) value
 * @param flags		operating flags
 *
 * @return pointer to value, or NULL for an empty raw value, a missing
 * key or a failed read.
 */
static void *
dbmw_read_internal(dbmw_t *dw, const void *key, size_t *lenptr, uint flags)
{
	struct cached *entry, *pending = NULL;
	uint64 gen;
	dbmap_datum_t dval;
	void *result;
	int error;

	AU64_INC(&dw->r_access);
	DBMW_READ_LOCK(dw);

	entry = map_lookup(dw->values, key);

	for (;;) {
		/* We hold the cache read lock at the start of each iteration. */

		if (entry != NULL) {
			if (dbg_ds_debugging(dw->dbg, 5, DBG_DSF_CACHING | DBG_DSF_ACCESS)) {
				dbg_ds_log(dw->dbg, dw, "%s: read cache hit on %s key=%s%s%s",
					G_STRFUNC, entry->dirty ? "dirty" : "clean",
					dbg_ds_keystr(dw->dbg, key, (size_t) -1),
					entry->absent ? " (absent)" : "",
					(flags & DBMW_READ_F_LOCK) ? " (will lock)" : "");
			}

			/*
			 * Pin an unloaded entry whilst fetching its value without the
			 * cache lock.  Waiting for the user lock can drop the cache lock,
			 * so check again afterwards.  The previous owner may have loaded,
			 * overwritten or deleted the value.
			 */

			if ((flags & DBMW_READ_F_LOCK) || (entry->mt && entry->unloaded)) {
				dbmw_entry_lock(dw, entry, FALSE);
				if (!entry->unloaded && !(flags & DBMW_READ_F_LOCK))
					dbmw_entry_unlock(dw, entry);
			}

			if (!entry->unloaded)
				return dbmw_read_cached(dw, key, entry,
					lenptr, flags, G_STRFUNC);

			pending = entry;
		}

		gen = dw->remove_gen;
		dbmw_map_enter(dw);
		DBMW_READ_UNLOCK(dw);

		/*
		 * Reading from the DB is done without any cache lock to avoid deadlocks.
		 */

		if (dbg_ds_debugging(dw->dbg, 7, DBG_DSF_CACHING)) {
			dbg_ds_log(dw->dbg, dw, "%s: reading key=%s",
				G_STRFUNC, dbg_ds_keystr(dw->dbg, key, (size_t) -1));
		}

		error = dbmw_dbm_read(dw, key, &dval);

		/*
		 * Now that we have accessed the DBMAP layer, we can write-lock
		 * the cache.
		 *
		 * On a miss, another thread may have installed an entry, possibly
		 * unloaded.  Go through the normal locking path in that case.
		 * A pinned entry, on the other hand, must be filled in place.
		 */

		DBMW_WRITE_LOCK(dw);
		dbmw_map_leave(dw);

		entry = map_lookup(dw->values, key);

		/* A locked removal could have invalidated this uncached result. */
		if (NULL == entry && !error && gen != dw->remove_gen) {
			g_assert(NULL == pending);
			DBMW_DOWNGRADE_LOCK(dw);
			continue;
		}

		if (pending != NULL) {
			g_assert(entry == pending);
			g_assert(entry->unloaded && !entry->absent && !entry->dirty);
			break;
		}

		if (NULL == entry)
			break;

		/* The cache supersedes the lookup, including any I/O error. */
		AU64_INC(&dw->spurious_access);
		DBMW_DOWNGRADE_LOCK(dw);
	}

	/* We now hold the cache write lock, even on a failed DBMAP lookup. */

	if (error) {
		if (NULL == pending && (flags & DBMW_READ_F_LOCK))
			dbmw_lock_unknown(dw, key);
		goto null;
	}

	if (NULL == dval.data) {
		dbmw_read_absent(dw, key, entry, flags, G_STRFUNC);
		goto null;
	}

	entry = dbmw_read_load(dw, key, entry, &dval, flags, G_STRFUNC);

	if (NULL == entry) {
		error = EINVAL;
		goto null;
	}

	/*
	 * Note that ``dval'' still points to the data returned from the DBMAP
	 * layer but no other call to that layer can have been made since we still
	 * own the write-lock on the cache, which ensures only one thread can
	 * proceed at this time (either the read or write cache lock is required
	 * to access the DBMAP).
	 */

	if (flags & DBMW_READ_F_PRIVATE) {
		result = dbmw_thread_value(dw, &dval, lenptr);
	} else {
		result = entry->data;
		if (lenptr != NULL)
			*lenptr = entry->len;
	}

	goto done;

null:
	result = NULL;
	if (lenptr != NULL)
		*lenptr = 0;

done:
	/* Retain exactly one additional lock for dbmw_read_lock(). */
	if (pending != NULL && pending->mt && !(flags & DBMW_READ_F_LOCK))
		dbmw_entry_unlock(dw, pending);

	DBMW_WRITE_UNLOCK(dw);

	if (NULL == result && (flags & DBMW_READ_F_LOCK))
		errno = error;
	return result;
}

/**
 * Read value from database file, returning a pointer to the allocated
 * deserialized data.  These data can be modified freely and stored back,
 * but their lifetime will not exceed that of the next call to a dbmw
 * operation on the same descriptor.
 *
 * User code does not need to bother with freeing the allocated data, this
 * is managed directly by the DBM wrapper.
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param lenptr	if non-NULL, writes length of (deserialized) value
 *
 * @return pointer to value, or NULL for an empty raw value, a missing
 * key or a failed read.
 */
void *
dbmw_read(dbmw_t *dw, const void *key, size_t *lenptr)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has been configured for thread-safety, one must not
	 * call dbmw_read() directly unless the DB is locked (write-locked,
	 * to guarantee exclusive access).
	 */

	if G_UNLIKELY(!DBMW_IS_WRITE_LOCKED(dw)) {
		s_carp_once("%s(): should not be called on thread-safe "
			"DBMW \"%s\" unlocked", G_STRFUNC, dw->name);
	}

	return dbmw_read_internal(dw, key, lenptr, 0);
}

/**
 * Read value from database file, returning a pointer to the allocated
 * deserialized data.  These data cannot be modified and are thread-private.
 * Their lifetime will not exceed that of the next call to a dbmw operation
 * on the same descriptor.
 *
 * User code does not need to bother with freeing the allocated data, this
 * is managed directly by the DBM wrapper.
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param lenptr	if non-NULL, writes length of (deserialized) value
 *
 * @return pointer to value, or NULL for an empty raw value, a missing
 * key or a failed read.
 */
void *
dbmw_read_private(dbmw_t *dw, const void *key, size_t *lenptr)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has not been configured for thread-safety, remap
	 * the call to dbmw_read() but warn them.
	 */

	if G_UNLIKELY(NULL == dw->mt) {
		s_carp_once("%s(): DBMW \"%s\" not thread-safe, calling dbmw_read()",
			G_STRFUNC, dw->name);
		return dbmw_read(dw, key, lenptr);
	}

	/*
	 * Continuing here means we are dealing with a multi-threaded DBMW.
	 */

	return dbmw_read_internal(dw, key, lenptr, DBMW_READ_F_PRIVATE);
}

/**
 * Read value from database file, returning a pointer to the allocated
 * deserialized data.  The record is locked and no other thread can read
 * the key until we either write its value back via dbmw_write_unlock() or
 * explicitly unlock that key with dbmw_key_unlock().
 *
 * User code does not need to bother with freeing the allocated data, this
 * is managed directly by the DBM wrapper.
 *
 * @attention
 * On a thread-safe DBMW always release one user lock, even on NULL.
 * For NULL, errno is zero for a missing key or zero-length value,
 * EINVAL on deserialization failure, or the error code on I/O failure.
 * A failed lookup does not establish that the key is missing.
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param lenptr	if non-NULL, writes length of (deserialized) value
 *
 * @return pointer to value, or NULL for an empty raw value, a missing
 * key or a failed read.
 */
void *
dbmw_read_lock(dbmw_t *dw, const void *key, size_t *lenptr)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has not been configured for thread-safety, remap
	 * the call to dbmw_read() but warn them.
	 */

	if G_UNLIKELY(NULL == dw->mt) {
		s_carp_once("%s(): DBMW \"%s\" not thread-safe, calling dbmw_read()",
			G_STRFUNC, dw->name);
		return dbmw_read(dw, key, lenptr);
	}

	/*
	 * Continuing here means we are dealing with a multi-threaded DBMW.
	 */

	return dbmw_read_internal(dw, key, lenptr, DBMW_READ_F_LOCK);
}

#define DBMW_EXISTS_F_LOCK	(1U << 0)	/**< Requests key lock */

/* A blind write also has UNKNOWN presence but supplies a logical answer. */
static inline bool
dbmw_presence_unresolved(const struct cached *entry)
{
	return entry->unloaded && DBMW_KEY_UNKNOWN == entry->presence;
}

/**
 * Return the resolved presence of a cached entry.
 *
 * The cache is read-locked on entry and unlocked upon return.  If a
 * user lock was requested, it has already been taken on the entry.
 */
static bool
dbmw_exists_cached(dbmw_t *dw, const void *key, struct cached *entry)
{
	bool present;

	AU64_INC(&dw->r_hits);
	present = !entry->absent;

	dbmw_verify_crc32_entry(dw, key, entry, FALSE);

	DBMW_READ_UNLOCK(dw);

	if (!present)
		errno = 0;
	return present;
}

/**
 * Probe DBMAP for the presence of a key, recording any I/O error.
 *
 * @return zero on success or an errno value on I/O error (logged).
 */
static int
dbmw_exists_probe(dbmw_t *dw, const void *key, bool *present)
{
	int error;

	errno = 0;
	*present = dbmap_contains(dw->dm, key);
	error = dbmw_record_map_ioerr(dw);

	if (error) {
		s_warning("DBMW \"%s\" I/O error whilst checking key existence: %s",
			dw->name, english_strerror(error));
	}

	return error;
}

/**
 * Record the result of a successful DBMAP presence probe.
 *
 * The cache is write-locked.  A pinned entry is already user-locked by
 * the caller of dbmw_exists_lock().
 */
static void
dbmw_exists_resolve(dbmw_t *dw, const void *key, struct cached *entry,
	bool pinned, bool present, uint flags, const char *caller)
{
	if (entry != NULL) {
		/* A plain probe must not disturb another thread's pinned read. */
		if (pinned || !dbmw_entry_is_busy(entry)) {
			entry->presence = present ? DBMW_KEY_PRESENT : DBMW_KEY_MISSING;
			entry->absent = !present;
			entry->unloaded = present && 0 != dw->value_size;
			if (present && !entry->unloaded)
				dbmw_update_crc32_entry(dw, entry);
		}
		return;
	}

	/*
	 * If the maximum value length of the DB is 0, then it is used as a
	 * "search table" only, meaning there will be no read to get values,
	 * only existence checks.
	 *
	 * Therefore, it makes sense to cache existence checks.  A data read
	 * will also correctly return a null item from the cache.
	 *
	 * If the value length is not 0, we only cache negative lookups (i.e.
	 * the value was not found) because we did not get any value so it is
	 * possible to record an absent cache entry.
	 *
	 * Finally, if the entry must be locked, we need to create the cached
	 * entry regardless of the value length.  For a present key with a
	 * possible value we defer fetching it until the first read.
	 */

	if (0 == dw->value_size || !present || (flags & DBMW_EXISTS_F_LOCK)) {
		entry = dbmw_alloc_cached(dw->mt != NULL);
		entry->absent = !present;
		entry->unloaded = present && 0 != dw->value_size;

		if (flags & DBMW_EXISTS_F_LOCK)
			dbmw_entry_lock(dw, entry, TRUE);

		(void) dbmw_allocate_entry(dw, key, entry);

		if (dbg_ds_debugging(dw->dbg, 2, DBG_DSF_CACHING)) {
			dbg_ds_log(dw->dbg, dw, "%s: cached %s key=%s",
				caller, entry->absent ? "absent" : "present",
				dbg_ds_keystr(dw->dbg, key, (size_t) -1));
		}
	}
}

/**
 * Is key present in the database?
 *
 * @param dw	the DBM wrapper
 * @param key	the key (constant-width, determined at open time)
 * @param flags	operating flags
 */
static bool
dbmw_exists_internal(dbmw_t *dw, const void *key, uint flags)
{
	struct cached *entry, *pending = NULL;
	uint64 gen;
	bool ret;
	int error;

	dbmw_check(dw);
	g_assert(key);

	AU64_INC(&dw->r_access);
	DBMW_READ_LOCK(dw);

	entry = map_lookup(dw->values, key);

found:
	/* At this point, we only hold a read lock on the cache */

	if (entry != NULL) {
		if (dbg_ds_debugging(dw->dbg, 5, DBG_DSF_CACHING | DBG_DSF_ACCESS)) {
			dbg_ds_log(dw->dbg, dw, "%s: read cache hit on %s key=%s%s",
				G_STRFUNC, entry->dirty ? "dirty" : "clean",
				dbg_ds_keystr(dw->dbg, key, (size_t) -1),
				entry->absent ? " (absent)" : "");
		}

		if (flags & DBMW_EXISTS_F_LOCK)
			dbmw_entry_lock(dw, entry, FALSE);

		/* Recheck after waiting.  Pin the slot only for a locking probe. */
		if (!dbmw_presence_unresolved(entry))
			return dbmw_exists_cached(dw, key, entry);

		if (flags & DBMW_EXISTS_F_LOCK)
			pending = entry;
	}

	/*
	 * To prevent deadlocks with loose iterations concurrently done in another
	 * thread, we need to access the DBMAP without any lock, meaning we only
	 * grab the write cache lock afterwards.  This requires another check
	 * for cache presence.
	 */

probe:
	gen = dw->remove_gen;
	dbmw_map_enter(dw);
	DBMW_READ_UNLOCK(dw);

	error = dbmw_exists_probe(dw, key, &ret);

	if (error && !(flags & DBMW_EXISTS_F_LOCK)) {
		dbmw_map_leave(dw);
		errno = error;
		return FALSE;
	}

	DBMW_WRITE_LOCK(dw);
	dbmw_map_leave(dw);

	entry = map_lookup(dw->values, key);

	if (NULL == pending && !error && gen != dw->remove_gen &&
		(NULL == entry || dbmw_presence_unresolved(entry))
	) {
		/* Retry the probe directly, without revisiting the cache hit path. */
		DBMW_DOWNGRADE_LOCK(dw);
		goto probe;
	}

	if (pending != NULL) {
		g_assert(entry == pending);
		g_assert(dbmw_presence_unresolved(entry));
	} else if (entry != NULL &&
		((flags & DBMW_EXISTS_F_LOCK) || !dbmw_presence_unresolved(entry))
	) {
		/* A concurrent insertion wins.  Lock it before deciding to retry. */
		AU64_INC(&dw->spurious_access);
		DBMW_DOWNGRADE_LOCK(dw);
		goto found;
	}

	/* We now hold the cache write lock. */

	if (error) {
		if (NULL == entry)
			dbmw_lock_unknown(dw, key);
		ret = FALSE;
	} else {
		dbmw_exists_resolve(dw, key, entry, pending != NULL, ret,
			flags, G_STRFUNC);
	}

	DBMW_WRITE_UNLOCK(dw);

	if (!ret)
		errno = error;
	return ret;
}

/**
 * Does key exist in the database?
 *
 * @return TRUE if present, FALSE with errno zero if absent, or FALSE
 * with errno set on I/O error.
 *
 * @attention
 * If the database is thread-safe and one needs to atomically determine
 * whether a key exists before creating it, use dbmw_exists_lock() instead.
 */
bool
dbmw_exists(dbmw_t *dw, const void *key)
{
	return dbmw_exists_internal(dw, key, 0);
}

/**
 * Check for a key and lock it on a thread-safe DBMW.
 *
 * @return TRUE if present, FALSE with errno zero if absent, or FALSE
 * with errno set on I/O error.
 *
 * On a thread-safe DBMW always release one user lock.  On I/O error
 * use dbmw_key_unlock() to leave the key alone or dbmw_write_unlock()
 * to replace it regardless of whether it already exists.
 */
bool
dbmw_exists_lock(dbmw_t *dw, const void *key)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has not been configured for thread-safety, remap
	 * the call to dbmw_exists() but warn them.
	 */

	if G_UNLIKELY(NULL == dw->mt) {
		s_carp_once("%s(): DBMW \"%s\" not thread-safe, calling dbmw_exists()",
			G_STRFUNC, dw->name);
		return dbmw_exists_internal(dw, key, 0);
	}

	return dbmw_exists_internal(dw, key, DBMW_EXISTS_F_LOCK);
}

/**
 * Flags for dbmw_delete_internal().
 */
#define DBMW_DELETE_F_UNLOCK	(1U << 0)	/**< Requests key unlock */

/**
 * Delete a key that has no cached entry, directly from DBMAP.
 *
 * The cache is write-locked.  On failure there is no entry to retry, so
 * account for the lost operation without recording the key as absent.
 * On success cache the negative lookup only for a search table.
 */
static void
dbmw_delete_uncached(dbmw_t *dw, const void *key, const char *caller)
{
	if (dbg_ds_debugging(dw->dbg, 2, DBG_DSF_DELETE)) {
		dbg_ds_log(dw->dbg, dw, "%s: removing key=%s",
			caller, dbg_ds_keystr(dw->dbg, key, (size_t) -1));
	}

	dw->remove_gen++;		/* Invalidate in-flight backing lookups */
	errno = 0;
	if G_UNLIKELY(!dbmap_remove(dw->dm, key)) {
		int saved_errno = errno;
		int error = dbmw_record_map_ioerr(dw);

		/* No entry to retry.  Do not cache the key as absent. */
		AU64_INC(&dw->lost_flush);
		s_warning("DBMW \"%s\" %serror whilst deleting key: %s",
			dw->name, error ? "I/O " : "",
			english_strerror(error ? error :
				(saved_errno ? saved_errno : EFAULT)));
		return;
	}
	dbmw_record_map_ioerr(dw);

	/*
	 * If the maximum value length of the DB is 0, then it is used as a
	 * "search table" only, meaning there will be no read to get values,
	 * only existence checks.
	 *
	 * Therefore, it makes sense to cache that the key is no longer valid.
	 * Otherwise, possibly pushing a value out of the cache to record
	 * a deletion is not worth it.
	 */

	if (0 == dw->value_size)
		(void) dbmw_cache_absent(dw, key, caller);
}

/**
 * Mark a cached value as absent and update its LRU position.
 * The caller holds the cache write lock.
 */
static void
dbmw_delete_cached(dbmw_t *dw, const void *key, struct cached *entry,
	bool unlock)
{
	if (!entry->absent)
		dbmw_fill_entry(dw, entry, NULL, 0, TRUE);
	dbmw_mutation_done(dw, key, entry, unlock);
}

/**
 * Delete key from database.
 *
 * @param dw		the DBM wrapper
 * @param key		the key (constant-width, determined at open time)
 * @param flags		operating flags
 * @param caller	calling routine
 */
static void
dbmw_delete_internal(dbmw_t *dw, const void *key, uint flags, const char *caller)
{
	struct cached *entry;

	dbmw_check(dw);
	g_assert(key);

	AU64_INC(&dw->w_access);
	DBMW_WRITE_LOCK(dw);

	entry = dbmw_mutation_lookup(dw, key, 0 != (flags & DBMW_DELETE_F_UNLOCK),
		DBG_DSF_DELETE, caller, G_STRFUNC);

	if (entry != NULL) {
		dbmw_delete_cached(dw, key, entry,
			0 != (flags & DBMW_DELETE_F_UNLOCK));
	} else {
		dbmw_delete_uncached(dw, key, caller);
	}

	DBMW_WRITE_UNLOCK(dw);
}

/**
 * Delete key from database.
 */
void
dbmw_delete(dbmw_t *dw, const void *key)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has been configured for thread-safety, one must not
	 * call dbmw_delete() directly unless the DB is locked (write-locked,
	 * to guarantee exclusive access).
	 */

	if G_UNLIKELY(!DBMW_IS_WRITE_LOCKED(dw)) {
		s_carp_once("%s(): should not be called on thread-safe "
			"DBMW \"%s\" unlocked", G_STRFUNC, dw->name);
	}

	return dbmw_delete_internal(dw, key, 0, G_STRFUNC);
}

/**
 * Record a deletion in the cache without accessing DBMAP, even for an
 * uncached key.  Never evict a dirty entry to make room, and never wait
 * for a user lock.  A new negative entry has unknown backing presence.
 *
 * As with dbmw_delete(), a thread-safe DBMW must be write-locked by the
 * caller.  This lets a caller serialize admission with other updates.
 * The I/O status is left untouched; TRUE means logical deletion only.
 *
 * @return TRUE if the key is now logically absent, FALSE with errno set
 * to EAGAIN if there is no clean cache slot, or EBUSY if the key is busy.
 * On refusal the target key is not modified.
 */
bool
dbmw_delete_deferred(dbmw_t *dw, const void *key)
{
	struct cached *entry;
	int error = 0;

	dbmw_check(dw);
	g_assert(key != NULL);

	if G_UNLIKELY(!DBMW_IS_WRITE_LOCKED(dw)) {
		s_carp_once("%s(): should not be called on thread-safe "
			"DBMW \"%s\" unlocked", G_STRFUNC, dw->name);
	}

	AU64_INC(&dw->w_access);
	DBMW_WRITE_LOCK(dw);

	entry = dbmw_mutation_lookup(dw, key, FALSE,
		DBG_DSF_DELETE, G_STRFUNC, G_STRFUNC);

	if (entry != NULL) {
		if (dbmw_entry_is_busy(entry))
			error = EBUSY;
		else
			dbmw_delete_cached(dw, key, entry, FALSE);
	} else {
		entry = dbmw_allocate_entry_internal(dw, key, NULL, TRUE);
		if (NULL == entry)
			error = EAGAIN;
		else
			dbmw_fill_entry(dw, entry, NULL, 0, TRUE);
	}

	DBMW_WRITE_UNLOCK(dw);
	errno = error;

	return 0 == error;
}

/**
 * Delete (locked) key from database and unlock it.
 */
void
dbmw_delete_unlock(dbmw_t *dw, const void *key)
{
	dbmw_check(dw);
	g_assert(key != NULL);

	/*
	 * If the database has not been configured for thread-safety, remap
	 * the call to dbmw_delete() but warn them.
	 */

	if G_UNLIKELY(NULL == dw->mt) {
		s_carp_once("%s(): DBMW \"%s\" not thread-safe, calling dbmw_delete()",
			G_STRFUNC, dw->name);
		return dbmw_delete(dw, key);
	}

	/*
	 * Continuing here means we are dealing with a multi-threaded DBMW.
	 */

	return dbmw_delete_internal(dw, key, DBMW_DELETE_F_UNLOCK, G_STRFUNC);
}

/**
 * Map iterator to free cached entries.
 */
static bool
dbmw_free_cached_kv(void *key, void *value, void *data)
{
	dbmw_t *dw = data;
	struct cached *entry = value;

	dbmw_check(dw);
	g_assert(!entry->len == !entry->data);

	dbmw_free_value(dw, entry, TRUE);
	wfree(key, dbmw_keylen(dw, key));
	dbmw_free_cached(entry);
	return TRUE;
}

/**
 * Clear the cache, discard everything.
 */
static void
dbmw_clear_cache(dbmw_t *dw)
{
	dbmw_check(dw);

	/*
	 * In the cache, the hash list and the value cache share the same
	 * key pointers.  Therefore, we need to iterate on the map only
	 * to free both at the same time.
	 */

	DBMW_WRITE_LOCK(dw);

	hash_list_clear(dw->keys);
	map_foreach_remove(dw->values, dbmw_free_cached_kv, dw);
	dw->ndirty = 0;
	dw->cached = 0;
	dw->unknown = 0;
	dw->count_gen++;

	DBMW_WRITE_UNLOCK(dw);
}

/**
 * Is any cached entry held or awaited?  The caller keeps the cache
 * write-locked from this check through invalidation.
 */
static bool
dbmw_cache_is_busy(const dbmw_t *dw)
{
	dbmw_assert_is_locked(dw);

	if (dw->mt != NULL) {
		void *key;

		for (key = hash_list_head(dw->keys); key != NULL;
				key = hash_list_next(dw->keys, key)) {
			const struct cached *entry = map_lookup(dw->values, key);

			g_assert(entry != NULL);
			if (dbmw_entry_is_busy(entry))
				return TRUE;
		}
	}

	return FALSE;
}

/**
 * Discard all data held in the database, including pending updates.
 * If the page file was truncated, discard the cache even when a later
 * step fails.  Otherwise a subsequent flush could restore deleted keys.
 *
 * @return TRUE on success, FALSE with EBUSY if exclusive access could
 * not be obtained or an entry is busy, FALSE on DBMAP failure.
 */
bool
dbmw_clear(dbmw_t *dw)
{
	bool acquired, ok = FALSE;
	int error = EBUSY;

	dbmw_check(dw);

	/*
	 * Unlike a copy, a clear need not flush dirty entries.  Check that
	 * we can discard the whole cache before clearing the underlying map.
	 */

	if (dbmw_exclusive_try(dw, &acquired) && !dbmw_cache_is_busy(dw)) {
		bool discarded;
		int ioerr;

		ok = dbmap_clear_extended(dw->dm, &discarded);
		error = errno;
		ioerr = dbmap_get_ioerr(dw->dm);
		if (discarded)
			dbmw_clear_cache(dw);
		dbmw_set_ioerr(dw, ioerr);
	}

	if (acquired)
		DBMW_WRITE_UNLOCK(dw);
	if (!ok)
		errno = error;

	return ok;
}

/**
 * Discard the multi-threaded extension, if present, nullifying its pointer.
 */
static void
dbmw_threaded_destroy_null(const dbmw_t *dw, struct dbmw_threaded **dmt_ptr)
{
	struct dbmw_threaded *dmt = *dmt_ptr;

	if (dmt != NULL) {
		dbmw_threaded_check(dmt);

		pmsg_free_null(&dmt->mb);
		rwlock_destroy(&dmt->cache_lock);
		mutex_destroy(&dmt->lock);

		spinlock(&dmt->io_lck);
		spinlock_destroy(&dmt->io_lck);

		if (dmt->errors != NULL)
			WFREE_ARRAY_NULL(dmt->errors, THREAD_MAX);

		if (dmt->ret != NULL) {
			int i;

			for (i = 0; i < THREAD_MAX; i++) {
				struct dbmw_returns *r = &dmt->ret[i];

				if (r->len != 0) {
					if (dw->valfree != NULL)
						(*dw->valfree)(r->data, r->len);
					WFREE_NULL(r->data, r->len);
				}
			}

			WFREE_ARRAY_NULL(dmt->ret, THREAD_MAX);
		}

		dmt->magic = 0;
		WFREE(dmt);
		*dmt_ptr = NULL;
	}
}

/**
 * Destroy the DBM wrapper, optionally closing the underlying DB map.
 */
void
dbmw_destroy(dbmw_t *dw, bool close_map)
{
	uint64 lost;

	dbmw_check(dw);

	if (dw->mt != NULL) {
		struct dbmw_threaded *dmt = dw->mt;

		DBMW_LOCK(dw);

		/* When coming via dbmw_unref(), refcnt will be 0 due to decrementing */
		g_assert(dmt->refcnt >= 0);

		if (dmt->refcnt >= 2) {
			/*
			 * We cannot be coming from dbmw_unref() or refcnt would be 0.
			 * Therefore we were called directly but we cannot destroy the
			 * object when references are still there, so act as if they had
			 * called dbmw_unref() and loudly warn.
			 */

			s_carp("%s(): DBMW \"%s\" still has %d reference%s",
				G_STRFUNC, dbmw_name(dw), dmt->refcnt, plural(dmt->refcnt));

			/* This is what dbmw_unref() would do */

			atomic_int_dec(&dmt->refcnt);
			dbmap_unref(dw->dm);
			DBMW_UNLOCK(dw);
			return;
		}

		DBMW_UNLOCK(dw);
	}

	if (common_stats) {
		s_debug("DBMW destroying \"%s\" with %s back-end "
			"(read cache hits = %.2f%% on %s request%s, "
			"write cache hits = %.2f%% on %s request%s)",
			dw->name, dbmw_map_type(dw) == DBMAP_SDBM ? "sdbm" : "map",
			AU64_VALUE(&dw->r_hits) * 100.0 / MAX(1, AU64_VALUE(&dw->r_access)),
			uint64_to_string(AU64_VALUE(&dw->r_access)),
			plural(AU64_VALUE(&dw->r_access)),
			AU64_VALUE(&dw->w_hits) * 100.0 / MAX(1, AU64_VALUE(&dw->w_access)),
			uint64_to_string2(AU64_VALUE(&dw->w_access)),
			plural(AU64_VALUE(&dw->w_access)));
	}

	if (dbg_ds_debugging(dw->dbg, 1, DBG_DSF_DESTROY)) {
		dbg_ds_log(dw->dbg, dw, "%s: with %s back-end "
			"(read cache hits = %.2f%% on %s request%s, "
			"write cache hits = %.2f%% on %s request%s)",
			G_STRFUNC, dbmw_map_type(dw) == DBMAP_SDBM ? "sdbm" : "map",
			AU64_VALUE(&dw->r_hits) * 100.0 / MAX(1, AU64_VALUE(&dw->r_access)),
			uint64_to_string(AU64_VALUE(&dw->r_access)),
			plural(AU64_VALUE(&dw->r_access)),
			AU64_VALUE(&dw->w_hits) * 100.0 / MAX(1, AU64_VALUE(&dw->w_access)),
			uint64_to_string2(AU64_VALUE(&dw->w_access)),
			plural(AU64_VALUE(&dw->w_access)));
	}

	DBMW_WRITE_LOCK(dw);

	if (0 != AU64_VALUE(&dw->spurious_access)) {
		s_message("DBMW \"%s\" had %s spurious back-end access%s",
			dw->name, uint64_to_string(AU64_VALUE(&dw->spurious_access)),
			plural_es(AU64_VALUE(&dw->spurious_access)));
	}

	/*
	 * If we close the map and we're volatile, there's no need to flush
	 * the cache as the data is going to be gone soon anyway.
	 */

	lost = dbmw_lost_writes(dw);
	if (!close_map || !dw->is_volatile) {
		(void) dbmw_sync(dw, DBMW_SYNC_CACHE);

		/* No further retry is possible once we clear the cache. */
		lost += dw->ndirty;
	}

	if (0 != lost) {
		s_warning("DBMW \"%s\" lost %s update%s",
			dw->name, uint64_to_string(lost), plural(lost));
	}

	dbmw_clear_cache(dw);
	hash_list_free(&dw->keys);
	map_destroy(dw->values);

	pmsg_free_null(&dw->mb);
	bstr_free(&dw->bs);
	dbmw_threaded_destroy_null(dw, &dw->mt);	/* Releases the write lock */

	if (close_map)
		dbmap_destroy(dw->dm);

	WFREE_TYPE_NULL(dw->dbmap_dbg);
	dw->magic = 0;
	WFREE(dw);
}

/**
 * Add one more reference to the DBMW object.
 *
 * When the DBMW descriptor is shared among various threads, each referencing
 * thread must call this routine to increase the reference count, preventing
 * disappearing of the descriptor until the last reference is gone.
 *
 * @return its argument, for convenience.
 */
dbmw_t *
dbmw_ref(const dbmw_t *dw)
{
	dbmw_check(dw);

	if G_UNLIKELY(NULL == dw->mt) {
		s_error("%s(): DBMW \"%s\" is not thread-safe yet!",
			G_STRFUNC, dbmw_name(dw));
	} else {
		const struct dbmw_threaded *dmt = dw->mt;
		struct dbmw_threaded *wdmt = deconstify_pointer(dmt);

		dbmw_threaded_check(dmt);
		atomic_int_inc(&wdmt->refcnt);
		dbmap_ref(dw->dm);
	}

	return deconstify_pointer(dw);
}

/**
 * Remove one reference to the DBMW object, destroying it when there are no
 * more references left.  The pointer itself is nullified, regardless.
 *
 * Contrary to dbmw_ref(), this can be called on a non thread-safe DBMW
 * object, the effect being that dbmw_destroy(TRUE) will be called.  This
 * allows cleanup code to blindly use dbmw_unref() to destroy an object,
 * without bothering whether it is a thread-safe one or not.
 */
void
dbmw_unref(dbmw_t **dw_ptr)
{
	dbmw_t *dw;

	g_assert(dw_ptr != NULL);

	if (NULL != (dw = *dw_ptr)) {
		struct dbmw_threaded *dmt;

		dbmw_check(dw);
		dmt = dw->mt;

		if (dmt != NULL) {
			dbmw_threaded_check(dmt);
			g_assert(dmt->refcnt > 0);

			if (atomic_int_dec_is_zero(&dmt->refcnt))
				dbmw_destroy(dw, TRUE);
			else
				dbmap_unref(dw->dm);
		} else {
			dbmw_destroy(dw, TRUE);
		}

		*dw_ptr = NULL;
	}
}

/**
 * Common processing code for iterators encountering an uncached value.
 */
static bool
dbmw_foreach_uncached(bool removing, void *key, dbmap_datum_t *d, void *arg)
{
	struct foreach_ctx *ctx = arg;
	dbmw_t *dw = ctx->dw;
	void *data = d->len ? d->data : NULL;	/* As for a loaded cache entry */
	size_t len = d->len;
	bool status;

	/*
	 * Deserialize data if needed, but do not cache this value.
	 * Iterating over the map must not disrupt the cache.
	 */

	if (dw->unpack != NULL) {
		len = dw->value_size;
		data = walloc(len);

		if (!dbmw_deserialize(dw, d->data, d->len, data)) {
			/* Not calling value free routine on deserialization failures */
			wfree(data, len);
			return FALSE;
		}
	}

	if (removing) {
		status = (*ctx->u.cbr)(key, data, len, ctx->arg);
	} else {
		(*ctx->u.cb)(key, data, len, ctx->arg);
		status = FALSE;
	}

	if (dw->unpack != NULL) {
		if (dw->valfree != NULL)
			(*dw->valfree)(data, len);
		wfree(data, len);
	}

	return status;
}

/**
 * An unloaded entry supplies the locking and traversal state only.
 * Use the value supplied by DBMAP without populating the cache.
 */
static bool
dbmw_foreach_cached(bool removing, void *key, dbmap_datum_t *d,
	struct foreach_ctx *ctx, const struct cached *entry)
{
	g_assert(!entry->absent);

	if (entry->unloaded)
		return dbmw_foreach_uncached(removing, key, d, ctx);

	if (removing)
		return (*ctx->u.cbr)(key, entry->data, entry->len, ctx->arg);

	(*ctx->u.cb)(key, entry->data, entry->len, ctx->arg);
	return FALSE;
}

/**
 * Settle a strict removal before advancing the cursor.  The caller
 * holds the cache write lock throughout the traversal.
 *
 * A failed delete can leave the pair in place or remove it before the
 * page flush fails.  Discard clean copies either way.  A newer dirty
 * value must survive failure, with its backing presence unresolved.
 */
static void
dbmw_foreach_removed(bool success, void *arg)
{
	struct foreach_ctx *ctx = arg;
	dbmw_t *dw = ctx->dw;
	void *key = ctx->remove_key;

	dbmw_assert_is_locked(dw);
	g_assert(ctx->map_pass);

	dw->remove_gen++;
	ctx->remove_key = NULL;

	if (key != NULL) {
		struct cached *entry = map_lookup(dw->values, key);

		g_assert(entry != NULL && !dbmw_entry_is_busy(entry));
		if (!success && entry->dirty)
			dbmw_forget_presence(dw, entry);
		else
			(void) dbmw_remove_entry(dw, key, TRUE, FALSE);
	}
}

/**
 * Common code for dbmw_foreach_trampoline() and
 * dbmw_foreach_remove_trampoline().
 */
static bool
dbmw_foreach_common(bool removing, void *key, dbmap_datum_t *d, void *arg)
{
	struct foreach_ctx *ctx = arg;
	dbmw_t *dw = ctx->dw;
	struct cached *entry;
	void *cache_key = NULL;

	dbmw_check(dw);
	dbmw_assert_is_locked(dw);

	if (map_lookup_extended(dw->values, key, &cache_key, (void **) &entry)) {
		if (!dbmw_entry_is_free_or_owned(entry)) {
			entry->skipped = TRUE;
			return FALSE;
		}

		entry->traversed = TRUE;
		if (entry->absent)
			return FALSE;			/* Pending deletion */

		if (!dbmw_foreach_cached(removing, key, d, ctx, entry))
			return FALSE;
		if (dbmw_entry_is_busy(entry))
			return FALSE;
	} else {
		g_assert(!removing || ctx->map_pass);

		if (!dbmw_foreach_uncached(removing, key, d, arg))
			return FALSE;
	}

	/* Only DBMAP calls dbmw_foreach_removed() to report the outcome. */
	if (ctx->map_pass)
		ctx->remove_key = cache_key;
	return TRUE;
}

/*
 * DBMAP invokes this with its own lock released, before and after a
 * sequence of callbacks that must run with that lock held.
 */
static void
dbmw_loose_guard(bool lock, void *arg)
{
	struct foreach_ctx *ctx = arg;
	dbmw_t *dw = ctx->dw;

	dbmw_check(dw);

	if (lock)
		DBMW_WRITE_LOCK(dw);
	else
		DBMW_WRITE_UNLOCK(dw);
}

/**
 * Common callback for both loose iterators.  When DBMAP holds its lock,
 * dbmw_loose_guard() has already secured the cache for the whole page.
 * Otherwise take the usual read lock and try to upgrade it for removal.
 */
static bool
dbmw_loose_foreach_common(bool removing, void *key, dbmap_datum_t *d, void *arg)
{
	struct foreach_ctx *ctx = arg;
	dbmw_t *dw = ctx->dw;
	struct cached *entry;
	bool status, guarded;

	dbmw_check(dw);

	guarded = DBMW_IS_WRITE_LOCKED(dw);
	if (!guarded)
		DBMW_READ_LOCK(dw);

	entry = map_lookup(dw->values, key);
	if (entry != NULL) {
		bool locked;

		/*
		 * If entry is locked and the lock does not belong to this thread,
		 * we need to skip the entry.
		 */

		if G_UNLIKELY(dw->mt != NULL && dbmw_entry_is_user_locked(entry)) {
			if (!dbmw_entry_is_user_owned(entry)) {
				status = FALSE;			/* Do not delete, if removing */
				goto unlock;
			}

			/*
			 * Continue: entry is locked, but we own the lock!
			 *
			 * We won't be able to remove the entry though if we are told to
			 * because we cannot unlock the entry from here.
			 */

			locked = TRUE;
		} else {
			locked = FALSE;
		}

		/*
		 * A deferred deletion is already accounted for by DBMW.
		 * Leave it to the normal flush path.
		 */

		if (entry->absent) {
			status = FALSE;
			goto unlock;
		}

		status = dbmw_foreach_cached(removing, key, d, ctx, entry);
		if G_UNLIKELY(locked)
			status = FALSE;		/* Cannot remove locked entry */

		if G_UNLIKELY(status) {
			if (!guarded && !DBMW_UPGRADE_LOCK_TRY(dw)) {
				status = FALSE;
				goto unlock;
			}

			/*
			 * Another reader may have locked the entry during the
			 * callback.  Preserve any write pending since the initial
			 * sync, as a loose deletion can be refused by SDBM.
			 */

			if (dbmw_entry_is_busy(entry) || entry->dirty) {
				if (!guarded)
					DBMW_WRITE_UNLOCK(dw);
				return FALSE;
			}

			/*
			 * TRUE requests deletion by DBMAP.  Discard the cached
			 * copy, loaded or not, so the next lookup sees the outcome.
			 * There is no deferred deletion to charge to dw->cached.
			 */

			(void) dbmw_remove_entry(dw, key, TRUE, FALSE);
			if (!guarded)
				DBMW_WRITE_UNLOCK(dw);
			return TRUE;
		}
	} else {
		if (!guarded)
			DBMW_READ_UNLOCK(dw);
		return dbmw_foreach_uncached(removing, key, d, arg);
	}

	/* FALL THROUGH */

unlock:
	if (!guarded)
		DBMW_READ_UNLOCK(dw);
	return status;
}

/**
 * Trampoline to invoke the DB map iterator and do the proper casts.
 */
static void
dbmw_foreach_trampoline(void *key, dbmap_datum_t *d, void *arg)
{
	dbmw_foreach_common(FALSE, key, d, arg);
}

/**
 * Trampoline to invoke the map iterator and do the proper casts.
 */
static bool
dbmw_foreach_remove_trampoline(void *key, dbmap_datum_t *d, void *arg)
{
	return dbmw_foreach_common(TRUE, key, d, arg);
}

/**
 * Trampoline to invoke the DB map iterator and do the proper casts.
 */
static void
dbmw_loose_foreach_trampoline(void *key, dbmap_datum_t *d, void *arg)
{
	dbmw_loose_foreach_common(FALSE, key, d, arg);
}

/**
 * Trampoline to invoke the map iterator and do the proper casts.
 */
static bool
dbmw_loose_foreach_remove_trampoline(void *key, dbmap_datum_t *d, void *arg)
{
	struct foreach_ctx *ctx = arg;

	if (!dbmw_loose_foreach_common(TRUE, key, d, arg))
		return FALSE;

	/*
	 * When we own the cache across the deletion, invalidate lookups
	 * fetched before we locked it.  A refused deletion merely causes
	 * an extra lookup.
	 */
	if (DBMW_IS_WRITE_LOCKED(ctx->dw))
		ctx->dw->remove_gen++;

	return TRUE;
}

/**
 * Warn about skipped locked entries during traversal.
 */
static void
dbmw_foreach_warn_skipped(const dbmw_t *dw,
	func_ptr_t cb, size_t skipped, const char *caller)
{
	s_warning("%s(): skipped %zu locked entr%s during %s() over DBMW \"%s\"",
		caller, skipped, plural_y(skipped), stacktrace_function_name(cb),
		dw->name);
}

/**
 * Strict traversal: hold the cache write lock from the initial flush
 * through the DBMAP and cache-only passes.
 *
 * @return the number of items pruned from DBMAP.
 */
static size_t
dbmw_iterate_strict(struct foreach_ctx *ctx, bool removing,
	struct cache_foreach_ctx *fctx, int *ioerr, const char *caller)
{
	dbmw_t *dw = ctx->dw;
	size_t pruned;

	DBMW_WRITE_LOCK(dw);
	/* A recursive strict traversal would reset the outer traversal marks. */
	g_assert_log(!dw->iterating,
		"%s(): recursive strict iteration", caller);

	dw->iterating = TRUE;

	/*
	 * Flush deferred deletions so DBMAP need not iterate on them.
	 * Other dirty entries are handled during traversal.
	 */

	dbmw_sync(dw, DBMW_SYNC_CACHE | DBMW_DELETED_ONLY);
	*ioerr = dbmw_get_ioerr(dw);

	/*
	 * Some values may be present only in the cache.  Hence we clear all
	 * marks in the cache and each traversed value that happens to be
	 * present in the cache will be marked as "traversed".
	 *
	 * We flushed deleted keys above, but that does not remove them from
	 * the cache structure.  We don't need to traverse these after
	 * iterating on the map, so we make sure they are artificially set to
	 * "traversed".
	 */

	map_foreach(dw->values, cache_reset_before_traversal, NULL);

	if (removing) {
		ctx->map_pass = TRUE;
		pruned = dbmap_foreach_remove_extended(dw->dm,
			dbmw_foreach_remove_trampoline, dbmw_foreach_removed, ctx);
		ctx->map_pass = FALSE;
	} else {
		dbmap_foreach(dw->dm, dbmw_foreach_trampoline, ctx);
		pruned = 0;
	}
	if (!*ioerr)
		*ioerr = dbmap_get_ioerr(dw->dm);

	ZERO(fctx);

	/*
	 * Continue traversal with all the cached entries that were not traversed
	 * already because they do not exist in the underlying map.
	 *
	 * The traversal statistics exclude skipped entries.  They cannot
	 * replace the per-entry adjustments maintained for dbmw_count().
	 */

	fctx->removing = removing;
	fctx->incomplete = 0 != *ioerr;
	fctx->foreach = ctx;
	if (removing)
		fctx->u.cbr = dbmw_foreach_remove_trampoline;
	else
		fctx->u.cb = dbmw_foreach_trampoline;

	map_foreach(dw->values, cache_finish_traversal, fctx);

	/*
	 * DBMAP removals have already been settled.  Only cache-only entries
	 * marked in the preceding pass remain to be discarded.
	 */

	if (removing)
		map_foreach_remove(dw->values, cache_free_removable, dw);

	dw->iterating = FALSE;			/* We're done iterating strictly */
	DBMW_WRITE_UNLOCK(dw);

	return pruned;
}

/**
 * Loose traversal: flush the cache, then let DBMAP drive the guarding
 * of its callbacks.  There is no cache-only traversal afterwards.
 *
 * @return the number of items pruned from DBMAP.
 */
static size_t
dbmw_iterate_loose(struct foreach_ctx *ctx, bool removing,
	enum dbmw_itertype type, int *ioerr, const char *caller)
{
	dbmw_t *dw = ctx->dw;
	bool all = DBMW_ITER_LOOSE_ALL == type;
	size_t pruned;

	/*
	 * Loosely iterating over a DBMW object that would only have a
	 * single reference or which was not marked thread-safe is most
	 * probably an application mistake.
	 *
	 * However it does not prevent us from doing the iteration, so we
	 * loudly warn but do not cause a crash.
	 */

	dbmw_warn_if_not_separate(dw, caller, "loosely iterating over");

	/*
	 * Flush before traversing DBMAP, but avoid keeping the cache read-locked
	 * throughout the whole flush.  The traversal is loose anyway: a write
	 * after the flush could also leave a new entry solely in the cache.
	 *
	 * There is no benefit in slicing if we are not thread-safe, or if the
	 * caller already owns the cache write lock.
	 */

	if (DBMW_IS_WRITE_LOCKED(dw))
		dbmw_sync(dw, DBMW_SYNC_CACHE);
	else
		dbmw_sync_sliced(dw, DBMW_SYNC_CACHE, DBMW_SYNC_SLICE);

	*ioerr = dbmw_get_ioerr(dw);

	pruned = dbmap_loose_foreach_guarded(dw->dm, all,
		removing ? NULL : dbmw_loose_foreach_trampoline,
		removing ? dbmw_loose_foreach_remove_trampoline : NULL,
		ctx, dw->mt != NULL ? dbmw_loose_guard : NULL);

	if (!*ioerr)
		*ioerr = dbmap_get_ioerr(dw->dm);

	return pruned;
}

/**
 * Iterate over the DB.
 *
 * This is the common part for a foreach or a foreach_remove operation
 * where we iterate the DB first, then perform a cache traversal if strict.
 *
 * @return the amount of pruned items, 0 if simply traversing.
 */
static size_t
dbmw_iterate(struct foreach_ctx *ctx,
	bool removing, enum dbmw_itertype type, const char *caller)
{
	dbmw_t *dw = ctx->dw;
	struct cache_foreach_ctx fctx;
	size_t pruned;
	int ioerr;
	func_ptr_t cb = removing ?
		func_cast(func_ptr_t, ctx->u.cbr) : func_cast(func_ptr_t, ctx->u.cb);

	dbmw_check(dw);

	if (dbg_ds_debugging(dw->dbg, 1, DBG_DSF_ITERATOR)) {
		dbg_ds_log(dw->dbg, dw, "%s: starting %s iteration with %s(%p)",
			caller, dbmw_itertype_str(type),
			stacktrace_function_name(cb), ctx->arg);
	}

	dbmw_traversal_begin(dw);

	if (DBMW_ITER_STRICT == type) {
		pruned = dbmw_iterate_strict(ctx, removing, &fctx, &ioerr, caller);
	} else {
		pruned = dbmw_iterate_loose(ctx, removing, type, &ioerr, caller);
		ZERO(&fctx);		/* No cache-only traversal */
	}

	dbmw_traversal_end(dw);
	/* A cache callback may have performed another operation on this map. */
	if (ioerr)
		dbmw_set_ioerr(dw, ioerr);
	if (dbg_ds_debugging(dw->dbg, 1, DBG_DSF_ITERATOR)) {
		if (removing) {
			dbg_ds_log(dw->dbg, dw, "%s: done %s iteration with %s(%p): "
				"pruned %zu from dbmap, %zu from cache (%zu total), "
				"has %zu unflushed entr%s in cache",
				caller, dbmw_itertype_str(type),
				stacktrace_function_name(ctx->u.cbr), ctx->arg,
				pruned, fctx.removed, pruned + fctx.removed,
				PLURAL_Y(fctx.cached));
		} else {
			dbg_ds_log(dw->dbg, dw, "%s: done %s iteration with %s(%p)"
				"has %zu unflushed entr%s in cache",
				caller, dbmw_itertype_str(type),
				stacktrace_function_name(ctx->u.cb), ctx->arg,
				PLURAL_Y(fctx.cached));
		}
	}

	if G_UNLIKELY(fctx.locked != 0)
		dbmw_foreach_warn_skipped(dw, cb, fctx.locked, caller);

	return pruned + fctx.removed;
}

/**
 * Iterate over the DB, invoking the callback on each item along with the
 * supplied argument.
 */
void
dbmw_foreach(dbmw_t *dw, dbmw_cb_t cb, void *arg)
{
	struct foreach_ctx ctx;

	ctx.u.cb = cb;
	ctx.arg = arg;
	ctx.dw = dw;

	dbmw_iterate(&ctx, FALSE, DBMW_ITER_STRICT, G_STRFUNC);
}

/**
 * A TRUE callback result requests removal.  Skip busy entries.
 * If DBMAP fails to remove a key, retain any dirty value for retry and
 * invalidate clean copies, since the underlying page may already have changed.
 *
 * @return successful DBMAP removals plus entries removed only from cache.
 */
size_t
dbmw_foreach_remove(dbmw_t *dw, dbmw_cbr_t cbr, void *arg)
{
	struct foreach_ctx ctx;

	ctx.u.cbr = cbr;
	ctx.arg = arg;
	ctx.dw = dw;

	return dbmw_iterate(&ctx, TRUE, DBMW_ITER_STRICT, G_STRFUNC);
}

/**
 * Loosely iterate over the DB, invoking the callback on each item along
 * with the supplied argument.
 *
 * When `all' is TRUE, we are guaranteeing that no keys will be skipped if
 * present on a page, at the cost of grabbing the database lock for the
 * whole duration of the page processing.
 */
void
dbmw_loose_foreach(dbmw_t *dw, bool all, dbmw_cb_t cb, void *arg)
{
	struct foreach_ctx ctx;
	enum dbmw_itertype type;

	ctx.u.cb = cb;
	ctx.arg = arg;
	ctx.dw = dw;

	type = all ? DBMW_ITER_LOOSE_ALL : DBMW_ITER_LOOSE_RELAX;

	dbmw_iterate(&ctx, FALSE, type, G_STRFUNC);
}

/**
 * Loosely iterate over the DB, invoking the callback on each item along
 * with the supplied argument and removing the item when the callback
 * returns TRUE.
 *
 * When `all' is TRUE, we are guaranteeing that no keys will be skipped if
 * present on a page, at the cost of grabbing the database lock for the
 * whole duration of the page processing.
 *
 * @return the amount of removed entries.
 */
size_t
dbmw_loose_foreach_remove(dbmw_t *dw, bool all, dbmw_cbr_t cbr, void *arg)
{
	struct foreach_ctx ctx;
	enum dbmw_itertype type;

	ctx.u.cbr = cbr;
	ctx.arg = arg;
	ctx.dw = dw;

	type = all ? DBMW_ITER_LOOSE_ALL : DBMW_ITER_LOOSE_RELAX;

	return dbmw_iterate(&ctx, TRUE, type, G_STRFUNC);
}

/**
 * Snapshot all the keys after flushing pending writes and deletions.
 * To free the returned keys, use the dbmw_free_all_keys() helper.
 *
 * @return the key list, or NULL with errno set to zero for an empty
 * database.  On failure return NULL with errno set.  EBUSY indicates
 * lock contention, an active traversal or a busy dirty entry.
 */
pslist_t *
dbmw_all_keys(dbmw_t *dw)
{
	pslist_t *keys = NULL;
	bool acquired;
	int error = EBUSY;

	dbmw_check(dw);

	/*
	 * DBMAP alone cannot see pending insertions or deletions.  Keep the
	 * cache read-locked from the flush through the key traversal so
	 * no new updates can be made in between.
	 */

	if (!dbmw_snapshot_try(dw, &acquired))
		goto done;

	errno = 0;
	if (!dbmw_flush_cache_checked(dw)) {
		error = errno ? errno : EIO;
		goto done;
	}

	errno = 0;
	keys = dbmap_all_keys(dw->dm);
	error = dbmw_record_map_ioerr(dw);

	if (error && keys != NULL) {
		dbmap_free_all_keys(dw->dm, keys);
		keys = NULL;
	}

done:
	if (acquired)
		DBMW_READ_UNLOCK(dw);

	if (error) {
		s_warning_once_per(LOG_PERIOD_SECOND,
			"%s(): cannot snapshot keys of DBMW \"%s\": %s",
			G_STRFUNC, dw->name, english_strerror(error));
	}
	errno = error;
	return keys;
}

/**
 * Helper routine to free list and keys returned by dbmw_all_keys().
 */
void
dbmw_free_all_keys(const dbmw_t *dw, pslist_t *keys)
{
	dbmw_check(dw);

	dbmap_free_all_keys(dw->dm, keys);
}

/*
 * Serialize explicit volatility changes with in-place stores.  Do not
 * hold the DBMW mutex across DBMAP calls, which can run callbacks.
 */
static bool
dbmw_volatile_begin(dbmw_t *dw)
{
	DBMW_LOCK(dw);
	if (dw->setting_volatile) {
		DBMW_UNLOCK(dw);
		errno = EBUSY;
		return FALSE;
	}
	dw->setting_volatile = TRUE;
	DBMW_UNLOCK(dw);
	return TRUE;
}

static void
dbmw_volatile_end(dbmw_t *dw, bool ok, bool is_volatile)
{
	DBMW_LOCK(dw);
	if (ok)
		dw->is_volatile = booleanize(is_volatile);
	dw->setting_volatile = FALSE;
	DBMW_UNLOCK(dw);
}

/**
 * Store the DBMW map in an SDBM database.  When persisting an SDBM
 * in place, ignore base even on failure.  Otherwise the destination
 * must be separate, as it is truncated and can be left incomplete.
 * Callers requiring a consistent snapshot must exclude concurrent updates.
 *
 * @param dw		the DBMW map to store
 * @param base		base path for the persistent database
 * @param inplace	if TRUE and map was an SDBM already, persist as itself
 *
 * @return TRUE on success, FALSE with errno set on failure.
 */
bool
dbmw_store(dbmw_t *dw, const char *base, bool inplace)
{
	bool persist, ok;
	int error;

	dbmw_check(dw);

	persist = inplace && DBMAP_SDBM == dbmw_map_type(dw);

	if (persist && !dbmw_volatile_begin(dw))
		return FALSE;

	/* Begin critical section for concurrent volatile setting */

	dbmw_traversal_begin(dw);
	ok = dbmw_flush_cache_checked(dw);

	if (ok) {
		int ioerr;

		ok = dbmap_store_extended(dw->dm, base, inplace, &ioerr);
		error = errno;
		dbmw_set_ioerr(dw, ioerr);
	} else {
		error = errno;
	}

	dbmw_traversal_end(dw);

	/* End critical section for concurrent volatile setting */

	if (persist)
		dbmw_volatile_end(dw, ok, FALSE);

	if (!ok)
		errno = error ? error : EIO;
	return ok;
}

/**
 * Check every destination entry before freeing any of them.  Even a
 * clean entry can have a user lock or a thread waiting to acquire it.
 * The cache write lock covers both the check and the invalidation.
 */
static bool
dbmw_prepare_copy_target(dbmw_t *dw)
{
	dbmw_assert_is_locked(dw);

	if (!dbmw_flush_cache_checked(dw))
		return FALSE;

	if (dbmw_cache_is_busy(dw)) {
		errno = EBUSY;
		return FALSE;
	}

	dbmw_clear_cache(dw);
	return TRUE;
}

/**
 * Copy all the data from one DBMW map to another, replacing values if the
 * destination is not empty and already holds some data.
 *
 * Read-lock the source and write-lock the destination through the
 * DBMAP copy, for each cache that was marked thread-safe.
 * Copying a DBMW object to itself is a no-op.
 * On contention return FALSE with EBUSY.  Release any caller-held locks
 * before retrying.  Direct access to the underlying maps is outside this
 * protocol.  A failed copy can leave the destination partially updated.
 * Consult dbmw_get_ioerr() on each database for its own I/O status.
 *
 * @return TRUE on success, FALSE with errno set on failure.
 */
bool
dbmw_copy(dbmw_t *from, dbmw_t *to)
{
	bool locked_from = FALSE, locked_to = FALSE, ok = FALSE;
	const dbmw_t *busy = NULL;
	int error = EBUSY;

	dbmw_check(from);
	dbmw_check(to);

	if (from == to)
		return TRUE;

	/* Reject incompatible keys before flushing or clearing either cache. */
	if (from->key_size != to->key_size || from->key_len != to->key_len) {
		errno = EINVAL;
		return FALSE;
	}

	if (!dbmw_snapshot_try(from, &locked_from)) {
		busy = from;
	} else if (!dbmw_exclusive_try(to, &locked_to)) {
		busy = to;
	} else if (dbmw_flush_cache_checked(from) && dbmw_prepare_copy_target(to)) {
		ok = dbmap_copy(from->dm, to->dm);
		error = errno;
		dbmw_record_map_ioerr(from);
		dbmw_record_map_ioerr(to);
	} else {
		error = errno;
	}

	if (locked_to)
		DBMW_WRITE_UNLOCK(to);
	if (locked_from)
		DBMW_READ_UNLOCK(from);

	if (busy != NULL) {
		s_warning("%s(): %s DBMW \"%s\" busy copying \"%s\" to \"%s\" in %s",
			G_STRFUNC, busy == from ? "source" : "destination", busy->name,
			from->name, to->name, thread_name());
	}

	if (!ok)
		errno = error ? error : EIO;

	return ok;
}

/**
 * Set the map cache size, as an amount of 1 KiB pages.
 * @return TRUE on success.
 */
bool
dbmw_set_map_cache(dbmw_t *dw, long pages)
{
	dbmw_check(dw);

	return 0 == dbmap_set_cachesize(dw->dm, pages);
}

/**
 * Flag whether database is volatile (never outlives a close).
 *
 * @return TRUE on success, FALSE on DBMAP failure or with errno set
 * to EBUSY if another volatility change is in progress.
 */
bool
dbmw_set_volatile(dbmw_t *dw, bool is_volatile)
{
	bool ok;
	int error;

	dbmw_check(dw);

	/* Begin critical section for concurrent volatile setting */

	if (!dbmw_volatile_begin(dw))
		return FALSE;

	errno = 0;
	ok = 0 == dbmap_set_volatile(dw->dm, is_volatile);
	error = errno;

	dbmw_volatile_end(dw, ok, is_volatile);

	/* End critical section for concurrent volatile setting */

	if (!ok)
		errno = error ? error : EIO;
	return ok;
}

/**
 * Record debugging configuration.
 */
void
dbmw_set_debugging(dbmw_t *dw, const dbg_config_t *dbg)
{
	dbmw_check(dw);

	dw->dbg = dbg;

	if (dbg_ds_debugging(dw->dbg, 1, DBG_DSF_DEBUGGING)) {
		dbg_ds_log(dw->dbg, dw, "%s: attached with %s back-end "
			"(max cached = %zu, key=%zu bytes, value=%zu bytes, "
			"%zu max serialized)", G_STRFUNC,
			dbmw_map_type(dw) == DBMAP_SDBM ? "sdbm" : "map",
			dw->max_cached, dw->key_size, dw->value_size, dw->value_data_size);
	}

	/*
	 * Patch in place for the DBMAP.
	 */

	WFREE_TYPE_NULL(dw->dbmap_dbg);

	dw->dbmap_dbg = WCOPY(dbg);
	dw->dbmap_dbg->o2str = NULL;
	dw->dbmap_dbg->type = "DBMAP";

	dbmap_set_debugging(dw->dm, dw->dbmap_dbg);
}

/* vi: set ts=4 sw=4 cindent: */
