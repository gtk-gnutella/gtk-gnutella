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
 * @ingroup lib
 * @file
 *
 * DB map generic interface.
 *
 * Keys need to be of constant width for this interface to be able to
 * mimic that of an in-core map.
 *
 * The purpose of the DB map is to offer a polymorphic implementation of
 * a map-like structure that can also be stored to disk in a DBM-like
 * hash-to-disk database.  That way, we can add more DBM-like backends
 * without having the change the client code.
 *
 * Another advantage is that we can provide easily a transparent fallback
 * to an in-core version of a DBM database should there be a problem with
 * initialization of the DBM.
 *
 * @author Raphael Manfredi
 * @date 2008
 */

#include "common.h"

#include "dbmap.h"

#include "bstr.h"
#include "debug.h"
#include "map.h"
#include "misc.h"				/* For english_strerror() */
#include "pmsg.h"
#include "pslist.h"
#include "spinlock.h"
#include "stringify.h"			/* For compact_time() */
#include "thread.h"
#include "tm.h"
#include "unsigned.h"			/* For size_is_non_negative() */
#include "vmm.h"				/* For vmm_trap_page() */
#include "walloc.h"

#include "sdbm/sdbm.h"

#include "override.h"			/* Must be the last header included */

enum dbmap_magic { DBMAP_MAGIC = 0x5890dc4fU };

struct dbmap_io_status {
	uint64 generation;			/**< Small thread IDs are recycled */
	int error;					/**< Last I/O error, or zero */
};

/**
 * The map structure holding the necessary information to delegate all
 * the operations to different implementations.
 */
struct dbmap {
	enum dbmap_magic magic;
	enum dbmap_type type;
	union {
		struct {
			map_t *map;
			dbmap_datum_t *returned;	/* Lookup buffers by thread ID */
			time_t mtime;			/* Time of last map mutation */
		} m;
		struct {
			DBM *sdbm;
			time_t last_check;		/**< When we last checked keys */
			ssize_t delta;			/**< SDBM delta at the last count */
			spinlock_t io_lck;		/**< I/O error status lock */
			struct dbmap_io_status *errors;	/**< Allocated on first I/O error */
		} s;
	} u;
	size_t key_size;		/**< Constant width keys are a requirement */
	dbmap_keylen_t key_len;	/**< Optional, computes serialized key length */
	const dbg_config_t *dbg;/**< Optional debugging */
	size_t count;			/**< Amount of items */
	int error;				/**< Last errno value consecutive to an error */
	int ioerr;				/**< Last I/O status, or zero */
	uint8 had_ioerr;		/**< Whether we ever had an I/O error */
	uint8 validated;		/**< Whether we performed the initial key check */
	uint8 thread_safe;		/**< Whether DBMAP was marked thread-safe */
};

static inline void
dbmap_check(const dbmap_t *dm)
{
	g_assert(dm != NULL);
	g_assert(DBMAP_MAGIC == dm->magic);
}

/*
 * Protect operations and state that need the SDBM lock, even if only
 * the underlying handle was made thread-safe for an asynchronous rebuild.
 */
static inline void
dbmap_sdbm_lock(const dbmap_t *dm)
{
	if (DBMAP_SDBM == dm->type && sdbm_is_thread_safe(dm->u.s.sdbm))
		sdbm_lock(dm->u.s.sdbm);
}

static inline void
dbmap_sdbm_unlock(const dbmap_t *dm)
{
	if (DBMAP_SDBM == dm->type && sdbm_is_thread_safe(dm->u.s.sdbm))
		sdbm_unlock(dm->u.s.sdbm);
}

/*
 * The wrapper's thread-safe status is established before it is shared.
 * A thread-safe underlying SDBM alone does not make the wrapper shared.
 * Only SDBM-backed maps use the I/O diagnostics.
 */
static inline void
dbmap_io_lock(const dbmap_t *dm)
{
	if (DBMAP_SDBM == dm->type && dm->thread_safe) {
		dbmap_t *w = deconstify_pointer(dm);

		spinlock(&w->u.s.io_lck);
	}
}

static inline void
dbmap_io_unlock(const dbmap_t *dm)
{
	if (DBMAP_SDBM == dm->type && dm->thread_safe) {
		dbmap_t *w = deconstify_pointer(dm);

		spinunlock(&w->u.s.io_lck);
	}
}

/**
 * Record the status of an SDBM operation in the wrapper.  The shared
 * diagnostic also remembers ordinary failures, whereas the thread's
 * private code is only for I/O errors.
 *
 * Never allocate or free storage or call SDBM under the spinlock.
 */
static void
dbmap_set_ioerr(dbmap_t *dm, int failure, int error)
{
	struct dbmap_io_status *errors = NULL;
	unsigned stid = 0;
	uint64 gen = 0;

	if (dm->thread_safe) {
		stid = thread_small_id();
		if (error)
			gen = thread_generation();
	}

	dbmap_io_lock(dm);

	if (dm->thread_safe && error && NULL == dm->u.s.errors) {
		dbmap_io_unlock(dm);
		WALLOC0_ARRAY(errors, THREAD_MAX);
		dbmap_io_lock(dm);

		if (NULL == dm->u.s.errors) {
			dm->u.s.errors = errors;
			errors = NULL;
		}
	}

	dm->error = error ? error : failure;
	dm->ioerr = error;
	if (error)
		dm->had_ioerr = TRUE;

	if (dm->thread_safe && dm->u.s.errors != NULL) {
		struct dbmap_io_status *s = &dm->u.s.errors[stid];

		if (error)
			s->generation = gen;
		s->error = error;
	}

	dbmap_io_unlock(dm);

	if (errors != NULL)
		WFREE_ARRAY_NULL(errors, THREAD_MAX);
}

/*
 * SDBM diagnostics are sticky.  Start a fresh observation for this
 * caller without cancelling a write restriction on the database.
 */
static inline void
dbmap_sdbm_begin(const dbmap_t *dm)
{
	sdbm_clear_ioerr(dm->u.s.sdbm);
	errno = 0;
}

/*
 * Publish one completed operation, including successful ones.  'failure'
 * is the explicit failure code, if any.  A write refused because an earlier
 * write failed reports EIO without recording a fresh SDBM error.
 * 'prior' preserves a traversal error across calls back into this map.
 * A failure such as EPERM on a read-only database is reported through
 * errno and dbmap_strerror() without setting the I/O error flag.
 */
static void
dbmap_sdbm_publish(const dbmap_t *dm, int failure, int prior, bool io_failure)
{
	dbmap_t *w = deconstify_pointer(dm);
	DBM *db = dm->u.s.sdbm;
	int current, error;

	current = sdbm_get_ioerr(db);

	/*
	 * Only actual SDBM errors can require volatile database recovery.
	 * Do not hold the database lock simply to publish a diagnostic.
	 */

	if (current)
		dbmap_sdbm_lock(dm);
	error = prior ? prior : current;
	if (0 == error && io_failure)
		error = failure;

	dbmap_set_ioerr(w, failure, error);

	/* Recover volatile databases only after saving our own diagnostic. */
	if (current) {
		if (sdbm_is_volatile(db))
			sdbm_clearerr(db);
		dbmap_sdbm_unlock(dm);
	}

	errno = error ? error : failure;
}

static inline void
dbmap_sdbm_end(const dbmap_t *dm, int failure, int prior)
{
	dbmap_sdbm_publish(dm, failure, prior, EIO == failure || ESTALE == failure);
}

/**
 * Reserved SDBM key.  A read-only open leaves it in place, as does
 * storing a live map in place.  Never pass it to a user key decoder.
 */
static const char dbmap_superkey[] = "__dbmap_superkey__";

static inline bool
dbmap_is_superkey(datum key)
{
	return key.dsize == CONST_STRLEN(dbmap_superkey) &&
		0 == memcmp(key.dptr, dbmap_superkey, key.dsize);
}

/*
 * The caller holds the SDBM lock across counting and sampling the delta.
 * The handle may belong to somebody else.  Do not reset its counter.
 */
static void
dbmap_sdbm_set_count(dbmap_t *dm, size_t count)
{
	dm->count = count;
	dm->u.s.delta = sdbm_delta(dm->u.s.sdbm);
}

#define DBMAP_SUPERKEY_VERSION	2U
#define DBMAP_SDBM_CHECK_PERIOD	(30 * 86400)	/* 30 days */

/**
 * Superblock stored in the superkey.
 */
struct dbmap_superblock {
	uint32 key_size;		/**< Constant width keys are a requirement */
	uint32 count;			/**< Amount of items */
	uint32 flags;			/**< Status flags */
	time_t last_check;		/**< When we last checked keys */
};

/**
 * Superblock status flags.
 */
#define DBMAP_SF_KEYCHECK (1 << 0)	/**< Need keycheck at next startup */

/**
 * Computes key length.
 */
static inline size_t
dbmap_keylen(const dbmap_t *dm, const void *key)
{
	if (NULL == dm->key_len) {
		return dm->key_size;
	} else {
		size_t len = (*dm->key_len)(key);
		g_assert(len <= dm->key_size);
		return len;
	}
}

/**
 * Store a superblock in an SDBM DB map.
 * @return TRUE on success.
 */
static bool
dbmap_sdbm_store_superblock(dbmap_t *dm)
{
	datum key, value;
	DBM *sdbm;
	pmsg_t *mb;
	uint32 flags = 0;
	size_t count;
	int error;

	dbmap_check(dm);
	g_assert(DBMAP_SDBM == dm->type);

	sdbm = dm->u.s.sdbm;

	key.dptr = deconstify_pointer(dbmap_superkey);
	key.dsize = CONST_STRLEN(dbmap_superkey);

	mb = pmsg_new(PMSG_P_DATA, NULL, 512);
	dbmap_sdbm_lock(dm);
	count = dbmap_count(dm);

	dbmap_io_lock(dm);
	if (dm->had_ioerr)
		flags |= DBMAP_SF_KEYCHECK;		/* Request check next time */
	dbmap_io_unlock(dm);

	/*
	 * Superblock stored in the superkey.
	 */

	pmsg_write_u8(mb, DBMAP_SUPERKEY_VERSION);
	pmsg_write_be32(mb, dm->key_size);
	pmsg_write_be32(mb, count);
	pmsg_write_be32(mb, flags);
	pmsg_write_time(mb, dm->u.s.last_check);

	/* Was large enough */
	g_assert(pmsg_phys_len(mb) > UNSIGNED(pmsg_size(mb)));

	value.dptr = deconstify_pointer(pmsg_start(mb));
	value.dsize = pmsg_size(mb);

	dbmap_sdbm_begin(dm);
	error = 0 == sdbm_store(sdbm, key, value, DBM_REPLACE) ?
		0 : (errno ? errno : EIO);

	/*
	 * Only metadata could change under this lock.  Even a failed write
	 * may have changed the delta.  Keep the user count for a retry.
	 */
	dbmap_sdbm_set_count(dm, count);
	dbmap_sdbm_end(dm, error, 0);
	error = errno;
	dbmap_sdbm_unlock(dm);
	pmsg_free(mb);
	errno = error;
	return 0 == error;
}

/**
 * Read the superblock stored in an opened SDBM file.
 * @return TRUE if we read the superblock correctly.
 */
static bool
dbmap_sdbm_retrieve_superblock(DBM *sdbm, struct dbmap_superblock *block)
{
	datum key, value;
	bool ok;
	bstr_t *bs;
	uint8 version;

	key.dptr = deconstify_pointer(dbmap_superkey);
	key.dsize = CONST_STRLEN(dbmap_superkey);

	value = sdbm_fetch(sdbm, key);

	if (NULL == value.dptr)
		return FALSE;

	bs = bstr_open(value.dptr, value.dsize, 0);

	if (value.dsize > 2 * 4) {
		bstr_read_u8(bs, &version);
	} else {
		version = 0;
	}

	if (version > DBMAP_SUPERKEY_VERSION) {
		s_warning("SDBM \"%s\": superblock more recent "
			"(version %u, can only understand up to version %u)",
			sdbm_name(sdbm), version, DBMAP_SUPERKEY_VERSION);
	}

	ZERO(block);
	bstr_read_be32(bs, &block->key_size);
	bstr_read_be32(bs, &block->count);

	if (version >= 1) {
		bstr_read_be32(bs, &block->flags);
	}
	if (version >= 2) {
		bstr_read_time(bs, &block->last_check);
	}

	ok = !bstr_has_error(bs);
	bstr_free(&bs);

	return ok;
}

/**
 * Remove superblock from the SDBM file.
 * @return TRUE on success.
 */
static bool
dbmap_sdbm_strip_superblock(DBM *sdbm)
{
	datum key;

	g_assert(!sdbm_rdonly(sdbm));

	key.dptr = deconstify_pointer(dbmap_superkey);
	key.dsize = CONST_STRLEN(dbmap_superkey);
	
	return 0 == sdbm_delete(sdbm, key);
}

/**
 * Establish the initial user key count under the SDBM lock.  A failed
 * scan must never supply a count or advance the validation timestamp.
 *
 * @return zero on success, an error number otherwise.
 */
static int
dbmap_sdbm_count_keys(dbmap_t *dm, bool expect_superblock)
{
	datum key;
	size_t count = 0;
	struct dbmap_superblock sblock;
	DBM *sdbm;
	bool found, readonly;
	int error;

	dbmap_check(dm);
	g_assert(DBMAP_SDBM == dm->type);

	sdbm = dm->u.s.sdbm;
	readonly = sdbm_rdonly(sdbm);
	dbmap_sdbm_begin(dm);
	found = dbmap_sdbm_retrieve_superblock(sdbm, &sblock);
	error = sdbm_get_ioerr(sdbm);
	if (error)
		return error;

	/*
	 * Only writable handles can strip the superblock or repair pages.
	 */

	if (found) {
		if (common_dbg) {
			s_debug("SDBM \"%s\": superblock has %u key%s%s, "
				"last check done %s ago",
				sdbm_name(sdbm), (unsigned) PLURAL(sblock.count),
				(sblock.flags & DBMAP_SF_KEYCHECK) ?
					" (keycheck required)" : "",
				compact_time(delta_time(tm_time(), sblock.last_check)));
		}

		if (!readonly) {
			bool stripped = dbmap_sdbm_strip_superblock(sdbm);
			int failure = errno;

			error = sdbm_get_ioerr(sdbm);

			if (!stripped) {
				int status = error ? error : failure;
				status = status ? status : EIO;
				s_warning("SDBM \"%s\": cannot strip superblock: %s (%s)",
					sdbm_name(sdbm),
					symbolic_errno(status), english_strerror(status));
			}

			if (error)
				return error;
			if (!stripped)
				return failure ? failure : EIO;
		}
		if (expect_superblock) {
			time_delta_t d = delta_time(tm_time(), sblock.last_check);
			if (d >= DBMAP_SDBM_CHECK_PERIOD) {
				if (common_dbg) {
					s_debug("SDBM \"%s\": %s since last check, verifying keys",
						sdbm_name(sdbm), compact_time(d));
				}
				goto check_db;
			}
			if (sblock.flags & DBMAP_SF_KEYCHECK) {
				if (common_dbg) {
					s_debug("SDBM \"%s\": verifying keys as requested",
						sdbm_name(sdbm));
				}
				goto check_db;
			}
			dm->u.s.last_check = sblock.last_check;
			count = sblock.count;
			goto done;
		} else {
			if (common_dbg) {
				s_debug("SDBM \"%s\": unexpected superblock, checking keys",
					sdbm_name(sdbm));
			}
		}
	} else if (expect_superblock) {
		if (common_dbg) {
			s_debug("SDBM \"%s\": no superblock, counting and checking keys",
				sdbm_name(sdbm));
		}
	}

	/* FALL THROUGH */

check_db:
	key = readonly ? sdbm_firstkey(sdbm) : sdbm_firstkey_safe(sdbm);
	for (; key.dptr != NULL; key = sdbm_nextkey(sdbm)) {
		if (dbmap_is_superkey(key))
			continue;
		if (NULL == sdbm_value(sdbm).dptr) {
			error = sdbm_get_ioerr(sdbm);
			sdbm_endkey(sdbm);
			return error ? error : EIO;
		}
		count++;
	}

	error = sdbm_get_ioerr(sdbm);
	if (error)
		return error;

	if (common_dbg && expect_superblock) {
		s_debug("SDBM \"%s\": found %zu key%s", sdbm_name(sdbm), PLURAL(count));
	}

	if (!readonly) {
		dm->validated = TRUE;
		dm->u.s.last_check = tm_time();
	}

	/* FALL THROUGH */

done:
	dbmap_sdbm_set_count(dm, count);
	return 0;
}

/*
 * Both constructors own the wrapper.  Only the opener owns the handle
 * on failure.  Preserve the diagnostic across unlocking and cleanup.
 */
static dbmap_t *
dbmap_sdbm_finish_open(dbmap_t *dm, const char *name,
	bool expect_superblock, bool owned)
{
	int error;

	dbmap_sdbm_lock(dm);
	error = dbmap_sdbm_count_keys(dm, expect_superblock);
	if (0 == error && name != NULL)
		sdbm_set_name(dm->u.s.sdbm, name);
	dbmap_sdbm_unlock(dm);
	if (error) {
		if (owned)
			dbmap_destroy(dm);
		else
			(void) dbmap_release(dm);
		errno = error;
		return NULL;
	}
	return dm;
}

/**
 * @return constant-width key size for the DB map, or the maximum size of
 * the key when length is variable (in which case there must be a non-NULL
 * key length computation callback).
 */
size_t
dbmap_key_size(const dbmap_t *dm)
{
	dbmap_check(dm);

	return dm->key_size;
}

/**
 * @return routine computing the key length based on the serialized form.
 * May be NULL, in which case dbmap_key_size() yields the constant key size.
 */
dbmap_keylen_t
dbmap_key_length(const dbmap_t *dm)
{
	dbmap_check(dm);

	return dm->key_len;
}

/**
 * @return whether the last reported operation on this map had an I/O
 * error.  Another thread may change this shared indication at any time.
 */
bool
dbmap_has_ioerr(const dbmap_t *dm)
{
	int saved_errno = errno;
	bool failed;

	dbmap_check(dm);
	dbmap_io_lock(dm);
	failed = 0 != dm->ioerr;
	dbmap_io_unlock(dm);
	errno = saved_errno;
	return failed;
}

/**
 * Get the calling thread's last I/O status on this map.  Lookups,
 * existence tests, inserts, removals, traversals, clear and sync replace
 * the status on success as well as failure.  Memory maps always return
 * zero.  Reading the status leaves it and errno unchanged.
 */
int
dbmap_get_ioerr(const dbmap_t *dm)
{
	int saved_errno = errno;
	int error = 0;
	unsigned stid = 0;
	uint64 gen = 0;

	dbmap_check(dm);
	if (DBMAP_MAP == dm->type)
		return 0;

	if (dm->thread_safe) {
		stid = thread_small_id();
		gen = thread_generation();
	}

	dbmap_io_lock(dm);
	if (!dm->thread_safe) {
		error = dm->ioerr;
	} else if (dm->u.s.errors != NULL) {
		const struct dbmap_io_status *s = &dm->u.s.errors[stid];

		if (s->error && s->generation == gen)
			error = s->error;
	}
	dbmap_io_unlock(dm);
	errno = saved_errno;
	return error;
}

/**
 * Error string for the shared status.  To report a thread's own I/O
 * error, use english_strerror() on the code from dbmap_get_ioerr().
 */
const char *
dbmap_strerror(const dbmap_t *dm)
{
	int error;

	dbmap_check(dm);
	dbmap_io_lock(dm);
	error = dm->error;
	dbmap_io_unlock(dm);
	return english_strerror(error);
}

/**
 * @return type of DB map.
 */
enum dbmap_type
dbmap_type(const dbmap_t *dm)
{
	dbmap_check(dm);

	return dm->type;
}

/**
 * @return amount of items held in map
 */
size_t
dbmap_count(const dbmap_t *dm)
{
	size_t count;

	dbmap_check(dm);

	if (DBMAP_MAP == dm->type)
		return map_count(dm->u.m.map);

	/* Subtract in unsigned arithmetic, including for negative deltas. */
	dbmap_sdbm_lock(dm);
	count = dm->count + (size_t) sdbm_delta(dm->u.s.sdbm) -
		(size_t) dm->u.s.delta;
	dbmap_sdbm_unlock(dm);
	return count;
}

/**
 * Create a DB back-end implemented in memory as a hash table.
 *
 * When key_len is NULL, key_size is the expected constant key length.
 * When key_len is not NULL, key_size is the expected maximum key length
 * and the key_len routine is used to compute the actual size of the key
 * based on its serialized form.
 *
 * @param key_size		expected constant key length
 * @param key_len		optional, computes serialized key length
 * @param hash_func		the hash function for keys
 * @param key_eq_func	the key comparison function
 *
 * @return the new DB map
 */
dbmap_t *
dbmap_create_hash(size_t key_size, dbmap_keylen_t key_len,
	hash_fn_t hash_func, eq_fn_t key_eq_func)
{
	dbmap_t *dm;

	g_assert(size_is_non_negative(key_size));

	WALLOC0(dm);
	dm->magic = DBMAP_MAGIC;
	dm->type = DBMAP_MAP;
	dm->key_size = key_size;
	dm->key_len = key_len;
	dm->u.m.map = map_create_hash(hash_func, key_eq_func);

	return dm;
}

/**
 * Create a DB map implemented as a SDBM database.
 *
 * When klen is NULL, ksize is the expected constant key length.
 * When klen is not NULL, ksize is the expected maximum key length
 * and the klen routine is used to compute the actual size of the key
 * based on its serialized form.
 *
 * @param ksize		expected constant key length
 * @param klen		optional, computes serialized key length
 * @param name		name of the SDBM database, for logging (may be NULL)
 * @param path		path of the SDBM database
 * @param flags		opening flags
 * @param mode		file permissions
 *
 * @return the opened database, or NULL with errno set if opening or
 * establishing the initial count failed.
 */
dbmap_t *
dbmap_create_sdbm(size_t ksize, dbmap_keylen_t klen,
	const char *name, const char *path, int flags, int mode)
{
	dbmap_t *dm;

	g_assert(ksize != 0);
	g_assert(path);

	WALLOC0(dm);
	dm->type = DBMAP_SDBM;
	dm->key_size = ksize;
	dm->key_len = klen;
	dm->u.s.sdbm = sdbm_open(path, flags, mode);

	if (!dm->u.s.sdbm) {
		int error = errno;

		WFREE(dm);
		errno = error;
		return NULL;
	}

	dm->magic = DBMAP_MAGIC;
	return dbmap_sdbm_finish_open(dm, name, !(flags & O_TRUNC), TRUE);
}

/**
 * Create a map out of an existing map.
 * Use dbmap_release() to discard the dbmap encapsulation.
 *
 * When key_len is NULL, key_size is the expected constant key length.
 * When key_len is not NULL, key_size is the expected maximum key length
 * and the key_len routine is used to compute the actual size of the key
 * based on its serialized form.
 *
 * @param key_size	expected constant key length of map
 * @param key_len	optional, computes serialized key length
 * @param map		the already created map (may contain data)
 */
dbmap_t *
dbmap_create_from_map(size_t key_size, dbmap_keylen_t key_len, map_t *map)
{
	dbmap_t *dm;

	g_assert(size_is_non_negative(key_size));
	g_assert(map);

	WALLOC0(dm);
	dm->magic = DBMAP_MAGIC;
	dm->type = DBMAP_MAP;
	dm->key_size = key_size;
	dm->key_len = key_len;
	dm->u.m.map = map;

	return dm;
}

/**
 * Create a DB map out of an existing SDBM handle.
 * Use dbmap_release() to discard the dbmap encapsulation.
 *
 * When key_len is NULL, key_size is the expected constant key length.
 * When key_len is not NULL, key_size is the expected maximum key length
 * and the key_len routine is used to compute the actual size of the key
 * based on its serialized form.
 *
 * @param name		name to give to the SDBM database (may be NULL)
 * @param key_size	expected constant key length of map
 * @param key_len	optional, computes serialized key length
 * @param sdbm		the already created SDBM handle (DB may contain data)
 *
 * @return the map, or NULL with errno set if counting failed.
 * On failure the caller retains the open SDBM handle.
 */
dbmap_t *
dbmap_create_from_sdbm(const char *name,
	size_t key_size, dbmap_keylen_t key_len, DBM *sdbm)
{
	dbmap_t *dm;

	g_assert(size_is_non_negative(key_size));
	g_assert(sdbm);

	WALLOC0(dm);
	dm->magic = DBMAP_MAGIC;
	dm->type = DBMAP_SDBM;
	dm->key_size = key_size;
	dm->key_len = key_len;
	dm->u.s.sdbm = sdbm;
	return dbmap_sdbm_finish_open(dm, name, FALSE, FALSE);
}

/**
 * Set the name of an underlying SDBM database.
 */
void
dbmap_sdbm_set_name(const dbmap_t *dm, const char *name)
{
	dbmap_check(dm);
	g_assert(name != NULL);
	g_assert(DBMAP_SDBM == dm->type);

	sdbm_set_name(dm->u.s.sdbm, name);
}

/*
 * Only an htable can be made thread-safe by map_thread_safe().
 * Its mutex is recursive, so we can hold it across several map calls.
 */
static inline void
dbmap_map_lock(const dbmap_t *dm)
{
	if (dm->thread_safe)
		map_lock(dm->u.m.map);
}

static inline void
dbmap_map_unlock(const dbmap_t *dm)
{
	if (dm->thread_safe)
		map_unlock(dm->u.m.map);
}

/**
 * Record the time of a successful mutation of a memory-backed DBMAP.
 * The caller holds the map lock if the DBMAP is thread-safe.  Fetch
 * the wall-clock time without updating the global cached time.
 */
static inline void
dbmap_map_modified(dbmap_t *dm)
{
	/*
	 * It's OK to use the cached time since we are at the second granularity
	 * here. The time thread periodically refreshes the cached value every
	 * second in the background.
	 */

	dm->u.m.mtime = tm_time();
}

/**
 * Get the latest modification time of the DB map.
 *
 * For a disk-backed map, return the latest file modification time,
 * without flushing dirty pages.  For a memory map, return the time
 * of the last successful mutation through DBMAP, or zero if none
 * has been recorded.  Changes made directly to an underlying map
 * are not tracked.
 *
 * @return TRUE on success, FALSE with errno set on error.  On failure,
 * the supplied time is left untouched.
 */
bool
dbmap_mtime(const dbmap_t *dm, time_t *mtime)
{
	dbmap_check(dm);
	g_assert(mtime != NULL);

	switch (dm->type) {
	case DBMAP_MAP:
		dbmap_map_lock(dm);
		*mtime = dm->u.m.mtime;
		dbmap_map_unlock(dm);
		return TRUE;
	case DBMAP_SDBM:
		return sdbm_mtime(dm->u.s.sdbm, mtime);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	errno = EINVAL;
	return FALSE;
}

/**
 * Insert a key/value pair in the DB map.
 * A zero length stores an empty value, even when value.data is NULL.
 *
 * @return success status.
 */
bool
dbmap_insert(dbmap_t *dm, const void *key, dbmap_datum_t value)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		{
			dbmap_datum_t *d;
			void *okey;
			void *ovalue;
			bool found;

			if G_UNLIKELY(value.len != 0 && NULL == value.data) {
				errno = EINVAL;
				return FALSE;
			}

			WALLOC(d);
			d->len = value.len;
			d->data = value.len ? wcopy(value.data, value.len) : NULL;

			dbmap_map_lock(dm);
			found = map_lookup_extended(dm->u.m.map, key, &okey, &ovalue);
			if (found) {
				dbmap_datum_t *od = ovalue;

				map_replace(dm->u.m.map, okey, d);
				if (od->data != NULL)
					wfree(od->data, od->len);
				WFREE(od);
			} else {
				void *dkey = wcopy(key, dbmap_keylen(dm, key));

				map_insert(dm->u.m.map, dkey, d);
			}
			dbmap_map_modified(dm);
			dbmap_map_unlock(dm);
		}
		break;
	case DBMAP_SDBM:
		{
			datum dkey;
			datum dval;
			int ret;

			dkey.dptr = deconstify_pointer(key);
			dkey.dsize = dbmap_keylen(dm, key);
			dval.dptr = deconstify_pointer(value.data);
			dval.dsize = value.len;

			dbmap_sdbm_begin(dm);
			ret = sdbm_replace(dm->u.s.sdbm, dkey, dval, NULL);
			dbmap_sdbm_end(dm, ret ? (errno ? errno : EIO) : 0, 0);
			if (ret != 0)
				return FALSE;
		}
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return TRUE;
}

/**
 * Remove a key from the DB map.
 *
 * @return success status (not whether the key was present, rather whether
 * the key has been physically removed).
 */
bool
dbmap_remove(dbmap_t *dm, const void *key)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		{
			void *dkey;
			void *dvalue;
			bool found;

			dbmap_map_lock(dm);
			found = map_lookup_extended(dm->u.m.map, key, &dkey, &dvalue);
			if (found) {
				dbmap_datum_t *d;

				map_remove(dm->u.m.map, dkey);
				wfree(dkey, dbmap_keylen(dm, dkey));
				d = dvalue;
				if (d->data != NULL)
					wfree(d->data, d->len);
				WFREE(d);
				dbmap_map_modified(dm);
			}
			dbmap_map_unlock(dm);
		}
		break;
	case DBMAP_SDBM:
		{
			datum dkey;
			int ret;

			dkey.dptr = deconstify_pointer(key);
			dkey.dsize = dbmap_keylen(dm, key);

			dbmap_sdbm_begin(dm);
			ret = sdbm_delete(dm->u.s.sdbm, dkey);
			/* A missing key is a successful removal (ret == -1, errno == 0). */
			dbmap_sdbm_end(dm, -1 == ret ? errno : 0, 0);
			if (-1 == ret && errno != 0)
				return FALSE;
		}
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return TRUE;
}

/**
 * Check whether DB map contains the key.
 */
bool
dbmap_contains(dbmap_t *dm, const void *key)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return map_contains(dm->u.m.map, key);
	case DBMAP_SDBM:
		{
			datum dkey;
			int ret;

			dkey.dptr = deconstify_pointer(key);
			dkey.dsize = dbmap_keylen(dm, key);

			dbmap_sdbm_begin(dm);
			ret = sdbm_exists(dm->u.s.sdbm, dkey);
			dbmap_sdbm_end(dm, -1 == ret ? (errno ? errno : EIO) : 0, 0);
			return ret > 0;
		}
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}
	return FALSE;
}

/**
 * Like SDBM, distinguish an empty value from a missing key.  Only put
 * the trap page in the returned datum, never in the map-owned copy.
 */
static inline dbmap_datum_t
dbmap_map_datum(const dbmap_datum_t *d)
{
	dbmap_datum_t value = *d;

	if (0 == value.len)
		value.data = deconstify_pointer(vmm_trap_page());

	return value;
}

/*
 * Called with the map locked.  Another thread can replace or remove
 * the value as soon as we unlock, hence we must copy the bytes as well.
 */
static void *
dbmap_thread_value(dbmap_t *dm, const dbmap_datum_t *d)
{
	dbmap_datum_t *r;

	g_assert(d->len != 0);

	if G_UNLIKELY(NULL == dm->u.m.returned)
		WALLOC0_ARRAY(dm->u.m.returned, THREAD_MAX);

	r = &dm->u.m.returned[thread_small_id()];
	if (r->len != d->len) {
		if (r->data != NULL)
			wfree(r->data, r->len);
		r->data = walloc(d->len);
		r->len = d->len;
	}
	memcpy(r->data, d->data, d->len);
	return r->data;
}

/**
 * Lookup a key in the DB map.
 *
 * A missing key or lookup error yields { NULL, 0 }.  A present key
 * always yields non-NULL data.  Never dereference it when len is zero.
 *
 * On a thread-safe memory map, the returned data belong to the map and
 * remain valid until the next lookup by this thread on the same map or
 * until the map is released or destroyed.
 */
dbmap_datum_t
dbmap_lookup(dbmap_t *dm, const void *key)
{
	dbmap_datum_t result = { NULL, 0 };

	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		{
			dbmap_datum_t *d;

			dbmap_map_lock(dm);
			d = map_lookup(dm->u.m.map, key);
			if (d != NULL) {
				result = dbmap_map_datum(d);
				if (dm->thread_safe && d->len != 0)
					result.data = dbmap_thread_value(dm, d);
			}
			dbmap_map_unlock(dm);
		}
		break;
	case DBMAP_SDBM:
		{
			datum dkey;
			datum value;

			dkey.dptr = deconstify_pointer(key);
			dkey.dsize = dbmap_keylen(dm, key);

			dbmap_sdbm_begin(dm);
			value = sdbm_fetch(dm->u.s.sdbm, dkey);
			/* A normal miss has no I/O error.  A broken handle returns ESTALE. */
			dbmap_sdbm_end(dm, NULL == value.dptr && ESTALE == errno ?
				ESTALE : 0, 0);
			result.data = value.dptr;
			result.len = value.dsize;
		}
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return result;
}

/**
 * Returns the underlying dbmap implementation.
 */
void *
dbmap_implementation(const dbmap_t *dm)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return dm->u.m.map;
	case DBMAP_SDBM:
		return dm->u.s.sdbm;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return NULL;
}

/*
 * Free the wrapper and its thread-private storage.
 */
static void
dbmap_free(dbmap_t *dm)
{
	if (DBMAP_MAP == dm->type && dm->u.m.returned != NULL) {
		unsigned i;

		for (i = 0; i < THREAD_MAX; i++) {
			dbmap_datum_t *r = &dm->u.m.returned[i];

			if (r->data != NULL)
				wfree(r->data, r->len);
		}
		WFREE_ARRAY_NULL(dm->u.m.returned, THREAD_MAX);
	}
	if (DBMAP_SDBM == dm->type) {
		if (dm->thread_safe) {
			spinlock(&dm->u.s.io_lck);
			spinlock_destroy(&dm->u.s.io_lck);
		}
		if (dm->u.s.errors != NULL)
			WFREE_ARRAY_NULL(dm->u.s.errors, THREAD_MAX);
	}
	dm->type = DBMAP_MAXTYPE;
	dm->magic = 0;
	WFREE(dm);
}

/**
 * Release the map encapsulation, returning the underlying implementation
 * object (will need to be cast back to the proper type for perusal).
 */
void *
dbmap_release(dbmap_t *dm)
{
	void *implementation;

	dbmap_check(dm);

	implementation = dbmap_implementation(dm);
	dbmap_free(dm);

	return implementation;
}

/**
 * Map iterator to free key/values
 */
static void
free_kv(void *key, void *value, void *u)
{
	dbmap_t *dm = u;
	dbmap_datum_t *d = value;

	wfree(key, dbmap_keylen(dm, key));
	if (d->data != NULL)
		wfree(d->data, d->len);
	WFREE(d);
}

/**
 * Free the key and value and have the map remove the entry.
 */
static bool
free_kv_remove(void *key, void *value, void *u)
{
	free_kv(key, value, u);
	return TRUE;
}

/**
 * Destroy a DB map.
 *
 * A memory-backed map is lost.
 * An SDBM-backed map is lost if marked volatile.
 */
void
dbmap_destroy(dbmap_t *dm)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		map_foreach(dm->u.m.map, free_kv, dm);
		map_destroy(dm->u.m.map);
		break;
	case DBMAP_SDBM:
		sdbm_close(dm->u.s.sdbm);
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	dbmap_free(dm);
}

struct insert_ctx {
	pslist_t *sl;
	const dbmap_t *dm;
};

/**
 * Map iterator to insert a copy of the map keys into a singly-linked list.
 */
static void
insert_key(void *key, void *unused_value, void *u)
{
	void *kdup;
	struct insert_ctx *ctx = u;

	(void) unused_value;

	kdup = wcopy(key, dbmap_keylen(ctx->dm, key));
	ctx->sl = pslist_prepend(ctx->sl, kdup);
}

/**
 * Snapshot all the constant-width keys, returning them in a singly linked list.
 * To free the returned keys, use the dbmap_free_all_keys() helper.
 */
pslist_t *
dbmap_all_keys(const dbmap_t *dm)
{
	pslist_t *sl = NULL;

	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		{
			struct insert_ctx ctx;

			ctx.sl = NULL;
			ctx.dm = dm;
			map_foreach(dm->u.m.map, insert_key, &ctx);
			sl = ctx.sl;
		}
		break;
	case DBMAP_SDBM:
		{
			datum key;
			DBM *sdbm = dm->u.s.sdbm;
			int failure;

			/* firstkey and nextkey share a cursor for the entire walk. */
			dbmap_sdbm_lock(dm);
			dbmap_sdbm_begin(dm);
			key = sdbm_rdonly(sdbm) ?
				sdbm_firstkey(sdbm) : sdbm_firstkey_safe(sdbm);
			failure = NULL == key.dptr && ESTALE == errno ? ESTALE : 0;
			for (; key.dptr != NULL; key = sdbm_nextkey(sdbm)) {
				void *kdup;

				if (dbmap_is_superkey(key))
					continue;
				if (dbmap_keylen(dm, key.dptr) != key.dsize)
					continue;		/* Invalid key, corrupted file? */

				kdup = wcopy(key.dptr, key.dsize);
				sl = pslist_prepend(sl, kdup);
			}
			dbmap_sdbm_unlock(dm);
			dbmap_sdbm_end(dm, failure, 0);
		}
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return sl;
}

/**
 * Helper routine to free list and keys returned by dbmap_all_keys().
 */
void
dbmap_free_all_keys(const dbmap_t *dm, pslist_t *keys)
{
	pslist_t *sl;

	PSLIST_FOREACH(keys, sl) {
		wfree(sl->data, dbmap_keylen(dm, sl->data));
	}
	pslist_free(keys);
}

/**
 * Structure used as context by dbmap_foreach_*trampoline() and
 * dbmap_foreach_*sdbm().
 */
struct foreach_ctx {
	union {
		dbmap_cb_t cb;
		dbmap_cbr_t cbr;
	} u;
	void *arg;
	const dbmap_t *dm;		/* Used by SDBM and removal iterators */
	dbmap_removed_t done;	/* Strict removal completion, if any */
	size_t deleted;			/* Successful strict SDBM deletions */
	int failure;			/* First strict deletion failure */
	int ioerr;				/* First error before a nested callback */
	bool checked;			/* Detect incomplete traversal */
};

/**
 * Trampoline to invoke the map iterator and do the proper casts.
 */
static void
dbmap_foreach_trampoline(void *key, void *value, void *arg)
{
	dbmap_datum_t d = dbmap_map_datum(value);
	struct foreach_ctx *ctx = arg;

	(*ctx->u.cb)(key, &d, ctx->arg);
}

/**
 * Trampoline to invoke the map iterator and do the proper casts.
 */
static bool
dbmap_foreach_remove_trampoline(void *key, void *value, void *arg)
{
	dbmap_datum_t d = dbmap_map_datum(value);
	struct foreach_ctx *ctx = arg;
	bool to_remove;

	to_remove = (*ctx->u.cbr)(key, &d, ctx->arg);

	if (to_remove) {
		/* Returning TRUE commits the removal from an in-memory map. */
		if (ctx->done != NULL)
			(*ctx->done)(TRUE, ctx->arg);
		free_kv(key, value, deconstify_pointer(ctx->dm));
	}

	return to_remove;
}

/**
 * Trampoline to invoke the sdbm iterator and do the proper casts.
 */
static void
dbmap_foreach_sdbm(const datum key, const datum value, void *arg)
{
	dbmap_datum_t d;
	struct foreach_ctx *ctx = arg;

	if (0 == ctx->ioerr)
		ctx->ioerr = sdbm_get_ioerr(ctx->dm->u.s.sdbm);

	if (dbmap_is_superkey(key))
		return;

	if (ctx->checked) {
		if (ctx->ioerr)
			return;
		if (NULL == value.dptr) {
			ctx->ioerr = EIO;
			return;
		}
	}

	if (dbmap_keylen(ctx->dm, key.dptr) != key.dsize) {
		if (ctx->checked)
			ctx->ioerr = EIO;
		return;
	}

	d.data = value.dptr;
	d.len  = value.dsize;

	(*ctx->u.cb)(deconstify_pointer(key.dptr), &d, ctx->arg);
}

/**
 * Ask the caller whether to remove this item.  A TRUE result is only
 * a request, for both strict and loose iteration.
 */
static bool
dbmap_foreach_remove_sdbm(const datum key, const datum value, void *arg)
{
	dbmap_datum_t d;
	struct foreach_ctx *ctx = arg;

	if (0 == ctx->ioerr)
		ctx->ioerr = sdbm_get_ioerr(ctx->dm->u.s.sdbm);

	if (
		dbmap_is_superkey(key) ||
		dbmap_keylen(ctx->dm, key.dptr) != key.dsize
	)
		return FALSE;		/* Invalid key, corrupted file, keep it */

	d.data = value.dptr;
	d.len  = value.dsize;

	return (*ctx->u.cbr)(deconstify_pointer(key.dptr), &d, ctx->arg);
}

/*
 * sdbm_foreach_remove() counts callbacks returning FALSE and does not
 * report which deletions succeeded.  Use the same locked cursor through
 * sdbm_foreach() and delete the current key before advancing it.
 */
static void
dbmap_foreach_remove_strict(const datum key, const datum value, void *arg)
{
	struct foreach_ctx *ctx = arg;
	DBM *sdbm = ctx->dm->u.s.sdbm;
	bool ok, report;

	/*
	 * A NULL datum can arrive without a recorded SDBM I/O error.
	 * Mark the traversal incomplete even then.  There is no value to
	 * offer to the predicate and no deletion to report to "done".
	 */
	if (NULL == value.dptr) {
		if (!ctx->ioerr) {
			ctx->ioerr = sdbm_get_ioerr(sdbm);
			if (!ctx->ioerr)
				ctx->ioerr = EIO;
		}
		return;
	}

	if (!dbmap_foreach_remove_sdbm(key, value, arg))
		return;

	errno = 0;
	ok = 0 == sdbm_deletekey(sdbm);
	report = !ok && 0 == ctx->failure;

	if (ok)
		ctx->deleted++;
	else if (report)
		ctx->failure = errno ? errno : EIO;

	/* The page may have moved.  Neither key nor value is usable here. */

	if (ctx->done != NULL) {
		/* Complete this removal request, including a failed deletion. */
		if (0 == ctx->ioerr)
			ctx->ioerr = sdbm_get_ioerr(sdbm);
		(*ctx->done)(ok, ctx->arg);
	}

	if (report) {
		s_critical("%s(): SDBM \"%s\": key deletion failed: %s (%s)",
			G_STRFUNC, sdbm_name(sdbm),
			symbolic_errno(ctx->failure), english_strerror(ctx->failure));
	}
}

/**
 * Iterate over the map, invoking the callback on each item along with the
 * supplied argument.
 *
 * @param dm		the DBMAP object on which we're iterating
 * @param cb		the callback to invoke for each item
 * @param arg		additional callback argument
 * @param checked	report unreadable values
 */
static void
dbmap_foreach_internal(const dbmap_t *dm,
	dbmap_cb_t cb, void *arg, bool checked)
{
	struct foreach_ctx ctx;

	dbmap_check(dm);
	g_assert(cb);

	ctx.u.cb = cb;
	ctx.arg = arg;
	ctx.checked = checked;

	switch (dm->type) {
	case DBMAP_MAP:
		map_foreach(dm->u.m.map, dbmap_foreach_trampoline, &ctx);
		break;
	case DBMAP_SDBM:
		{
			ctx.dm = dm;
			ctx.ioerr = 0;
			dbmap_sdbm_begin(dm);
			sdbm_foreach(dm->u.s.sdbm, ctx.checked ? 0 : DBM_F_SKIP,
				dbmap_foreach_sdbm, &ctx);
			dbmap_sdbm_end(dm, 0, ctx.ioerr);
		}
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}
}

/**
 * Iterate over the map, invoking the callback on each item along with the
 * supplied argument.
 */
void
dbmap_foreach(const dbmap_t *dm, dbmap_cb_t cb, void *arg)
{
	dbmap_foreach_internal(dm, cb, arg, FALSE);
}

/**
 * Supply exactly one of "cb" and "cbr".
 *
 * If "cb" is supplied, we're iterating for processing, if "cbr" is supplied,
 * we're iterating for deleting selected entries.
 *
 * When callbacks have to run under a backend lock, invoke guard(TRUE, arg)
 * before taking it and guard(FALSE, arg) after dropping it.  A memory map
 * locks the whole walk.  SDBM can limit this to individual pages.
 *
 * @return the number of deletions.
 */
size_t
dbmap_loose_foreach_guarded(const dbmap_t *dm, bool all,
	dbmap_cb_t cb, dbmap_cbr_t cbr, void *arg, dbmap_iter_guard_t guard)
{
	size_t deleted = 0;

	dbmap_check(dm);
	g_assert((cb != NULL) != (cbr != NULL));

	if (DBMAP_MAP == dm->type) {
		if (guard != NULL)
			(*guard)(TRUE, arg);

		if (cbr != NULL)
			deleted = dbmap_foreach_remove(dm, cbr, arg);
		else
			dbmap_foreach(dm, cb, arg);

		if (guard != NULL)
			(*guard)(FALSE, arg);
	} else {
		struct sdbm_loose_stats stats;
		struct foreach_ctx ctx;

		ZERO(&ctx);
		ctx.dm = dm;
		ctx.arg = arg;
		if (cbr != NULL)
			ctx.u.cbr = cbr;
		else
			ctx.u.cb = cb;

		dbmap_sdbm_begin(dm);

		sdbm_loose_foreach_guarded(dm->u.s.sdbm, all ? DBM_F_ALLKEYS : 0,
			cb != NULL ? dbmap_foreach_sdbm : NULL,
			cbr != NULL ? dbmap_foreach_remove_sdbm : NULL,
			&ctx, &stats, guard, arg);

		dbmap_sdbm_end(dm, stats.error, ctx.ioerr);
		deleted = stats.deletions
			- (stats.deletion_refused + stats.deletion_errors);
	}

	return deleted;
}

/**
 * Loose iteration over the map, invoking the callback on each item along
 * with the supplied argument.
 *
 * If `all' is TRUE, then we lock the database during the processing of each
 * page, guaranteeing that all keys on the page will be handled and none
 * will be skipped.
 */
void
dbmap_loose_foreach(const dbmap_t *dm, bool all, dbmap_cb_t cb, void *arg)
{
	(void) dbmap_loose_foreach_guarded(dm, all, cb, NULL, arg, NULL);
}

/**
 * Iterate over the map, invoking the callback on each item along with the
 * supplied argument and removing the item when the callback returns TRUE.
 *
 * @param dm		the DBMAP object on which we're iterating
 * @param cbr		the callback to invoke for each item
 * @param done		the optional notification callback to our caller
 * @param arg		additional callback argument
 * @param checked	report unreadable values
 *
 * @return the amount of items deleted
 */
static size_t
dbmap_foreach_remove_internal(const dbmap_t *dm, dbmap_cbr_t cbr,
	dbmap_removed_t done, void *arg, bool checked)
{
	size_t deleted = 0;
	struct foreach_ctx ctx;

	dbmap_check(dm);
	g_assert(cbr);

	ctx.u.cbr = cbr;
	ctx.done = done;
	ctx.arg = arg;
	ctx.checked = checked;

	switch (dm->type) {
	case DBMAP_MAP:
		{
			ctx.dm = dm;
			dbmap_map_lock(dm);
			deleted = map_foreach_remove(dm->u.m.map,
				dbmap_foreach_remove_trampoline, &ctx);
			if (deleted != 0)
				dbmap_map_modified(deconstify_pointer(dm));
			dbmap_map_unlock(dm);
		}
		break;
	case DBMAP_SDBM:
		{
			ctx.dm = dm;
			ctx.ioerr = 0;
			ctx.deleted = 0;
			ctx.failure = 0;
			dbmap_sdbm_begin(dm);

			/*
			 * Let the checked iterator see unreadable values so
			 * DBMW can distinguish a skipped key from a cache-only
			 * insertion when it visits untraversed dirty entries.
			 */
			sdbm_foreach(dm->u.s.sdbm, ctx.checked ? 0 : DBM_F_SKIP,
				dbmap_foreach_remove_strict, &ctx);
			deleted = ctx.deleted;
			dbmap_sdbm_end(dm, ctx.failure, ctx.ioerr);
		}
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return deleted;
}

/**
 * Iterate over the map, invoking the callback on each item along with the
 * supplied argument and removing the item when the callback returns TRUE.
 *
 * @return the number of successful deletions.  Failed deletions are
 * excluded even when the page changed before the failure.
 */
size_t
dbmap_foreach_remove(const dbmap_t *dm, dbmap_cbr_t cbr, void *arg)
{
	return dbmap_foreach_remove_internal(dm, cbr, NULL, arg, FALSE);
}

/**
 * Like dbmap_foreach_remove().
 *
 * Additionally, for each TRUE decision (removal of entry), call "done"
 * exactly once, synchronously, before advancing the cursor.  The original
 * key and value may already be invalid at the time the callback is issued.
 * Do not re-enter the map from the "done" callback.
 *
 * Unreadable SDBM values invoke neither callback.  The caller can detect
 * the incomplete traversal through dbmap_get_ioerr().
 */
size_t
dbmap_foreach_remove_extended(const dbmap_t *dm, dbmap_cbr_t cbr,
	dbmap_removed_t done, void *arg)
{
	g_assert(done != NULL);

	return dbmap_foreach_remove_internal(dm, cbr, done, arg, TRUE);
}

/**
 * Iterate loosely over the map, invoking the callback on each item along
 * with the supplied argument and removing the item when the callback
 * returns TRUE.
 *
 * If `all' is TRUE, then we lock the database during the processing of each
 * page, guaranteeing that all keys on the page will be handled and none
 * will be skipped.
 *
 * @return the amount of items deleted
 */
size_t
dbmap_loose_foreach_remove(const dbmap_t *dm,
	bool all, dbmap_cbr_t cbr, void *arg)
{
	return dbmap_loose_foreach_guarded(dm, all, NULL, cbr, arg, NULL);
}

/*
 * A store and a copy must both account for the source traversal and
 * the destination writes.  Save the first write error before continuing
 * the iterator, which may change errno or encounter another error.
 */
struct copy_context {
	dbmap_t *to;
	int error;
};

static void
dbmap_copy_entry(void *key, dbmap_datum_t *d, void *arg)
{
	struct copy_context *ctx = arg;
	bool ok;
	int error, ioerr;

	if (ctx->error)
		return;

	errno = 0;
	ok = dbmap_insert(ctx->to, key, *d);
	error = errno;
	ioerr = dbmap_get_ioerr(ctx->to);
	/* A successful insertion may have failed to flush another page. */
	if (ioerr)
		ctx->error = ioerr;
	else if (!ok)
		ctx->error = error ? error : EIO;
}

/**
 * Copy data from one DB map to another, replacing matching keys.
 * A failed copy can leave the destination partially updated.
 *
 * @return TRUE on success, FALSE with errno set on failure.
 */
bool
dbmap_copy(dbmap_t *from, dbmap_t *to)
{
	struct copy_context ctx;
	int error;

	dbmap_check(from);
	dbmap_check(to);

	if (from->key_size != to->key_size || from->key_len != to->key_len) {
		errno = EINVAL;
		return FALSE;
	}

	if (dbmap_implementation(from) == dbmap_implementation(to))
		return TRUE;

	/* Even an empty source must supersede a previous write diagnostic. */
	if (DBMAP_SDBM == to->type) {
		dbmap_sdbm_begin(to);
		dbmap_sdbm_end(to, 0, 0);
	}

	ctx.to = to;
	ctx.error = 0;
	dbmap_foreach_internal(from, dbmap_copy_entry, &ctx, TRUE);
	error = ctx.error ? ctx.error : dbmap_get_ioerr(from);
	errno = error;
	return 0 == error;
}

/**
 * Store a DB map on disk.  An in-place SDBM store ignores base, even
 * on failure.  An explicit export requires a separate destination.
 *
 * @return TRUE on success, FALSE with errno set on failure.
 */
bool
dbmap_store(dbmap_t *dm, const char *base, bool inplace)
{
	return dbmap_store_extended(dm, base, inplace, NULL);
}

/**
 * Report the I/O error of either map to the caller, including failures
 * on the temporary destination which is closed before returning.
 */
bool
dbmap_store_extended(dbmap_t *dm, const char *base, bool inplace, int *ioerr)
{
	dbmap_t *out = dm;
	int error = 0, io = 0;

	dbmap_check(dm);

	if (!inplace || DBMAP_SDBM != dm->type) {
		if (NULL == base || '\0' == *base) {
			error = EINVAL;
			goto done;
		}

		errno = 0;
		out = dbmap_create_sdbm(dm->key_size, dm->key_len, NULL, base,
			O_CREAT | O_TRUNC | O_RDWR, S_IRUSR | S_IWUSR);
		if (NULL == out) {
			error = errno ? errno : EIO;
			if (error != ENOMEM && error != EINVAL)
				io = error;
			goto done;
		}

		if (!dbmap_copy(dm, out)) {
			error = errno;
			io = dbmap_get_ioerr(out);
			if (!io)
				io = dbmap_get_ioerr(dm);
			goto done;
		}

		/* Only this private destination has no unrelated writers. */
		if (sdbm_error(out->u.s.sdbm)) {
			error = io = EIO;
			goto done;
		}
	}

	/*
	 * Keep the original volatility until the last fallible step.
	 * In particular, never retry a failed in-place store with O_TRUNC.
	 */
	if (!dbmap_sdbm_store_superblock(out) || -1 == dbmap_sync(out) ||
		dbmap_get_ioerr(out)) {
		error = errno ? errno : EIO;
		io = dbmap_get_ioerr(out);
		goto done;
	}

	if (out == dm) {
		dbmap_sdbm_begin(dm);
		if (0 != dbmap_set_volatile(dm, FALSE)) {
			error = errno ? errno : EIO;
			dbmap_sdbm_end(dm, error, 0);
			io = dbmap_get_ioerr(dm);
		}
	}

done:
	if (out != NULL && out != dm)
		dbmap_destroy(out);
	if (ioerr != NULL)
		*ioerr = io;
	errno = error;
	return 0 == error;
}

/**
 * Synchronize map.
 * @return amount of pages flushed to disk, or -1 in case of errors.
 */
ssize_t
dbmap_sync(dbmap_t *dm)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return 0;
	case DBMAP_SDBM:
		{
			ssize_t ret;

			dbmap_sdbm_begin(dm);
			ret = sdbm_sync(dm->u.s.sdbm);
			/* A failed sync is an I/O failure even with only errno set. */
			dbmap_sdbm_publish(dm, -1 == ret ? (errno ? errno : EIO) : 0,
				0, -1 == ret);
			return ret;
		}
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return 0;
}

/**
 * Attempt to shrink the database.
 * @return TRUE if no error occurred.
 */
bool
dbmap_shrink(dbmap_t *dm)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return TRUE;
	case DBMAP_SDBM:
		return sdbm_shrink(dm->u.s.sdbm);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return FALSE;
}

/**
 * Attempt to rebuild the database (to compact it on disk).
 * @return TRUE if no error occurred.
 */
bool
dbmap_rebuild(dbmap_t *dm)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return TRUE;
	case DBMAP_SDBM:
		return 0 == sdbm_rebuild(dm->u.s.sdbm);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return FALSE;
}

/**
 * Attempt to rebuild the database (to compact it on disk) asynchronously.
 *
 * This typically happens in a dedicated thread and the DB can still be
 * concurrently accessed by the application whilst the rebuild happens.
 *
 * Only one concurrent rebuild is allowed on a given database, further attempts
 * simply return an error.
 *
 * @return TRUE if no error occurred.
 */
bool
dbmap_rebuild_async(dbmap_t *dm)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return TRUE;
	case DBMAP_SDBM:
		return 0 == sdbm_rebuild_async(dm->u.s.sdbm);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return FALSE;
}

/**
 * Same as dbmap_rebuild_async() with statistics collection on traversal.
 */
bool
dbmap_rebuild_async_stats(dbmap_t *dm, struct sdbm_loose_stats *stats)
{
	dbmap_check(dm);
	g_assert(stats != NULL);

	/* No traversal for an in-memory map or an early SDBM failure. */
	ZERO(stats);

	switch (dm->type) {
	case DBMAP_MAP:
		return TRUE;
	case DBMAP_SDBM:
		return 0 == sdbm_rebuild_async_stats(dm->u.s.sdbm, stats);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return FALSE;
}

/**
 * Discard all data from the database.
 * @return TRUE if no error occurred.
 */
bool
dbmap_clear(dbmap_t *dm)
{
	return dbmap_clear_extended(dm, NULL);
}

/**
 * Like dbmap_clear(), also reporting whether cached copies must be
 * discarded.  A failed clear may already have removed all records.
 */
bool
dbmap_clear_extended(dbmap_t *dm, bool *discarded)
{
	bool cleared = FALSE, ok = FALSE;

	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		dbmap_map_lock(dm);
		if (0 != map_foreach_remove(dm->u.m.map, free_kv_remove, dm))
			dbmap_map_modified(dm);
		dbmap_map_unlock(dm);
		cleared = ok = TRUE;
		break;
	case DBMAP_SDBM:
		{
			int error;

			dbmap_sdbm_lock(dm);
			dbmap_sdbm_begin(dm);
			ok = 0 == sdbm_clear_extended(dm->u.s.sdbm, &cleared);
			if (cleared) {
				dm->count = 0;
				dm->u.s.delta = 0;	/* SDBM reset its delta too */
			}
			dbmap_sdbm_end(dm, ok ? 0 : errno, 0);
			error = errno;
			dbmap_sdbm_unlock(dm);
			errno = error;
		}
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	if (discarded != NULL)
		*discarded = cleared;
	return ok;
}

/**
 * Request that the DB map be thread-safe.
 */
void
dbmap_thread_safe(dbmap_t *dm)
{
	dbmap_check(dm);

	g_assert_log(!dm->thread_safe,
		"%s(): can only mark DBMAP thread-safe once", G_STRFUNC);

	switch (dm->type) {
	case DBMAP_MAP:
		map_thread_safe(dm->u.m.map);
		break;
	case DBMAP_SDBM:
		sdbm_thread_safe(dm->u.s.sdbm, TRUE);
		spinlock_init(&dm->u.s.io_lck);
		break;
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	dm->thread_safe = TRUE;
}

/**
 * Get an extra reference on the underlying SDBM database.
 *
 * The intent is to allow asynchronous rebuild on a DBMAP when the DBMW
 * object using it is not thread-safe and the code using the DBMW interface
 * is mono-threaded.  This is OK since asynchronous rebuild is transparent
 * to the regular SDBM access methods.
 *
 * This marks the SDBM object as thread-safe if it was not already, given
 * that asynchronous rebuilds require locking at the SDBM level.
 *
 * @return NULL if the DBMAP is not backed by SDBM, a reference to that
 * SDBM object otherwise.  To release the object, call sdbm_unref().
 */
DBM *
dbmap_sdbm_ref(const dbmap_t *dm)
{
	DBM *db;

	dbmap_check(dm);

	if (DBMAP_SDBM != dm->type)
		return NULL;

	db = dm->u.s.sdbm;

	if (!sdbm_is_thread_safe(db))
		sdbm_thread_safe(db, TRUE);

	return sdbm_ref(db);
}

/**
 * Signal that there is now an extra reference to the underlying SDBM.
 */
void
dbmap_ref(const dbmap_t *dm)
{
	dbmap_check(dm);

	if (DBMAP_SDBM == dm->type)
		sdbm_ref(dm->u.s.sdbm);
}

/**
 * Remove one reference to the underlying SDBM.
 */
void
dbmap_unref(dbmap_t *dm)
{
	dbmap_check(dm);

	if (DBMAP_SDBM == dm->type) {
		DBM *sdbm = dm->u.s.sdbm;

		g_assert(sdbm_refcnt(sdbm) > 1);	/* Cannot remove last reference */

		sdbm_unref(&sdbm);
	}
}

/**
 * Set SDBM cache size, in amount of pages (must be >= 1).
 * @return 0 if OK, -1 on errors with errno set.
 */
int
dbmap_set_cachesize(dbmap_t *dm, long pages)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return 0;
	case DBMAP_SDBM:
		return sdbm_set_cache(dm->u.s.sdbm, pages);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return 0;
}

/**
 * Turn SDBM deferred writes on or off.
 * @return 0 if OK, -1 on errors with errno set.
 */
int
dbmap_set_deferred_writes(dbmap_t *dm, bool on)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return 0;
	case DBMAP_SDBM:
		return sdbm_set_wdelay(dm->u.s.sdbm, on);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return 0;
}

/**
 * Tell SDBM whether it is volatile.
 * @return 0 if OK, -1 on errors with errno set.
 */
int
dbmap_set_volatile(dbmap_t *dm, bool is_volatile)
{
	dbmap_check(dm);

	switch (dm->type) {
	case DBMAP_MAP:
		return 0;
	case DBMAP_SDBM:
		return sdbm_set_volatile(dm->u.s.sdbm, is_volatile);
	case DBMAP_MAXTYPE:
		g_assert_not_reached();
	}

	return 0;
}

/**
 * Record debugging configuration.
 */
void
dbmap_set_debugging(dbmap_t *dm, const dbg_config_t *dbg)
{
	dbmap_check(dm);

	dm->dbg = dbg;

	if (dbg_ds_debugging(dm->dbg, 1, DBG_DSF_DEBUGGING)) {
		dbg_ds_log(dm->dbg, dm, "%s: attached with %s back-end (count=%zu)",
			G_STRFUNC, DBMAP_SDBM == dm->type ? "sdbm" : "map",
			dbmap_count(dm));
	}
}

/* vi: set ts=4 sw=4 cindent: */
