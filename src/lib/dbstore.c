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
 * Persistent and volatile on-disk storage, with possible memory fallback.
 *
 * @author Raphael Manfredi
 * @date 2008
 */

#include "common.h"

#include "sdbm/sdbm.h"

#include "dbstore.h"

#include "if/core/settings.h"
#include "if/gnet_property.h"
#include "if/gnet_property_priv.h"

#include "atoms.h"
#include "dbmap.h"
#include "dbmw.h"
#include "fd.h"
#include "file.h"
#include "getcpucount.h"
#include "halloc.h"
#include "hstrfn.h"
#include "jq.h"
#include "log.h"
#include "once.h"
#include "path.h"
#include "stringify.h"
#include "tpool.h"

#include "override.h"		/* Must be the last header included */

#define DBSTORE_POOL_WATCH	120		/* Dispose of inactive threads after 120 s */

static const mode_t STORAGE_FILE_MODE = S_IRUSR | S_IWUSR; /* 0600 */
static unsigned dbstore_debug;

static once_flag_t dbstore_jq_inited;
static jqueue_t *dbstore_jq;

/**
 * Set debugging level.
 */
void
dbstore_set_debug(unsigned level)
{
	dbstore_debug = level;
}

/**
 * Initialize a job queue used to run background DB compaction and other
 * possibly long loose DB iterations on our DBMW objects created here.
 */
static void
dbstore_jq_init(void)
{
	tpool_t *tp;

	/*
	 * We limit this pool to just one single thread to make sure background
	 * DB compaction is smooth and stays almost invisible.  Having concurrent
	 * operations can slow down the machine due to the multiple I/Os and also
	 * increases opportunities for lock contention.
	 */

	tp = tpool_create("dbstore", 0, 1, DBSTORE_POOL_WATCH);
	dbstore_jq = jq_make("dbstore", tp);
}

/**
 * @return the job queue to be used for asynchronous DB operations.
 */
jqueue_t *
dbstore_job_queue(void)
{
	once_flag_run(&dbstore_jq_inited, dbstore_jq_init);

	return dbstore_jq;
}

/**
 * Creates a disk database with an SDBM or memory map back-end.
 *
 * If we can't create the SDBM files on disk, we'll transparently use
 * an in-core version.
 *
 * @param name				the name of the storage created, for logs
 * @param dir				the directory where SDBM files will be put
 * @param base				the base name of SDBM files
 * @param flags				the sdbm_open() flags
 * @param kv				key/value description
 * @param packing			key/value serialization description
 * @param cache_size		Amount of items to cache (0 = no cache, 1 = default)
 * @param hash_func			Key hash function
 * @param eq_func			Key equality test function
 * @param incore			If TRUE, use a RAM-only database
 *
 * @return the DBMW wrapping object.
 */
static dbmw_t *
dbstore_create_internal(const char *name, const char *dir, const char *base,
	int flags, dbstore_kv_t kv, dbstore_packing_t packing,
	size_t cache_size, hash_fn_t hash_func, eq_fn_t eq_func,
	bool incore)
{
	dbmap_t *dm;
	dbmw_t *dw;
	size_t adjusted_cache_size = cache_size;

	if (!incore) {
		char *path;

		g_assert(base != NULL);

		path = make_pathname(dir, base);
		dm = dbmap_create_sdbm(kv.key_size, kv.key_len,
				name, path, flags, STORAGE_FILE_MODE);

		/*
		 * For performance reasons, always use deferred writes.  Maps which
		 * are going to persist from session to session are synchronized on
		 * a regular basis.
		 */

		if (dm != NULL) {
			dbmap_set_deferred_writes(dm, TRUE);
		} else {
			s_warning("DBSTORE cannot open SDBM at %s for %s: %m", path, name);
		}
		HFREE_NULL(path);
	} else {
		dm = NULL;
	}

	if (!dm) {
		dm = dbmap_create_hash(kv.key_size, kv.key_len, hash_func, eq_func);
		adjusted_cache_size = 0;
	}

	/*
	 * Wrap map access in a DB map wrapper to have transparent serialization
	 * support and caching of (deserialized) values.
	 */

	dw = dbmw_create(dm, name, kv.value_size, kv.value_data_size,
			packing.pack, packing.unpack, packing.valfree,
			adjusted_cache_size, hash_func, eq_func);

	return dw;
}

/**
 * Creates a disk database with an SDBM back-end.
 *
 * If we can't create the SDBM files on disk, we'll transparently use
 * an in-core version.
 *
 * @param name				the name of the storage created, for logs
 * @param dir				the directory where SDBM files will be put
 * @param base				the base name of SDBM files
 * @param flags				the sdbm_open() flags
 * @param kv				key/value description
 * @param packing			key/value serialization description
 * @param cache_size		Amount of items to cache (0 = no cache, 1 = default)
 * @param hash_func			Key hash function
 * @param eq_func			Key equality test function
 * @param incore			If TRUE, use a RAM-only database
 *
 * @return the DBMW wrapping object.
 */
dbmw_t *
dbstore_create(const char *name, const char *dir, const char *base,
	dbstore_kv_t kv, dbstore_packing_t packing,
	size_t cache_size, hash_fn_t hash_func, eq_fn_t eq_func,
	bool incore)
{
	dbmw_t *dw;

	dw = dbstore_create_internal(name, dir, base, O_CREAT | O_TRUNC | O_RDWR,
			kv, packing, cache_size, hash_func, eq_func, incore);

	dbmw_set_volatile(dw, TRUE);

	return dw;
}

/**
 * Opens or create a disk database with an SDBM back-end.
 *
 * Optionally refuse the RAM fallback or an incomplete copy to RAM.
 * Related databases must not be reconciled from incomplete information.
 *
 * @param name				the name of the storage created, for logs
 * @param dir				the directory where SDBM files will be put
 * @param base				the base name of SDBM files
 * @param kv				key/value description
 * @param packing			key/value serialization description
 * @param cache_size		Amount of items to cache (0 = no cache, 1 = default)
 * @param hash_func			Key hash function
 * @param eq_func			Key equality test function
 * @param incore			If TRUE, load the database into RAM
 * @param strict			If TRUE, fail rather than use incomplete data
 *
 * @return the DBMW wrapping object, NULL on failure in strict mode.
 */
static dbmw_t *
dbstore_open_internal(const char *name, const char *dir, const char *base,
	dbstore_kv_t kv, dbstore_packing_t packing,
	size_t cache_size, hash_fn_t hash_func, eq_fn_t eq_func,
	bool incore, bool strict)
{
	dbmw_t *dw;

	if (dbstore_debug > 0) {
		s_debug("DBSTORE opening DBMW \"%s\" in %s (base: %s, RAM fallback: %s)",
			name, dir, base, bool_to_string(incore));
	}

	dw = dbstore_create_internal(name, dir, base, O_CREAT | O_RDWR,
			kv, packing, cache_size, hash_func, eq_func, FALSE);

	if (strict && DBMAP_SDBM != dbmw_map_type(dw)) {
		dbmw_destroy(dw, TRUE);
		return NULL;
	}

	if (dw != NULL && dbstore_debug > 0) {
		size_t count = dbmw_count(dw);
		s_debug("DBSTORE opened DBMW \"%s\" (%u key%s) from %s",
			dbmw_name(dw), (unsigned) PLURAL(count), base);
	}

	/*
	 * If they want RAM-only storage, create a new RAM DBMW and copy
	 * the persisted one there.
	 */

	if (dw != NULL && incore) {
		dbmw_t *dram;
		size_t count = dbmw_count(dw);

		if (dbstore_debug > 0) {
			s_debug("DBSTORE loading DBMW \"%s\" (%u key%s) from %s into RAM",
				dbmw_name(dw), (unsigned) PLURAL(count), base);
		}

		dram = dbstore_create_internal(name, NULL, NULL, 0,
				kv, packing, cache_size, hash_func, eq_func, TRUE);

		if (!dbmw_copy(dw, dram)) {
			s_warning("DBSTORE could not load DBMW \"%s\" (%u key%s) from %s",
				dbmw_name(dw), (unsigned) PLURAL(count), base);
			if (strict) {
				dbmw_destroy(dram, TRUE);
				dbmw_destroy(dw, TRUE);
				return NULL;
			}
		}

		dbmw_destroy(dw, TRUE);
		dw = dram;

		if (dbstore_debug > 0) {
			count = dbmw_count(dw);
			s_debug("DBSTORE memory DBMW \"%s\" (%u key%s) loaded from %s",
				dbmw_name(dw), (unsigned) PLURAL(count), base);
		}
	}

	return dw;
}

/**
 * Open a database, falling back to RAM if persistent storage is unavailable.
 */
dbmw_t *
dbstore_open(const char *name, const char *dir, const char *base,
	dbstore_kv_t kv, dbstore_packing_t packing,
	size_t cache_size, hash_fn_t hash_func, eq_fn_t eq_func,
	bool incore)
{
	return dbstore_open_internal(name, dir, base, kv, packing,
		cache_size, hash_func, eq_func, incore, FALSE);
}

/**
 * Open a database only if its persistent contents can be accessed, even
 * when the caller wants to load it into RAM.  Return NULL on failure.
 */
dbmw_t *
dbstore_open_strict(const char *name, const char *dir, const char *base,
	dbstore_kv_t kv, dbstore_packing_t packing,
	size_t cache_size, hash_fn_t hash_func, eq_fn_t eq_func,
	bool incore)
{
	return dbstore_open_internal(name, dir, base, kv, packing,
		cache_size, hash_func, eq_func, incore, TRUE);
}

/**
 * Synchronize a DBMW database, flushing its SDBM cache.
 */
void
dbstore_sync(dbmw_t *dw)
{
	ssize_t n;

	n = dbmw_sync(dw, DBMW_SYNC_MAP);
	if (-1 == n) {
		g_warning("DBSTORE could not synchronize DBMW \"%s\": %m",
			dbmw_name(dw));
	} else if (n && dbstore_debug > 1) {
		g_debug("DBSTORE flushed %u SDBM page%s in DBMW \"%s\"",
			(unsigned) PLURAL(n), dbmw_name(dw));
	}
}

/**
 * Report the outcome of a local cache flush.
 */
static void
dbstore_flush_report(dbmw_t *dw, ssize_t n)
{
	if (-1 == n) {
		g_warning("DBSTORE could not flush cache for DBMW \"%s\": %m",
			dbmw_name(dw));
	} else if (n && dbstore_debug > 1) {
		g_debug("DBSTORE flushed %u dirty value%s in DBMW \"%s\"",
			(unsigned) PLURAL(n), dbmw_name(dw));
	}
}

/**
 * Synchronize a DBMW database, flushing its local cache.
 */
void
dbstore_flush(dbmw_t *dw)
{
	dbstore_flush_report(dw, dbmw_sync(dw, DBMW_SYNC_CACHE));
}

/**
 * Fully synchronize DBMW database: flush local cache, then the SDBM layer.
 */
void
dbstore_sync_flush(dbmw_t *dw)
{
	dbstore_flush(dw);		/* Flush cached dirty values... */
	dbstore_sync(dw);		/* ...then sync database layer */
}

/**
 * Synchronize both caches, releasing the DBMW cache lock after considering
 * at most slice keys.  The underlying DBMAP sync is unchanged.
 */
void
dbstore_sync_flush_sliced(dbmw_t *dw, size_t slice)
{
	dbstore_flush_report(dw, dbmw_sync_sliced(dw, DBMW_SYNC_CACHE, slice));
	dbstore_sync(dw);
}

/**
 * Close DM map, keeping the SDBM file around.
 *
 * If the map was held in memory, it is serialized to disk.
 */
void
dbstore_close(dbmw_t *dw, const char *dir, const char *base)
{
	bool ok;
	char *path;

	if (NULL == dw)
		return;

	path = make_pathname(dir, base);

	if (dbstore_debug > 1)
		g_debug("DBSTORE persisting DBMW \"%s\" as %s", dbmw_name(dw), path);

	ok = dbmw_store(dw, path, TRUE);
	HFREE_NULL(path);

	if (dbstore_debug > 0) {
		size_t count = dbmw_count(dw);
		g_debug("DBSTORE %ssucessfully persisted DBMW \"%s\" (%u key%s)",
			ok ? "" : "un", dbmw_name(dw),
			(unsigned) PLURAL(count));
	}

	dbmw_destroy(dw, TRUE);
}

/**
 * Shutdown DB map and delete associated SDBM files if needed.
 */
void
dbstore_delete(dbmw_t *dw)
{
	dbmw_unref(&dw);
}

/**
 * Dump sdbm loose traversal statistics.
 */
static void
dbstore_sdbm_show_stats(const struct sdbm_loose_stats *stats)
{
#define SHOW(f) if (stats->f != 0) s_debug("\t" #f " = %zu", stats->f)

	SHOW(pages);
	SHOW(restarted);
	SHOW(traversals);
	SHOW(locked);
	SHOW(avoided);
	SHOW(empty);
	SHOW(items);
	SHOW(big_keys);
	SHOW(big_values);

	if (
		stats->deletions != 0 ||
		stats->deletion_refused != 0 ||
		stats->deletion_errors != 0
	) {
		SHOW(kept);
		SHOW(deletions);
		SHOW(deletion_errors);
		SHOW(deletion_refused);
	}

	SHOW(thread_yields);
	SHOW(thread_sleeps);

#undef SHOW
}

/**
 * Attempt to clear / rebuild the DBMW database.
 *
 * Optionally the rebuild can happen asynchronously, from a separate thread
 * (i.e. distinct from the application), allowing concurrent operations on
 * the database to occur, therefore preventing normal processing from stalling
 * whilst a large database is being compacted.
 *
 * @param dw	the DBMW object to rebuild
 * @param async	whether to use asynchronous operations
 */
static void
dbstore_compact_internal(dbmw_t *dw, bool async)
{
	size_t cnt = dbmw_count(dw);

	/*
	 * If we retained no entries, issue a dbmw_clear() to restore underlying
	 * SDBM files to their smallest possible value.  This is necessary because
	 * the database is persistent and it can grow very large on disk, but still
	 * holding only a few values per page.  Being able to get a fresh start
	 * occasionally is a plus.
	 *
	 * When compacting asynchronously, another thread could insert a key
	 * between dbmw_count() and dbmw_clear().  Always rebuild in that case.
	 */

	if (!async && 0 == cnt) {
		if (dbstore_debug > 1) {
			g_debug("DBSTORE clearing database DBMW \"%s\"", dbmw_name(dw));
		}
		if (!dbmw_clear(dw)) {
			if (dbstore_debug) {
				g_warning("DBSTORE unable to clear DBMW \"%s\"", dbmw_name(dw));
			}
		} else if (dbstore_debug) {
			g_debug("DBSTORE database DBMW \"%s\" cleared", dbmw_name(dw));
		}
	} else {
		bool ok;
		struct sdbm_loose_stats stats;

		if (dbstore_debug > 1) {
			g_debug("DBSTORE %srebuilding database DBMW \"%s\" (%zu key%s)",
				async ? "concurrently " : "", dbmw_name(dw), PLURAL(cnt));
		}
		if (async && dbstore_debug > 1) {
			ok = dbmw_rebuild_async_stats(dw, &stats);
		} else {
			ok = async ? dbmw_rebuild_async(dw) : dbmw_rebuild(dw);
		}
		if (!ok) {
			if (dbstore_debug) {
				g_carp("DBSTORE unable to rebuild DBMW \"%s\"", dbmw_name(dw));
			}
		} else if (dbstore_debug) {
			g_debug("DBSTORE database DBMW \"%s\" rebuilt%s",
				dbmw_name(dw), async ? " concurrently" : "");
			if (dbstore_debug > 1) {
				if (async)
					dbstore_sdbm_show_stats(&stats);
				cnt = dbmw_count(dw);
				g_debug("DBSTORE database DBMW \"%s\" now has %zu key%s",
					dbmw_name(dw), PLURAL(cnt));
			}
		}
	}
}

/**
 * Attempt to clear / rebuild the DBMW database.
 *
 * The aim is to reduce the disk size of the database since it can grow very
 * large after many insertions and deletions, with most pages being empty or
 * holding only a few keys.
 *
 * The caller must exclude concurrent updates.  Otherwise use
 * dbstore_compact_async() to avoid clearing a newly inserted key.
 */
void
dbstore_compact(dbmw_t *dw)
{
	dbstore_compact_internal(dw, FALSE);	/* Synchronous operation */
}

/**
 * Attempt to clear / rebuild the DBMW database asynchronously.
 *
 * The aim is to reduce the disk size of the database since it can grow very
 * large after many insertions and deletions, with most pages being empty or
 * holding only a few keys.
 */
void
dbstore_compact_async(dbmw_t *dw)
{
	dbstore_compact_internal(dw, TRUE);		/* Asynchronous operation */
}

/**
 * Launch wrapper for dbstore_compact_background().
 */
static void *
dbstore_compact_async_launch(void *arg)
{
	DBM *db = arg;
	bool ok;
	struct sdbm_loose_stats stats;

	if (dbstore_debug > 1) {
		g_debug("DBSTORE concurrently rebuilding SDBM under DBMW \"%s\"",
			sdbm_name(db));
	}
	ok = 0 == sdbm_rebuild_async_stats(db, &stats);
	if (!ok) {
		g_carp("DBSTORE cannot concurrently rebuild SDBM \"%s\": %m",
				sdbm_name(db));
	} else if (dbstore_debug) {
		g_debug("DBSTORE SDBM database under DBMW \"%s\" rebuilt concurrently",
			sdbm_name(db));
		if (dbstore_debug > 1)
			dbstore_sdbm_show_stats(&stats);
	}

	sdbm_unref(&db);
	return NULL;
}

/**
 * Launch a background DBMW database rebuild, optionally notifying the
 * caller upon completion.
 *
 * The queue rejects duplicate rebuild requests for the same underlying
 * SDBM.  The completion routine is called after the rebuild job has
 * released its SDBM reference and jq has removed the job identity.
 *
 * This can be used on a non thread-safe DBMW object, but will make
 * the underlying SDBM database thread-safe automatically.
 *
 * @return TRUE if queued, FALSE if no SDBM or the job was refused.
 * On FALSE, the completion routine will not be called.
 */
bool
dbstore_compact_background_full(const dbmw_t *dw,
	notify_data_fn_t done, void *done_arg)
{
	const dbmap_t *dm = dbmw_map(dw);
	DBM *db = dbmap_sdbm_ref(dm);

	if (NULL == db)
		return FALSE;		/* Not a DBMW backed by an SDBM database */

	if (
		!jq_insert_full(dbstore_job_queue(), dbstore_compact_async_launch,
			db, done, done_arg)
	) {
		sdbm_unref(&db);	/* Not given to any thread finally */
		return FALSE;
	}

	return TRUE;
}

/**
 * Launch a background DBMW database rebuild without notification.
 */
void
dbstore_compact_background(const dbmw_t *dw)
{
	dbstore_compact_background_full(dw, NULL, NULL);
}

/**
 * Discard a persisted database and synchronize the truncation of its files.
 *
 * Open the SDBM directly (without DBMW's RAM fallback) to allow any pending
 * rebuild installation to be recovered before clearing the database.  The
 * page and directory files must be synchronized even if no cached pages
 * were dirty: sdbm_sync() alone is not a storage-device barrier.
 *
 * There must be no other open handle or pending access to this database.
 * This is a potentially blocking operation, intended for a background job.
 * The caller is responsible for synchronizing the parent directory if
 * needed (in particular, before committing new persistent metadata).
 *
 * @return TRUE on success, FALSE with errno set on failure.
 */
bool
dbstore_reset(const char *dir, const char *base)
{
	char *path = make_pathname(dir, base);
	DBM *db = sdbm_open(path, O_CREAT | O_TRUNC | O_RDWR, STORAGE_FILE_MODE);
	bool ok = FALSE;
	int error = errno;

	HFREE_NULL(path);
	if (NULL == db)
		goto done;

	if (0 == sdbm_clear(db) && -1 != sdbm_sync(db)) {
		int datfd = sdbm_datfno(db);

		ok = 0 == fd_fdatasync(sdbm_pagfno(db)) &&
			0 == fd_fdatasync(sdbm_dirfno(db)) &&
			(datfd < 0 || 0 == fd_fdatasync(datfd));
	}
	error = errno;
	sdbm_close(db);

done:
	if (!ok)
		errno = error ? error : EIO;

	return ok;
}

static void
dbstore_move_file(const char *old_path, const char *new_path, const char *ext)
{
	char *old_file = h_strconcat(old_path, ext, NULL_PTR);
	char *new_file = h_strconcat(new_path, ext, NULL_PTR);

	if (file_exists(old_file))
		(void) file_rename_carp(G_STRFUNC, old_file, new_file);

	HFREE_NULL(old_file);
	HFREE_NULL(new_file);
}

/**
 * Move SDBM files from "src" to "dst".
 *
 * @param src				the old directory where SDBM files where
 * @param dst				the new directory where SDBM files should be put
 * @param base				the base name of SDBM files
 */
void
dbstore_move(const char *src, const char *dst, const char *base)
{
	char *old_path;
	char *new_path;

	old_path = make_pathname(src, base);
	new_path = make_pathname(dst, base);

	dbstore_move_file(old_path, new_path, DBM_DIRFEXT);
	dbstore_move_file(old_path, new_path, DBM_PAGFEXT);
	dbstore_move_file(old_path, new_path, DBM_DATFEXT);

	HFREE_NULL(old_path);
	HFREE_NULL(new_path);
}

static void
dbstore_unlink_file(const char *path, const char *ext)
{
	char *file = h_strconcat(path, ext, NULL_PTR);

	if (file_exists(file))
		(void) file_unlink_carp(G_STRFUNC, file);

	HFREE_NULL(file);
}

/**
 * Remove SDBM files from "dir".
 *
 * @param dir				the directory where SDBM files are stored
 * @param base				the base name of SDBM files
 */
void
dbstore_unlink(const char *dir, const char *base)
{
	char *path;

	path = make_pathname(dir, base);

	dbstore_unlink_file(path, DBM_DIRFEXT);
	dbstore_unlink_file(path, DBM_PAGFEXT);
	dbstore_unlink_file(path, DBM_DATFEXT);

	HFREE_NULL(path);
}

/* vi: set ts=4 sw=4 cindent: */
