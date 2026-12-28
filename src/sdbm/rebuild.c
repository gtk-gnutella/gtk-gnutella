/*
 * sdbm - ndbm work-alike hashed database library
 *
 * Database rebuilding.
 * author: Raphael Manfredi <Raphael_Manfredi@pobox.com>
 * status: public domain.
 *
 * @ingroup sdbm
 * @file
 * @author Raphael Manfredi
 * @date 2015
 */

#include "common.h"

#include "sdbm.h"
#include "tune.h"
#include "private.h"
#include "big.h"
#include "lru.h"
#include "tmp.h"
#include "install.h"

#include "lib/fd.h"
#include "lib/file.h"
#include "lib/halloc.h"
#include "lib/hstrfn.h"
#include "lib/log.h"
#include "lib/misc.h"			/* For is_strsuffix() */
#include "lib/qlock.h"
#include "lib/random.h"
#include "lib/str.h"
#include "lib/tpool.h"
#include "lib/walloc.h"

#include "lib/override.h"		/* Must be the last header included */

/**
 * Check whether database can be rebuilt.
 *
 * @param db		the database we'd like to rebuild
 * @param async		whether rebuilding will be done concurrently
 *
 * @return TRUE if OK, FALSE if not with errno set.
 */
static bool
sdbm_can_rebuild(const DBM *db, bool async)
{
	assert_sdbm_locked(db);

	if (sdbm_rdonly(db)) {
		errno = EPERM;
		return FALSE;
	}
	if (sdbm_error(db)) {
		errno = EIO;		/* Already got an error reported */
		return FALSE;
	}
	if ((db->flags & (DBM_ITERATING | DBM_KEYCHECK)) ||
		(!async && db->loose_iterators != 0)) {
		errno = EBUSY;		/* Already iterating */
		return FALSE;
	}
	if (db->rdb != NULL) {
		errno = EBUSY;		/* Already rebuilding concurrently */
		return FALSE;
	}
	if G_UNLIKELY(db->flags & DBM_BROKEN) {
		errno = ESTALE;		/* Already broken handle */
		return FALSE;
	}

	return TRUE;
}

/**
 * Propagate attributes from the old database to the new one.
 *
 * @param ndb	the new database
 * @param db	the old database
 */
static void
sdbm_attr_propagate(DBM *ndb, const DBM *db)
{
	long cache;

	assert_sdbm_locked(db);
	g_assert(NULL == ndb->name);

	/*
	 * The name of the new database is clearly flagged as a "rebuilding" one
	 * in case there is an error log that must be issued during the
	 * replication of data to that new database.
	 */

	ndb->name = h_strconcat(sdbm_name(db), " (rebuilding)", NULL_PTR);

	cache = sdbm_get_cache(db);

	if (sdbm_is_volatile(db))	sdbm_set_volatile(ndb, TRUE);
	if (sdbm_get_wdelay(db))	sdbm_set_wdelay(ndb, TRUE);
	if (cache != 0)				sdbm_set_cache(ndb, cache);
}

/**
 * Validate an asynchronous rebuild before installing the new database.
 *
 * The original database must be locked, and replication must still be
 * active.  This routine can be called several times when the database
 * lock is temporarily relinquished during the rebuilding process.
 *
 * @param db        the original database
 * @param ndb       the rebuilt database
 *
 * @return 0 if OK, the error code otherwise.
 */
static int
sdbm_rebuild_validate(const DBM *db, const DBM *ndb)
{
    assert_sdbm_locked(db);
    g_assert(ndb != NULL);
    g_assert(db->rdb == ndb);

    if (db->rebuild_error != 0)
        return db->rebuild_error;

    if (
        sdbm_error(db) || sdbm_error(ndb) ||
        ndb->read_errors || ndb->write_errors || ndb->bad_pages
    )
        return EIO;

    if (db->loose_iterators ||
        (db->flags & (DBM_ITERATING | DBM_KEYCHECK)))
        return EBUSY;

    return 0;
}

static void
sdbm_rebuild_discard(DBM *db, DBM *ndb)
{
    assert_sdbm_locked(db);
    g_assert(ndb != NULL);
    g_assert(NULL == db->rdb || ndb == db->rdb);

    if (db->rdb == ndb) {
        db->rdb = NULL;
        db->rebuild_error = 0;
    }

    sdbm_unlink(ndb);
}

/**
 * Flush the rebuilt database before replacing the original files.
 *
 * There is no need to synchronize critical writes whilst rebuilding into
 * temporary files: a single synchronization of each file suffices once the
 * copy is complete, before any of the original files are removed.
 *
 * @param db		the main database holding the lock
 * @param ndb		the rebuilt database
 * @param atomic	if TRUE, do not relinquish the lock during sync
 *
 * @return 0 if OK, -1 on failure with errno set.
 */
static int
sdbm_rebuild_sync(DBM *db, DBM *ndb, bool atomic)
{
	assert_sdbm_locked(db);

	/*
	 * When atomic is FALSE, we rotate the lock before each data sync.
	 */

	if (!atomic)
		sdbm_synchronize_yield(db);

#ifdef BIGDATA
	if (ndb->big != NULL) {
		int datf = big_datfno(ndb);

		if (datf != -1 && -1 == fd_fdatasync(datf))
			return -1;

		if (!atomic)
			sdbm_synchronize_yield(db);
	}
#endif
	if (-1 == fd_fdatasync(ndb->pagf))
		return -1;

	if (!atomic)
		sdbm_synchronize_yield(db);

	if (-1 == fd_fdatasync(ndb->dirf))
		return -1;

	return 0;
}

/**
 * Synchronize the possibly cached pages to disk.
 *
 * @param db		the main database holding the lock
 * @param ndb		the rebuilt database
 * @param atomic	if TRUE, do not relinquish the lock during data syncs
 *
 * @return 0 if OK, the error code otherwise.
 */
static int
sdbm_rebuild_full_sync(DBM *db, DBM *ndb, bool atomic)
{
	if (
		(ssize_t) -1 == sdbm_sync(ndb) ||
		((db->flags & DBM_SYNC) && -1 == sdbm_rebuild_sync(db, ndb, atomic))
	)
		return errno != 0 ? errno : EIO;

	return 0;
}

/**
 * After the rebuild operation is complete and we have a new database
 * descriptor, replace the original descriptor with the new one and
 * discard the new one.
 *
 * @param db		the descriptor we want to keep
 * @param ndb		the descriptor of the new database to merge back into `db'
 * @param ext		temporary extension used for the rebuilt files
 *
 * @return 0 if OK, the errno value otherwise.
 */
static int
sdbm_replace_descriptor(DBM *db, DBM *ndb, const char *ext)
{
	int error = 0, openflags;
	bool dat_opened = FALSE;
	bool was_async = db->rdb != NULL && ndb == db->rdb;

	assert_sdbm_locked(db);
	g_assert(1 == ndb->refcnt);

	if (0 != (error = sdbm_rebuild_full_sync(db, ndb, !was_async)))
		goto discard;

	/*
	 * Before publishing the installation journal, if the rebuilding
	 * was asynchronous (i.e. db->rdb is non-NULL), then yield the
	 * synchronization lock a last time, then perform a last atomic
	 * disk synchronization, which should be much faster as it is unlikely
	 * we see many changes to the replicated database.
	 */

	if (was_async) {
		sdbm_synchronize_yield(db);

		/*
		 * We will no longer relinquish the lock until commitment.
		 *
		 * However, since we relinquished the lock before, we need to
		 * revalidate as * there could have been some I/O errors on the
		 * source or replacement database given that db->rdb has not been
		 * cleared yet.
		 */

		if (0 != (error = sdbm_rebuild_validate(db, ndb)))
			goto discard;

		if (0 != (error = sdbm_rebuild_full_sync(db, ndb, TRUE)))
			goto discard;
	}

	/*
	 * Publishing the installation journal is the commit point.  Until
	 * then, the current descriptor and original files remain usable.
	 * Afterwards, never discard the rebuilt files on failure.
	 */

#ifdef BIGDATA
	dat_opened = ndb->big != NULL && -1 != big_datfno(ndb);
#endif
	if (
		-1 == install_prepare(db->dirname, db->pagname, db->datname,
			ext, dat_opened, 0 != (db->flags & DBM_SYNC))
	) {
		error = errno != 0 ? errno : EIO;
		goto discard;
	}

	/* Now we're committed to installing the new rebuilt database */

	db->rebuild_installing = TRUE;
	db->rdb = NULL;

	g_assert(NULL == ndb->rdb);

#ifdef THREADS
	g_assert(NULL == ndb->lock);		/* Since `ndb' was not thread-safe */
	g_assert(NULL == ndb->returned);
#endif
#ifdef LRU
	lru_close(ndb);				/* We only keep the current LRU cache */
	lru_discard(db, 0);			/* All pages invalid since DB was rebuilt */
	db->pagbuf = NULL;
	db->dirbuf_dirty = FALSE;
#endif
	db->pagbno = -1;						/* Restarting, no cached data */
	memset(db->dirbuf, 0, DBM_DBLKSIZ);
	db->dirbno = -1;
	db->maxbno = ndb->maxbno;

	/*
	 * Transfer files.
	 */

	fd_close(&ndb->dirf);
	fd_close(&ndb->pagf);
	fd_close(&db->dirf);
	fd_close(&db->pagf);

#ifdef BIGDATA
	big_close(ndb);
	big_close(db);
#endif

	/* Clear the O_TRUNC, O_EXCL and O_CREAT flags. */
	openflags = db->openflags & ~(O_TRUNC | O_EXCL | O_CREAT);

	if (-1 == install_finish(db->dirname, db->pagname, db->datname, NULL)) {
		error = errno != 0 ? errno : EIO;
		db->flags |= DBM_BROKEN;
	} else {
		db->rebuild_installing = FALSE;
	}

	/*
	 * Whether installation completed or not, we only free the descriptor
	 * and its names.  Any remaining files belong to the published journal.
	 */

	HFREE_NULL(ndb->dirname);
	HFREE_NULL(ndb->pagname);
#ifdef BIGDATA
	HFREE_NULL(ndb->datname);
#endif

	if (!(db->flags & DBM_BROKEN)) {
		db->pagf = file_open(db->pagname, openflags, db->openmode);
		if (-1 == db->pagf) {
			error = errno;
			db->flags |= DBM_BROKEN;
		}
	}

	if (!(db->flags & DBM_BROKEN)) {
		db->dirf = file_open(db->dirname, openflags, db->openmode);
		if (-1 == db->dirf) {
			error = errno;
			db->flags |= DBM_BROKEN;
		}
	}

#ifdef BIGDATA
	if (!(db->flags & DBM_BROKEN) && dat_opened && -1 == big_reopen(db)) {
		error = errno;
		db->flags |= DBM_BROKEN;
	}
#endif

	sdbm_free_null(&ndb);

	if (!(db->flags & DBM_BROKEN))
		db->openflags &= ~(O_TRUNC | O_EXCL);

	if (db->flags & DBM_BROKEN)
		s_warning("sdbm: \"%s\" is now broken", sdbm_name(db));

	return error;

discard:
	sdbm_rebuild_discard(db, ndb);
	return error;
}

/**
 * Loose traversal callback to copy a pair to the new database.
 */
static void
rebuild_copy(const datum key, const datum value, void *arg)
{
	DBM *db = arg;

	sdbm_check(db);
	sdbm_check(db->rdb);
	assert_sdbm_locked(db);

	/*
	 * The `db->rdb' database, the new database we're building, is not
	 * thread-safe yet because it is only accessed through `db' and that
	 * database is thread-safe and locked each time.
	 */

	if G_UNLIKELY(db->rebuild_error != 0 || sdbm_error(db->rdb))
		return;		/* Some I/O error already occurred */

	/*
	 * Because we're traversing the database without holding the lock
	 * throughout the whole operation but only on a per-page basis, and
	 * because page splits can only happen forward (i.e. some keys on
	 * the given page can move forward to a page whose index is larger),
	 * we are guaranteed to traverse all the keys.  However, we may have
	 * already handled a key before (in a previous page that got split) and
	 * since all writes to `db' are replicated to `db->rdb', it means the
	 * data is already up-to-date if it exists for a key.  Hence we use
	 * the DBM_INSERT flag to avoid replacing existing data.
	 *
	 * A failed insertion need not set an I/O error (e.g. split exhaustion).
	 */

	if (-1 == sdbm_store(db->rdb, key, value, DBM_INSERT))
		sdbm_rebuild_fail(db, errno);
}

/**
 * Rebuild database from scratch, thereby compacting it on disk since only
 * the required pages will be allocated.
 *
 * @param db		the database to rebuild
 * @param async		TRUE if rebuild happens concurrently
 * @param stats		concurrent loose traversal statistic
 *
 * @return 0 if OK, -1 on failure.
 */
static int
sdbm_rebuild_internal(DBM *db, bool async, struct sdbm_loose_stats *stats)
{
	DBM *ndb;
	char ext[INSTALL_EXT_SIZE];
	char *dirname, *pagname, *datname;
	int error = 0;
	datum key;
	unsigned items = 0, skipped = 0, duplicate = 0;

	sdbm_check(db);
	g_assert(stats != NULL);

	sdbm_synchronize(db);

	if (!sdbm_can_rebuild(db, async)) {
		error = errno;
		goto failed;
	}

	str_bprintf(ARYLEN(ext), ".%08x%c", random_u32(), async ? '~' : '\0');
	dirname = h_strconcat(db->dirname, ext, NULL_PTR);
	pagname = h_strconcat(db->pagname, ext, NULL_PTR);
	datname =
		NULL == db->datname ? NULL : h_strconcat(db->datname, ext, NULL_PTR);

	/*
	 * Record the temporary extension associated with the rebuilt db.
	 * That way, if the process dies during rebuild, the dead files will
	 * be able to be reclaimed when they run sdbm_prep() again on the
	 * same database -- by using tmp_clean().
	 */

	tmp_add(db, ext);

	/*
	 * Regardless of whether the database being rebuilt was opened read-only,
	 * we open the new database for writing (O_WRONLY will become O_RDWR
	 * internally, but the intent is that we write to it for now).
	 *
	 * Flags will be properly restored to match the original once the copy
	 * has been done and we are ready to replace the old descriptor.  In
	 * particular, do not propagate DBM_SYNC whilst rebuilding: the final
	 * synchronization is handled by sdbm_rebuild_sync().
	 */

	ndb = sdbm_prep(dirname, pagname, datname,
		O_WRONLY | O_CREAT | O_EXCL, db->openmode);

	if (NULL == ndb) {
		error = errno != 0 ? errno : EIO;
		goto error;
	}

	/*
	 * Propagates attributes to the new database: cache size, write delay,
	 * volatility status, etc...
	 */

	sdbm_attr_propagate(ndb, db);

	/*
	 * If rebuild is done asynchronously, the database is not kept locked.
	 * We are going to loosely iterate over the database, copying each page
	 * atomically to the new database.  At the same time, all write / delete
	 * operations are applied to both the original and the new database until
	 * we have completely traversed the original.
	 */

	if (async) {
		ulong reads = db->read_errors, writes = db->write_errors;
		ulong removed = db->removed_keys, bad = db->bad_pages;

		g_assert(NULL == db->rdb);
		db->rebuild_error = 0;
		db->rdb = ndb;		/* Where all write / delete are now duplicated */

		/*
		 * We can now release the lock and start loosely traversing the
		 * original database, locking each page to make sure we are
		 * traversing all the pairs on each page.
		 */

		sdbm_unsynchronize(db);
		sdbm_loose_foreach_stats(db, DBM_F_ALLKEYS, rebuild_copy, db, stats);
		sdbm_synchronize(db);

		/*
		 * If there was an I/O error flagged during the copy, then we do not
		 * want to keep the rebuilt database.
		 */

		error = db->rebuild_error;
		if (0 == error)
			error = stats->error;
		if (
			0 == error && (
				stats->unreadable_pages || stats->malformed_pages ||
				stats->unreadable_keys || stats->unreadable_values ||
				reads != db->read_errors || writes != db->write_errors ||
				removed != db->removed_keys || bad != db->bad_pages
			)
		)
			error = EIO;
		if (0 == error)
			error = sdbm_rebuild_validate(db, ndb);
		if (error != 0)
			goto error;

		goto rebuilt;		/* Avoid indenting following code in an else {} */
	}

	/*
	 * Copy all the keys/values from the database to the new database.
	 *
	 * This is a synchronous rebuild operation, with the database being
	 * locked.
	 */

	for (key = sdbm_firstkey_safe(db); key.dptr; key = sdbm_nextkey(db)) {
		const datum value = sdbm_value(db);
		int status;

		items++;

		if (NULL == value.dptr) {
			if (sdbm_error(db))
				sdbm_clearerr(db);
			skipped++;				/* Unreadable value skipped */
			continue;
		}

		status = sdbm_store(ndb, key, value, DBM_INSERT);
		if (1 == status) {
			/* Duplicate key, that's bad, but we can survive */
			duplicate++;
			skipped++;
			continue;
		}
		if (-1 == status) {
			error = errno != 0 ? errno : EIO;
			if (sdbm_error(db))
				sdbm_clearerr(db);
			sdbm_endkey(db);		/* Finish iteration */
			break;
		}
	}

	if (error != 0)
		goto error;

	/*
	 * At this point, the database was successfully copied over.
	 */

rebuilt:
	error = sdbm_replace_descriptor(db, ndb, ext);
	ndb = NULL;

	/* FALL THROUGH */

error:
	HFREE_NULL(dirname);
	HFREE_NULL(pagname);
	HFREE_NULL(datname);

	/*
	 * A committed but incomplete installation still needs these files.
	 * Recovery on the next open must precede temporary file cleanup.
	 */

	if (ndb != NULL)
		sdbm_rebuild_discard(db, ndb);

	if (!db->rebuild_installing)
		tmp_remove(db, ext);

	if (0 != error)
		goto failed;

	/*
	 * Loudly warn if we skipped some values during the rebuilding process.
	 *
	 * The values we skipped were unreadable, corrupted, or otherwise not
	 * something we could repair, so there was no point in refusing to
	 * rebuild the database.
	 */

	if (skipped != 0) {
		/*
		 * The original descriptor retains its delta.  Account for pairs
		 * skipped during the synchronous copy only after installation.
		 * validpage() already accounts for the pairs it removes.
		 */

		db->delta -= (long) skipped;

		s_critical("sdbm: \"%s\": had to skip %u/%u item%s (%u duplicate%s)"
			" during rebuild",
			sdbm_name(db), skipped, items, 1 == skipped ? "" : "s",
			duplicate, 1 == duplicate ? "" : "s");
	}

	sdbm_return(db, 0);

failed:
	sdbm_unsynchronize(db);
	errno = error;
	return -1;
}

/**
 * Rebuild database from scratch, thereby compacting it on disk since only
 * the required pages will be allocated.
 *
 * @return 0 if OK, -1 on failure.
 */
int
sdbm_rebuild(DBM *db)
{
	struct sdbm_loose_stats dummy;

	return sdbm_rebuild_internal(db, FALSE, &dummy);
}

/**
 * Rebuild database asynchronously, thereby compacting it on disk since only
 * the required pages will be allocated.
 *
 * @return 0 if OK, -1 on failure.
 */
int
sdbm_rebuild_async(DBM *db)
{
	struct sdbm_loose_stats dummy;

	/*
	 * Performing an asynchronous rebuild on a database that is not
	 * thread-safe is weird, but not fatal.  Loudly warn, as this is
	 * probably a mistake!
	 *
	 * If the database is thread-safe but has only a single reference, this
	 * is also not what they intended: either they forgot to call sdbm_ref()
	 * or they forgot to create a separate thread.
	 */

	if (!sdbm_warn_if_not_separate(db, G_STRFUNC)) {
		s_warning("%s(): operation refused on SDBM \"%s\": %m",
			G_STRFUNC, sdbm_name(db));
		return -1;
	}

	return sdbm_rebuild_internal(db, TRUE, &dummy);
}

/**
 * Same as sdbm_rebuild_async() with statistics collection on the traversal.
 *
 * @param db	the database to rebuild
 * @param stats collect statistics on the loose traversal
 *
 * @return 0 if OK, -1 on failure.
 */
int
sdbm_rebuild_async_stats(DBM *db, struct sdbm_loose_stats *stats)
{
	if (!sdbm_warn_if_not_separate(db, G_STRFUNC)) {
		s_warning("%s(): operation refused on SDBM \"%s\": %m",
			G_STRFUNC, sdbm_name(db));
		return -1;
	}

	return sdbm_rebuild_internal(db, TRUE, stats);
}

/* vi: set ts=4 sw=4 cindent: */
