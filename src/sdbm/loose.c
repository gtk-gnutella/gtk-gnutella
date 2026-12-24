/*
 * sdbm - ndbm work-alike hashed database library
 *
 * Loose iterators.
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
#include "lru.h"
#include "pair.h"

#include "lib/array_util.h"
#include "lib/hset.h"
#include "lib/log.h"
#include "lib/pow2.h"
#include "lib/qlock.h"
#include "lib/stringify.h"
#include "lib/thread.h"
#include "lib/tm.h"
#include "lib/walloc.h"

#include "lib/override.h"		/* Must be the last header included */

#define LOOSE_RESTART_MAX	8	/* Max amount of times we reprocess a page */

#define LOOSE_PAGE_CHECK	64	/* Check elapsed time after so many pages */
#define LOOSE_SLEEP_MS		500	/* Time spent during voluntary sleeps */

#define LOOSE_PAGE_CHECK_MASK	(LOOSE_PAGE_CHECK - 1)

/*
 * A loose iterator is an iterator that is not strict: it can skip key/value
 * tuples, process the same tuple twice, or even a recently deleted tuple.
 * That is the price to pay, and the application must be ready to cope with
 * these unorthodox conditions.  In return, the iterator can run concurrently
 * in a separate thread and does not need to hold the lock on the database for
 * the whole duration.  Processing callbacks are invoked with an unlocked
 * database if we can afford it.
 *
 * Loose iterators require that the LRU feature be turned on in "tune.h" since
 * we rely on the cache wiring feature.
 */

#ifdef LRU

struct loose_type {
	bool deleting;		/* Whether we're traversing for deleting */
	sdbm_loose_guard_t guard;	/* Optional outer lock for locked callbacks */
	void *guard_arg;
	union {
		sdbm_cb_t cb;	/* Normal callback */
		sdbm_cbr_t cbr;	/* Removing callback */
	} u;
};

struct loose_vars {
	DBM *db;						/* Database we're processing */
	hset_t *seen;					/* Set used to track processed keys */
	struct loose_type *type;		/* Callback information */
	void *arg;						/* Additional callback argument */
	bool allkeys;					/* Make sure we do not skip any key */
	struct sdbm_loose_stats *stats;	/* Collected statistics */
	struct dbm_returns key;			/* Copied key */
	struct dbm_returns value;		/* Copied value */
};

/**
 * Deleted pair at index n in vector: need to update some of the offsets to
 * account for the removal of that pair.
 *
 * @param pv	the pair vector
 * @param pcnt	the amount of valid entries in the vector
 * @param n		the index within the vector of the removed entry
 */
static void
loose_deleted(struct sdbm_pair *pv, int pcnt, int n)
{
	uint removed;
	int i;

	g_assert(pv != NULL);
	g_assert(pcnt > 1);
	g_assert(n >= 0);
	g_assert(n < pcnt - 1);		/* Not the last entry */

	/*
	 * Due to the way key/value pairs are organized in the page (starting
	 * from the end of the page and moving back to the beginning), removing
	 * entry `n' does not affect the offsets of all the pairs that precede
	 * it in the array.
	 *
	 * All the offsets of the key/values that follow the removed pair need
	 * simply to be offset by ADDING the total storage length of the removed
	 * pair.
	 */

	removed = pv[n].klen + pv[n].vlen;	/* Total length in page */
	ARRAY_REMOVE(pv, n, pcnt);

	/* Start at index 'pcnt - 2' since we removed one item from pv[] */

	for (i = pcnt - 2; i >= n; i--) {
		struct sdbm_pair *p = &pv[i];

		p->koff += removed;		/* Move towards end of page */
		p->voff += removed;

		g_assert(p->koff + p->klen <= DBM_PBLKSIZ);
		g_assert(p->voff + p->vlen <= DBM_PBLKSIZ);
	}
}

/*
 * The outer lock must always be taken before the database lock and
 * released after it.  The page stays wired, but its contents may change.
 */
static void
loose_guard(struct loose_vars *v, bool lock)
{
	assert_sdbm_locked(v->db);
	g_assert(v->type->guard != NULL);

	sdbm_unsynchronize(v->db);
	(*v->type->guard)(lock, v->type->guard_arg);
	sdbm_synchronize(v->db);
}

/*
 * Refresh and validate a wired page after dropping the database lock.
 */
static bool
loose_refresh(struct loose_vars *v, const char *pag)
{
	ulong bad_pages = v->db->bad_pages;

	if (!lru_wired_refresh(v->db, pag)) {
		if (bad_pages != v->db->bad_pages)
			v->stats->malformed_pages++;
		else
			v->stats->unreadable_pages++;
		return FALSE;
	}
	if G_UNLIKELY(!sdbm_chkpage(pag)) {
		v->stats->malformed_pages++;
		return FALSE;
	}
	return TRUE;
}

/**
 * Process the page, loosely.
 *
 * @param v			common processing variables
 * @param pag		the wired page
 * @param num		the page number in the database
 * @param cnt		amount of key/value pairs in the page
 * @param mstamp	the initial modification stamp on the wired page
 *
 * @return the amount of callabacks invoked, and which did not return TRUE
 * in the deleting version.
 */
static size_t
loose_process(struct loose_vars *v,
	const char *pag, long num, int cnt, ulong mstamp)
{
	ulong cur_mstamp = mstamp;
	int cur_cnt = cnt;
	struct sdbm_pair *pv;
	size_t kept = 0, restarted = 0;
	int n;
	bool locked = v->allkeys;	/* Need to keep page locked to get all keys */

	assert_sdbm_locked(v->db);
	g_assert(pag != NULL);
	g_assert(cnt > 0);

	if (locked && v->type->guard != NULL) {
		loose_guard(v, TRUE);
		if (!loose_refresh(v, pag))
			goto release;
		cnt = paircount(pag);
		if (0 == cnt)
			goto release;
		cur_mstamp = lru_wired_mstamp(v->db, pag);
	}

	/*
	 * Read the whole page whilst we hold the lock, computing a vector that
	 * will describe each key and value as originally present.
	 *
	 * The key hash that is being computed there is a way for us to later
	 * detect which keys we have already processed, should the page be
	 * concurrently modified whilst we iterate over it.
	 */

	WALLOC_ARRAY(pv, cnt);
	cur_cnt = readpairv(v->db, pag, pv, cnt, TRUE);

	if (cur_cnt != cnt) {
		v->stats->malformed_pages++;
		/* Malformed page, should never happen */
		s_warning("%s(): sdbm \"%s\": skipping malformed page #%ld",
				G_STRFUNC, sdbm_name(v->db), num);
		goto done;
	}

	/*
	 * When they want all the keys, we need to keep the page locked to
	 * prevent concurrent updates whilst we process the page and avoid
	 * a key being processed twice.
	 */

	if (locked)
		v->stats->locked++;

restart:
	restarted++;

	/*
	 * Process each of the key/value pairs, skipping already processed keys
	 * based on their hash (which may be colliding, but that's OK since we
	 * are loosely processing each page).
	 */

	v->stats->traversals++;

	for (n = 0; n < cur_cnt; n++) {
		datum d, *key = NULL, *value = NULL;
		struct sdbm_pair *p = &pv[n];
		bool restart;
		uint khash = p->khash;

		g_assert(n >= 0 && n < cnt);	/* `cnt', the physical size of pv[] */

		/*
		 * If we restarted already, make sure we skip keys that we have
		 * already processed earlier.
		 */

		if G_UNLIKELY(
			restarted > 1 &&
			hset_contains(v->seen, uint_to_pointer(p->khash))
		) {
			v->stats->avoided++;
			continue;
		}

		/*
		 * Read the key, taking a private copy of the bits.
		 *
		 * This is critical for big keys (and values) because the data
		 * returned is held in a scratch buffer whose lifetime is up to
		 * the next request made on the database.
		 */

#ifdef BIGDATA
		if (p->kbig)
			v->stats->big_keys++;
#endif	/* BIGDATA */

		d = getnkey(v->db, pag, n + 1);
		key = sdbm_datum_copy(&d, &v->key);

		if G_UNLIKELY(key->dptr == NULL) {
			g_assert(0 == key->dsize);
			v->stats->unreadable_keys++;
			continue;
		}

		/*
		 * Read the value, same logic as code for the key above.
		 */

#ifdef BIGDATA
		if (p->vbig)
			v->stats->big_values++;
#endif	/* BIGDATA */

		d = getnval(v->db, pag, n + 1);
		value = sdbm_datum_copy(&d, &v->value);

		if G_UNLIKELY(value->dptr == NULL) {
			g_assert(0 == value->dsize);
			v->stats->unreadable_values++;
			continue;
		}

		/*
		 * We now have the key and the value, safely copied in a private
		 * buffer, ready to be processed.
		 */

		v->stats->items++;

		/*
		 * Relinquish lock before invoking the callback unless they want
		 * to see all the keys or we restarted too many times already
		 * and now proceed with the page locked at all times.
		 */

		if (!locked)
			sdbm_unsynchronize(v->db);

		if (v->type->deleting) {
			bool remove = (*v->type->u.cbr)(*key, *value, v->arg);

			/* Keep the lock from the modification check through deletion */

			if (!locked)
				sdbm_synchronize(v->db);

			if (remove) {
				v->stats->deletions++;
				if (cur_mstamp != lru_wired_mstamp(v->db, pag)) {
					/* Refuse deletion, page was modified when we lost the lock */
					kept++;
					v->stats->kept++;
					v->stats->deletion_refused++;
				} else if (-1 == sdbm_delete(v->db, *key)) {
					s_critical_once_per(LOG_PERIOD_SECOND,
						"%s(): sdbm \"%s\": cannot delete key on page #%ld: %m",
						G_STRFUNC, sdbm_name(v->db), num);
					v->stats->deletion_errors++;
				} else {
					/*
					 * Because we deleted the key, we modified the page.
					 * Update the expected modification stamp.
					 */

					cur_mstamp++;	/* Account for the deletion of the pair */

					/*
					 * We now have to update the vector unless we deleted
					 * the last pair we were supposed to process.
					 */

					if (n != cur_cnt - 1)
						loose_deleted(pv, cur_cnt, n);

					cur_cnt--;
					n--;
				}
			} else {
				kept++;
				v->stats->kept++;
			}
		} else {
			if (v->type->u.cb != NULL)
				(*v->type->u.cb)(*key, *value, v->arg);
			kept++;
			v->stats->kept++;

			if (!locked)
				sdbm_synchronize(v->db);
		}

		/*
		 * If we detect a mismatch in the wired page modification stamp,
		 * it means a concurrent update took place.  This is possible
		 * only if we released the lock on the database, naturally.
		 *
		 * We'll restart at the beginning, skipping keys we already
		 * processed based on their hash.
		 */

		restart = cur_mstamp != lru_wired_mstamp(v->db, pag);

		if G_UNLIKELY(restart) {
			if (locked) {
				/* Locked callbacks must not mutate the database themselves */
				s_warning("%s(): sdbm \"%s\": page #%ld changed during traversal",
					G_STRFUNC, sdbm_name(v->db), num);
				if (v->allkeys) {
					/* Cannot guarantee completeness after a locked mutation. */
					if (0 == v->stats->error)
						v->stats->error = EBUSY;
					break;
				}
			}

			/* Include the current key even when its vector entry was removed */
			hset_insert(v->seen, uint_to_pointer(khash));

			{
				int i;

				for (i = 0; i <= n; i++)
					hset_insert(v->seen, uint_to_pointer(pv[i].khash));
			}

			/*
			 * A busy page eventually requires locked callbacks even
			 * without DBM_F_ALLKEYS.  Take the outer lock before
			 * refreshing the page and rebuilding the pair vector.
			 */

			if G_UNLIKELY(!locked && restarted > LOOSE_RESTART_MAX) {
				if (v->type->guard != NULL)
					loose_guard(v, TRUE);
				locked = TRUE;
				v->stats->locked++;
			}

			/*
			 * We need to refresh the page, but we limit ourselves to the
			 * amount of key/value pairs that we had at the start of the
			 * processing.  It's a loose iteration anyway.
			 */

			if (!loose_refresh(v, pag))
				break;
			cur_cnt = readpairv(v->db, pag, pv, cnt, TRUE);
			if (cur_cnt != MIN(cnt, paircount(pag))) {
				v->stats->malformed_pages++;
				break;
			}
			cur_mstamp = lru_wired_mstamp(v->db, pag);

			if (1 == restarted)
				v->stats->restarted++;

			goto restart;
		}
	}

done:
	WFREE_ARRAY(pv, cnt);

release:
	assert_sdbm_locked(v->db);

	if (locked && v->type->guard != NULL)
		loose_guard(v, FALSE);
	else if (locked)
		sdbm_synchronize_yield(v->db);	/* Let other threads breathe */

	return kept;
}

/**
 * Compute current end of the database, accounting for possibly cached
 * pages that have not yet been flushed to disk..
 */
static fileoffset_t
loose_pagtail(const DBM *db)
{
	fileoffset_t pagtail, lrutail;

	assert_sdbm_locked(db);

	pagtail = lseek(db->pagf, 0L, SEEK_END);

	if (pagtail < 0)
		return -1;				/* Cannot determine end of database */

	lrutail = lru_tail_offset(db);

	if (lrutail > pagtail)
		pagtail = lrutail;		/* This is the true current DB end */

	return pagtail;
}

/**
 * Check whether the offset of the page number is before the end of the DB.
 */
static bool
loose_is_before_end(const DBM *db, long b, fileoffset_t *pagtail)
{
	fileoffset_t off = OFF_PAG(b);
	fileoffset_t tail;

	/*
	 * Re-update pagtail in case it changed (increased) since last time.
	 *
	 * Indeed, whilst iterating, ww may relinquish the lock on the database
	 * and it can grow on data updated (the size of the .pag file can never
	 * shrink during regular operations).
	 *
	 * Therefore we only need to recompute the given pagtail (as a side effect)
	 * when the offset of the page is already beyond the cuf-off value we had
	 * previously determined.
	 */

	if (off < *pagtail)
		return TRUE;

	tail = *pagtail = loose_pagtail(db);
	return tail >= 0 && off < tail;
}

/**
 * Perform loose iteration on the whole database, applying the callback
 * and optionally removing items when given a deleting callback.
 *
 * Flags can be any combination of:
 *
 * DBM_F_ALLKEYS	iterate on all keys, ensure we never miss one
 *
 * When DBM_F_ALLKEYS is set, the iteration will proceed with every page
 * locked, to prevent any concurrent updates.  This reduces concurrency
 * of course, but the lock is rotated after each page was processed.
 *
 * @param db		the database
 * @param type		callaback to invoke and its type (deleting or plain)
 * @param arg		additional callback argument
 * @param flags		operating flags, see above
 * @param stats		statistics to collect
 * @param caller	calling routine, for warnings
 *
 * @return the amount of callabacks invoked, and which did not return TRUE
 * in the deleting version.
 */
static size_t
loose_iterate(DBM *db, struct loose_type *type, void *arg, int flags,
	struct sdbm_loose_stats *stats, const char *caller)
{
	fileoffset_t pagtail;
	long b;
	size_t n = 0;
	struct loose_vars v;
	int supported = DBM_F_ALLKEYS;
	tm_t last_check;

	g_assert_log(0 == (flags & ~supported),
		"%s(): unsupported flags given: 0x%x (only supports 0x%x)",
		G_STRFUNC, flags, supported);

	if G_UNLIKELY(sdbm_is_locked(db)) {
		s_carp("%s(): SDBM \"%s\" is already locked, why loosely iterating?",
			G_STRFUNC, sdbm_name(db));
	}

	ZERO(stats);
	ZERO(&v);
	v.db = db;
	v.seen = hset_create(HASH_KEY_SELF, 0);
	v.type = type;
	v.arg = arg;
	v.allkeys = booleanize(flags & DBM_F_ALLKEYS);
	v.stats = stats;

	/*
	 * Performing a loose iteration on a database that is not thread-safe
	 * is weird, but not fatal.  Loudly warn, as this is probably a mistake!
	 *
	 * If the database is thread-safe but has only a single reference, this
	 * is also not what they intended: either they forgot to call sdbm_ref()
	 * or they forgot to create a separate thread.
	 */

	sdbm_warn_if_not_separate(db, caller);

	sdbm_synchronize(db);

	if (db->flags & DBM_BROKEN) {
		stats->error = ESTALE;
		goto done;
	}

	if G_UNLIKELY(NULL == db->cache)
		lru_init(db);

	db->loose_iterators++;

	/*
	 * Start at page 0, skipping any page we can't read.
	 */

	tm_now_exact(&last_check);
	pagtail = loose_pagtail(db);

	for (b = 0; pagtail >= 0 && loose_is_before_end(db, b, &pagtail); b++) {
		ulong mstamp;
		ulong bad_pages = db->bad_pages;
		const char *pag = lru_wire(db, b, &mstamp);

		if G_LIKELY(pag != NULL) {
			int cnt;
			tm_t now;
			time_delta_t elapsed;

			stats->pages++;
			if G_UNLIKELY(!sdbm_chkpage(pag)) {
				stats->malformed_pages++;
				goto unwire;
			}
			cnt = paircount(pag);

			if G_LIKELY(0 == cnt) {
				stats->empty++;
			} else {
				n += loose_process(&v, pag, b, cnt, mstamp);
				hset_clear(v.seen);
			}

			/*
			 * Monitor elapsed time every second, and if the elapsed time
			 * actually jumps higher than 1.2 seconds, then we are probably
			 * running on a heavily loaded system, so yield processing to
			 * other threads for some time.
			 *
			 * We also attempt to rotate the lock every LOOSE_PAGE_CHECK
			 * pages to avoid blocking other threads willing to access
			 * this database for too long.
			 */

			STATIC_ASSERT(IS_POWER_OF_2(LOOSE_PAGE_CHECK));

			if (0 != (b & LOOSE_PAGE_CHECK_MASK))
				goto unwire;		/* Avoid too much inner indent */

			sdbm_synchronize_yield(db);	/* Rotate lock if needed */

			tm_now_exact(&now);
			elapsed = tm_elapsed_ms(&now, &last_check);

			if (elapsed > 1000) {
				sdbm_unsynchronize(db);

				last_check = now;		/* struct copy */

				/*
				 * The 200ms extra to process LOOSE_PAGE_CHECK pages is
				 * completely arbitrary!  Also jumping from 900ms elapsed
				 * to over 1200ms may be the result of the lock rotation
				 * made above: once relinquished, it can be a while until we
				 * can get the lock back.  But that would indicate the database
				 * is really actively accessed in other threads, a reason to
				 * further slow down our concurrent processing.
				 *
				 * NB: we don't need the SDBM lock to update the stats because
				 * each traversal owns its statistics structure.
				 */

				if (elapsed > 1200) {
					/*
					 * Processing taking time, let others breathe by suspending
					 * this thread for a little bit of time.
					 */

					stats->thread_sleeps++;	/* Don't need SDBM lock */
					thread_sleep_ms(LOOSE_SLEEP_MS);
				} else {
					/*
					 * No particular stress, however relinquish the thread
					 * running slot every second, just in case.
					 */

					stats->thread_yields++;	/* Don't need SDBM lock */
					thread_yield();
				}

				sdbm_synchronize(db);
			}

			/* FALL THROUGH */

		unwire:
			/*
			 * Only need to unwire if wiring was successful, i.e. when it
			 * did not return NULL.
			 */

			lru_unwire(db, pag);
		} else if (bad_pages != db->bad_pages) {
			stats->malformed_pages++;
		} else {
			stats->unreadable_pages++;
		}
		if (stats->error != 0)
			break;
	}

	if (pagtail < 0 && 0 == stats->error)
		stats->error = errno != 0 ? errno : EIO;

	g_assert(db->loose_iterators > 0);
	db->loose_iterators--;

done:
	sdbm_unsynchronize(db);

	hset_free_null(&v.seen);
	sdbm_return_free(&v.key);
	sdbm_return_free(&v.value);

	if (stats->error != 0)
		errno = stats->error;

	return n;
}

/**
 * Loosely iterate on the whole database, applying callback on each item
 * and report traversal statistics.
 *
 * If the callback is NULL, the database is still traversed to count items.
 *
 * Flags can be any combination of:
 *
 * DBM_F_ALLKEYS	iterate on all keys, ensure we never miss one
 *
 * @param db	the database on which we're iterating
 * @param flags	operating flags, see above
 * @param cb	the callback to invoke on each DB entry
 * @param arg	additional opaque argument passed to the callback
 * @param stats	collect statistics on the loose traversal
 *
 * @return the amount of entries seen in the database.
 */
size_t
sdbm_loose_foreach_stats(DBM *db, int flags, sdbm_cb_t cb, void *arg,
	struct sdbm_loose_stats *stats)
{
	struct loose_type type;

	sdbm_check(db);
	g_assert(stats != NULL);

	type.guard = NULL;
	type.deleting = FALSE;
	type.u.cb = cb;

	return loose_iterate(db, &type, arg, flags, stats, G_STRFUNC);
}

/**
 * Loosely iterate on the whole database, applying callback on each item.
 *
 * If the callback is NULL, the database is still traversed to count items.
 *
 * Flags can be any combination of:
 *
 * DBM_F_ALLKEYS	iterate on all keys, ensure we never miss one
 *
 * @param db	the database on which we're iterating
 * @param flags	operating flags, see above
 * @param cb	the callback to invoke on each DB entry
 * @param arg	additional opaque argument passed to the callback
 *
 * @return the amount of callback invocations made
 */
size_t
sdbm_loose_foreach(DBM *db, int flags, sdbm_cb_t cb, void *arg)
{
	struct sdbm_loose_stats stats;

	return sdbm_loose_foreach_stats(db, flags, cb, arg, &stats);
}

/**
 * Loosely iterate on the whole database, applying callback on each item,
 * removing each entry where the callback returns TRUE, and reporting
 * statistics on the traversal.
 *
 * Flags can be any combination of:
 *
 * DBM_F_ALLKEYS	iterate on all keys, ensure we never miss one
 *
 * @param db	the database on which we're iterating
 * @param flags	operating flags, see above
 * @param cb	the callback to invoke on each DB entry
 * @param arg	additional opaque argument passed to the callback
 * @param stats	collect statistics on the loose traversal
 *
 * @return the amount of callback invocations made where the callback did not
 * return TRUE.
 */
size_t
sdbm_loose_foreach_remove_stats(DBM *db, int flags, sdbm_cbr_t cb, void *arg,
	struct sdbm_loose_stats *stats)
{
	struct loose_type type;

	sdbm_check(db);
	g_assert(cb != NULL);
	g_assert(stats != NULL);

	type.guard = NULL;
	type.deleting = TRUE;
	type.u.cbr = cb;

	return loose_iterate(db, &type, arg, flags, stats, G_STRFUNC);
}

/**
 * Loosely iterate on the whole database, applying callback on each item,
 * removing each entry where the callback returns TRUE.
 *
 * Flags can be any combination of:
 *
 * DBM_F_ALLKEYS	iterate on all keys, ensure we never miss one
 *
 * @param db	the database on which we're iterating
 * @param flags	operating flags, see above
 * @param cb	the callback to invoke on each DB entry
 * @param arg	additional opaque argument passed to the callback
 *
 * @return the amount of callback invocations made where the callback did not
 * return TRUE.
 */
size_t
sdbm_loose_foreach_remove(DBM *db, int flags, sdbm_cbr_t cb, void *arg)
{
	struct sdbm_loose_stats stats;

	return sdbm_loose_foreach_remove_stats(db, flags, cb, arg, &stats);
}

#else	/* !LRU */

/*
 * No LRU support, redirect to the strict iterators, with warning.
 */

size_t
sdbm_loose_foreach_stats(DBM *db, int flags, sdbm_cb_t cb, void *arg,
	struct sdbm_loose_stats *stats)
{
	(void) flags;
	ZERO(stats);
	s_carp_once("%s(): no LRU cache support, using strict iterator", G_STRFUNC);
	return sdbm_foreach(db, DBM_F_SKIP, cb, arg);
}

size_t
sdbm_loose_foreach(DBM *db, int flags, sdbm_cb_t cb, void *arg)
{
	(void) flags;
	s_carp_once("%s(): no LRU cache support, using strict iterator", G_STRFUNC);
	return sdbm_foreach(db, DBM_F_SKIP, cb, arg);
}

size_t
sdbm_loose_foreach_remove_stats(DBM *db, int flags, sdbm_cbr_t cb, void *arg,
	struct sdbm_loose_stats *stats)
{
	(void) flags;
	ZERO(stats);
	s_carp_once("%s(): no LRU cache support, using strict iterator", G_STRFUNC);
	return sdbm_foreach_remove(db, DBM_F_SKIP, cb, arg);
}

size_t
sdbm_loose_foreach_remove(DBM *db, int flags, sdbm_cbr_t cb, void *arg)
{
	(void) flags;
	s_carp_once("%s(): no LRU cache support, using strict iterator", G_STRFUNC);
	return sdbm_foreach_remove(db, DBM_F_SKIP, cb, arg);
}

#endif	/* LRU */

/**
 * Like the loose iterators with statistics.
 *
 * Supply exactly one callback ("cb" or "cbr", which will define
 * whether we're iterating for processing or for removing).
 *
 * If we have to invoke the callback  with the database locked, bracket
 * the locked section with guard(TRUE, guard_arg) and guard(FALSE, guard_arg).
 * The guard itself is always invoked with the database unlocked.
 */
size_t
sdbm_loose_foreach_guarded(DBM *db, int flags, sdbm_cb_t cb, sdbm_cbr_t cbr,
	void *arg, struct sdbm_loose_stats *stats,
	sdbm_loose_guard_t guard, void *guard_arg)
{
#ifdef LRU
	struct loose_type type;
#else
	size_t n;
#endif

	sdbm_check(db);
	g_assert(stats != NULL);
	g_assert((cb != NULL) != (cbr != NULL));
#ifdef THREADS
	g_assert(NULL == guard || !sdbm_is_locked(db));
#endif

#ifdef LRU
	type.guard = guard;
	type.guard_arg = guard_arg;
	type.deleting = cbr != NULL;
	if (type.deleting)
		type.u.cbr = cbr;
	else
		type.u.cb = cb;

	return loose_iterate(db, &type, arg, flags, stats, G_STRFUNC);
#else
	/* Without LRU the loose iterators use a single locked cursor. */
	s_carp_once("%s(): no LRU cache support, using strict iterator", G_STRFUNC);
	if (guard != NULL)
		(*guard)(TRUE, guard_arg);
	if (cbr != NULL)
		n = sdbm_loose_foreach_remove_stats(db, flags, cbr, arg, stats);
	else
		n = sdbm_loose_foreach_stats(db, flags, cb, arg, stats);
	if (guard != NULL)
		(*guard)(FALSE, guard_arg);
	return n;
#endif
}

/* vi: set ts=4 sw=4 cindent: */
