/*
 * Copyright (c) 2014-2015 Raphael Manfredi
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
 *      59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *----------------------------------------------------------------------
 */

/**
 * @ingroup lib
 * @file
 *
 * User locks (recursive or not).
 *
 * This locking layer is meant to be used for long-lasting user locks, such
 * as locks on database records or cache items.  They can be grabbed under
 * the protection of lower-level locks (spinlocks, mutexes, etc...) without
 * fear of deadlocks or assertion failures due to un-ordered lock release.
 *
 * Indeed, user locks are NOT registered in the per-thread lock lists from
 * our thread runtime.
 *
 * They are managed separately and can even be released out-of-oder by a given
 * thread if necessary.  Deadlock protection is assured by having each thread
 * check, whenever it needs to sleep waiting for a lock, whether it is holding
 * locks that another thread is sleeping for whilst holding the lock we want.
 *
 * All the user locks held by a thread are reclaimed when that thread exits.
 *
 * User locks are implemented on top of hidden qlocks: they need to be hidden
 * to allow out-of-order releases of other low-level locks and this is fine
 * since we perform our own deadlock detection and bookkeeping.
 *
 * Deadlock detection is performed by detecting whether the dependency graph
 * between threads (if thread i waits for a lock already owned by thread j then
 * thread i depends on thread j completing its work first) contains a cycle.
 * When there is no cycle, we can schedule threads so that all the dependencies
 * are satisfied, but a cycle means a deadlock.
 *
 * Cycle detection is done by issuing a topological sort of the waiting graph.
 * If we can perform the sort, then there is no cycle and therefore no deadlock.
 *
 * Internally, we maintain a per-thread structure indicating the lock on which
 * we are waiting.
 *
 * Globally, we also record in a hash table the origin of all the locks being
 * currently held by threads (lock => thread association) and maintain the total
 * amount of locks being waited for to optimize deadlock detection: if nobody
 * waits on anything (the likely scenario when there is little contention),
 * a thread waiting for a lock cannot cause a deadlock.
 *
 * @author Raphael Manfredi
 * @date 2014-2015
 */

#include "common.h"

#include "usrlock.h"

#include "atomic.h"
#include "hset.h"
#include "htable.h"
#include "once.h"
#include "qlock.h"
#include "spinlock.h"
#include "stringify.h"		/* For compact_time() */
#include "thread.h"
#include "tm.h"
#include "walloc.h"
#include "xmalloc.h"

#include "override.h"			/* Must be the last header included */

enum usrlock_magic { USRLOCK_MAGIC = 0x1010db8d };

/**
 * A user lock.
 */
struct usrlock {
	enum usrlock_magic magic;	/**< Magic number */
	int waiters;				/**< Registered threads waiting for this lock */
	time_t ltime;				/**< Lock time */
	qlock_t lock;				/**< The lock itself */
};

static inline void
usrlock_check(const struct usrlock * const u)
{
	g_assert(u != NULL);
	g_assert(USRLOCK_MAGIC == u->magic);
}

enum usrlock_track_magic { USRLOCK_TRACK_MAGIC = 0x7558e65c };

/**
 * Per-thread structure keeping track of locks held and being waited-for.
 */
struct usrlock_track {
	enum usrlock_track_magic magic;	/**< Magic number */
	uint stid;						/**< Thread ID to which this belongs */
	hset_t *owned;					/**< Owned locks */
	/* Next 3 fields always handled from a "waiting" critical section */
	usrlock_t *waiting;				/**< Lock we're waiting for, or NULL */
	const char *file;				/**< File where we're waiting from */
	unsigned line;					/**< Line where we're waiting from */
};

static inline void
usrlock_track_check(const struct usrlock_track * const ust)
{
	g_assert(ust != NULL);
	g_assert(USRLOCK_TRACK_MAGIC == ust->magic);
}

/**
 * Table holding one "struct usrlock_track" per thread using user locks.
 */
struct usrlock_track *usrlock_threads[THREAD_MAX];

/**
 * Hash table recording all the locks owned by threads.
 * The key is the lock, the value is a the owning thread ID + 1 (to avoid 0).
 */
static htable_t *usrlock_locks;

/**
 * Amount of threads waiting for a lock.
 */
size_t usrlock_waiting;

/**
 * Global locks protecting access to our internal data structures.
 */
static spinlock_t usrlock_threads_lock = SPINLOCK_INIT;
static spinlock_t usrlock_waiting_lock = SPINLOCK_INIT;

#define USRLOCK_THREADS_LOCK	spinlock(&usrlock_threads_lock)
#define USRLOCK_THREADS_UNLOCK	spinunlock(&usrlock_threads_lock)
#define USRLOCK_THREADS_IS_HELD	spinlock_is_held(&usrlock_threads_lock)

#define USRLOCK_WAITING_LOCK	spinlock(&usrlock_waiting_lock)
#define USRLOCK_WAITING_UNLOCK	spinunlock(&usrlock_waiting_lock)
#define USRLOCK_WAITING_IS_HELD	spinlock_is_held(&usrlock_waiting_lock)

static once_flag_t usrlock_inited;

/**
 * Initialize the user lock layer, once.
 */
static void G_COLD
usrlock_init_once(void)
{
	g_assert(NULL == usrlock_locks);

	usrlock_locks = htable_create(HASH_KEY_SELF, 0);
}

/**
 * @return descriptive string for the user lock.
 */
const char *
usrlock_type(const usrlock_t *u)
{
	usrlock_check(u);

	switch (u->lock.magic) {
	case QLOCK_PLAIN_MAGIC:		return "plain usrlock";
	case QLOCK_RECURSIVE_MAGIC:	return "recursive usrlock";
	case QLOCK_DESTROYED:		return "DESTROYED usrlock";
	}
	g_assert_not_reached();
}

/**
 * @return whether the user lock is owned by the current thread.
 */
bool
usrlock_is_owned(const usrlock_t *u)
{
	usrlock_check(u);

	return qlock_is_owned(&u->lock);
}

/**
 * @return whether the user lock is held by some thread.
 */
bool
usrlock_is_held(const usrlock_t *u)
{
	usrlock_check(u);

	return qlock_is_held(&u->lock);
}

/**
 * @return whether the user lock is busy: held or being waited for.
 */
bool
usrlock_is_busy(const usrlock_t *u)
{
	usrlock_check(u);

	return atomic_int_get(&u->waiters) != 0 || qlock_is_held(&u->lock);
}

/**
 * Check whether current thread holds the user lock and at which depth.
 *
 * @return the depth at which the lock is held, 0 if not owned.
 */
size_t
usrlock_depth(const usrlock_t *u)
{
	usrlock_check(u);

	return qlock_depth(&u->lock);
}

/**
 * @return the thread ID of the lock owner, THREAD_INVALID if lock is free.
 */
unsigned
usrlock_owner(const usrlock_t *u)
{
	usrlock_check(u);

	return qlock_owner(&u->lock);
}

/**
 * Get the time at which the lock was obtained, regardless of whether the lock
 * is owned by the current thread.
 *
 * @return locking time, 0 if lock is not currently locked.
 */
time_t
ussrlock_locktime(const usrlock_t *u)
{
	usrlock_check(u);

	/*
	 * If we own the lock, then we can safely read the lock time and
	 * get a consistent value.
	 */

	if (qlock_is_owned(&u->lock))
		return u->ltime;

	/*
	 * Since we do not own the lock, we need a memory barrier before
	 * reading the lock time to get a consistent value.
	 */

	atomic_mb();
	return u->ltime;
}

/**
 * Create a plain (spinlock-like) user lock.
 *
 * @return a new user lock.
 */
usrlock_t *
usrlock_plain_create(void)
{
	usrlock_t *u;

	WALLOC0(u);
	u->magic = USRLOCK_MAGIC;
	qlock_plain_init(&u->lock);

	return u;
}

/**
 * Create a recursive (mutex-like) user lock.
 *
 * @return a new user lock.
 */
usrlock_t *
usrlock_recursive_create(void)
{
	usrlock_t *u;

	WALLOC0(u);
	u->magic = USRLOCK_MAGIC;
	qlock_recursive_init(&u->lock);

	return u;
}

/**
 * Convenience routine to atomically create a lock and lock it.
 *
 * If the lock is created, its location is stored in u_ptr.
 *
 * @param u_ptr		pointer to the place where we store the lock
 * @param recursive	whether to create a recursive lock
 * @param file		file where locking is happening
 * @param line		line where locking is happening
 *
 * @return the result of usrlock_lock() on the lock.
 */
usrlock_status_t
usrlock_create_grab_from(usrlock_t **u_ptr, bool recursive,
	const char *file, unsigned line)
{
	usrlock_t *u = *u_ptr;

	if G_UNLIKELY(NULL == u) {
		static spinlock_t usrlock_create_lock = SPINLOCK_INIT;

		spinlock(&usrlock_create_lock);
		if (NULL == (u = *u_ptr)) {
			*u_ptr = u = recursive ?
				usrlock_recursive_create() : usrlock_plain_create();
		}
		spinunlock(&usrlock_create_lock);
	}

	return usrlock_grab_from(u, file, line);
}

/**
 * Hash table iterator to dump locks held by a given thread.
 */
static void
usrlock_dump_held(const void *key, void *value, void *udata)
{
	usrlock_t *u = deconstify_pointer(key);

	usrlock_check(u);

	if (value == udata) {
		s_info("H %p %s%s since %s",
			u, usrlock_type(u), qlock_origin(&u->lock),
			compact_time(delta_time(tm_time(), u->ltime)));
	}
}

/**
 * Dump locks held by the thread whose ID is given, in random order.
 *
 * @param stid		the thread for which we want to dump locks
 */
static void
usrlock_thread_dump(unsigned stid)
{
	struct usrlock_track *ust;

	g_assert(USRLOCK_WAITING_IS_HELD);
	g_assert(USRLOCK_THREADS_IS_HELD);

	ust = usrlock_threads[stid];

	usrlock_track_check(ust);
	g_assert(ust->stid == stid);

	s_info("set of locks held %sby %s:",
		ust->waiting != NULL ? "and waited for " : "", thread_id_name(stid));

	htable_foreach(usrlock_locks, usrlock_dump_held, uint_to_pointer(stid + 1));

	if (ust->waiting != NULL) {
		s_info("W %p %s from %s:%u", ust->waiting,
			usrlock_type(ust->waiting), ust->file, ust->line);
	}
}

struct usrlock_outsiders {
	uint value[THREAD_MAX];
	uint count;
	uint removed;
};

/**
 * Hash table iterator to strip from the precursors table the removed outsider.
 *
 * Keys for which the value was the removed outsider become outsiders and are
 * appended to the set of outsiders (since they no longer have any predecessor).
 */
static bool
usrlock_precursor_strip(const void *key, void *value, void *data)
{
	struct usrlock_outsiders *outsiders = data;

	if G_UNLIKELY(pointer_to_uint(value) == outsiders->removed) {
		g_assert(outsiders->count < N_ITEMS(outsiders->value));
		outsiders->value[outsiders->count++] = pointer_to_uint(key);
		return TRUE;
	}

	return FALSE;
}

/**
 * Hash table iterator to dump all the locks (owned and waited for) for
 * the remaining entries in the precursors table after the topological sort.
 */
static void
usrlock_precursor_dump(const void *key, void *value, void *unused_data)
{
	uint waiting_id = pointer_to_uint(key) - 1;
	uint owner_id = pointer_to_uint(value) - 1;
	char *owner;

	(void) unused_data;

	owner = xstrdup(thread_id_name(owner_id));
	s_info("%s is waiting for %s:", thread_id_name(waiting_id), owner);
	xfree(owner);

	usrlock_thread_dump(waiting_id);
}

/**
 * Would waiting for the lock create a deadlock condition?
 *
 * @param u		the user lock we would like to wait for
 *
 * @return TRUE if waiting for the lock would create a deadlock
 */
static bool
usrlock_would_deadlock(const usrlock_t *u)
{
	size_t i;
	unsigned stid = thread_small_id();
	struct usrlock_track *ut = usrlock_threads[stid];
	bool deadlock = FALSE;
	htable_t *precursors = NULL;
	struct usrlock_outsiders outsiders;

	g_assert(USRLOCK_WAITING_IS_HELD);

	if G_UNLIKELY(NULL == ut)
		return FALSE;			/* Current thread never grabbed a lock */

	if G_LIKELY(NULL == usrlock_locks || 0 == htable_count(usrlock_locks))
		return FALSE;			/* Nobody is owning anything */

	usrlock_track_check(ut);
	g_assert(ut->stid == stid);

	/*
	 * If the lock is plain and we already own it, that's a deadlock cause!
	 */

	if G_UNLIKELY(
		qlock_is_plain(&u->lock) &&
		uint_to_pointer(stid + 1) == htable_lookup(usrlock_locks, u)
	) {
		s_critical("%s(): waiting for %s %p from %s "
			"would deadlock since we already own it",
			G_STRFUNC, usrlock_type(u), u, thread_name());

		USRLOCK_THREADS_LOCK;		/* Required by usrlock_thread_dump() */
		usrlock_thread_dump(stid);
		USRLOCK_THREADS_UNLOCK;

		return TRUE;
	}

	if G_LIKELY(0 == usrlock_waiting)
		return FALSE;			/* Nobody is waiting on any lock */

	/*
	 * Deadlock detection works by doing a topological sort of the waiting
	 * graph: there is an oriented edge Tj -> Ti if thread #i is waiting
	 * for a lock currently owned by thread #j.  It means Tj must run before
	 * Ti can.
	 *
	 * If we cannot terminate the topological sort, it means there is a cycle,
	 * which represents the deadlocking threads.
	 *
	 * Because a thread can only wait on one single user lock at a time, the
	 * topological sort can be made extremely efficient: each thread can have
	 * one immediate precursor at most (the one holding the lock we want)!
	 */

	ZERO(&outsiders);

	USRLOCK_THREADS_LOCK;

	ut->waiting = deconstify_pointer(u);	/* Going to wait for that lock */

	for (i = 0; i < N_ITEMS(usrlock_threads); i++) {
		struct usrlock_track *ust = usrlock_threads[i];
		void *owner;

		if G_LIKELY(NULL == ust)
			continue;

		usrlock_track_check(ust);
		g_assert(ust->stid == i);

		/*
		 * Threads waiting for nothing are outsiders: they have no
		 * precursor and can run immediately.
		 *
		 * We skip outsiders with no locks, since they don't influence
		 * the cycle detection.
		 *
		 * We use the same convention for outsiders thread IDs as we use
		 * for storing IDs in the usrlock_locks table, for consistency:
		 * we add 1 to the actual ID to avoid storing 0 (which would be
		 * a NULL value in the usrlock_locks hash table).
		 */

		if G_LIKELY(NULL == ust->waiting) {
			if (hset_count(ust->owned) != 0) {
				g_assert(outsiders.count < N_ITEMS(outsiders.value));
				outsiders.value[outsiders.count++] = i + 1;
			}
			continue;
		}

		/*
		 * We found a thread waiting on some lock.
		 *
		 * If nobody is owning the lock presently, it means that thread
		 * can wake up and run immediately, hence it is an outsider.
		 */

		owner = htable_lookup(usrlock_locks, ust->waiting);

		if G_UNLIKELY(NULL == owner) {
			g_assert(outsiders.count < N_ITEMS(outsiders.value));
			outsiders.value[outsiders.count++] = i + 1;
			continue;
		} else {
			unsigned oid;		/* Owning thread ID */
			/*
			 * We have found a dependency between thread i and the owner
			 * of the lock, hence we are going to need the precursors
			 * table to record the graph.
			 */

			oid = pointer_to_uint(owner) - 1;

			g_assert(oid != i);		/* Necessarily a spinlock, trapped above */

			if G_UNLIKELY(NULL == precursors)
				precursors = htable_create(HASH_KEY_SELF, 0);

			htable_insert(precursors, uint_to_pointer(i + 1), owner);
		}
	}

	ut->waiting = NULL;		/* But not waiting yet */

	/*
	 * If we did not create the precursors table, there's nothing to
	 * sort and therefore no deadlock.
	 */

	if G_LIKELY(NULL == precursors)
		goto done;

	/*
	 * Remove all the outsiders, updating the precursors.
	 */

	while (outsiders.count != 0) {
		outsiders.removed = outsiders.value[--outsiders.count];
		htable_foreach_remove(precursors, usrlock_precursor_strip, &outsiders);
	}

	/*
	 * At this stage, if there are items in the precursors table, they are
	 * part of one cycle, at least.
	 */

	if G_UNLIKELY(htable_count(precursors) != 0) {
		deadlock = TRUE;

		s_critical("%s(): waiting for %s %p from %s would deadlock",
			G_STRFUNC, usrlock_type(u), u, thread_name());

		s_info("dumping lock stack of involved threads:");
		htable_foreach(precursors, usrlock_precursor_dump, NULL);
		s_info("end of involved threads.");
	}

	htable_free_null(&precursors);

done:
	USRLOCK_THREADS_UNLOCK;

	return deadlock;
}

/**
 * Hset iterator to forcefuly release a user lock at thread exit time.
 */
static void
usrlock_cleanup(const void *data, void *unused_udata)
{
	usrlock_t *u = deconstify_pointer(data);

	usrlock_check(u);
	(void) unused_udata;

	s_warning("%s(): releasing %s %p in %s",
		G_STRFUNC, usrlock_type(u), u, thread_name());

	usrlock_ungrab_from(u, USRLOCK_WHERE);
}

/**
 * Release userlock tracking structure.
 *
 * This releases any user lock held by the thread and then frees the structure.
 */
static void
usrlock_track_release(struct usrlock_track *ust)
{
	usrlock_track_check(ust);

	hset_foreach(ust->owned, usrlock_cleanup, NULL);
	hset_free_null(&ust->owned);
	WFREE(ust);
}

/**
 * Thread exit callback invoked to cleanup the usrlock_track structure.
 */
static void
usrlock_track_reclaim(const void *value, void *ctx)
{
	struct usrlock_track *ust = ctx;
	unsigned stid = thread_small_id();

	(void) value;		/* Thread exit value, ignored here */

	usrlock_track_check(ust);
	g_assert(ust->stid == stid);

	g_assert_log(NULL == ust->waiting,
		"%s(): %s cannot be exiting whilst waiting for %s %p",
		G_STRFUNC, thread_name(), usrlock_type(ust->waiting), ust->waiting);

	USRLOCK_THREADS_LOCK;
	if (ust != usrlock_threads[stid])
		ust = NULL;
	else
		usrlock_threads[stid] = NULL;
	USRLOCK_THREADS_UNLOCK;

	if G_UNLIKELY(NULL == ust) {
		s_carp("%s(): reclaiming invalid usrlock tracking struct for %s",
			G_STRFUNC, thread_name());
	} else {
		usrlock_track_release(ust);
	}
}

/**
 * Create a new usrlock_track structure for the current thread.
 *
 * This structure is automatically reclaimed when the thread exits, and all
 * the usrlocks it helds at that time are released.
 *
 * @param stid		small thread ID of current thread
 *
 * @return the create structure to use for the current thread.
 */
static struct usrlock_track *
usrlock_track_create(unsigned stid)
{
	struct usrlock_track *ust;

	g_assert(USRLOCK_THREADS_IS_HELD);
	g_assert(stid < N_ITEMS(usrlock_threads));
	g_assert(NULL == usrlock_threads[stid]);

	WALLOC0(ust);
	ust->magic = USRLOCK_TRACK_MAGIC;
	ust->stid = stid;
	ust->owned = hset_create(HASH_KEY_SELF, 0);

	/*
	 * Although the set is in a thread-private structure, it will be
	 * concurrently accessed by the thread and by other threads through
	 * usrlock_would_deadlock().  Hence it must be made thread-safe.
	 */

	hset_thread_safe(ust->owned);

	/*
	 * Record structure for the current thread and make sure it will be
	 * automatically reclaimed at thread exit time.
	 */

	usrlock_threads[stid] = ust;
	thread_atexit(usrlock_track_reclaim, ust);

	return ust;
}

/**
 * Get the thread-specific usrlock_track structure for the current thread.
 *
 * @return the create structure to use for the current thread.
 */
static struct usrlock_track *
usrlock_track_get(void)
{
	struct usrlock_track *ust;
	unsigned stid = thread_small_id();

	g_assert(stid < N_ITEMS(usrlock_threads));

	USRLOCK_THREADS_LOCK;

	ust = usrlock_threads[stid];

	if G_UNLIKELY(NULL == ust)
		ust = usrlock_track_create(stid);

	USRLOCK_THREADS_UNLOCK;

	usrlock_track_check(ust);
	g_assert(ust->stid == stid);

	return ust;
}

/**
 * Record that we are waiting for a lock.
 */
static void
usrlock_waiting_insert(usrlock_t *u, const char *file, unsigned line)
{
	struct usrlock_track *ust;

	g_assert(USRLOCK_WAITING_IS_HELD);

	ONCE_FLAG_RUN(usrlock_inited, usrlock_init_once);

	/*
	 * We own the "waiting" lock, we can safely update the waiting fields.
	 */

	usrlock_waiting++;

	ust = usrlock_track_get();
	g_assert(NULL == ust->waiting);

	ust->waiting = u;
	atomic_int_inc(&u->waiters);
	ust->file = file;
	ust->line = line;
}

/**
 * Remove lock waiting indication for the thread.
 */
static void
usrlock_waiting_remove(struct usrlock_track *ust)
{
	usrlock_t *u = ust->waiting;
	uint waiters;

	usrlock_check(u);

	waiters = atomic_int_dec(&u->waiters);
	g_assert(waiters > 0);

	USRLOCK_WAITING_LOCK;

	g_assert(usrlock_waiting != 0);

	usrlock_waiting--;

	/*
	 * Clear the waiting condition under the protection of the waiting lock
	 * to avoid races with usrlock_would_deadlock().
	 */

	ust->waiting = NULL;

	USRLOCK_WAITING_UNLOCK;
}

/**
 * Register that lock was taken by the current thread.
 */
static void
usrlock_register(usrlock_t *u)
{
	struct usrlock_track *ust;
	size_t depth;

	ONCE_FLAG_RUN(usrlock_inited, usrlock_init_once);

	ust = usrlock_track_get();

	if G_UNLIKELY(ust->waiting != NULL) {
		g_assert_log(u == ust->waiting,
			"%s(): %s %p was grabbed but %s was waiting for %s %p",
			G_STRFUNC, usrlock_type(u), u, thread_name(),
			usrlock_type(ust->waiting), ust->waiting);

		usrlock_waiting_remove(ust);
	}

	depth = qlock_depth(&u->lock);
	g_assert(depth != 0);		/* Lock is held by current thread! */

	if (1 == depth) {
		hset_insert(ust->owned, u);
		u->ltime = tm_time();

		USRLOCK_WAITING_LOCK;

		g_assert_log(!htable_contains(usrlock_locks, u),
			"%s(): %s %p was acquired by %s but found to be owned by %s",
			G_STRFUNC, usrlock_type(u), u, thread_name(),
			thread_id_name(
				pointer_to_uint(htable_lookup(usrlock_locks, u)) - 1));

		htable_insert(usrlock_locks, u, uint_to_pointer(ust->stid + 1));
		USRLOCK_WAITING_UNLOCK;
	}
}

/**
 * Lock is being released by the current thread, unregister it.
 */
static void
usrlock_unregister(usrlock_t *u)
{
	struct usrlock_track *ust;
	size_t depth;

	ust = usrlock_track_get();

	g_assert_log(NULL == ust->waiting,
		"%s(): %s %p is being released, yet %s is waiting for %s %p",
		G_STRFUNC, usrlock_type(u), u, thread_name(),
		usrlock_type(ust->waiting), ust->waiting);

	depth = qlock_depth(&u->lock);
	g_assert_log(depth != 0,
		"%s(): attempting to release %s %p which is not owned by current %s",
		G_STRFUNC, usrlock_type(u), u, thread_name());

	if (1 == depth) {
		bool found;

		hset_remove(ust->owned, u);
		u->ltime = 0;

		USRLOCK_WAITING_LOCK;
		found = htable_remove(usrlock_locks, u);
		USRLOCK_WAITING_UNLOCK;

		g_assert_log(found,
			"%s(): %s %p was released by %s but not found in the global table",
			G_STRFUNC, usrlock_type(u), u, thread_name());
	}
}

/**
 * Attempt to get the user lock.
 *
 * @param u		the user lock we wish to grab
 * @param file	file where lock is grabbed
 * @param line	line where lock is grabbed
 *
 * @return TRUE if the lock was grabbed, FALSE otherwise.
 */
bool
usrlock_grab_try_from(usrlock_t *u, const char *file, unsigned line)
{
	usrlock_check(u);

	/*
	 * The qlock is grabbed hidden since we're going to register it
	 * in our own data structures.
	 */

	if (qlock_grab_try_from(&u->lock, TRUE, file, line)) {
		usrlock_register(u);
		return TRUE;
	}

	return FALSE;
}

/**
 * Grab the user lock.
 *
 * This routine is normally invoked through the usrlock_lock() macro to
 * get automatic file and line filling.
 *
 * The typical usage of this routine is as follows:
 *
 *    spinlock(lock);		// or any other lock type
 *    ....
 *    switch (usrlock_lock(u)) {
 *    case USRLOCK_OK:
 *        break;
 *    case USRLOCK_WAIT:
 *        spinunlock(lock);	// release lock(s) before waiting
 *        usrlock_wait();
 *        spinlock(lock);	// reacquire lock(s) released before waiting
 *        break;
 *    case USRLOCK_DEADLOCK:
 *        // whatever is appropriate on deadlock condition
 *        break;
 *    }
 *    ....
 *    spinunlock(lock);
 *    // usrlock is now held
 *
 * As shown in the example above, all locks should be released before
 * calling usrlock_wait().  Here we had a single spinlock, but one can
 * imagine other more complex conditions involving several locks.
 *
 * Because user locks are not tracked at the same low-level as other
 * locks like spinlocks, mutexes, read-write locks or even queuing locks,
 * one can freely grab a user lock under some spinlock, for instance, and
 * then release the spinlock whilst still holding the user lock, as
 * demonstrated in the above example.
 *
 * If we were to switch user locks for mutexes, the above would be different:
 * first we would not have the two-phase locking scheme when we have to wait
 * for the lock, and more importantly, we could not release the spinlock
 * before the mutex without swapping the locks first, or the thread runtime
 * would complain about the out-of-order release (which usually opens the road
 * for deadlocks).  And even with swapping here, the release of the mutex
 * would be made more complex if we have to grab other locks before reaching
 * the release point.
 *
 * Hence the name "user locks": these locks are meant to be kept for some
 * time by the user code, and they do not necessarily establish critical
 * sections -- they are rather meant to provide exclusive access to a resource
 * in "user land" (outside of the library), where it can be kept for a while
 * before being returned.
 *
 * @param u		the user lock we wish to grab
 * @param file	file where lock is grabbed
 * @param line	line where lock is grabbed
 *
 * @return
 *	USRLOCK_OK			when the lock was successfully grabbed
 *  USRLOCK_WAIT		when the lock must be waited for
 *  USRLOCK_DEADLOCK	when waiting for the lock will create a deadlock
 */
usrlock_status_t
usrlock_grab_from(usrlock_t *u, const char *file, unsigned line)
{
	usrlock_check(u);

	/*
	 * The straightforward case and most likely -- we can get the lock.
	 */

	if G_LIKELY(usrlock_grab_try_from(u, file, line))
		return USRLOCK_OK;

	/*
	 * To get the lock, we will have to wait.  Try to see now if that would
	 * create a deadlock condition.
	 */

	USRLOCK_WAITING_LOCK;

	if G_UNLIKELY(usrlock_would_deadlock(u)) {
		USRLOCK_WAITING_UNLOCK;
		return USRLOCK_DEADLOCK;
	}

	/*
	 * Register that we're waiting for the lock.
	 */

	usrlock_waiting_insert(u, file, line);

	/*
	 * We're now going to wait for the lock.
	 *
	 * We don't do it immediately to let the caller release any other
	 * low-level locks it holds before calling usrlock_wait().
	 *
	 * Because we registered our waiting, we are in fact actually waiting
	 * for the lock as soon as we exit the critical section.  Therefore,
	 * we know that calling usrlock_wait() cannot create a new deadlock
	 * condition.
	 */

	USRLOCK_WAITING_UNLOCK;

	return USRLOCK_WAIT;		/* Caller can now invoke usrlock_wait() */
}

/**
 * Wait for the user lock.
 *
 * This routine must be called after usrlock_lock() returned USRLOCK_WAIT,
 * to actually wait for the lock.
 *
 * The routine blocks until the lock is acquired.
 */
void
usrlock_wait(void)
{
	usrlock_t *u;
	struct usrlock_track *ust;

	ust = usrlock_track_get();

	g_assert_log(ust->waiting != NULL,
		"%s(): no lock to wait for, was usrlock_lock() called?", G_STRFUNC);

	u = deconstify_pointer(ust->waiting);
	usrlock_check(u);

	/*
	 * The qlock is grabbed hidden since we're going to register it
	 * in our own data structures.
	 *
	 * The ust->file and ust->line values were set by usrlock_grab_from().
	 */

	qlock_grab_from(&u->lock, TRUE, ust->file, ust->line);
	usrlock_register(u);
}

/**
 * Release the user lock.
 *
 * @param u		the user lock we wish to relase
 * @param file	file where lock is released
 * @param line	line where lock is released
 */
void
usrlock_ungrab_from(usrlock_t *u, const char *file, unsigned line)
{
	usrlock_check(u);

	usrlock_unregister(u);
	qlock_ungrab_from(&u->lock, TRUE, file, line);
}

/**
 * Check whether lock can be destroyed safely.
 *
 * @param u		the lock we would like to destroy
 * @param panic	if TRUE, panic if the lock is not destroyable
 *
 * @return TRUE if we can destroy the lock.
 */
static bool
usrlock_destroyable(const usrlock_t *u, bool panic)
{
	struct usrlock_track *ust = usrlock_track_get();
	unsigned stid = thread_small_id();
	size_t i;

	usrlock_check(u);

	/*
	 * Check that no thread is either owning or waiting for the lock.
	 * The only thread who can own the lock is the current thread, but it
	 * cannot be waiting for it.
	 */

	if G_UNLIKELY(u == ust->waiting) {
		if (!panic)
			return FALSE;
		s_error("%s(): %s %p is being waited for by current %s from %s:%u",
			G_STRFUNC, usrlock_type(u), u, thread_name(), ust->file, ust->line);
	}

	USRLOCK_THREADS_LOCK;

	for (i = 0; i < N_ITEMS(usrlock_threads); i++) {
		struct usrlock_track *ut = usrlock_threads[i];

		if G_LIKELY(NULL == ut || i == stid)
			continue;

		if G_UNLIKELY(hset_contains(ut->owned, u)) {
			if (!panic)
				goto busy;
			s_error("%s(): %s %p is owned by %s%s",
				G_STRFUNC, usrlock_type(u), u, thread_id_name(i),
				qlock_origin(&u->lock));
		}

		if G_UNLIKELY(ut->waiting == u) {
			if (!panic)
				goto busy;
			s_error("%s(): %s %p is being waited for by %s%s",
				G_STRFUNC, usrlock_type(u), u, thread_id_name(i),
				qlock_origin(&u->lock));
		}
	}

	USRLOCK_THREADS_UNLOCK;
	return TRUE;

busy:
	USRLOCK_THREADS_UNLOCK;
	return FALSE;
}

/**
 * Free user lock if possible, nullifying its pointer when freed.
 *
 * @param u_ptr		pointer to variable holding the lock to be freed
 * @param panic		whether to panic if lock cannot be freed
 *
 * @return TRUE if lock was destroyed, FALSE when we cannot free it yet.
 */
static bool
usrlock_free_null_internal(usrlock_t **u_ptr, bool panic)
{
	usrlock_t *u = *u_ptr;

	if (u != NULL) {
		usrlock_check(u);

		USRLOCK_WAITING_LOCK;

		if (!usrlock_destroyable(u, panic)) {
			USRLOCK_WAITING_UNLOCK;
			return FALSE;
		}

		qlock_destroy(&u->lock);
		u->magic = 0;

		USRLOCK_WAITING_UNLOCK;

		WFREE(u);
		*u_ptr = NULL;

		/* FALL THROUGH */
	}

	return TRUE;
}

/**
 * Destroy a user lock and nullify its pointer.
 *
 * @attention
 * If the lock cannot be desstroyed, this routine will panic.
 * If in doubt, use usrlock_free_null().
 */
void
usrlock_destroy_null(usrlock_t **u_ptr)
{
	(void) usrlock_free_null_internal(u_ptr, TRUE);
}

/**
 * Free a user lock and nullify its pointer, provided lock is destroyable.
 *
 * @return TRUE if lock was destroyed, FALSE when we cannot free it yet.
 */
bool
usrlock_free_null(usrlock_t **u_ptr)
{
	return usrlock_free_null_internal(u_ptr, FALSE);
}

/**
 * Complain when a user lock is not owned by the current thread.
 */
void
usrlock_not_owned(const usrlock_t *u, const char *file, unsigned line)
{
	const qlock_t *q = &u->lock;

	s_error("%s expected to own %s %p at %s:%u"
		" (depth=%zu, owner=\"%s\"%s)",
		thread_name(), usrlock_type(u), u, file, line,
		q->depth, thread_id_name(q->stid), qlock_origin(q));
}

/* vi: set ts=4 sw=4 cindent: */
