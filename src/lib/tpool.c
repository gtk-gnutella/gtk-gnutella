/*
 * Copyright (c) 2014 Raphael Manfredi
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
 * Thread pool management.
 *
 * Each thread pool is named, and there is a default thread pool that can
 * be used if there is no named-pool matching the request.
 *
 * A thread pool is configured with three parameters:
 *
 *   - the minimal amount of threads to keep in the pool (0 for default pool)
 *   - the maximum amount of threads we can have (8 for default pool)
 *   - an amount of seconds of inactivity after which we release excess threads
 *
 * When work is requested from the pool and there are no threads available to
 * service the request, it is queued and work will begin in a FIFO manner as
 * soon as a thread becomes available in the pool.
 *
 * Work enqueued to a thread pool must be therefore "small" (a few minutes of
 * work at most) and "deferrable" (since it may not start immediately).
 *
 * @author Raphael Manfredi
 * @date 2014
 */

#include "common.h"

#include "tpool.h"

#include "atomic.h"
#include "atoms.h"
#include "barrier.h"
#include "dam.h"
#include "eslist.h"
#include "getcpucount.h"
#include "hikset.h"
#include "htable.h"
#include "log.h"
#include "nolock.h"
#include "plist.h"
#include "pslist.h"
#include "spinlock.h"
#include "stacktrace.h"
#include "str.h"
#include "stringify.h"
#include "teq.h"
#include "thread.h"
#include "walloc.h"
#include "wd.h"

#include "override.h"			/* Must be the last header included */

enum tpool_magic { TPOOL_MAGIC = 0x5b4fadb1 };

/**
 * A thread pool structure.
 */
struct tpool {
	enum tpool_magic magic;		/* Magic number */
	eslist_t pending;			/* Pending tasks to run */
	spinlock_t lock;			/* Thread-safe lock */
	const char *name;			/* Pool name */
	watchdog_t *wd;				/* Watchdog for excess thread cleanup */
	plist_t *threads;			/* List of thread IDs available for work */
	dam_t *waiter;				/* Used to wait for pool termination */
	int refcnt;					/* Worker and cleanup references */
	uint min;					/* Minimum amount of threads to keep in pool */
	uint max;					/* Maximum amount of threads to keep in pool */
	uint count;					/* Amount of threads in pool */
	uint busy;					/* Amount of busy threads */
	uint damkey;				/* Release key for the dam */
	uint deleted:1;				/* Whether pool was deleted */
	AU64(tp_run);				/* Amount of jobs run */
	AU64(tp_spawn);				/* Amount of threads spawned */
};

static inline void
tpool_check(const tpool_t * const tp)
{
	g_assert(tp != NULL);
	g_assert(TPOOL_MAGIC == tp->magic);
}

#define TPOOL_LOCK(x)		spinlock(&(x)->lock)
#define TPOOL_UNLOCK(x)		spinunlock(&(x)->lock)
#define TPOOL_IS_LOCKED(x)	spinlock_is_held(&(x)->lock)

enum tpool_task_magic { TPOOL_TASK_MAGIC = 0x1ee98e38 };

/**
 * A task to run.
 */
struct tpool_task {
	enum tpool_task_magic magic;	/* Magic number */
	uint caller_id;					/* Thread ID which enqueued the task */
	process_fn_t job;				/* Job routine for the thread */
	void *arg;						/* Job argument for the thread */
	notify_data_fn_t done_cb;		/* Optional completion callback */
	void *done_arg;					/* Optional completion callback argument */
	tpool_t *pool;					/* Pool where task is enqueued, for stats */
	slink_t lnk;					/* Embedded list link */
};

static inline void
tpool_task_check(const struct tpool_task * const tt)
{
	g_assert(tt != NULL);
	g_assert(TPOOL_TASK_MAGIC == tt->magic);
}

/**
 * Table mapping a pool "name" => tpool structure.
 * The default pool has the empty name "".
 */
static hikset_t *tpool_by_name;

/**
 * Table mapping a thread ID => tpool structure to which it belongs.
 */
static htable_t *tpool_by_id;
static spinlock_t tpool_id_lck = SPINLOCK_INIT;
static uint tpool_id_refs;

/**
 * This table is indexed by thread ID and contains TRUE if the thread is
 * marked alive, FALSE if it has been asked to terminate.
 */
uint8 tpool_alive[THREAD_MAX];

static const char TPOOL_DEFAULT[] = "";			/* Default pool name */
static const char TPOOL_DFNAME[] = "<default>";	/* Default pool logging name */

#define TPOOL_DEFAULT_MIN	0		/** Minimum threads in default pool */
#define TPOOL_DEFAULT_MAX	8		/** Maximum threads in default pool */
#define TPOOL_DEFAULT_WATCH	30		/** Destroy excess threads after 30 secs */

/**
 * Keep the thread ID registry alive for one more worker, until that worker
 * has finished its cleanup.  The pool layer itself holds a reference until
 * tpool_close().  A worker may have been removed from the registry well
 * before it actually exits.
 */
static void
tpool_id_ref(void)
{
	spinlock(&tpool_id_lck);
	g_assert(tpool_id_refs > 0);
	tpool_id_refs++;
	spinunlock(&tpool_id_lck);
}

/**
 * Release a registry reference.  Shutdown cannot free the hash table while
 * a detached worker can still access it, even if its pool has been deleted.
 */
static void
tpool_id_unref(void)
{
	htable_t *hx = NULL;

	spinlock(&tpool_id_lck);
	g_assert(tpool_id_refs > 0);
	if (0 == --tpool_id_refs) {
		hx = tpool_by_id;
		tpool_by_id = NULL;
	}
	spinunlock(&tpool_id_lck);

	if (hx != NULL)
		htable_free_null(&hx);
}

/**
 * Mark thread ID as "alive" and record its thread pool.
 */
static void
tpool_mark_alive(uint stid, tpool_t *tp)
{
	g_assert(stid < N_ITEMS(tpool_alive));
	g_assert(!tpool_alive[stid]);

	htable_lock(tpool_by_id);
	htable_insert(tpool_by_id, int_to_pointer(stid), tp);
	tpool_alive[stid] = TRUE;
	htable_unlock(tpool_by_id);
}

/**
 * Mark thread ID as "dead".
 */
static void
tpool_mark_dead(uint stid)
{
	g_assert(stid < N_ITEMS(tpool_alive));

	htable_lock(tpool_by_id);
	htable_remove(tpool_by_id, int_to_pointer(stid));
	tpool_alive[stid] = FALSE;
	htable_unlock(tpool_by_id);
}

/**
 * Cleanup callback invoked when a pooled thread exits unexpectedly during
 * processing of a user request.
 */
static void
tpool_thread_exiting(void *arg)
{
	struct tpool_task *tt = arg;

	tpool_task_check(tt);

	s_carp("%s(): processed %s(%p) from %s unexpectedly ended within %s",
		G_STRFUNC, stacktrace_function_name(tt->job), tt->arg,
		thread_id_name(tt->caller_id), thread_name());
}

struct tpool_done_args {
	void *result;			/* Job result */
	notify_data_fn_t cb;	/* Job done notification callback */
	void *udata;			/* Additional notification argument */
};

/**
 * Job notification wrapper to invoke user callback at the end of the job.
 */
static void
tpool_thread_done(void *p)
{
	struct tpool_done_args *v = p;

	(*v->cb)(v->result, v->udata);
	WFREE(v);
}

/**
 * Routine called to process a new task from a pooled thread.
 *
 * This routine is invoked via a TEQ event post.
 */
static void
tpool_thread_run(void *arg)
{
	struct tpool_task *tt = arg, *next_tt = NULL;
	tpool_t *tp;
	void *result;
	uint stid = thread_small_id();

restart:
	tpool_task_check(tt);
	tpool_check(tt->pool);

	AU64_INC(&tt->pool->tp_run);

	/*
	 * Install a cleanup handler so that we can detect when the code
	 * running the jobs that the user tells us to run exits unexpectedly.
	 */

	thread_cleanup_push(tpool_thread_exiting, tt);

	result = (*tt->job)(tt->arg);		/* Perform the intended work */

	thread_cleanup_pop(FALSE);

	/*
	 * If the caller wants to be notified when the work is completed,
	 * signal him by notifying the calling thread.  This is also the way
	 * to get the result from the job.
	 */

	if (tt->done_cb != NULL) {
		struct tpool_done_args *v;

		WALLOC(v);
		v->result = result;
		v->cb = tt->done_cb;
		v->udata = tt->done_arg;

		teq_post(tt->caller_id, tpool_thread_done, v);
	}

	/*
	 * Now that our job is done, the processing thread is going to return
	 * to its sleeping state.  If that thread has not been targeted for
	 * ending, signal to our thread pool that we are now available for
	 * processing another request.
	 */

	tp = htable_lookup(tpool_by_id, uint_to_pointer(stid));

	if (tp != NULL) {
		tpool_check(tp);

		TPOOL_LOCK(tp);

		next_tt = eslist_shift(&tp->pending);	/* Queued job we can grab */
		g_assert(tp->busy != 0);				/* We are a busy thread */

		if (NULL == next_tt) {
			/*
			 * No more job pending for the pool, we can release this thread
			 * and return it to the pool, unless the pool has been flagged
			 * for deletion: in that case, returning from the current routine
			 * will cause the thread to exit its main processing loop.
			 */

			tp->busy--;
			if (!tp->deleted)
				tp->threads = plist_prepend(tp->threads, uint_to_pointer(stid));
		}

		TPOOL_UNLOCK(tp);
	}

	/*
	 * All done, we can now dispose of the task structure since it was
	 * removed from the pending list from the pool at the time it was handed
	 * off to our processing thread.
	 */

	tt->magic = 0;
	WFREE(tt);

	/*
	 * If there is another job for us to process, do not get back to sleep.
	 */

	if (next_tt != NULL) {
		tt = next_tt;
		next_tt = NULL;
		goto restart;
	}

	/*
	 * Returning moves us back to the thread main loop.
	 */
}

/**
 * List iterator to warn about a discarded task.
 */
static void
tpool_free_warn(void *data, void *udata)
{
	struct tpool_task *tt = data;
	const tpool_t *tp = udata;
	str_t *s = str_new(0);

	tpool_check(tp);
	tpool_task_check(tt);
	g_assert(tp == tt->pool);

	str_printf(s, "discarding %s(%p) from %s",
		stacktrace_function_name(tt->job), tt->arg,
		thread_id_name(tt->caller_id));

	if (tt->done_cb != NULL) {
		str_catf(s, ", acked via %s(%p),",
			stacktrace_function_name(tt->done_cb), tt->done_arg);
	}

	str_catf(s, " in thread-pool \"%s\"", tpool_name(tp));

	s_warning("%s", str_2c(s));
	str_destroy_null(&s);
}

/**
 * List iterator to cancel idle threads from a pool.
 */
static void
tpool_free_cancel(void *data, void *udata)
{
	uint id = pointer_to_uint(data);

	(void) udata;

	if (-1 == thread_cancel(id))
		s_warning("%s(): cannot cancel %s: %m", G_STRFUNC, thread_id_name(id));
}

/**
 * List iterator to wait for thread cancellations from a pool.
 */
static void
tpool_free_wait(void *data, void *udata)
{
	uint id = pointer_to_uint(data);
	tpool_t *tp = udata;
	tm_t timeout = { 1, 0 };		/* 1 second */
	bool no_workers;

	tpool_check(tp);

	TPOOL_LOCK(tp);
	no_workers = 1 == tp->refcnt;	/* Only the reference from tpool_free() */
	TPOOL_UNLOCK(tp);

	if (no_workers)
		return;				/* No longer referenced by any worker */

	thread_timed_wait(id, &timeout, NULL);
}

/**
 * Free all the pending tasks.
 */
static void
tpool_free_pending(tpool_t *tp)
{
	g_assert(TPOOL_IS_LOCKED(tp));

	eslist_foreach(&tp->pending, tpool_free_warn, tp);
	eslist_wfree(&tp->pending, sizeof(struct tpool_task));
}

/**
 * Close a thread pool, freeing it if all its workers have exited.
 * Otherwise the last worker will complete the freeing in its cleanup
 * handler.
 */
static void
tpool_free(tpool_t *tp)
{
	size_t count;
	plist_t *idle;

	tpool_check(tp);

	/*
	 * Releasing of the idle threads in the pool is done twice: we start by
	 * capturing the existing list under lock protection and taking a
	 * temporary reference to the pool.  Then cancel each thread and wait
	 * for each of them a small amount of time (they are
	 * detached threads, hence this is unsafe in a live system where threads
	 * can be created at any time).
	 *
	 * After this first step, we grab the lock again and cancel any other idle
	 * thread which could have been created once the lock was released.  But
	 * this time we won't be able to wait for the cancelled threads since by
	 * holding the lock we can create problems.
	 */

	TPOOL_LOCK(tp);
	idle = tp->threads;
	tp->threads = NULL;
	tp->max = tp->min = 0;		/* Prevent new thread creation in the pool */
	tp->deleted = TRUE;
	tp->refcnt++;				/* Keep the pool alive while we clean up */
	TPOOL_UNLOCK(tp);

	plist_foreach(idle, tpool_free_cancel, NULL);
	plist_foreach(idle, tpool_free_wait, tp);
	idle = plist_free(idle);

	/*
	 * Now grab the lock until the end and free-up as much memory as we can.
	 */

	TPOOL_LOCK(tp);

	count = plist_length(tp->threads);
	if (0 != count) {
		s_carp("%s(): %s %s thread-pool with %zu remaining idle thread%s",
			G_STRFUNC, 1 == tp->refcnt ? "freeing" : "willing to free",
			tpool_name(tp), count, plural(count));
		plist_foreach(tp->threads, tpool_free_cancel, NULL);
		/* Cannot wait for them since we now hold the lock */
		tp->threads = plist_free(tp->threads);
	}

	count = eslist_count(&tp->pending);
	if (0 != count) {
		s_carp("%s(): %s %s thread-pool with %zu pending task%s",
			G_STRFUNC, 1 == tp->refcnt ? "freeing" : "willing to free",
			tpool_name(tp), count, plural(count));
	}

	tpool_free_pending(tp);

	/*
	 * If someone was waiting on the pool being done, wake him up.
	 */

	if (tp->waiter != NULL) {
		dam_release(tp->waiter, tp->damkey);
		dam_free_null(&tp->waiter);
	}

	/*
	 * Cancelling a thread does not mean it has exited yet.  Drop our
	 * reference now that we have finished cleaning up the pool.  If any
	 * workers remain, leave the pool marked as deleted so the last worker
	 * will free it when it exits.
	 */

	g_assert(tp->refcnt > 0);
	if (0 == --tp->refcnt) {
		if (0 != tp->busy) {
			s_carp("%s(): freeing %s thread-pool with %u busy thread%s",
				G_STRFUNC, tpool_name(tp), tp->busy, plural(tp->busy));
		}

		spinlock_destroy(&tp->lock);		/* Unlocks pool */
		atom_str_free_null(&tp->name);
		wd_free_null(&tp->wd);

		tp->magic = 0;
		WFREE(tp);
	} else {
		TPOOL_UNLOCK(tp);			/* Last worker will free it */
	}
}

/**
 * Thread cleanup handler when a pooled thread terminates.
 */
static void
tpool_thread_cleanup(void *arg)
{
	tpool_t *tp = arg;
	bool is_last, deleted;

	tpool_check(tp);

	/*
	 * Remove the registry entry before releasing our pool reference: the
	 * pool can be freed as soon as the last reference is gone.
	 */

	tpool_mark_dead(thread_small_id());

	TPOOL_LOCK(tp);
	g_assert(tp->refcnt > 0);
	deleted = tp->deleted;
	is_last = 1 == tp->refcnt--;
	TPOOL_UNLOCK(tp);

	if (deleted && is_last)
		tpool_free(tp);

	tpool_id_unref();		/* No further access to the registry */
}

struct tpool_thread_main_args {
	barrier_t *b;
	tpool_t *tp;
};

/**
 * Main entry point for threads in the pool.
 */
static void *
tpool_thread_main(void *arg)
{
	struct tpool_thread_main_args *v = arg;
	tpool_t *tp = v->tp;
	barrier_t *b = v->b;
	str_t *name;
	int stid = thread_small_id();

	tpool_check(tp);

	/*
	 * In case the thread is cancelled, we need to properly update the
	 * reference count of the pool object that was passed to us, hence we
	 * need a cleanup handler.
	 */

	thread_cleanup_push(tpool_thread_cleanup, tp);

	/*
	 * It is necessary to synchronize the thread startup with its creator
	 * because no jobs can be sent to that thread until its TEQ queue is up.
	 * That is why we need the barrier.
	 */

	tpool_mark_alive(stid, tp);
	teq_create();			/* Work will come from TEQ events */

	barrier_wait(b);		/* Thread was minimally initialized */
	barrier_free_null(&b);

	/*
	 * Tag the thread as a pool thread by deriving its name from that of
	 * the pool to which it belongs.
	 */

	name = str_new(0);
	str_printf(name, "%s pool", tpool_name(tp));
	thread_set_name_atom(str_2c(name));
	str_destroy_null(&name);

	/*
	 * Loop until the thread was marked "dead" or until the pool has been
	 * flagged for deletion.
	 */

	while (tpool_alive[stid] && !tp->deleted) {
		tpool_check(tp);
		thread_pause();					/* Wait for a TEQ event */
	}

	thread_cleanup_pop(TRUE);			/* Run the cleanup handler */

	return NULL;
}

/**
 * Create a new thread in the given pool.
 *
 * @param tp		the thread pool
 * @param insert	whether to insert new thread among the "idle" thread list
 *
 * @return the ID of the new thread or THREAD_INVALID_ID if we cannot create
 * the thread because we are out of threads or because we already reached the
 * maximum amount of threads for that pool.
 */
static uint
tpool_thread_create(tpool_t *tp, bool insert)
{
	uint id;

	tpool_check(tp);
	g_assert(TPOOL_IS_LOCKED(tp));

	if (tp->count >= tp->max) {
		id = THREAD_INVALID_ID;
	} else {
		struct tpool_thread_main_args args;
		barrier_t *b;

		b = barrier_new(2);
		args.b = barrier_refcnt_inc(b);
		args.tp = tp;

		/*
		 * In case this is called from a signal handler, we need to ensure
		 * the new thread will not inherit the signal mask of its parent!
		 */

		tpool_id_ref();		/* Before the detached thread can start */
		id = thread_create(tpool_thread_main, &args,
				THREAD_F_DETACH | THREAD_F_CLEARSIG, 0);

		if (THREAD_INVALID_ID != id) {
			tp->refcnt++;			/* Pool now referenced by the thread */
			tp->count++;			/* New pool thread created */
			AU64_INC(&tp->tp_spawn);

			/*
			 * The thread whose ID is 0 is the main thread, and since we're
			 * inserting thread IDs in a list where we're going to use the
			 * plist_shift() routine to get the first item, we cannot get back
			 * a NULL: that would wrongly indicate that the list was empty.
			 */

			g_assert(id != 0);

			/*
			 * We need to wait for the thread to be initialized to put its
			 * ID in the list.  The pool is in a consistent state, the thread
			 * count it accurate, hence we can release the lock to wait.
			 */

			TPOOL_UNLOCK(tp);
			barrier_wait(b);		/* Wait for thread to initialize */
			TPOOL_LOCK(tp);

			/*
			 * Record the new thread ID in the list of idle threads since it
			 * is now fully initialized and therefore available for processing.
			 */

			if (insert)
				tp->threads = plist_prepend(tp->threads, uint_to_pointer(id));
		} else {
			tpool_id_unref();
			barrier_free_null(&args.b);		/* Could not create thread */
			s_warning("%s(): cannot create thread in the %s thread pool: %m",
				G_STRFUNC, tpool_name(tp));
		}

		barrier_free_null(&b);
	}

	return id;
}

/**
 * Idle pool watchdog callback.
 *
 * This routine is invoked when there has been no activity on the thread pool
 * for the defined watch period.
 */
static bool
tpool_idle(watchdog_t *wd, void *data)
{
	tpool_t *tp = data;
	bool keep_awake = FALSE;

	tpool_check(tp);
	g_assert(wd == tp->wd);

	TPOOL_LOCK(tp);

	if (tp->deleted)
		goto done;

	g_assert(tp->count != 0);

	/*
	 * If we still have pending activity, continue to monitor.
	 * There are certainly no threads in excess.
	 */

	if (0 != eslist_count(&tp->pending)) {
		g_assert(tp->busy != 0);		/* Some threads are busy */
		g_assert(NULL == tp->threads);	/* And none are available */
		g_assert(tp->count > tp->min);

		keep_awake = TRUE;				/* Keep the watchdog awoken */
		goto done;
	}

	/*
	 * Remove excess threads.
	 */

	while (tp->count > tp->min && tp->threads != NULL) {
		void *p = plist_shift(&tp->threads);
		uint id = pointer_to_uint(p);		/* Thread ID of idle thread */

		tpool_mark_dead(id);
		thread_unblock(id);
		tp->count--;
	}

	keep_awake = tp->count > tp->min;

	/* FALL THROUGH */

done:
	TPOOL_UNLOCK(tp);

	return keep_awake;		/* Whether to stop the watchdog */
}

/**
 * Create a new thread pool.
 *
 * @param name		thread pool name
 * @param min		minimum amount of threads to maintain
 * @param max		maximum amount of threads we can create in pool
 * @param watch		amount of seconds before cleaning excess threads
 *
 * @return a new thread pool
 */
static tpool_t *
tpool_make(const char *name, uint min, uint max, int watch)
{
	tpool_t *tp;
	str_t *wdname = str_new(0);

	g_assert_log(NULL == hikset_lookup(tpool_by_name, name),
		"%s(): thread pool \"%s\" already exists", G_STRFUNC, name);

	if ('\0' == *name)
		STR_CAT(wdname, "<default thread pool>");
	else
		str_printf(wdname, "thread pool \"%s\"", name);

	WALLOC0(tp);
	tp->magic = TPOOL_MAGIC;
	spinlock_init(&tp->lock);
	eslist_init(&tp->pending, offsetof(struct tpool_task, lnk));
	tp->name = atom_str_get(name);
	tp->wd = wd_make(str_2c(wdname), watch, tpool_idle, tp, FALSE);
	tp->min = min;
	tp->max = max;

	wd_thread_safe(tp->wd);

	str_destroy_null(&wdname);
	hikset_insert(tpool_by_name, tp);

	/*
	 * Create minimum amount of threads.
	 */

	TPOOL_LOCK(tp);

	while (
		tp->count < min &&
		THREAD_INVALID_ID != tpool_thread_create(tp, TRUE)
	)
		/* empty */;

	TPOOL_UNLOCK(tp);

	return tp;
}

/**
 * @return the name of the thread pool, for logging purposes usually.
 */
const char *
tpool_name(const tpool_t *tp)
{
	tpool_check(tp);

	return '\0' == *tp->name ? TPOOL_DFNAME : tp->name;
}

/**
 * Create the default pool.
 *
 * @return the newly created default pool
 */
static tpool_t *
tpool_default_create(void)
{
	long cpus = getcpucount();

	/*
	 * The default pool can have up to TPOOL_DEFAULT_MAX threads, but capped
	 * to half the amount of CPUs available on the machine.
	 */

	cpus /= 2;
	cpus = MAX(cpus, 1);

	return tpool_make(TPOOL_DEFAULT,
		TPOOL_DEFAULT_MIN, MIN(TPOOL_DEFAULT_MAX, cpus), TPOOL_DEFAULT_WATCH);
}

/**
 * Get the default pool, creating it if it does not exist yet.
 *
 * @return the default pool.
 */
static tpool_t *
tpool_default_get(void)
{
	tpool_t *tp;

	hikset_lock(tpool_by_name);

	tp = hikset_lookup(tpool_by_name, TPOOL_DEFAULT);

	if G_UNLIKELY(NULL == tp)
		tp = tpool_default_create();

	hikset_unlock(tpool_by_name);

	return tp;
}

/**
 * Get a thread pool by name.
 *
 * @param name		the name of the pool we want to retrieve (NULL = default)
 *
 * @return the thread pool bearing the supplied name, or the default pool if
 * that pool does not exist.
 */
tpool_t *
tpool_get(const char *name)
{
	tpool_t *tp = NULL;

	if (name != NULL)
		tp = hikset_lookup(tpool_by_name, name);

	if G_UNLIKELY(NULL == tp)
		tp = tpool_default_get();

	return tp;
}

/**
 * Delete a thread pool.
 *
 * If "waiting" is TRUE then the routine does not return until all the
 * working threads in the pool have exited, meaning the job queue has been
 * fully processed.
 *
 * @param tp		the thread pool to delete
 * @param waiting	whether to wait for the pool to be fully idle
 */
void
tpool_delete(tpool_t *tp, bool waiting)
{
	bool is_freeable = FALSE;
	dam_t *dam = NULL;

	tpool_check(tp);

	if (tp->deleted) {
		s_carp("%s(): calling on already deleted %s thread-pool",
			G_STRFUNC, tpool_name(tp));
		return;
	}

	hikset_remove(tpool_by_name, tp->name);

	TPOOL_LOCK(tp);

	tp->deleted = TRUE;
	tp->min = tp->max = 0;

	/*
	 * Remove idle threads.
	 */

	while (tp->threads != NULL) {
		void *p = plist_shift(&tp->threads);
		uint id = pointer_to_uint(p);		/* Thread ID of idle thread */

		tpool_mark_dead(id);
		thread_unblock(id);
		tp->count--;
	}

	is_freeable = 0 == tp->refcnt;

	/*
	 * We're going to wait for the pool deletion only if we cannot free the
	 * pool immediately because there are still some active threads.
	 */

	if (!is_freeable && waiting) {
		g_assert(NULL == tp->waiter);

		tp->waiter = dam_new(&tp->damkey);
		dam = dam_refcnt_inc(tp->waiter);
	}

	TPOOL_UNLOCK(tp);

	/*
	 * If there are no more threads, we can dispose of the pool immediately.
	 * Otherwise, the pool was removed from "tpool_by_name" hence it cannot
	 * be found by name any longer. Since it was flagged as deleted, the last
	 * busy thread exiting will free that pool and release the dam.
	 */

	if (is_freeable) {
		tpool_free(tp);
	} else if (dam != NULL) {
		dam_wait(dam);		/* Block until last thread releases us */
		dam_free_null(&dam);
	}
}

/**
 * Create a new thread pool.
 *
 * If a pool by the same name already exists, that pool is returned instead
 * provided it contains at least the minimum amount of threads we want and at
 * most the maximum amount of thread we want to maintain.  Otherwise, it is
 * a fatal error.
 *
 * @param name		thread pool name
 * @param min		minimum amount of threads to maintain
 * @param max		maximum amount of threads we can create in pool
 * @param watch		amount of seconds before cleaning excess threads
 *
 * @return a new thread pool
 */
tpool_t *
tpool_create(const char *name, uint min, uint max, int watch)
{
	tpool_t *tp;

	g_assert(name != NULL);
	g_assert(uint_is_non_negative(min));
	g_assert(max >= 1);
	g_assert(min <= max);
	g_assert(watch >= 1);

	if G_UNLIKELY(NULL == tpool_by_name)
		tpool_init();		/* Auto-initialization */

	tp = hikset_lookup(tpool_by_name, name);

	if G_UNLIKELY(tp != NULL) {
		if (tp->min >= min && tp->max <= max) {
			s_carp_once("%s(): using existing pool \"%s\" (min=%u, max=%u)",
				G_STRFUNC, name, tp->min, tp->max);
			return tp;
		}
		g_error("%s(): thread pool \"%s\" already exists (min=%u, max=%u) "
			"but requested new pool with min=%u and max=%u",
			G_STRFUNC, name, tp->min, tp->max, min, max);
	}

	return tpool_make(name, min, max, watch);
}

/**
 * Enqueue job into the thread pool.
 *
 * If there is an idle thread available, the job is immediately started.
 * If there are no thread available but we have the ability to create a thread,
 * do so and start the job in this new thread.
 * Otherwise the job is put in the queue and will be started as soon as one
 * of the pooled thread is available.
 *
 * @param tp		the thread pool
 * @param tt		the task to run
 */
static void
tpool_enqueue(tpool_t *tp, struct tpool_task *tt)
{
	void *p;
	uint id;

	tpool_check(tp);
	tpool_task_check(tt);

	wd_wakeup_kick(tp->wd);		/* Signal incoming activity */

	TPOOL_LOCK(tp);

	/*
	 * Although it is possible to enqueue work to a deleted pool (if the pool
	 * exists it is because it has at least one busy thread capable of doing
	 * more work), it is surely a sign that there is a race condition
	 * somewhere and therefore we need to loudly warn them.
	 */

	if G_UNLIKELY(tp->deleted) {
		s_carp("%s(): adding work to deleted %s thread-pool",
			G_STRFUNC, tpool_name(tp));
	}

	/*
	 * Do we have an idle thread available?
	 */

	p = plist_shift(&tp->threads);
	if (p != NULL) {
		id = pointer_to_uint(p);			/* Thread ID available */
		goto selected;
	}

	/*
	 * Can we create a new thread?
	 */

	id = tpool_thread_create(tp, FALSE);
	if (THREAD_INVALID_ID != id)
		goto selected;

	/*
	 * No, we have to enqueue the job for later.
	 */

	eslist_append(&tp->pending, tt);
	TPOOL_UNLOCK(tp);

	return;

selected:
	tp->busy++;

	g_assert(tp->busy <= tp->count);
	TPOOL_UNLOCK(tp);

	/*
	 * Launch task in selected thread "id".
	 */

	teq_post(id, tpool_thread_run, tt);
}

struct tpool_enqueue_args {
	tpool_t *tp;
	struct tpool_task *tt;
};

/**
 * nolock_call() callback.
 */
static void
tpool_run_enqueue(void *arg)
{
	struct tpool_enqueue_args *a = arg;

	tpool_enqueue(a->tp, a->tt);
	WFREE(a);
}

/**
 * Run specified routine from a thread pool.
 *
 * The result of the job routine is ignored.  Use tpool_run_full() to be
 * able to get back a result when the job has been completed.
 *
 * @param tp		the thread pool to use (NULL to select the default pool)
 * @param job		the job to run
 * @param arg		the job argument to pass
 */
void
tpool_run(tpool_t *tp, process_fn_t job, void *arg)
{
	tpool_run_full(tp, job, arg, NULL, NULL);
}

/**
 * Run specified routine from a thread pool.
 *
 * The result of the job routine is propagated to the specified completion
 * callback, along with the additional argument.  The callback will be invoked
 * in the context of the current thread, not the processing thread in the pool.
 *
 * @param tp		the thread pool to use (NULL to select the default pool)
 * @param job		the job to run
 * @param arg		the job argument to pass
 * @param done		the notification callback to invoke when job is completed
 * @param done_arg	the notification argument to pass
 */
void
tpool_run_full(tpool_t *tp,
	process_fn_t job, void *arg,
	notify_data_fn_t done, void *done_arg)
{
	struct tpool_task *tt;

	g_assert(job != NULL);

	if G_UNLIKELY(NULL == tpool_by_name)
		tpool_init();		/* Auto-initialization */

	if (NULL == tp)
		tp = tpool_default_get();

	tpool_check(tp);
	g_assert_log(!tp->deleted,
		"%s(): attempt to launch %s(%p) on deleted %s",
		G_STRFUNC, stacktrace_function_name(job), arg, tpool_name(tp));

	WALLOC0(tt);
	tt->magic = TPOOL_TASK_MAGIC;
	tt->caller_id = thread_small_id();
	tt->job = job;
	tt->arg = arg;
	tt->pool = tp;

	/*
	 * If there is a notification callback, we need to create a TEQ queue to
	 * be able to receive the notification when the job has been completed.
	 */

	if (done != NULL) {
		teq_create_if_none();
		tt->done_cb = done;
		tt->done_arg = done_arg;
	}

	/*
	 * We cannot create a new thread if the calling thread holds locks.
	 * That is because we'll need to issue a barrier during thread creation
	 * and the semaphore level will refuse to sleep if we hold locks.
	 *
	 * To circumvent that, we use the new nolock_call() mechanism to
	 * register a callback which will only be invoked when the thread
	 * releases its last lock.
	 */

	if (0 == thread_lock_count()) {
		tpool_enqueue(tp, tt);
	} else {
		struct tpool_enqueue_args *a;

		WALLOC0(a);
		a->tp = tp;
		a->tt = tt;

		nolock_call(tpool_run_enqueue, a);
	}
}

/**
 * Initialize the thread pool layer.
 */
void G_COLD
tpool_init(void)
{
	g_assert(NULL == tpool_by_id);
	g_assert(0 == tpool_id_refs);

	tpool_by_name = hikset_create(offsetof(tpool_t, name), HASH_KEY_STRING, 0);
	tpool_by_id = htable_create(HASH_KEY_SELF, 0);

	hikset_thread_safe(tpool_by_name);
	htable_thread_safe(tpool_by_id);
	tpool_id_refs = 1;		/* Pool layer reference */
}

/**
 * Hikset iterator to free a pool and remove it from the set.
 */
static bool
tpool_free_set(void *data, void *udata)
{
	(void) udata;

	tpool_free(data);
	return TRUE;
}

/**
 * Hash table iterator to cancel a running thread and remove it from the set.
 */
static bool
tpool_cancel_set(const void *key, void *value, void *data)
{
	uint id = pointer_to_uint(key);
	tpool_t *tp = value;
	plist_t *item;

	(void) data;

	tpool_check(tp);

	TPOOL_LOCK(tp);
	item = plist_find(tp->threads, key);
	if (item != NULL) {
		tp->count--;
		tp->threads = plist_delete_link(tp->threads, item);
		g_assert(tp->busy <= tp->count);
	}
	TPOOL_UNLOCK(tp);

	if (-1 == thread_cancel(id))
		s_warning("%s(): cannot cancel %s: %m", G_STRFUNC, thread_id_name(id));

	return TRUE;
}

/**
 * Shutdown the thread pool layer.
 */
void G_COLD
tpool_close(void)
{
	if (NULL == tpool_by_name)	/* Never initialized or already closed */
		return;

	htable_foreach_remove(tpool_by_id, tpool_cancel_set, NULL);
	hikset_foreach_remove(tpool_by_name, tpool_free_set, NULL);

	if (0 != hikset_count(tpool_by_name)) {
		s_warning("%s(): concurrent pool creation (%zu remaining)",
			G_STRFUNC, hikset_count(tpool_by_name));
	}

	hikset_free_null(&tpool_by_name);
	tpool_id_unref();		/* Remaining workers may still use the registry */
}

/**
 * Sorting function for tpool info list, by name.
 */
static int
tpool_info_namecmp(const void *a, const void *b)
{
	const tpool_info_t *ta = a, *tb = b;

	tpool_info_check(ta);
	tpool_info_check(tb);

	return strcmp(ta->name, tb->name);
}

/**
 * Retrieve thread pool information.
 *
 * @return list of tpool_info_t that must be freed by calling the
 * tpool_info_list_free_null() routine.
 */
pslist_t *
tpool_info_list(void)
{
	pslist_t *sl = NULL;
	hikset_iter_t *iter;
	void *obj;

	hikset_lock(tpool_by_name);
	iter = hikset_iter_new(tpool_by_name);

	while (hikset_iter_next(iter, &obj)) {
		tpool_t *tp = obj;
		tpool_info_t *tpi;

		tpool_check(tp);

		WALLOC0(tpi);
		tpi->magic = TPOOL_INFO_MAGIC;

		TPOOL_LOCK(tp);
		tpi->name       = atom_str_get(tpool_name(tp));
		tpi->min        = tp->min;
		tpi->max        = tp->max;
		tpi->count      = tp->count;
		tpi->busy       = tp->busy;
		tpi->pending    = eslist_count(&tp->pending);
		tpi->watch      = wd_period(tp->wd);
		tpi->next_check = wd_remaining(tp->wd);
		tpi->run        = AU64_VALUE(&tp->tp_run);
		tpi->spawn      = AU64_VALUE(&tp->tp_spawn);
		TPOOL_UNLOCK(tp);

		sl = pslist_prepend(sl, tpi);
	}

	hikset_iter_release(&iter);
	hikset_unlock(tpool_by_name);

	return pslist_sort(sl, tpool_info_namecmp);
}

static void
tpool_info_free(void *data, void *udata)
{
	tpool_info_t *tpi = data;

	tpool_info_check(tpi);
	(void) udata;

	atom_str_free_null(&tpi->name);
	tpi->magic = 0;
	WFREE(tpi);
}

/**
 * Free list created by tpool_info_list() and nullify pointer.
 */
void
tpool_info_list_free_null(pslist_t **sl_ptr)
{
	pslist_t *sl = *sl_ptr;

	pslist_foreach(sl, tpool_info_free, NULL);
	pslist_free_null(sl_ptr);
}


/* vi: set ts=4 sw=4 cindent: */
