/*
 * Copyright (c) 2015 Raphael Manfredi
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
 * Job queue.
 *
 * A job queue maintains a set of jobs (routine to call with an argument)
 * that will be run asynchronously through a thread pool.
 *
 * Duplicate jobs (same routine and same argument) are eliminated, allowing
 * the application to attempt queueing and be warned should a previous instance
 * of that job still be enqueued / running.  In that case, the queuing of that
 * job is refused.
 *
 * Jobs are processed by the thread pool, in a strict FIFO order.
 *
 * @author Raphael Manfredi
 * @date 2015
 */

#include "common.h"

#include "jq.h"

#include "atomic.h"
#include "elist.h"
#include "getcpucount.h"
#include "hashing.h"
#include "hevset.h"
#include "once.h"
#include "spinlock.h"
#include "stacktrace.h"
#include "stringify.h"
#include "tm.h"
#include "tpool.h"
#include "walloc.h"

#include "override.h"		/* Must be the last header included */

#define JQ_POOL_WATCH	120		/* Dispose of inactive threads after 2 mins */

enum jqueue_magic { JQUEUE_MAGIC = 0x26d73a9c };

/**
 * A job queue.
 */
struct jqueue {
	enum jqueue_magic jq_magic;		/**< Magic number */
	const char *jq_name;			/**< Job queue name, for logging */
	hevset_t *jq_jobs;				/**< Set of pending jobs */
	spinlock_t jq_lock;				/**< Thread-safe lock */
	tpool_t *jq_pool;				/**< Thread pool to use */
	link_t jq_link;					/**< Links all job queues together */
	int jq_refcnt;					/**< Reference count */
	uint jq_closed:1;				/**< Job queue was closed */
};

static inline void
jqueue_check(const struct jqueue * const jq)
{
	g_assert(jq != NULL);
	g_assert(JQUEUE_MAGIC == jq->jq_magic);
}

#define JQUEUE_LOCK(q)		spinlock(&q->jq_lock)
#define JQUEUE_UNLOCK(q)	spinunlock(&q->jq_lock)

/**
 * The job key.
 */
struct jqkey {
	process_fn_t jk_job;			/**< Job routine */
	void *jk_arg;					/**< Job argument */
};

enum jqjob_magic { JQUEUE_JOB_MAGIC = 0x0ce43fc8 };

/**
 * A job entry.
 */
struct jqjob {
	enum jqjob_magic jj_magic;		/**< Magic number */
	time_t jj_time;					/**< Job queue time, for stats and logs */
	jqueue_t *jj_queue;				/**< Job queue where job is listed */
	struct jqkey jj_job;			/**< The job to run, key within hevset */
	notify_data_fn_t jj_done;		/**< Optional "job done" notifier */
	void *jj_done_arg;				/**< Notifier argument */
};

static inline void
jqjob_check(const struct jqjob * const jj)
{
	g_assert(jj != NULL);
	g_assert(JQUEUE_JOB_MAGIC == jj->jj_magic);
}

/**
 * All the job queues are linked together so that we can collect statistics
 * about them or clean them up at exit time.
 */
static elist_t jq_vars = ELIST_INIT(offsetof(jqueue_t, jq_link));
static spinlock_t jq_vars_slk = SPINLOCK_INIT;

#define JQ_VARS_LOCK		spinlock(&jq_vars_slk)
#define JQ_VARS_UNLOCK		spinunlock(&jq_vars_slk)

static jqueue_t *job_queue;		/**< The main job queue */
static once_flag_t jq_inited;	/**< Whether global initialization was done */

/**
 * Add new job queue to the global list.
 */
static void
jq_vars_add(jqueue_t *jq)
{
	jqueue_check(jq);

	JQ_VARS_LOCK;
	elist_append(&jq_vars, jq);
	JQ_VARS_UNLOCK;
}

/**
 * Remove job queue from the global list.
 */
static void
jq_vars_remove(jqueue_t *jq)
{
	jqueue_check(jq);

	JQ_VARS_LOCK;
	elist_remove(&jq_vars, jq);
	JQ_VARS_UNLOCK;
}

/**
 * Main hash routine for a jqkey.
 */
static uint
jq_key_hash(const void *key)
{
	const struct jqkey *jk = key;

	return pointer_hash_fast(jk->jk_job) + pointer_hash_fast(jk->jk_arg);
}

/**
 * Secondary hash routine for a jqkey.
 */
static uint
jq_key_hash2(const void *key)
{
	const struct jqkey *jk = key;

	return binary_hash(jk, sizeof *jk);
}

/**
 * Test equality of jqkey structures.
 */
static bool
jq_key_eq(const void *a, const void *b)
{
	const struct jqkey *ja = a, *jb = b;

	return ja->jk_job == jb->jk_job && ja->jk_arg == jb->jk_arg;
}

/**
 * @return the job queue name
 */
const char *
jq_name(const jqueue_t *jq)
{
	jqueue_check(jq);

	return jq->jq_name;
}

/**
 * Create a new job queue.
 *
 * @param name		job queue name, for logging
 * @param tp		the thread pool to use (NULL = default job pool)
 *
 * @return a new job queue.
 */
jqueue_t *
jq_make(const char *name, struct tpool *tp)
{
	jqueue_t *jq;

	g_assert(name != NULL);
	g_assert_log(tp != NULL || job_queue != NULL,
		"%s(): cannot supply NULL thread pool whith no main job queue yet",
		G_STRFUNC);

	WALLOC0(jq);
	jq->jq_magic = JQUEUE_MAGIC;
	jq->jq_name = name;
	jq->jq_jobs = hevset_create_any(
		offsetof(struct jqjob, jj_job),
		jq_key_hash, jq_key_hash2, jq_key_eq);
	spinlock_init(&jq->jq_lock);
	jq->jq_pool = tp != NULL ? tp : job_queue->jq_pool;
	jq->jq_refcnt = 1;

	jq_vars_add(jq);

	return jq;
}

/**
 * Once routine initializing the job queue layer.
 */
static void
jq_init_once(void)
{
	tpool_t *tp;

	/*
	 * Create the default pool we are going to use when not given an
	 * explicit one.
	 *
	 * We keep at minimum zero thread, and the maximum amount of threads
	 * we allow is 1 + CPUs / 5.  The rationale is that this is going to
	 * be a processing pool, so we do want threads available but we do
	 * not want too many running threads at the same time doing possibly
	 * intensive processing.
	 */

	tp = tpool_create("jq", 0, 1 + getcpucount() / 5, JQ_POOL_WATCH);
	job_queue = jq_make("main", tp);
}

static inline void
jq_main_init(void)
{
	ONCE_FLAG_RUN(jq_inited, jq_init_once);
}

/**
 * @return the main job queue.
 */
jqueue_t *
jq_main(void)
{
	jq_main_init();
	return job_queue;
}

/**
 * Initialize the job queue layer.
 */
void
jq_init(void)
{
	jq_main_init();
}

static struct jqjob *
jq_job_alloc(const jqueue_t *jq)
{
	struct jqjob *jj;

	WALLOC0(jj);
	jj->jj_magic = JQUEUE_JOB_MAGIC;
	jj->jj_queue = deconstify_pointer(jq);
	jj->jj_time  = tm_time();

	return jj;
}

static void
jq_job_free(struct jqjob *jj)
{
	jqjob_check(jj);

	jj->jj_magic = 0;
	WFREE(jj);
}

/**
 * Free job queue.
 */
static void
jq_free(jqueue_t *jq)
{
	jqueue_check(jq);

	jq_vars_remove(jq);

	JQUEUE_LOCK(jq);

	g_assert_log(0 == hevset_count(jq->jq_jobs),
		"%s(): attempting to free \"%s\" job queue with %zu job%s pending",
		G_STRFUNC, jq_name(jq), hevset_count(jq->jq_jobs),
		plural(hevset_count(jq->jq_jobs)));

	hevset_free_null(&jq->jq_jobs);
	tpool_delete(jq->jq_pool, FALSE);	/* No jobs, pool must be idle */
	jq->jq_magic = 0;
	spinlock_destroy(&jq->jq_lock);		/* Unlocks pool */

	WFREE(jq);
}

/**
 * Add a reference to the job queue.
 *
 * @return the referenced job queue.
 */
jqueue_t *
jq_ref(jqueue_t *jq)
{
	jqueue_check(jq);

	atomic_int_inc(&jq->jq_refcnt);
	return jq;
}

/**
 * Remove a reference to the job queue and nullify pointer.
 *
 * When the last reference is gone, the object is collected as soon as there
 * are no more pending jobs.
 */
void
jq_unref(jqueue_t **jq_ptr)
{
	jqueue_t *jq = *jq_ptr;

	if (jq != NULL) {
		jqueue_check(jq);
		g_assert(jq->jq_refcnt > 0);

		JQUEUE_LOCK(jq);

		/*
		 * Just because the reference count drops to 0 does not mean there
		 * are no more references to the object: all the jobs sent to the
		 * thread pool and which have not been completed yet are implicitly
		 * referencing the queue through the jqjob structure.
		 *
		 * When the last reference is gone, we mark the queue as closed and
		 * it should no longer be able to get any job.  Furthermore, the
		 * object will be collected when the last job is completed thanks to
		 * jq_notify_done().
		 */

		if (atomic_int_dec_is_zero(&jq->jq_refcnt)) {
			if (0 == hevset_count(jq->jq_jobs)) {
				JQUEUE_UNLOCK(jq);	/* All references to object are gone! */
				jq_free(jq);
				goto nullify;
			} else {
				jq->jq_closed = TRUE;
			}
		}

		JQUEUE_UNLOCK(jq);

		/* FALL THROUGH */

	nullify:
		*jq_ptr = NULL;
	}
}

/**
 * The notification wrapper we're installing for every job we enqueue.
 *
 * Its purpose is to re-route to the optional user notification callback
 * after cleaning up the internal data structures to mark the job as done.
 *
 * @param data			the returned value from the run job
 * @param user_data		our initial argument (the jqjob structure)
 */
static void
jq_notify_done(void *data, void *user_data)
{
	struct jqjob *jj = user_data;
	jqueue_t *jq;
	bool found, closed;

	jqjob_check(jj);

	jq = jj->jj_queue;
	jqueue_check(jq);

	JQUEUE_LOCK(jq);

	found = hevset_remove(jq->jq_jobs, &jj->jj_job);

	g_assert_log(found,
		"%s(): cannot find job %s(%p) in \"%s\" job queue",
		G_STRFUNC, stacktrace_function_name(jj->jj_job.jk_job),
		jj->jj_job.jk_arg, jq_name(jq));

	closed = jq->jq_closed && 0 == hevset_count(jq->jq_jobs);

	JQUEUE_UNLOCK(jq);

	if (jj->jj_done != NULL)
		(*jj->jj_done)(data, jj->jj_done_arg);

	jq_job_free(jj);

	if (closed)
		jq_unref(&jq);		/* Last job finished */
}

/**
 * Insert new job with notification.
 *
 * @param jq		the job queue where job is to be inserted
 * @param fn		the job routine
 * @param arg		the job argument
 * @param done		the job notification routine
 * @param done_arg	argument to the job notification routine
 *
 * @return TRUE if the job was inserted, FALSE if it was a duplicate.
 */
bool
jq_insert_full(jqueue_t *jq, process_fn_t fn, void *arg,
	notify_data_fn_t done, void *done_arg)
{
	struct jqjob *jj;

	jqueue_check(jq);
	g_assert(fn != NULL);

	jj = jq_job_alloc(jq);	/* Allocate memory before taking lock */
	jj->jj_job.jk_job = fn;
	jj->jj_job.jk_arg = arg;

	JQUEUE_LOCK(jq);

	/*
	 * There are two reasons for us to refuse that job:
	 *
	 * 1- an identical job already exists.
	 * 2- the pool was flagged as "closed", meaning it is shutting down.
	 */

	if (hevset_contains(jq->jq_jobs, &jj->jj_job) || jq->jq_closed) {
		JQUEUE_UNLOCK(jq);
		jq_job_free(jj);
		return FALSE;		/* A similar job exists */
	}

	/*
	 * We have a new job.
	 */

	hevset_insert_key(jq->jq_jobs, &jj->jj_job);
	JQUEUE_UNLOCK(jq);

	/*
	 * Finish completing the job information before sending the
	 * work to the thread pool, intercepting the completion
	 * notification to be able to clean up.
	 */

	jj->jj_done     = done;
	jj->jj_done_arg = done_arg;

	tpool_run_full(jq->jq_pool, fn, arg, jq_notify_done, jj);

	return TRUE;			/* New job enqueued */
}

/**
 * Insert new job with no notification.
 *
 * @param jq		the job queue where job is to be inserted
 * @param fn		the job routine
 * @param arg		the job argument
 *
 * @return TRUE if the job was inserted, FALSE if it was a duplicate.
 */
bool
jq_insert(jqueue_t *jq, process_fn_t fn, void *arg)
{
	return jq_insert_full(jq, fn, arg, NULL, NULL);
}

/**
 * Insert new job with no notification in the main job queue.
 *
 * @param fn		the job routine
 * @param arg		the job argument
 *
 * @return TRUE if the job was inserted, FALSE if it was a duplicate.
 */
bool
jq_main_insert(process_fn_t fn, void *arg)
{
	return jq_insert_full(jq_main(), fn, arg, NULL, NULL);
}

/**
 * Insert new job with notification in the main job queue.
 *
 * @param fn		the job routine
 * @param arg		the job argument
 * @param done		the job notification routine
 * @param done_arg	argument to the job notification routine
 *
 * @return TRUE if the job was inserted, FALSE if it was a duplicate.
 */
bool
jq_main_insert_full(process_fn_t fn, void *arg,
	notify_data_fn_t done, void *done_arg)
{
	return jq_insert_full(jq_main(), fn, arg, done, done_arg);
}

/**
 * Shutdown the job queue layer.
 */
void
jq_close(void)
{
	if (job_queue != NULL) {
		size_t cnt;

		jqueue_check(job_queue);

		JQUEUE_LOCK(job_queue);

		g_assert(1 == job_queue->jq_refcnt);	/* Internal object */

		job_queue->jq_closed = TRUE;
		cnt = hevset_count(job_queue->jq_jobs);

		JQUEUE_UNLOCK(job_queue);

		if (cnt != 0) {
			s_warning("%s(): still has %zu pending job%s in main job queue",
				G_STRFUNC, cnt, plural(cnt));
		} else {
			jq_unref(&job_queue);	/* Will free since we're the last ref */
		}
	}
}

/* vi: set ts=4 sw=4 cindent: */
