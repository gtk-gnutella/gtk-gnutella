/*
 * Copyright (c) 2016 Raphael Manfredi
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
 * Registers callbacks to invoke when thread releases its last lock.
 *
 * This is meant to be used to defer processing that would cause the calling
 * thread to possibly sleep for a long time, whilst it is still holding locks.
 *
 * @author Raphael Manfredi
 * @date 2016
 */

#include "common.h"

#include "nolock.h"

#include "pslist.h"
#include "thread.h"
#include "tsig.h"
#include "stacktrace.h"
#include "walloc.h"

#include "override.h"			/* Must be the last header included */

enum nolock_cb_magic { NOLOCK_CB_MAGIC = 0x2c999909 };

/**
 * A callback descriptor.
 */
struct nolock_cb {
	enum nolock_cb_magic magic;		/* Magic number */
	uint stid;						/* Calling thread ID, for assertions */
	notify_fn_t cb;					/* Callback routine */
	void *arg;						/* Argument for callback routine */
};

static inline void
nolock_cb_check(const struct nolock_cb * const nc)
{
	g_assert(nc != NULL);
	g_assert(NOLOCK_CB_MAGIC == nc->magic);
}

/**
 * Per-thread list of callbacks to invoke (in LIFO order) when a thread
 * releases all its locks.
 */
static pslist_t *nolock_list[THREAD_MAX];

/**
 * Thread signal handler to process the registered callbacks.
 */
static void
nolock_signal_handle(int sig)
{
	uint stid = thread_small_id();
	struct nolock_cb *nc;

	g_assert(TSIG_NOLOCK == sig);
	g_assert(0 == thread_lock_count());
	g_assert(nolock_list[stid] != NULL);

s_carp("%s(): dispatching pending events...", G_STRFUNC);

	while (NULL != (nc = pslist_shift(&nolock_list[stid]))) {
		nolock_cb_check(nc);
		g_assert(stid == nc->stid);
s_debug("%s(): dispatching %s(%p)",
	G_STRFUNC, stacktrace_function_name(nc->cb), nc->arg);
		(*nc->cb)(nc->arg);
		WFREE(nc);
	}

s_debug("%s(): dispatching done!", G_STRFUNC);
}

/**
 * Register a callback to invoke when the current thread releases all its locks.
 *
 * The argument is allocated by our caller, if needed, and will be released by
 * the callback, if needed. We pass it as an opaque value.
 *
 * If the thread does not hold locks currently, the callback is immediately
 * invoked.
 *
 * If the thread holds locks, the callback is enqueued in a LIFO queue for
 * later invocation in the calling thread context.
 */
void
nolock_call(notify_fn_t cb, void *arg)
{
	uint stid;
	struct nolock_cb *nc;

	if (0 == thread_lock_count()) {
		(*cb)(arg);
		return;
	}

	stid = thread_small_id();

	g_assert(stid < N_ITEMS(nolock_list));

	WALLOC0(nc);
	nc->magic = NOLOCK_CB_MAGIC;
	nc->stid = stid;
	nc->cb = cb;
	nc->arg = arg;

	/*
	 * Initialize the thread signal handler if no items are in the list.
	 *
	 * Note that the TSIG_NOLOCK signal we are sending cannot be delivered
	 * yet because the current thread is holding at least a lock, and this
	 * prevents signal delivery since it defines a critical section.
	 */

	if (NULL == nolock_list[stid]) {
		thread_signal(TSIG_NOLOCK, nolock_signal_handle);
		thread_kill(stid, TSIG_NOLOCK);
	}

	nolock_list[stid] = pslist_prepend(nolock_list[stid], nc);

s_carp("%s(): registering %s(%p)",
	G_STRFUNC, stacktrace_function_name(cb), arg);
thread_lock_dump_if_any(STDERR_FILENO, stid);
}

/* vi: set ts=4 sw=4 cindent: */
