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
 * @author Raphael Manfredi
 * @date 2014
 */

#ifndef _tpool_h_
#define _tpool_h_

#include "timestamp.h"		/* For time_delta_t */

struct tpool;
typedef struct tpool tpool_t;

enum tpool_info_magic { TPOOL_INFO_MAGIC = 0x085c9533 };

/**
 * Thread pool information that can be retrieved.
 */
typedef struct {
	enum tpool_info_magic magic;
	const char *name;			/**< Pool name (atom) */
	uint min;					/**< Min amount of threads */
	uint max;					/**< Max amount of threads */
	uint count;					/**< Current amount of threads */
	uint busy;					/**< Amount of busy threads */
	uint watch;					/**< Watch period, in seconds */
	time_delta_t next_check;	/**< Next check, in seconds */
	size_t pending;				/**< Amount of pending tasks to run */
	size_t run;					/**< Amount of jobs run */
	size_t spawn;				/**< Amount of threads created */
} tpool_info_t;

static inline void
tpool_info_check(const tpool_info_t * const tpi)
{
	g_assert(tpi != NULL);
	g_assert(TPOOL_INFO_MAGIC == tpi->magic);
}

/*
 * Public interface.
 */

const char *tpool_name(const tpool_t *tp);
tpool_t *tpool_get(const char *name);
tpool_t *tpool_create(const char *name, uint min, uint max, int watch);
void tpool_delete(tpool_t *tp, bool waiting);

void tpool_run(tpool_t *tp, process_fn_t job, void *arg);
void tpool_run_full(tpool_t *tp,
	process_fn_t job, void *arg,
	notify_data_fn_t done, void *done_arg);

void tpool_init(void);
void tpool_close(void);

struct pslist *tpool_info_list(void);
void tpool_info_list_free_null(struct pslist **sl_ptr);

#endif /* _tpool_h_ */

/* vi: set ts=4 sw=4 cindent: */
