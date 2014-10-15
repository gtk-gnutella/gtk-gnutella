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

struct tpool;
typedef struct tpool tpool_t;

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

#endif /* _tpool_h_ */

/* vi: set ts=4 sw=4 cindent: */
