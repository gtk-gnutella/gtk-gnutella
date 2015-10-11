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
 * @author Raphael Manfredi
 * @date 2015
 */

#ifndef _jq_h_
#define _jq_h_

#include "common.h" 

typedef struct jqueue jqueue_t;

/*
 * Interface routines.
 */

void jq_init(void);
void jq_close(void);

struct tpool;

jqueue_t *jq_main(void);
jqueue_t *jq_make(const char *name, struct tpool *tp);
bool jq_insert(jqueue_t *jq, process_fn_t fn, void *arg);
bool jq_main_insert(process_fn_t fn, void *arg);
bool jq_insert_full(jqueue_t *jq, process_fn_t fn, void *arg,
	notify_data_fn_t done, void *done_arg);
bool jq_main_insert_full(process_fn_t fn, void *arg,
	notify_data_fn_t done, void *done_arg);
const char *jq_name(const jqueue_t *jq);

jqueue_t *jq_ref(jqueue_t *jq);
void jq_unref(jqueue_t **jq_ptr);

#endif	/* _jq_h_ */

/* vi: set ts=4: */
