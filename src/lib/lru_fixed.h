/*
 * Copyright (c) 2026 Raphael Manfredi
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
 * @ingroup lib
 * @file
 *
 * LRU fix-sized cache.
 *
 * This cache is never freed nor resized once it has been allocated.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#ifndef _lru_fixed_h_
#define _lru_fixed_h_

#include "common.h"

typedef struct lru_fixed lru_fixed_t;

/*
 * Public interface.
 */

lru_fixed_t *lru_fixed_make(
	size_t maxsize, size_t itemsize,
	hash_fn_t hash, eq_fn_t eq, free_keyval_fn_t kvfree);
void lru_fixed_thread_safe(lru_fixed_t *lc);
bool lru_fixed_lookup_copy(lru_fixed_t *lc, const void *key, void *p, size_t len);
void *lru_fixed_lookup(lru_fixed_t *lc, const void *key);
void lru_fixed_insert(lru_fixed_t *lc, const void *key, void *object, size_t len);
size_t lru_fixed_memory(const lru_fixed_t *lc);

#endif /* _lru_fixed_h_ */

/* vi: set ts=4 sw=4 cindent: */
