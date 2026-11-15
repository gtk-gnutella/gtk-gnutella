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
 * LRU fix-sized cache, allocated once and never freed nor resized.
 *
 * The cache is tying a key and an object, and offers only two operations:
 *
 * - lookup by key, returning the object if found.
 * - insertion of a (key, object) tuple, possibly replacing the existing key.
 *
 * Each time the object is looked-up or inserted, it is put at the tail of
 * the cached list.
 *
 * When the cache is full (maximum size reached), it is pruned from the head,
 * removing the least-recently used item to make room for a new one.
 *
 * Because removal of objects from the cache can happen at any time, a key/value
 * freeing routine can be supplied to free the key and the object, if necessary.
 *
 * If the cache is going to be used by multiple threads, it needs to be made
 * thread-safe by calling lru_fixed_thread_safe() after it has been created.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#include "common.h"

#include "lru_fixed.h"

#include "balloc.h"
#include "elist.h"
#include "hashing.h"
#include "hashtable.h"
#include "omalloc.h"
#include "spinlock.h"
#include "unsigned.h"

#include "override.h"		/* Must be the last header included */

enum lru_fixed_magic { LRU_FIXED_MAGIC = 0x7ad88325 };

/**
 * The descriptor of the LRU cache.
 *
 * An LRU cache is simply a set with items bearing an internal reference to
 * the key (lru_fixed_header, with the key field) and a list of the items
 * to keep track of the usage order.
 */
struct lru_fixed {
	enum lru_fixed_magic magic;		/* Magic number */
	size_t maxsize;					/* Maximum number of entries */
	size_t itemsize;				/* Size of items stored in cache */
	hash_table_t *cache_ht;			/* The LRU cache structure */
	void *ht_arena;					/* Where the hash table was allocated (info) */
	void *b_arena;					/* balloc() arena */
	size_t ht_size;					/* Length of hash table arena (info) */
	size_t b_size;					/* Length of balloc() arena (info) */
	elist_t cache_list;				/* The LRU cache structure */
	free_keyval_fn_t kvfree;		/* Freeing callback for key/value pairs */
	spinlock_t *lock;				/* Optional thread-safe lock */
};

enum lru_fixed_header_magic { LRU_FIXED_HEADER_MAGIC = 0x71f8bec4 };

/**
 * A cached item entry head.
 *
 * This is prepended to items we allocate via balloc().
 */
typedef struct lru_fixed_header {
	enum lru_fixed_header_magic magic;	/* Magic number */
	const void *key;					/* Key associated with that value */
	link_t lnk;							/* Embedded link to chain items */
} lru_fixed_header_t;

static void
lru_fixed_check(const lru_fixed_t * const lc)
{
	g_assert(lc != NULL);
	g_assert(LRU_FIXED_MAGIC == lc->magic);
}

static void
lru_fixed_header_check(const lru_fixed_header_t * const lci)
{
	g_assert(lci != NULL);
	g_assert(LRU_FIXED_HEADER_MAGIC == lci->magic);
}

/*
 * Thread-safe synchronization support.
 */

#define lru_fixed_synchronize(o) G_STMT_START {		\
	if G_UNLIKELY((o)->lock != NULL) { 				\
		lru_fixed_t *wo = deconstify_pointer(o);	\
		spinlock(wo->lock);							\
	}												\
} G_STMT_END

#define lru_fixed_unsynchronize(o) G_STMT_START {	\
	if G_UNLIKELY((o)->lock != NULL) { 				\
		lru_fixed_t *wo = deconstify_pointer(o);	\
		spinunlock(wo->lock);						\
	}												\
} G_STMT_END

#define lru_fixed_return(o, v) G_STMT_START {		\
	if G_UNLIKELY((o)->lock != NULL) 				\
		spinunlock((o)->lock);						\
	return v;										\
} G_STMT_END

#define lru_fixed_return_void(o) G_STMT_START {		\
	if G_UNLIKELY((o)->lock != NULL) 				\
		spinunlock((o)->lock);						\
	return;											\
} G_STMT_END

/**
 * Create new LRU cache container, where keys/values expire and need to be freed
 * when the LRU cache is full.
 *
 * Values are either integers (cast to pointers) or refer to real objects.
 *
 * @param maxsize	the maximum number of entries we wish to cache
 * @param itemsize	the size of the data we cache for each item
 * @param hash		the hashing function for the keys in the cache
 * @param eq		the equality function for the keys in the cache
 * @param kvfree	the key/value pair freeing callback, NULL if none.
 *
 * @return opaque handle to the container.
 */
lru_fixed_t *
lru_fixed_make(size_t maxsize, size_t itemsize,
	hash_fn_t hash, eq_fn_t eq, free_keyval_fn_t kvfree)
{
	lru_fixed_t *lc;
	size_t arena_items;
	size_t item_len;

	g_assert(size_is_positive(maxsize));
	g_assert(size_is_non_negative(itemsize));

	OMALLOC0(lc);
	lc->magic = LRU_FIXED_MAGIC;
	lc->maxsize = maxsize;
	lc->itemsize = itemsize;
	lc->kvfree = kvfree;

	/*
	 * Roughly estimate the size of the arena we need. We will aim at a
	 * hash table capable of holding 150% of the items so that it never
	 * fills-up.
	 */

	arena_items = maxsize + maxsize / 2 + (maxsize & 1);

	lc->ht_size = hash_table_fixed_arena_size(arena_items);
	lc->ht_arena = omalloc(lc->ht_size);
	lc->cache_ht = hash_table_new_full_fixed(hash, eq, lc->ht_arena, lc->ht_size);

	g_assert(hash_table_capacity(lc->cache_ht) >= arena_items);

	/*
	 * Items will be allocated from a dedicated buffer, and every user value
	 * will be following the lru_fixed_header_t structure.
	 */

	item_len    = sizeof(lru_fixed_header_t) + itemsize;
	lc->b_size  = balloc_arena_size(item_len, maxsize);
	lc->b_arena = omalloc0(lc->b_size);
	balloc_init(item_len, lc->b_arena, lc->b_size);

	elist_init(&lc->cache_list, offsetof(lru_fixed_header_t, lnk));

	lru_fixed_check(lc);
	return lc;
}

/**
 * Mark newly created LRU cache as being thread-safe.
 *
 * This makes all lookup/insert operations on the cache thread-safe.
 */
void
lru_fixed_thread_safe(lru_fixed_t *lc)
{
	lru_fixed_check(lc);

	if (NULL == lc->lock) {
		OMALLOC0(lc->lock);
		spinlock_init(lc->lock);
	}
}

/**
 * Free cached LRU item.
 */
static void
lru_fixed_header_free(lru_fixed_t *lc, lru_fixed_header_t *lci)
{
	lru_fixed_check(lc);
	lru_fixed_header_check(lci);

	hash_table_remove(lc->cache_ht, lci->key);

	/* lci + 1 goes past the header to point to the structure the user fills */

	if (lc->kvfree != NULL) {
		(*lc->kvfree)(deconstify_pointer(lci->key), lci + 1);
	}

	lci->magic = 0;
	ZERO(&lci->lnk);
	balloc_free(lc->b_arena, lci);
}

/**
 * Lookup value in cache, with copy.
 *
 * @param lc	the LRU cache
 * @param key	the key of item to look up
 * @param p		where item data must be copied
 * @parma len	size of buffer starting at p
 *
 * @return FALSE if not found, TRUE with the cached object copied otherwise.
 */
bool
lru_fixed_lookup_copy(lru_fixed_t *lc, const void *key, void *p, size_t len)
{
	lru_fixed_header_t *lci;
	void *data;

	lru_fixed_check(lc);
	g_assert(p != NULL);
	g_assert(size_is_non_negative(len));
	g_assert(len >= lc->itemsize);

	lru_fixed_synchronize(lc);

	lci = hash_table_lookup(lc->cache_ht, key);

	if (NULL == lci)
		lru_fixed_return(lc, FALSE);

	lru_fixed_header_check(lci);

	elist_moveto_tail(&lc->cache_list, lci);
	data = lci + 1;		/* Skip header */

	memcpy(p, data, lc->itemsize);

	lru_fixed_return(lc, TRUE);
}

/**
 * Lookup value in cache.
 *
 * @param lc	the LRU cache
 * @param key	the key of item to look up
 *
 * @return NULL if not found, a pointer to the cached object otherwise.
 */
void *
lru_fixed_lookup(lru_fixed_t *lc, const void *key)
{
	lru_fixed_header_t *lci;
	void *data;

	lru_fixed_check(lc);

	lru_fixed_synchronize(lc);

	lci = hash_table_lookup(lc->cache_ht, key);

	if (NULL == lci)
		lru_fixed_return(lc, NULL);

	lru_fixed_header_check(lci);

	elist_moveto_tail(&lc->cache_list, lci);
	data = lci + 1;		/* Skip header */

	lru_fixed_return(lc, data);
}

/**
 * Insert new value in cache.
 *
 * The `len` bytes starting at `p` are copied into the cache.
 *
 * @param lc	the LRU cache
 * @param key	the key of item to look up
 * @param p		where item data to cache is located
 * @parma len	size of buffer starting at p
 */
void
lru_fixed_insert(lru_fixed_t *lc, const void *key, void *p, size_t len)
{
	lru_fixed_header_t *lci;
	void *data;
	bool inserted;

	lru_fixed_check(lc);
	g_assert(p != NULL);
	g_assert(size_is_non_negative(len));
	g_assert(len == lc->itemsize);

	lru_fixed_synchronize(lc);

	lci = hash_table_lookup(lc->cache_ht, key);

	/*
	 * Duplicate insertion is allowed: it simply replaces the old value.
	 */

	if (lci != NULL) {
		lru_fixed_header_check(lci);

		if (NULL == lc->kvfree) {
			/*
			 * No resources to release: simply replace the value
			 * and make the entry the most recently used.
			 */

			data = lci + 1;
			memcpy(data, p, lc->itemsize);
			elist_moveto_tail(&lc->cache_list, lci);

			lru_fixed_return_void(lc);
		}

		/*
		 * The old key and value must be released.
		 */

		elist_remove(&lc->cache_list, lci);
		lru_fixed_header_free(lc, lci);
	}

	/* Make room if necessary, by cleaning from the head (least-recently used) */

	while (elist_count(&lc->cache_list) >= lc->maxsize) {
		lru_fixed_header_t *r = elist_shift(&lc->cache_list);
		lru_fixed_header_free(lc, r);
	}

	/* Insert new item, at the tail of the LRU list */

	lci = balloc_alloc(lc->b_arena);
	lci->magic = LRU_FIXED_HEADER_MAGIC;
	lci->key = key;
	data = lci + 1;		/* Move past header */

	memcpy(data, p, lc->itemsize);

	inserted = hash_table_insert(lc->cache_ht, key, lci);
	g_assert(inserted);
	elist_append(&lc->cache_list, lci);

	lru_fixed_return_void(lc);
}

/**
 * @return amount of memory used by the LRU cache.
 */
size_t
lru_fixed_memory(const lru_fixed_t *lc)
{
	lru_fixed_check(lc);

	return sizeof(*lc) + lc->ht_size + lc->b_size +
		(NULL == lc->lock ? 0 : sizeof(*lc->lock));
}

/* vi: set ts=4 sw=4 cindent: */
