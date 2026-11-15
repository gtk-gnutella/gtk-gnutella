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
 *      51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 *----------------------------------------------------------------------
 */

/**
 * @ingroup lib
 * @file
 *
 * Buffer-based allocator.
 *
 * This is a thread-safe buffer-based allocator that will allocate blocks
 * of equal size from a fixed pre-allocated buffer that cannot be extended.
 * The maximum size of items that can be allocated is 2^32 bytes.
 *
 * We use a zone allocator alogorithm to allocate the fix sized blocks within
 * the arena at our disposal.
 *
 * It is meant to be used in low-level routines where one cannot assume that
 * we have any properly initialized general-purpose allocator available, and
 * yet there is a need to dynamically allocate and free memory.
 *
 * It uses its own low-level locks to be completely independent and minimize
 * the memory footprint of the allocator descriptor.
 *
 * @author Raphael Manfredi
 * @date 2016
 */

#include "common.h"

#include "balloc.h"

#include "atomic.h"
#include "casts.h"

#include "override.h"		/* Must be the last header included */

#define BALLOC_ALIGNBYTES	MEM_ALIGNBYTES
#define BALLOC_MASK			(BALLOC_ALIGNBYTES - 1)

#define balloc_round(x) 	(((ulong) (x) + BALLOC_MASK) & ~BALLOC_MASK)

enum balloc_magic { BALLOC_MAGIC = 0x4b6a2215 };

/**
 * The buffer-based allocator descriptor.
 *
 * This structure lies at the beginning of the buffer we're allocating from
 * and is therefore stolen from the available memory.  It is therefore kept
 * to a minimum size.
 */
typedef struct balloc {
	enum balloc_magic magic;		/**< Magic number */
	atomic_lock_t lock;				/**< Concurrency lock */
	size_t size;					/**< Size of each individual block */
	size_t length;					/**< Total buffer length */
	void *avail;					/**< Next available block, NULL if full */
} balloc_t;

static inline void
balloc_check(const balloc_t * const b)
{
	g_assert(b != NULL);
	g_assert(BALLOC_MAGIC == b->magic);
}

static inline void
balloc_belongs(const balloc_t * const b, const void *p)
{
	g_assert_log(ptr_cmp(p, ptr_add_offset_const(PTRLEN(b))) >= 0,
		"p=%p not after buffer base %p (offset %zu)", p, PTRLEN(b));
	g_assert_log(ptr_cmp(p, ptr_add_offset_const(b, b->length - b->size)) <= 0,
		"p=%p is not in buffer range [%p, %p] (%zu bytes) for %zu-byte blocks",
		p, b, ptr_add_offset_const(b, b->length - 1), b->length, b->size);
}

/**
 * Cram a new zone in chunk.
 *
 * @param b			the buffer allocator descriptor
 * @param size		the size of each block we allocate
 * @param buflen	the total size of the buffer
 */
static void
balloc_cram(balloc_t *b, size_t size, size_t buflen)
{
	void *start = ulong_to_pointer(balloc_round(ptr_add_offset(PTRLEN(b))));
	void *end = ptr_add_offset(b, buflen);
	void *next = NULL;

	balloc_check(b);
	g_assert_log((ulong) start == balloc_round(start),
		"%s(): base %p is not properly aligned", G_STRFUNC, b);
	g_assert_log((ulong) end == balloc_round(end),
		"%s(): buffer length %zu is not properly aligned", G_STRFUNC, buflen);

	b->length = buflen;
	b->size   = size;

	/*
	 * We can't assume we have enough room between "start" and "end" to
	 * cram an even amount blocks of "size" bytes each.  Hence we start from
	 * the end of the zone and stop as soon as the beginning of the block
	 * would lie before "start".
	 */

	for (;;) {
		void *block = ptr_add_offset(end, -size);

		if G_UNLIKELY(ptr_cmp(block, start) < 0)
			break;

		*(void **) block = next;	/* Free block points to next free one */
		next = end = block;
	}

	b->avail = next;		/* First free block in zone */
}


/**
 * Compute the arena size needed to allocate a given number of blocks.
 *
 * The returned size includes the allocator descriptor, alignment padding
 * and space for all the requested blocks.
 *
 * The arena must be aligned on MEM_ALIGNBYTES.
 *
 * @param size    size of each block
 * @param count   number of blocks to accommodate
 *
 * @return required arena size, or 0 if the request cannot be satisfied.
 */
size_t
balloc_arena_size(uint32 size, size_t count)
{
	size_t block_size, overhead;

	if (0 == size || 0 == count)
		return 0;

	/* Avoid overflow when rounding the block size. */

	if (size > MAX_INT_VAL(uint32) - BALLOC_MASK)
		return 0;

	block_size = balloc_round(size);

	/*
	 * Each free block must hold a pointer to the next free block.
	 * Also reject any overflow caused by the rounding operation.
	 */
	if (block_size < size || block_size < sizeof(void *))
		return 0;

	/* The descriptor resides at the beginning of the arena. */

	overhead = balloc_round(sizeof(balloc_t));

	/* Avoid overflow when computing the total size. */

	if (count > (SIZE_MAX - overhead) / block_size)
		return 0;

	return overhead + count * block_size;
}

/**
 * Initialize buffer to be suitable for allocating blocks of "size" bytes.
 *
 * @param size		size of blocks to allocate
 * @param base		buffer base
 * @param length	buffer length
 */
void
balloc_init(uint32 size, void *base, size_t length)
{
	balloc_t *b = base;

	g_assert(size != 0);
	g_assert(balloc_round(size) >= sizeof(void *));	/* For chaining links */

	ZERO(b);
	b->magic = BALLOC_MAGIC;

	balloc_cram(b, balloc_round(size), length);

	if (NULL == b->avail) {
		s_error("%s(): buffer %p of %zu bytes too small for %u-byte blocks",
			G_STRFUNC, base, length, size);
	}
}

/**
 * Lock buffer allocator descriptor.
 */
static void
balloc_lock(balloc_t *b)
{
	balloc_check(b);

	while (!atomic_acquire(&b->lock))
		/* empty */;
}

/**
 * Unlock buffer allocator descriptor.
 */
static void
balloc_unlock(balloc_t *b)
{
	balloc_check(b);
	g_assert(0 != b->lock);		/* Must be locked already */

	atomic_release(&b->lock);
}

/**
 * Check whether buffer appears to be initialized for allocations.
 */
bool
balloc_is_initialized(const void *base)
{
	const balloc_t *b = base;

	g_assert(base != NULL);

	return BALLOC_MAGIC == b->magic;
}

/**
 * Allocate a new blovk from an initialized buffer.
 *
 * @param base		buffer base
 *
 * @return newly allocated block address or NULL if there are no more blocks.
 */
void *
balloc_try_alloc(void *base)
{
	balloc_t *b = base;
	void *blk;

	balloc_check(b);

	balloc_lock(b);

	/* Allocated block is the head of free list */

	blk = b->avail;
	if G_LIKELY(blk != NULL)
		b->avail = *(void **) blk;

	balloc_unlock(b);

	return blk;
}

/**
 * Allocate a new block from an initialized buffer.
 *
 * @param base		buffer base
 *
 * @return newly allocated block address.
 */
void *
balloc_alloc(void *base)
{
	void *blk = balloc_try_alloc(base);

	if G_UNLIKELY(NULL == blk)
		s_error("%s(): no more free blocks in buffer %p", G_STRFUNC, base);

	return blk;
}

/**
 * Return memory used by the arena buffer.
 */
size_t
balloc_memory(const void *base)
{
	const balloc_t *b = base;

	balloc_check(b);

	return b->length;
}

/**
 * Free block allocated via balloc_alloc().
 *
 * @param base		buffer base
 * @param p			allocated block address
 */
void
balloc_free(void *base, void *p)
{
	balloc_t *b = base;

	balloc_check(b);
	balloc_belongs(b, p);

	balloc_lock(b);

	/* Put back free block at head of free list */

	*(void **) p = b->avail;
	b->avail = p;

	balloc_unlock(b);
}

/**
 * Free blocks that are part of a one-way linked list.
 *
 * @param base		buffer base
 * @param pl		head of linked list
 */
void
balloc_free_pslist(void *base, pslist_t *pl)
{
	balloc_t *b = base;
	pslist_t *l, *next;

	balloc_check(b);

	balloc_lock(b);

	for (l = pl; l != NULL; l = next) {
		balloc_belongs(b, l);
		next = l->next;
		/* Put back cell block at head of free list */
		*(void **) l = b->avail;
		b->avail = l;

	}

	balloc_unlock(b);
}

/* vi: set ts=4 sw=4 cindent: */
