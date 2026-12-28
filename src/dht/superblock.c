/*
 * Copyright (c) 2026, Raphael Manfredi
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
 * @ingroup dht
 * @file
 *
 * Persistent DHT allocator metadata.
 *
 * The superblock is the safe repository of the DB key range reserved to
 * allocate the 64-bit IDs used to index items in the V and R files.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#include "common.h"

#include "superblock.h"

#include "if/gnet_property.h"
#include "if/gnet_property_priv.h"

#include "lib/compat_misc.h"
#include "lib/compat_pio.h"
#include "lib/crc.h"
#include "lib/endian.h"
#include "lib/fd.h"
#include "lib/file.h"
#include "lib/log.h"
#include "lib/stringify.h"
#include "lib/thread.h"
#include "lib/tm.h"

#include "lib/override.h"		/* Must be the last header included */

/*
 * DHT superblock version 1 (64 bytes, network byte order):
 *
 *   0..7    magic
 *   8..11   format version
 *  12..15   file length
 *  16..39   reservation slot 0 (uint64 high, uint64 seconds,
 *           uint32 nanoseconds, uint32 CRC32)
 *  40..63   reservation slot 1 (same format)
 *
 * The exclusive high-water mark is the larger slot.  The latest slot is
 * never overwritten when extending the reservation; only the older slot
 * is updated.  On restart we skip every ID covered by either reservation.
 * If only one slot is valid, we can repair the other by conservatively
 * skipping one reservation.  An invalid header or two invalid or
 * inconsistent slots require discarding all three persisted databases.
 */
/* The reservation quantum is part of the version-1 format. */
#define DHT_DBKEY_RESERVE	4096U
#define DHT_SB_VERSION		1U
#define DHT_SB_HEADER_SIZE	16
#define DHT_SB_SLOT_SIZE	24
#define DHT_SB_CRC32		0xffffffffU	/**< Initial CRC32 value */
#define DHT_SB_SIZE			(DHT_SB_HEADER_SIZE + 2 * DHT_SB_SLOT_SIZE)

/**
 * Serialized reservation slot.  Each field is a fixed-size byte array,
 * not a native-endian integer.  Access using the matching peek/poke routines.
 */
struct dht_superblock_slot {
	uint8 high[8];			/**< Exclusive allocation limit */
	uint8 seconds[8];		/**< Write time, seconds since epoch */
	uint8 nanoseconds[4];	/**< Fraction of a second */
	uint8 crc[4];			/**< CRC32 of all preceding slot bytes */
};

/**
 * Serialized superblock.  The byte-array fields specify the on-disk
 * representation independently of the host's integer representation.
 */
struct dht_superblock_disk {
	uint8 magic[8];
	uint8 version[4];
	uint8 length[4];
	struct dht_superblock_slot slots[2];
};

static const uint8 dht_superblock_magic[] = {
	'G', 'T', 'K', 'G', 'D', 'H', 'T', 0
};

/**
 * Compute the CRC32 over the serialized limit and timestamp, excluding
 * the CRC32 field itself.  The byte order is that of the on-disk slot.
 */
static uint32
dht_superblock_crc(const struct dht_superblock_slot *slot)
{
	return crc32_update(DHT_SB_CRC32, slot,
		offsetof(struct dht_superblock_slot, crc));
}

/**
 * Encode an exclusive allocation limit and the current wall-clock time
 * into a serialized slot, then protect the whole payload with a CRC32.
 * The timestamp is for diagnostics, not reservation ordering.
 */
static void
dht_superblock_encode(struct dht_superblock_slot *slot, uint64 high)
{
	tm_nano_t now;

	tm_precise_time(&now);

	/* The on-disk timestamp is unsigned, use zero before the epoch. */
	if (now.tv_sec < 0)
		ZERO(&now);

	poke_be64(slot->high, high);
	poke_be64(slot->seconds, (uint64) now.tv_sec);
	poke_be32(slot->nanoseconds, (uint32) now.tv_nsec);
	poke_be32(slot->crc, dht_superblock_crc(slot));
}

/**
 * Decode a reservation slot, checking its CRC32, timestamp and allocation
 * alignment.  Zero is reserved as an invalid ID; reservations start at 1.
 * Clock adjustments cannot invalidate otherwise consistent reservations.
 */
static bool
dht_superblock_decode(const struct dht_superblock_slot *slot, uint64 *high)
{
	uint64 h = peek_be64(slot->high);

	if (peek_be32(slot->crc) != dht_superblock_crc(slot))
		return FALSE;

	if (
		0 == h ||
		0 != (h - 1) % DHT_DBKEY_RESERVE ||
		peek_be32(slot->nanoseconds) >= 1000000000U
	)
		return FALSE;

	*high = h;
	return TRUE;
}

/**
 * Encode the complete initial superblock, including its version and size.
 * The layout checks ensure that the serialized structures have exactly
 * the byte offsets and sizes specified by version 1 of the file format.
 */
static void
dht_superblock_encode_file(struct dht_superblock_disk *disk, uint64 high)
{
	STATIC_ASSERT(sizeof disk->magic == sizeof dht_superblock_magic);
	STATIC_ASSERT(offsetof(struct dht_superblock_disk, version) == 8);
	STATIC_ASSERT(offsetof(struct dht_superblock_disk, length) == 12);
	STATIC_ASSERT(offsetof(struct dht_superblock_disk, slots) ==
		DHT_SB_HEADER_SIZE);
	STATIC_ASSERT(offsetof(struct dht_superblock_slot, seconds) == 8);
	STATIC_ASSERT(offsetof(struct dht_superblock_slot, nanoseconds) == 16);
	STATIC_ASSERT(offsetof(struct dht_superblock_slot, crc) == 20);
	STATIC_ASSERT(sizeof disk->slots[0] == DHT_SB_SLOT_SIZE);
	STATIC_ASSERT(sizeof *disk == DHT_SB_SIZE);

	memcpy(disk->magic, dht_superblock_magic, sizeof disk->magic);
	poke_be32(disk->version, DHT_SB_VERSION);
	poke_be32(disk->length, (uint32) sizeof *disk);
	dht_superblock_encode(&disk->slots[0], 1);
	dht_superblock_encode(&disk->slots[1], high);
}

/**
 * Validate the versioned superblock and identify the newest valid slot.
 *
 * With two valid slots, their limits must be exactly one reservation
 * apart.  The larger limit determines their order, irrespective of
 * timestamps (which may go backwards when the clock is adjusted).
 *
 * If only one slot is valid, return its limit and index, requesting
 * repair.  The invalid slot may have held a limit one reservation
 * higher, so the caller must skip that range before allocating any IDs.
 */
static enum superblock_status
dht_superblock_decode_file(const struct dht_superblock_disk *disk,
	uint64 *high, unsigned *slot)
{
	uint64 h[2];
	bool valid[2];
	unsigned latest;

	if (
		0 != memcmp(disk->magic, dht_superblock_magic,
			sizeof disk->magic) ||
		DHT_SB_VERSION != peek_be32(disk->version) ||
		sizeof *disk != peek_be32(disk->length)
	)
		return DHT_SB_INVALID;

	valid[0] = dht_superblock_decode(&disk->slots[0], &h[0]);
	valid[1] = dht_superblock_decode(&disk->slots[1], &h[1]);

	if (!valid[0] && !valid[1])
		return DHT_SB_INVALID;

	if (valid[0] && valid[1]) {
		latest = h[1] > h[0] ? 1 : 0;
		if (h[latest] - h[1 - latest] != DHT_DBKEY_RESERVE)
			return DHT_SB_INVALID;
	} else {
		latest = valid[1] ? 1 : 0;
	}

	*high = h[latest];
	*slot = latest;
	return valid[0] && valid[1] ? DHT_SB_VALID : DHT_SB_RECOVER;
}

/**
 * Read the small superblock in the background.  Distinguish a valid or
 * recoverable record from an absent or unusable one (discard storage)
 * and an I/O error (retry without destroying the databases).
 */
enum superblock_status
dht_superblock_read(const char *path, uint64 *high, unsigned *slot)
{
	struct dht_superblock_disk disk;
	filestat_t st;
	enum superblock_status status = DHT_SB_ERROR;
	ssize_t n;
	int fd, error;

	fd = file_open(path, O_RDONLY, 0);
	if (-1 == fd)
		return ENOENT == errno ? DHT_SB_INVALID : DHT_SB_ERROR;

	if (-1 == fstat(fd, &st))
		goto done;

	if (!S_ISREG(st.st_mode) || st.st_size != (fileoffset_t) sizeof disk) {
		status = DHT_SB_INVALID;
		goto done;
	}

	n = compat_pread(fd, &disk, sizeof disk, 0);
	if ((ssize_t) sizeof disk != n) {
		if (n >= 0)
			errno = EIO;
		goto done;
	}

	status = dht_superblock_decode_file(&disk, high, slot);

	if (GNET_PROPERTY(dht_storage_debug)) {
		if (DHT_SB_INVALID == status)
			g_debug("DHT superblock at %s flagged as invalid", path);
		else {
			const struct dht_superblock_slot *s = &disk.slots[*slot];
			uint64 secs = peek_be64(s->seconds);

			g_debug("DHT superblock at %s: %s slot=%u, high=%s, "
				"written at %s.%09u (%s ago)",
				path, DHT_SB_RECOVER == status ? "surviving" : "latest",
				*slot, uint64_to_gstring(*high),
				uint64_to_string(secs),
				peek_be32(s->nanoseconds),
				compact_time(delta_time(tm_time(), secs)));
		}
	}

done:
	error = errno;
	if (
		-1 == fd_close(&fd) &&
		(DHT_SB_VALID == status || DHT_SB_RECOVER == status)
	)
		return DHT_SB_ERROR;

	if (DHT_SB_ERROR == status)
		errno = error ? error : EIO;

	return status;
}

/**
 * Synchronize directory entries during store initialization.
 *
 * In particular, a valid new superblock must not survive the loss of the
 * directory changes made while discarding its predecessor's databases.
 * On Windows, directory descriptors cannot be synchronized this way.
 * There we rely on the platform's file synchronization guarantees.
 *
 * Only called from the background job.
 */
bool
dht_superblock_sync_dir(const char *dir)
{
	int fd, error;
	bool ok;

	g_assert(!thread_is_main());

	if (is_running_on_mingw())
		return TRUE;

	fd = open(dir, O_RDONLY);
	if (-1 == fd)
		return FALSE;

	fd_set_close_on_exec(fd);
	ok = 0 == fd_fsync(fd);
	error = errno;
	if (-1 == fd_close(&fd) && ok)
		return FALSE;

	if (!ok)
		errno = error;

	return ok;
}

/**
 * Write and synchronize the superblock or one of its reservation slots.
 * The file has a fixed format and length.  The latest acknowledged slot
 * is not overwritten while reserving the next range.
 *
 * A failed or partial write (including a failed synchronization) does not
 * authorize the new range.  A retry rewrites the same slot and same limit.
 * All persistence I/O takes place in the background job.
 */
static bool
dht_superblock_write(const char *path, uint64 high, unsigned slot, bool create)
{
	struct dht_superblock_disk disk;
	const void *data;
	size_t len;
	fileoffset_t offset;
	ssize_t n;
	int flags = O_RDWR, fd, error;
	bool ok = FALSE;

	g_assert(slot < N_ITEMS(disk.slots));
	g_assert(!thread_is_main());

	if (create) {
		g_assert(1 == slot);
		g_assert(1 + DHT_DBKEY_RESERVE == high);

		flags |= O_CREAT | O_TRUNC;
		dht_superblock_encode_file(&disk, high);
		data = &disk;
		len = sizeof disk;
		offset = 0;
	} else {
		dht_superblock_encode(&disk.slots[slot], high);
		data = &disk.slots[slot];
		len = sizeof disk.slots[slot];
		offset = offsetof(struct dht_superblock_disk, slots) + slot * len;
	}

	fd = file_open(path, flags, S_IRUSR | S_IWUSR);
	if (-1 == fd)
		return FALSE;

	n = compat_pwrite(fd, data, len, offset);
	if ((ssize_t) len == n) {
		ok = 0 == fd_fdatasync(fd);
	} else if (n >= 0) {
		errno = EIO;
	}

	error = errno;
	if (-1 == fd_close(&fd) && ok)
		return FALSE;

	if (!ok)
		errno = error ? error : EIO;

	return ok;
}

/**
 * Reserve the next range of DB keys, retaining the current reservation on
 * I/O failure.  Never wrap the allocator even when the store is empty.
 *
 * The caller supplies the last acknowledged slot and high-water mark;
 * they are updated only after successful synchronization.
 */
bool
dht_superblock_reserve(const char *path, uint64 *high, unsigned *slot)
{
	uint64 next;
	unsigned slot_n = *slot;

	g_assert(slot_n <= 1U);

	if (!dht_superblock_can_reserve(*high)) {
		errno = EOVERFLOW;
		return FALSE;
	}

	next = *high + DHT_DBKEY_RESERVE;
	if (!dht_superblock_write(path, next, 1 - slot_n, FALSE))
		return FALSE;

	*slot = 1 - slot_n;		/* This alternates slots between 0 and 1 */
	*high = next;
	return TRUE;
}

/**
 * Create a superblock with the first reserved range.
 *
 * The caller must durably discard the previous databases beforehand.
 */
bool
dht_superblock_create(const char *path, uint64 *high, unsigned *slot)
{
	*high = 1 + DHT_DBKEY_RESERVE;
	*slot = 1;

	return dht_superblock_write(path, *high, *slot, TRUE);
}

/**
 * Can the allocation limit be extended without wrapping around?
 */
bool
dht_superblock_can_reserve(uint64 high)
{
	return high <= (uint64) -1 - DHT_DBKEY_RESERVE;
}

/* vi: set ts=4 sw=4 cindent: */
