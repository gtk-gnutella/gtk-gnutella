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
 * @author Raphael Manfredi
 * @date 2026
 */

#ifndef _dht_superblock_h_
#define _dht_superblock_h_

enum superblock_status {
	DHT_SB_ERROR,			/**< Cannot read, retry */
	DHT_SB_INVALID,			/**< Cannot recover, discard DHT storage */
	DHT_SB_RECOVER,			/**< One slot valid, repair the other */
	DHT_SB_VALID			/**< Both slots valid */
};

enum superblock_status dht_superblock_read(const char *path,
	uint64 *high, unsigned *slot);
bool dht_superblock_create(const char *path, uint64 *high, unsigned *slot);
bool dht_superblock_reserve(const char *path, uint64 *high, unsigned *slot);
bool dht_superblock_can_reserve(uint64 high);
bool dht_superblock_sync_dir(const char *dir);

#endif /* _dht_superblock_h_ */

/* vi: set ts=4 sw=4 cindent: */
