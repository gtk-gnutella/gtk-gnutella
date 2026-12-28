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
 * DHT storage sessions and asynchronous maintenance.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#ifndef _dht_storage_h_
#define _dht_storage_h_

#include "kuid.h"

typedef struct dht_storage dht_storage_t;

struct dbmw;
struct values_storage;

void dht_storage_init(void);
dht_storage_t *dht_storage_close(struct dbmw **kd, struct values_storage *vs);
void dht_storage_unref(dht_storage_t *storage);

bool dht_storage_ready(void);
bool dht_storage_starting(const dht_storage_t *storage);

uint64 dht_storage_allocate_dbkey(void);
void dht_storage_compact(const struct dbmw *dw);
void dht_storage_sync(void);
void dht_storage_retire_value(uint64 dbkey);
void dht_storage_retire_key(const kuid_t *id);
bool dht_storage_value_retired(uint64 dbkey);
size_t dht_storage_retired_count(void);
void dht_storage_scan_schedule(void);

#endif /* _dht_storage_h_ */

/* vi: set ts=4 sw=4 cindent: */
