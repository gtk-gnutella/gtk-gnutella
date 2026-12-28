/*
 * Copyright (c) 2008-2009, Raphael Manfredi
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
 * DBM wrapper for transparent serialization / deserialization
 * of data structures and cache management.
 *
 * @author Raphael Manfredi
 * @date 2008-2009
 */

#ifndef _dbmw_h_
#define _dbmw_h_

#include "dbmap.h"
#include "pmsg.h"
#include "bstr.h"

struct dbmw;
typedef struct dbmw dbmw_t;

/**
 * Serialization routine for values.
 *
 * @param mb		where the serialization will occur
 * @param data		data to serialize
 */
typedef void (*dbmw_serialize_t)(pmsg_t *mb, const void *data);

/**
 * Deserialization routine for values.
 *
 * @param bs		where serialized value is held
 * @param valptr	where deserialization should be done
 * @param len		length of arena at valptr, for assertions
 *
 * It returns nothing: errors are diagnosed by looking at ``bs'' afterwards.
 */
typedef void (*dbmw_deserialize_t)(bstr_t *bs, void *valptr, size_t len);

/**
 * Free routine for values, to reclaim data allocated during deserialization
 * and which is referenced by the value, not to reclaim the memory used by the
 * value itself.
 *
 * @param valptr	where deserialization was done
 * @param len		length of arena allocated for value, for assertions
 */
typedef void (*dbmw_free_t)(void *valptr, size_t len);

/**
 * DBMW "foreach" iterator callbacks.
 *
 * @param key		pointer to constant-length key
 * @param value		deserialized value
 * @param len		length of arena where value was deserialized
 * @param u			user-supplied additional callback argument
 *
 * @return TRUE if key/value pair is to be removed (for the dbmw_cbr_t callbak).
 */
typedef void (*dbmw_cb_t)(void *key, void *value, size_t len, void *u);
typedef bool (*dbmw_cbr_t)(void *key, void *value, size_t len, void *u);

/**
 * Flags for dbmw_sync().
 */
#define DBMW_SYNC_CACHE		(1 << 0)	/**< Sync DBMW local cache */
#define DBMW_SYNC_MAP		(1 << 1)	/**< Sync DBMW underlying map */
#define DBMW_DELETED_ONLY	(1 << 2)	/**< Only sync deleted keys */

struct dbg_config;

dbmw_t *dbmw_create(dbmap_t *dm, const char *name,
	size_t value_size, size_t value_data_size,
	dbmw_serialize_t pack, dbmw_deserialize_t unpack, dbmw_free_t valfree,
	size_t cache_size, hash_fn_t hash_func, eq_fn_t eq_func);
void dbmw_thread_safe(dbmw_t *dw);
dbmw_t *dbmw_ref(const dbmw_t *dw);
void dbmw_unref(dbmw_t **dw_ptr);
void dbmw_lock(dbmw_t *dw);
void dbmw_unlock(dbmw_t *dw);
void dbmw_destroy(dbmw_t *dw, bool close_sdbm);
ssize_t dbmw_sync(dbmw_t *dw, int which);
ssize_t dbmw_sync_sliced(dbmw_t *dw, int which, size_t slice);
void dbmw_key_unlock(dbmw_t *dw, const void *key);
void dbmw_write(dbmw_t *dw, const void *key, void *value, size_t length);
void dbmw_write_locked(dbmw_t *dw, const void *key, void *value, size_t length);
void dbmw_write_unlock(dbmw_t *dw, const void *key, void *value, size_t length);
void dbmw_write_nocache(
	dbmw_t *dw, const void *key, void *value, size_t length);
void *dbmw_read(dbmw_t *dw, const void *key, size_t *lenptr);
void *dbmw_read_lock(dbmw_t *dw, const void *key, size_t *lenptr);
void *dbmw_read_private(dbmw_t *dw, const void *key, size_t *lenptr);
bool dbmw_exists(dbmw_t *dw, const void *key);
bool dbmw_exists_lock(dbmw_t *dw, const void *key);
void dbmw_delete(dbmw_t *dw, const void *key);
bool dbmw_delete_deferred(dbmw_t *dw, const void *key);
void dbmw_delete_unlock(dbmw_t *dw, const void *key);
enum dbmap_type dbmw_map_type(const dbmw_t *dw);
const dbmap_t *dbmw_map(const dbmw_t *dw);
bool dbmw_mtime(const dbmw_t *dw, time_t *mtime);
uint64 dbmw_lost_writes(const dbmw_t *dw);
size_t dbmw_dirty_count(const dbmw_t *dw);
size_t dbmw_cache_size(const dbmw_t *dw);
size_t dbmw_count(dbmw_t *dw);
int dbmw_get_ioerr(const dbmw_t *dw);
bool dbmw_has_ioerr(const dbmw_t *dw);
const char *dbmw_name(const dbmw_t *dw);
bool dbmw_set_map_cache(dbmw_t *dw, long pages);
bool dbmw_set_volatile(dbmw_t *dw, bool is_volatile);
void dbmw_set_debugging(dbmw_t *dw, const struct dbg_config *dbg);
bool dbmw_shrink(dbmw_t *dw);
bool dbmw_rebuild(dbmw_t *dw);
bool dbmw_rebuild_async(dbmw_t *dw);
bool dbmw_rebuild_async_stats(dbmw_t *dw, struct sdbm_loose_stats *stats);
bool dbmw_clear(dbmw_t *dw);
const char *dbmw_strerror(const dbmw_t *dw);

struct pslist *dbmw_all_keys(dbmw_t *dw);
void dbmw_free_all_keys(const dbmw_t *dw, struct pslist *keys);

void dbmw_foreach(dbmw_t *dw, dbmw_cb_t cb, void *arg);
size_t dbmw_foreach_remove(dbmw_t *dw, dbmw_cbr_t cbr, void *arg);

void dbmw_loose_foreach(dbmw_t *, bool all, dbmw_cb_t cb, void *arg);
size_t dbmw_loose_foreach_remove(dbmw_t *, bool all, dbmw_cbr_t cbr, void *arg);

bool dbmw_store(dbmw_t *dw, const char *base, bool inplace);
bool dbmw_copy(dbmw_t *from, dbmw_t *to);

#endif /* _dbmw_h_ */

/* vi: set ts=4 sw=4 cindent: */
