/*
 * Copyright (c) 2008, Raphael Manfredi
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
 * Local key management.
 *
 * @author Raphael Manfredi
 * @date 2008
 */

#ifndef _dht_keys_h_
#define _dht_keys_h_

#include "kuid.h"
#include "storage.h"
#include "values.h"

#include "lib/hikset.h"

#define MAX_VALUES_PER_KEY	16	/**< Max amount of values allowed under key */

/*
 * Public interface.
 */

void keys_init(void);
void keys_close(void);
/*
 * Key database and recovery interface, used by storage.c.
 */

struct keys_recovery;

struct dbmw *keys_storage_open(const char *dir, bool incore);
bool keys_storage_reset(const char *dir);
void keys_storage_adopt(struct dbmw *dw);
void keys_storage_close(struct dbmw **dw, const char *dir);
size_t keys_storage_count(void);
hikset_t *keys_storage_index(void);
void keys_storage_free_index(hikset_t **set);
bool keys_recovery_run(const dht_storage_t *storage, const kuid_t *our_kuid,
	struct dbmw *dw, const struct values_storage *vs, uint64 limit,
	struct keys_recovery **rp);
void keys_recovery_adopt(struct keys_recovery **rp);
void keys_recovery_free(struct keys_recovery **rp);

bool keys_exists(const kuid_t *key);
bool keys_is_store_loaded(const kuid_t *id);
void keys_get_status(const kuid_t *id, bool *full, bool *loaded, bool can_expire);
uint64 keys_has(const kuid_t *id, const kuid_t *cid, bool store);
void keys_add_value(const kuid_t *id, const kuid_t *cid,
	uint64 dbkey, time_t expire);
void keys_update_value(const kuid_t *id, const kuid_t *cid, time_t expire);
bool keys_remove_value(const kuid_t *id, const kuid_t *cid, uint64 dbkey);
void keys_reclaim_empty(const kuid_t *id);
int keys_get_all(const kuid_t *id, dht_value_t **valvec, int valcnt);
int keys_get(const kuid_t *id, dht_value_type_t type,
	kuid_t **secondary, int secondary_count, dht_value_t **valvec, int valcnt,
	float *loadptr, bool *cached);
bool keys_within_kball(const kuid_t *id);
bool keys_is_foreign(const kuid_t *id);
bool keys_is_nearby(const kuid_t *id);
double keys_decimation_factor(const kuid_t *key);
void keys_update_kball();
void keys_offload(const knode_t *kn);

#endif /* _dht_keys_h_ */

/* vi: set ts=4 sw=4 cindent: */
