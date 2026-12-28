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
 * Local values management.
 *
 * This file is managing values stored under our keys.
 *
 * A key that we manage can hold several values.  We distinguish these values
 * by using a secondary key: the KUID of the creator of the value.  This means
 * a given node can only publish one value per key, which is OK considering
 * the 2^160 keyspace.
 *
 * Naturally, different things need to be published under different keys.
 * Defining how one maps something to a key is a global architecture decision,
 * otherwise nobody but the original publisher can find the information and
 * process it for what it is.
 *
 * To prevent abuse, we keep track of the amount of values (whatever the key)
 * published locally by a given IP address and by class C networks (/24) and
 * define a reasonable maximum for each.
 *
 * Values are bound to a maximum size, which is node-dependent. For GTKG,
 * this is hardwired to 512 bytes and non-configurable.
 *
 * Each key tracks the amount of values stored under it and will not accept
 * more than a certain (small) amount, before denying storage for that key.
 * This is to achieve load balancing in the DHT and to let publishers know
 * that a given key is "popular".  A specific error code is returned when
 * the node is "full" for the key.
 *
 * Storage of values is not done in core but offloaded to disk. Only essential
 * information about the values is kept in RAM, mainly to handle limits and
 * data expiration.
 *
 * @author Raphael Manfredi
 * @date 2008
 */

#include "common.h"

#include "values.h"
#include "acct.h"
#include "keys.h"
#include "stats.h"
#include "storage.h"
#include "kmsg.h"
#include "knode.h"
#include "kuid.h"
#include "routing.h"
#include "stable.h"

#include "if/gnet_property.h"
#include "if/gnet_property_priv.h"
#include "if/core/settings.h"		/* For settings_dht_db_dir() */

#include "core/gnet_stats.h"

#include "lib/ascii.h"
#include "lib/atoms.h"
#include "lib/bstr.h"
#include "lib/cq.h"
#include "lib/cstr.h"
#include "lib/dbmw.h"
#include "lib/dbstore.h"
#include "lib/fd.h"
#include "lib/halloc.h"
#include "lib/hashing.h"
#include "lib/host_addr.h"
#include "lib/hset.h"
#include "lib/log.h"				/* For log_file_printable() */
#include "lib/mempcpy.h"
#include "lib/parse.h"
#include "lib/pmsg.h"
#include "lib/pslist.h"
#include "lib/str.h"
#include "lib/stringify.h"
#include "lib/tm.h"
#include "lib/unsigned.h"
#include "lib/vendors.h"
#include "lib/walloc.h"

#include "lib/override.h"		/* Must be the last header included */

/*
 * We set a maximum amount of values that can be published locally to our
 * node from a given IP address or from a class C network, in order to
 * avoid massive attacks / DHT pollution attempts.
 *
 * However, we must understand that due to caching, we may very well be
 * handed out values that fall well outside our k-ball.  So we must keep
 * the thresholds high enough to not limit useful STORE requests.
 *
 * Moreover, the threshold cannot be static: the size of the DHT can shrink
 * or expand dynamically and the thresholds must follow this expansion.
 * Therefore, we define the limits for a theoretical kball of 10.  If the
 * kball expands to 12, it means the size of the network quadrupled and we can
 * safely lower the limits by 4, down to a minimum.
 */
#define MAX_VALUES_IP	64		/**< Max # of values allowed per IP address */
#define MIN_VALUES_IP	2		/**< Min # of values allowed per IP address */
#define MAX_VALUES_NET	512		/**< Max # of values allowed per class C net */
#define MIN_VALUES_NET	16		/**< Min # of values allowed per class C net */
#define VALUES_KBALL	10		/**< Theoretical k-ball for max thresholds */

#define MAX_VALUES		262144	/**< Max # of values we accept to manage */
#define EXPIRE_PERIOD	30		/**< Asynchronous expire period: 30 secs */

#define VALUES_DB_CACHE_SIZE 1024	/**< Amount of values to keep cached */
#define RAW_DB_CACHE_SIZE	 512	/**< Amount of raw data to keep cached */

#define VALUES_COMPACT_PERIOD	(2 * 3600)	/**< 2 hours */

/**
 * Information about a value that is stored to disk and not kept in memory.
 * The structure is serialized first, not written as-is.
 *
 * We do store the so-called secondary key here as well to allow traversal
 * of the values without going through the keys first.
 *
 * NB: the actual value is stored separately in a dedicated database, indexed
 * by the same 64-bit key as the valuedata.  Two reasons for this:
 * 1) SDBM puts constraints on the total size of key+value (<= 1008 bytes).
 *    Our local key is 8 bytes, that leaves 1000 bytes at most for values.
 * 2) The access pattern is going to be different.  We shall access the meta
 *    information more often than the value itself and we don't want to
 *    read and deserialize the actual value each time, or write it back when
 *    the meta information are updated.
 */
struct valuedata {
	kuid_t id;					/**< The primary key of the value */
	time_t publish;				/**< Last publish time at our node */
	time_t replicated;			/**< Last replication time */
	time_t expire;				/**< Expiration time */
	/* Creator information */
	kuid_t cid;					/**< The "secondary key" of the value */
	vendor_code_t vcode;		/**< Vendor code who created the info */
	host_addr_t addr;			/**< IP address of creator */
	uint16 port;				/**< Port number of creator */
	uint8 major;				/**< Version major of creator */
	uint8 minor;				/**< Version minor of creator */
	/* Value information */
	dht_value_type_t type;		/**< Type of value stored */
	uint8 value_major;			/**< Major version of value */
	uint8 value_minor;			/**< Minor version of value */
	uint16 length;				/**< Value length */
	bool original;				/**< Whether we got data from creator */
	/* Statistics */
	time_t created;				/**< When we first created the value */
	uint32 n_republish;			/**< Amount of republishing we had */
	uint32 n_replication;		/**< Amount of replication we had */
	uint32 s_elapsed_publish;	/**< Sum of elapsed time between publications */
	uint32 s_elapsed_replicat;	/**< Sum of elapsed time between replications */
	uint32 n_requests;			/**< Amount of time value was requested */
};

/**
 * Total amount of values currently managed.
 */
static int values_managed = 0;

enum values_scan_magic { VALUES_SCAN_MAGIC = 0x34f6cd81U };

struct values_scan_candidates {
	uint64 dbkeys[MAX_VALUES];
};

/**
 * A read-only expiration scan, owned by the storage session.
 * The worker owns the DBMW reference until the scan ends.  Candidate IDs
 * are then handed to the main thread, which alone changes logical state.
 * The vector is bounded by the maximum number of managed values.
 */
struct values_scan {
	enum values_scan_magic magic;
	dbmw_t *dw;				/**< DBMW reference for the worker */
	struct values_scan_candidates *ids;	/**< Candidate IDs */
	size_t count;			/**< Candidates recorded */
	size_t visited;			/**< Loose iteration callbacks */
	size_t offset;			/**< Candidates processed in main thread */
	size_t reclaimed;		/**< Values actually reclaimed */
	time_t now;				/**< Expiration scan cutoff */
	bool full;				/**< Candidate vector overflowed */
};

static inline void
values_scan_check(const struct values_scan * const scan)
{
	g_assert(scan != NULL);
	g_assert(VALUES_SCAN_MAGIC == scan->magic);
}

/**
 * Counts number of values currently stored per IPv4 address and per class C
 * network.
 */
static acct_net_t *values_per_ip;
static acct_net_t *values_per_class_c;

/**
 * Records expired DB keys that have been identified but not physically
 * removed yet.
 */
static hset_t *expired;

/**
 * DBM wrapper to store valuedata.
 */
static dbmw_t *db_valuedata;
static char db_valbase[] = "dht_values";
static char db_valwhat[] = "DHT value data";

/**
 * DBM wrapper to store actual data.
 */
static dbmw_t *db_rawdata;
static char db_rawbase[] = "dht_raw";
static char db_rawwhat[] = "DHT raw data";

/**
 * DBM wrapper to remember expired (key, creator_id) tuples.
 */
static dbmw_t *db_expired;
static char db_expbase[] = "dht_expired";
static char db_expwhat[] = "DHT expired values";

static cperiodic_t *values_expire_ev;	/**< Value expire periodic event */
static cperiodic_t *values_compact_ev;	/**< Periodic DB compaction event */

/**
 * @return amount of values managed.
 */
size_t
values_count(void)
{
	g_assert(values_managed >= 0);

	return (size_t) values_managed;
}

/**
 * @return max amount of values we can accept per IP address.
 */
static size_t
values_max_per_ip(void)
{
	int kball = dht_get_kball_furthest();
	uint result = MAX_VALUES_IP;

	/*
	 * The larger the network, the less values we store per IP address.
	 */

	if (kball < VALUES_KBALL) {
		int delta = VALUES_KBALL - kball;
		result *= 1U << delta;
	} else if (kball > VALUES_KBALL) {
		int delta = kball - VALUES_KBALL;
		result /= 1U << delta;
	}

	return MAX(result, MIN_VALUES_IP);
}

/**
 * @return max amount of values we can accept per class C network.
 */
static size_t
values_max_per_net(void)
{
	int kball = dht_get_kball_furthest();
	uint result = MAX_VALUES_NET;

	/*
	 * The larger the network, the less values we store per class C network.
	 */

	if (kball < VALUES_KBALL) {
		int delta = VALUES_KBALL - kball;
		result *= 1U << delta;
	} else if (kball > VALUES_KBALL) {
		int delta = kball - VALUES_KBALL;
		result /= 1U << delta;
	}

	return MAX(result, MIN_VALUES_NET);
}

#define VALUES_DATA_VERSION	1		/* Serialization version number */

/**
 * Serialization routine for valuedata.
 */
static void
serialize_valuedata(pmsg_t *mb, const void *data)
{
	const struct valuedata *vd = data;

	pmsg_write_u8(mb, VALUES_DATA_VERSION);
	pmsg_write(mb, vd->id.v, KUID_RAW_SIZE);
	pmsg_write_time(mb, vd->publish);
	pmsg_write_time(mb, vd->replicated);
	pmsg_write_time(mb, vd->expire);
	/* Creator information */
	pmsg_write(mb, vd->cid.v, KUID_RAW_SIZE);
	pmsg_write_be32(mb, vd->vcode.u32);
	pmsg_write_ipv4_or_ipv6_addr(mb, vd->addr);
	pmsg_write_be16(mb, vd->port);
	pmsg_write_u8(mb, vd->major);
	pmsg_write_u8(mb, vd->minor);
	/* Value information */
	pmsg_write_be32(mb, vd->type);
	pmsg_write_u8(mb, vd->value_major);
	pmsg_write_u8(mb, vd->value_minor);
	pmsg_write_be16(mb, vd->length);
	pmsg_write_boolean(mb, vd->original);
	/* Statistics */
	pmsg_write_time(mb, vd->created);
	pmsg_write_be32(mb, vd->n_republish);
	pmsg_write_be32(mb, vd->n_replication);
	pmsg_write_be32(mb, vd->s_elapsed_publish);
	pmsg_write_be32(mb, vd->s_elapsed_replicat);
	pmsg_write_be32(mb, vd->n_requests);
}

/**
 * Deserialization routine for valuedata.
 */
static void
deserialize_valuedata(bstr_t *bs, void *valptr, size_t len)
{
	struct valuedata *vd = valptr;
	uint8 version;

	g_assert(sizeof *vd == len);

	bstr_read_u8(bs, &version);
	bstr_read(bs, vd->id.v, KUID_RAW_SIZE);
	bstr_read_time(bs, &vd->publish);
	bstr_read_time(bs, &vd->replicated);
	bstr_read_time(bs, &vd->expire);
	/* Creator information */
	bstr_read(bs, vd->cid.v, KUID_RAW_SIZE);
	bstr_read_be32(bs, &vd->vcode.u32);
	bstr_read_packed_ipv4_or_ipv6_addr(bs, &vd->addr);
	bstr_read_be16(bs, &vd->port);
	bstr_read_u8(bs, &vd->major);
	bstr_read_u8(bs, &vd->minor);
	/* Value information */
	bstr_read_be32(bs, &vd->type);
	bstr_read_u8(bs, &vd->value_major);
	bstr_read_u8(bs, &vd->value_minor);
	bstr_read_be16(bs, &vd->length);
	bstr_read_boolean(bs, &vd->original);
	/* Statistics */
	bstr_read_time(bs, &vd->created);
	bstr_read_be32(bs, &vd->n_republish);
	bstr_read_be32(bs, &vd->n_replication);
	bstr_read_be32(bs, &vd->s_elapsed_publish);
	bstr_read_be32(bs, &vd->s_elapsed_replicat);
	bstr_read_be32(bs, &vd->n_requests);
}

/**
 * Converts store status code to string.
 */
static const char * const store_errstr[] = {
	"INVALID",								/* O */
	"OK",									/**< STORE_SC_OK */
	"Error",								/**< STORE_SC_ERROR */
	"Node is full for this key",			/**< STORE_SC_FULL */
	"Node is loaded for this key",			/**< STORE_SC_LOADED */
	"Node is both loaded and full for key",	/**< STORE_SC_FULL_LOADED */
	"Value is too large",					/**< STORE_SC_TOO_LARGE */
	"Storage space exhausted",				/**< STORE_SC_EXHAUSTED */
	"Creator is not acceptable",			/**< STORE_SC_BAD_CREATOR */
	"Analyzed value did not validate",		/**< STORE_SC_BAD_VALUE */
	"Improper value type",					/**< STORE_SC_BAD_TYPE */
	"Storage quota for creator reached",	/**< STORE_SC_QUOTA */
	"Replicated data is different",			/**< STORE_SC_DATA_MISMATCH */
	"Invalid security token",				/**< STORE_SC_BAD_TOKEN */
	"Value has already expired",			/**< STORE_SC_EXPIRED */
	"Database I/O error",					/**< STORE_SC_DB_IO */
};

/**
 * @return human-readable error string corresponding to error code `errnum'.
 */
const char *
dht_store_error_to_string(uint16 errnum)
{
	if (errnum == 0 || errnum >= N_ITEMS(store_errstr))
		return "Invalid error code";

	return store_errstr[errnum];
}

/**
 * A DHT value.
 */
struct dht_value {
	const knode_t *creator;	/**< The creator of the value */
	kuid_t *id;				/**< The key of the value (atom) */
	dht_value_type_t type;	/**< Type of values */
	uint8 major;			/**< Value's major version */
	uint8 minor;			/**< Value's minor version */
	uint16 length;			/**< Length of value */
	const void *data;		/**< The actual data value */
};

const kuid_t *
dht_value_key(const dht_value_t *v)
{
	return v->id;
}

const knode_t *
dht_value_creator(const dht_value_t *v)
{
	return v->creator;
}

dht_value_type_t
dht_value_type(const dht_value_t *v)
{
	return v->type;
}

uint16
dht_value_length(const dht_value_t *v)
{
	return v->length;
}

void
dht_value_dump(int fd, const dht_value_t *v)
{
	g_return_if_fail(is_valid_fd(fd));

	dump_writef(fd, "%s\n", dht_value_to_string(v));
	if (v->data != NULL) {
		dump_hex_fd(fd, "Value Data", v->data, v->length);
	}
}

/**
 * Create a DHT value.
 *
 * @param creator		the creator of the value
 * @param id			the primary key of the value
 * @param type			the DHT value type code
 * @param major			the data format major version
 * @param minor			the data format minor version
 * @param data			walloc()'ed data, or NULL if length > DHT_VALUE_MAX_LEN
 * @param length		length of the data, as read from network
 */
dht_value_t *
dht_value_make(const knode_t *creator,
	const kuid_t *primary_key, dht_value_type_t type,
	uint8 major, uint8 minor, void *data, uint16 length)
{
	dht_value_t *v;

	g_assert(length <= DHT_VALUE_MAX_LEN || NULL == data);
	g_assert(length || NULL == data);

	WALLOC(v);
	v->creator = knode_refcnt_inc(creator);
	v->id = kuid_get_atom(primary_key);
	v->type = type;
	v->major = major;
	v->minor = minor;
	v->data = data;
	v->length = length;

	return v;
}

/**
 * Patch the creator of the value to supersede its address and port.
 *
 * @param v		the value
 * @param addr	the new address to use for the creator
 * @param port	the new port to use for the creator
 */
void
dht_value_patch_creator(dht_value_t *v, host_addr_t addr, uint16 port)
{
	const knode_t *cn;

	cn = v->creator;

	/*
	 * Creator can be shared and we cannot blindly update its IP:port.
	 * When it is shared, clone it and patch the new private copy.
	 */

	if (knode_refcnt(cn) > 1) {
		v->creator = knode_clone(cn);
		knode_free(deconstify_pointer(cn));
		cn = v->creator;
	}

	g_assert(1 == knode_refcnt(cn));


	if (GNET_PROPERTY(dht_storage_debug)) {
		g_warning(
			"DHT patching creator's IP %s:%u to match sender's %s",
			host_addr_to_string(cn->addr), cn->port,
			host_addr_port_to_string(addr, port));
	}

	{
		knode_t *wcn = deconstify_pointer(cn);

		wcn->addr = addr;
		wcn->port = port;
		wcn->flags |= KNODE_F_PCONTACT;
	}
}

/**
 * Clone a DHT value.
 */
dht_value_t *
dht_value_clone(const dht_value_t *v)
{
	dht_value_t *vc;

	g_assert(v);
	g_assert(equiv(v->length > 0, v->data != NULL));

	WALLOC(vc);
	vc->creator = knode_refcnt_inc(v->creator);
	vc->id = kuid_get_atom(v->id);
	vc->type = v->type;
	vc->major = v->major;
	vc->minor = v->minor;
	vc->length = v->length;

	if (v->data) {
		vc->data = wcopy(v->data, v->length);
	}

	return vc;
}

/**
 * Free DHT value, optionally freeing the data as well.
 */
void
dht_value_free(dht_value_t *v, bool free_data)
{
	g_assert(v);
	g_assert(equiv(v->length > 0, v->data != NULL));

	knode_free(deconstify_pointer(v->creator));
	kuid_atom_free_null(&v->id);

	if (free_data && v->data) {
		g_assert(v->length && v->length <= DHT_VALUE_MAX_LEN);
		wfree(deconstify_pointer(v->data), v->length);
	}

	WFREE(v);
}

/**
 * Each value type is given a default lifetime, that can be adjusted down
 * depending on how close the node and the value's key are.
 *
 * Republishing should occur before the expiration.
 *
 * @return default value lifetime based on the type.
 */
time_delta_t
dht_value_lifetime(dht_value_type_t type)
{
	time_delta_t lifetime;

	switch (type) {
	case DHT_VT_PROX:
		lifetime = DHT_VALUE_PROX_EXPIRE;
		break;
	case DHT_VT_NOPE:
		lifetime = DHT_VALUE_NOPE_EXPIRE;
		break;
	case DHT_VT_ALOC:
		lifetime = DHT_VALUE_ALOC_EXPIRE;
		break;
	case DHT_VT_ANY:
		g_error("ANY is not a valid DHT value type");
		lifetime = 0;		/* For compilers */
		break;
	case DHT_VT_BINARY:
	case DHT_VT_GTKG:
	case DHT_VT_LIME:
	case DHT_VT_TEST:
	case DHT_VT_TEXT:
	default:
		lifetime = DHT_VALUE_EXPIRE;
		break;
	}

	return lifetime;
}

/**
 * Make up a printable version of the DHT value type.
 *
 * @param type	a 4-letter DHT value type
 * @param buf	the destination buffer to hold the result
 * @param size	size of buf in bytes
 *
 * @return length of the resulting string before potential truncation.
 */
size_t
dht_value_type_to_string_buf(uint32 type, char *buf, size_t size)
{
	if (type == DHT_VT_BINARY) {
		return cstr_bcpy(buf, size, "BIN.");
	} else {
		char tmp[5];
		size_t i;

		poke_be32(&tmp[0], type);

		for (i = 0; i < N_ITEMS(tmp) - 1; i++) {
			if (!is_ascii_print(tmp[i]))
				tmp[i] = '.';
		}
		tmp[4] = '\0';
		return cstr_bcpy(buf, size, tmp);
	}
}

/**
 * Make up a printable version of the DHT value type.
 *
 * @return pointer to static data
 */
const char *
dht_value_type_to_string(uint32 type)
{
	static char buf[5];

	dht_value_type_to_string_buf(type, ARYLEN(buf));
	return buf;
}

/**
 * Make up a printable version of the DHT value type.
 *
 * @return pointer to static data
 */
const char *
dht_value_type_to_string2(uint32 type)
{
	static char buf[5];

	dht_value_type_to_string_buf(type, ARYLEN(buf));
	return buf;
}

/**
 * Make up a printable representation of a DHT value.
 *
 * @return pointer to static data
 */
const char *
dht_value_to_string(const dht_value_t *v)
{
	static char buf[200];
	char knode[128];
	char kuid[KUID_RAW_SIZE * 2 + 1];
	char type[5];

	bin_to_hex_buf(v->id, KUID_RAW_SIZE, ARYLEN(kuid));
	knode_to_string_buf(v->creator, ARYLEN(knode));
	dht_value_type_to_string_buf(v->type, ARYLEN(type));

	str_bprintf(ARYLEN(buf),
		"value pk=%s as %s v%u.%u (%u byte%s) created by %s",
		kuid, type, v->major, v->minor, PLURAL(v->length),
		knode);

	return buf;
}

/**
 * Serialize a DHT value.
 */
void
dht_value_serialize(pmsg_t *mb, const dht_value_t *v)
{
	/* DHT value header */
	kmsg_serialize_contact(mb, v->creator);
	pmsg_write(mb, v->id, KUID_RAW_SIZE);
	pmsg_write_be32(mb, v->type);
	pmsg_write_u8(mb, v->major);
	pmsg_write_u8(mb, v->minor);
	pmsg_write_be16(mb, v->length);

	/* DHT value data */
	if (v->length)
		pmsg_write(mb, v->data, v->length);
}

/**
 * Deserialize a DHT value.
 *
 * @return the deserialized DHT value, or NULL if an error occurred.
 */
dht_value_t *
dht_value_deserialize(bstr_t *bs)
{
	dht_value_t *dv;
	kuid_t id;
	knode_t *creator;
	uint8 major, minor;
	uint16 length;
	void *data = NULL;
	uint32 type;

	creator = kmsg_deserialize_contact(bs);
	if (!creator)
		return NULL;

	bstr_read(bs, id.v, KUID_RAW_SIZE);
	bstr_read_be32(bs, &type);
	bstr_read_u8(bs, &major);
	bstr_read_u8(bs, &minor);
	bstr_read_be16(bs, &length);

	if (bstr_has_error(bs))
		goto error;

	if (length && length <= DHT_VALUE_MAX_LEN) {
		data = walloc(length);
		bstr_read(bs, data, length);
	} else {
		bstr_skip(bs, length);
	}

	if (bstr_has_error(bs))
		goto error;

	dv = dht_value_make(creator, &id, type, major, minor, data, length);
	knode_free(creator);
	return dv;

error:
	knode_free(creator);
	if (data)
		wfree(data, length);
	return NULL;
}

/**
 * qsort() callback to compare two DHT values on a length basis.
 */
int
dht_value_cmp(const void *a, const void *b)
{
	const dht_value_t * const *pa = a;
	const dht_value_t * const *pb = b;
	const dht_value_t *va = *pa;
	const dht_value_t *vb = *pb;

	return va->length == vb->length ? 0 :
		va->length < vb->length ? -1 : +1;
}

/**
 * DHT value hashing.
 */
unsigned
dht_value_hash(const void *key)
{
	const dht_value_t * const v = key;

	return kuid_hash(v->creator->id) ^ kuid_hash(v->id) ^
		((v->major << 24 ) | (v->major << 16) | v->length) ^
		v->type ^ (NULL == v->data ? 0 : binary_hash(v->data, v->length));
}

/**
 * DHT value equality test.
 */
bool
dht_value_eq(const void *p1, const void *p2)
{
	const dht_value_t * const v1 = p1;
	const dht_value_t * const v2 = p2;

	if (
		v1->length != v2->length || v1->type != v2->type ||
		v1->major != v2->major || v1->minor != v2->minor ||
		!kuid_eq(v1->creator->id, v2->creator->id) ||
		!kuid_eq(v1->id, v2->id)
	)
		return FALSE;

	if (NULL == v1->data) {
		return NULL == v2->data;
	} else {
		return NULL == v2->data ?
			FALSE : 0 == memcmp(v1->data, v2->data, v1->length);
	}
	g_assert_not_reached();
	return FALSE;
}

/**
 * Fill lookup result record with value.
 *
 * @attention
 * The filled record becomes the owner of the value data.
 */
void
dht_value_fill_record(const dht_value_t *v, lookup_val_rc_t *rc)
{
	rc->data = v->data;
	rc->length = (size_t) v->length;
	rc->addr = v->creator->addr;
	rc->type = v->type;
	rc->port = v->creator->port;
	rc->major = v->major;
	rc->minor = v->minor;
	rc->vcode = v->creator->vcode;	/* struct copy */
}

/**
 * Hash a pair of KUIDs.
 */
static uint
kuid_pair_hash(const void *key)
{
	return binary_hash(key, 2 * KUID_RAW_SIZE);
}

/**
 * Test equality of two KUID pairs.
 */
static int
kuid_pair_eq(const void *a, const void *b)
{
	return a == b || 0 == memcmp(a, b, 2 * KUID_RAW_SIZE);
}

/**
 * Fill buffer with KUID pair.
 */
static void
kuid_pair_fill(char *buf, size_t len, const kuid_t *key, const kuid_t *skey)
{
	void *p;

	g_assert(len >= 2 * KUID_RAW_SIZE);

	STATIC_ASSERT(sizeof(key->v) == KUID_RAW_SIZE);

	p = mempcpy(buf, key, KUID_RAW_SIZE);
	memcpy(p, skey, KUID_RAW_SIZE);
}

/**
 * Check whether KUID pair is marked as having expired.
 *
 * @param key		primary key
 * @param skey		secondary key
 */
static bool
kuid_pair_was_expired(const kuid_t *key, const kuid_t *skey)
{
	char buf[2 * KUID_RAW_SIZE];

	/*
	 * We don't cache expired key tuples if DHT data are kept in core
	 * because this will be mostly an ever-filling pool.
	 */

	if (DBMAP_MAP == dbmw_map_type(db_expired))
		return FALSE;

	kuid_pair_fill(ARYLEN(buf), key, skey);
	return dbmw_exists(db_expired, buf);
}

/**
 * Mark KUID pair as having expired.
 *
 * @param key		primary key
 * @param skey		secondary key
 */
static void
kuid_pair_has_expired(const kuid_t *key, const kuid_t *skey)
{
	char buf[2 * KUID_RAW_SIZE];

	/*
	 * We don't cache expired key tuples if DHT data are kept in core
	 * because this will be mostly an ever-filling pool.
	 */

	if (DBMAP_MAP == dbmw_map_type(db_expired))
		return;

	/*
	 * Only cache expired keys within our k-ball.  Anything outside
	 * is just cached data, not replication from our k-closest nodes.
	 */

	if (!keys_within_kball(key))
		return;

	kuid_pair_fill(ARYLEN(buf), key, skey);
	dbmw_write(db_expired, buf, NULL, 0);
}

/**
 * Mark KUID pair as having been republished.
 *
 * @param key		primary key
 * @param skey		secondary key
 */
static void
kuid_pair_was_republished(const kuid_t *key, const kuid_t *skey)
{
	char buf[2 * KUID_RAW_SIZE];

	/*
	 * We don't cache expired key tuples if DHT data are kept in core.
	 */

	if (DBMAP_MAP == dbmw_map_type(db_expired))
		return;

	kuid_pair_fill(ARYLEN(buf), key, skey);
	dbmw_delete(db_expired, buf);
}

/**
 * Copy valuedata from the database into caller-owned storage.
 *
 * Release the record lock before returning: the caller may need to
 * access the key or raw data databases, or re-enter the values layer.
 * Valuedata contains no pointers requiring a deep copy.
 *
 * @param dbkey	the 64-bit DB key
 * @param vd	where to copy the valuedata
 * @param missing_ok	whether a missing record is a normal occurrence
 *
 * @return TRUE if the valuedata could be retrieved.
 */
static bool
get_valuedata_internal(uint64 dbkey, struct valuedata *vd, bool missing_ok)
{
	const struct valuedata *data;
	size_t length;
	bool ioerr;

	if (dht_storage_value_retired(dbkey))
		return FALSE;		/* A detached value is no longer accessible */

	data = dbmw_read_lock(db_valuedata, &dbkey, &length);
	if (data != NULL) {
		g_assert(length == sizeof *vd);
		*vd = *data;
		dbmw_key_unlock(db_valuedata, &dbkey);
		return TRUE;
	}

	ioerr = errno != 0 && dbmw_get_ioerr(db_valuedata) != 0;
	dbmw_key_unlock(db_valuedata, &dbkey);	/* Locked even on failure */

	if (ioerr) {
		s_warning_once_per(LOG_PERIOD_MINUTE,
			"DBMW \"%s\" I/O error, bad things could happen...",
			dbmw_name(db_valuedata));
	} else if (!missing_ok) {
		s_warning_once_per(LOG_PERIOD_SECOND,
			"value for DB-key %s exists but not found in DBMW \"%s\"",
			uint64_to_string(dbkey), dbmw_name(db_valuedata));
	}

	return FALSE;
}

/**
 * Read metadata for a DB key which the caller expects to exist.
 */
static bool
get_valuedata(uint64 dbkey, struct valuedata *vd)
{
	return get_valuedata_internal(dbkey, vd, FALSE);
}

/**
 * Write caller-owned data to either the value or raw data database.
 *
 * The main thread is the sole writer of live DHT records.  Lock only
 * the target DBMW, for the duration of this unconditional write.
 * No preliminary lookup of the key is warranted.
 */
static void
values_db_write(dbmw_t *dw, const uint64 *dbkey, void *data, size_t length)
{
	dbmw_lock(dw);
	dbmw_write(dw, dbkey, data, length);
	dbmw_unlock(dw);
}

/**
 * Forget an expiration candidate, releasing the atom held by the set.
 *
 * Only called from the main thread, outside an iteration of the
 * expiration set.  The iteration itself handles removal of its entry.
 *
 * @return TRUE if there was a candidate for this DB key.
 */
static bool
values_forget_expired(uint64 dbkey)
{
	const void *key;

	if (!hset_contains_extended(expired, &dbkey, &key))
		return FALSE;

	hset_remove(expired, &dbkey);
	atom_uint64_free(key);
	return TRUE;
}

/**
 * Logically remove a value by detaching its current key association
 * and updating the accounting and expiration history.
 *
 * Only the main thread can do this.  If the association does not match,
 * leave the accounting and the databases alone: the candidate may be
 * stale, or keydata may be temporarily inaccessible.
 *
 * @return TRUE if the DB key is now logically detached and can be deleted.
 */
static bool
values_detach(uint64 dbkey, const struct valuedata *vd, bool has_expired)
{
	if (!keys_remove_value(&vd->id, &vd->cid, dbkey))
		return FALSE;

	g_assert(values_managed > 0);

	values_managed--;
	acct_net_update(values_per_class_c, vd->addr, NET_CLASS_C_MASK, -1);
	acct_net_update(values_per_ip, vd->addr, NET_IPv4_MASK, -1);
	gnet_stats_dec_general(GNR_DHT_VALUES_HELD);

	if (has_expired)
		kuid_pair_has_expired(&vd->id, &vd->cid);

	return TRUE;
}

/**
 * Remove a live value from the local store.
 *
 * Detach the value in the main thread and defer the actual V/R deletion.
 * A non-expiration removal must also forget its expiration candidate.
 * When reclaiming an expiration candidate, the iterator removes it.
 *
 * @return TRUE if the value was logically removed.
 */
static bool
delete_valuedata_at_key(uint64 dbkey, const struct valuedata *vd,
	bool has_expired)
{
	if (!values_detach(dbkey, vd, has_expired))
		return FALSE;

	if (!has_expired)
		values_forget_expired(dbkey);

	dht_storage_retire_value(dbkey);
	return TRUE;
}

/**
 * Delete a value voluntarily, using its current metadata.
 *
 * @return TRUE if the value was logically removed.
 */
static bool
delete_valuedata(uint64 dbkey)
{
	struct valuedata vd;

	if (!get_valuedata(dbkey, &vd))
		return FALSE;		/* I/O error or corrupted data */

	return delete_valuedata_at_key(dbkey, &vd, FALSE);
}

static void log_expired_value_stats(uint64 dbkey, const struct valuedata *vd);

/**
 * Reclaim a single expiration candidate in the main thread.
 *
 * Re-read current metadata before detaching, since the ID could have been
 * removed or its lifetime extended since the scan.  For a scanned ID,
 * missing metadata is normal; on successful removal, forget any recorded
 * expiration and reclaim an empty key.  When iterating over the expiration
 * set, the iterator itself takes care of removing the candidate.
 *
 * @return TRUE if the value was reclaimed.
 */
static bool
values_reclaim_dbkey(uint64 dbkey, time_t now, bool scanned)
{
	struct valuedata vd;

	if (
		!get_valuedata_internal(dbkey, &vd, scanned) ||
		delta_time(now, vd.expire) < 0
	)
		return FALSE;

	if (
		scanned &&
		GNET_PROPERTY(dht_storage_debug) > 2 &&
		!hset_contains(expired, &dbkey)
	) {
		log_expired_value_stats(dbkey, &vd);
		g_debug("DHT value DB-key %s expired", uint64_to_string(dbkey));
	}

	if (!delete_valuedata_at_key(dbkey, &vd, TRUE))
		return FALSE;

	if (scanned) {
		values_forget_expired(dbkey);
		keys_reclaim_empty(&vd.id);
	}
	if (GNET_PROPERTY(dht_storage_debug) > 2)
		g_debug("DHT value DB-key %s reclaimed", uint64_to_string(dbkey));

	return TRUE;
}

struct values_reclaim_context {
	time_t now;
	size_t checked;
	size_t reclaimed;
};

/**
 * Hash table iterator callback to reclaim an expired DB key.
 * Always discard the candidate, as before: if an I/O failure prevented
 * removal, subsequent expiration checks can discover the value again.
 */
static bool
reclaim_dbkey(const void *key, void *u_data)
{
	const uint64 *dbatom = key;
	struct values_reclaim_context *ctx = u_data;

	ctx->checked++;
	if (values_reclaim_dbkey(*dbatom, ctx->now, FALSE))
		ctx->reclaimed++;
	atom_uint64_free(dbatom);
	return TRUE;
}

/**
 * Revalidate and reclaim all recorded expiration candidates.
 */
void
values_reclaim_expired(void)
{
	struct values_reclaim_context ctx;

	ZERO(&ctx);
	ctx.now = tm_time();
	hset_foreach_remove(expired, reclaim_dbkey, &ctx);
	DHT_STATS_ADD(recorded_candidates_checked, ctx.checked);
	DHT_STATS_ADD(recorded_values_reclaimed, ctx.reclaimed);
}

/**
 * Whether to use a background expiration scan of the live value database.
 * A RAM-backed DBMAP locks its entire loose traversal, so continue to use
 * the selective keyinfo-based expiration checks for that back-end.
 * Only called from the main thread, after adoption of the databases.
 */
bool
values_storage_can_scan(void)
{
	return DBMAP_SDBM == dbmw_map_type(db_valuedata);
}

/**
 * Prepare a scan from the main thread, taking a reference to the current
 * value DBMW so the worker never has to consult the global DB pointer.
 * The worker allocates the candidate vector, not the main thread.
 */
struct values_scan *
values_scan_create(void)
{
	struct values_scan *scan;

	g_assert(values_storage_can_scan());
	WALLOC0(scan);
	scan->magic = VALUES_SCAN_MAGIC;
	scan->dw = dbmw_ref(db_valuedata);
	return scan;
}

/**
 * Collect an expired ID from the loose value traversal.  Only copy data
 * supplied by DBMW; no database access or logical state changes here.
 * A loose traversal can see duplicates or concurrent insertions, hence
 * enforce the candidate vector bound even though the store itself is capped.
 */
static void
values_scan_expired(void *key, void *value, size_t len, void *arg)
{
	struct values_scan *scan = arg;
	const struct valuedata *vd = value;
	const uint64 *dbkey = key;

	values_scan_check(scan);
	scan->visited++;

	if (
		len != sizeof *vd ||
		NULL == vd ||
		0 == *dbkey ||
		delta_time(scan->now, vd->expire) < 0
	)
		return;

	if (scan->count == N_ITEMS(scan->ids->dbkeys)) {
		scan->full = TRUE;
		return;
	}

	scan->ids->dbkeys[scan->count++] = *dbkey;
}

/**
 * Run a best-effort, read-only SDBM scan in the DBSTORE worker.
 * It may skip busy entries; those and values expiring in the meantime
 * can be picked up by subsequent scans or on-demand checks.
 *
 * Skip the traversal if the session has already been closed.  In either
 * case release the worker's DBMW reference BEFORE publishing completion
 * to the main thread, so persistence can proceed with the original handle.
 */
void
values_scan_run(struct values_scan *scan, bool active)
{
	values_scan_check(scan);
	g_assert(scan->dw != NULL);

	if (active) {
		tm_t begin;

		scan->ids = halloc(sizeof *scan->ids);
		scan->now = tm_time();
		DHT_STATS_INC(scan_runs);
		tm_current_time(&begin);
		dbmw_loose_foreach(scan->dw, FALSE, values_scan_expired, scan);
		DHT_STATS_ADD(scan_time_us, dht_stats_elapsed_us(&begin));
		DHT_STATS_ADD(scan_values_visited, scan->visited);
		DHT_STATS_ADD(scan_candidates, scan->count);
		if (scan->full)
			DHT_STATS_INC(scan_truncated);

		if (
			GNET_PROPERTY(dht_storage_debug) > 1 ||
			(GNET_PROPERTY(dht_storage_debug) && scan->full)
		) {
			g_debug("DHT VALUES collected %zu expiration candidate%s%s",
				PLURAL(scan->count), scan->full ? " (truncated)" : "");
		}
	}

	dbmw_unref(&scan->dw);
}

/**
 * Reconsider a batch of IDs from a completed scan in the main thread.
 * No DBMW pointer or cache entry from the scan is used here.
 *
 * One scheduler tick corresponds to one candidate reconsidered, whether
 * it is reclaimed or has become stale.  Report the actual number of ticks
 * used so the background scheduler can adjust the next time slice.
 *
 * @param scan		the completed scan
 * @param ticks		maximum number of candidates to reconsider
 * @param used		where to report the number of ticks used
 *
 * @return TRUE once all candidates have been processed.
 */
bool
values_scan_reclaim(struct values_scan *scan, int ticks, int *used)
{
	int i;
	size_t reclaimed;
	time_t now = tm_time();

	values_scan_check(scan);
	g_assert(NULL == scan->dw);
	g_assert(scan->offset <= scan->count);
	g_assert(ticks > 0);
	g_assert(used != NULL);

	reclaimed = scan->reclaimed;

	for (i = 0; i < ticks && scan->offset < scan->count; i++) {
		if (values_reclaim_dbkey(scan->ids->dbkeys[scan->offset++], now, TRUE))
			scan->reclaimed++;
	}

	DHT_STATS_ADD(scan_candidates_checked, i);
	DHT_STATS_ADD(scan_values_reclaimed, scan->reclaimed - reclaimed);

	*used = i;
	if (scan->offset != scan->count)
		return FALSE;

	if (
		GNET_PROPERTY(dht_storage_debug) > 1 ||
		(GNET_PROPERTY(dht_storage_debug) && scan->reclaimed != 0)
	) {
		g_debug("DHT VALUES reclaimed %zu value%s"
			" from %zu expiration candidate%s",
			PLURAL(scan->reclaimed), PLURAL(scan->count));
	}

	return TRUE;
}

/**
 * Dispose of a scan once its worker is done, or if submission failed.
 * In the latter case the DBMW reference has not been consumed yet.
 */
void
values_scan_free(struct values_scan *scan)
{
	if (NULL == scan)
		return;

	values_scan_check(scan);

	dbmw_unref(&scan->dw);
	HFREE_NULL(scan->ids);
	scan->magic = 0;
	WFREE(scan);
}

/**
 *  Callout queue periodic event for value expiration.
 */
static bool
values_periodic_expire(void *unused_obj)
{
	(void) unused_obj;

	values_reclaim_expired();
	return TRUE;		/* Keep calling */
}

/**
 *  Callout queue periodic event for database compaction.
 */
static bool
values_periodic_compact(void *unused_obj)
{
	(void) unused_obj;

	dht_storage_compact(db_rawdata);
	dht_storage_compact(db_valuedata);

	return TRUE;		/* Keep calling */
}

/**
 * Log statistics about an expired value.
 */
static void
log_expired_value_stats(uint64 dbkey, const struct valuedata *vd)
{
	if (NULL == vd)
		return;

	g_debug("DHT STORE expiring \"%s\" %s "
		"life=%s, republish#=%u, replication#=%u, request#=%u, dbkey=%s",
		dht_value_type_to_string(vd->type),
		kuid_to_hex_string(&vd->id),
		compact_time(delta_time(tm_time(), vd->created)),
		(unsigned) vd->n_republish, (unsigned) vd->n_replication,
		(unsigned) vd->n_requests, uint64_to_string(dbkey));

	if (GNET_PROPERTY(dht_storage_debug) > 1) {
		uint32 avg_publish = 0;
		uint32 avg_replicate = 0;

		if (vd->n_republish)
			avg_publish = vd->s_elapsed_publish / vd->n_republish;
		if (vd->n_replication > 1) {
			avg_replicate =
				vd->s_elapsed_replicat / (vd->n_replication - 1);
		}
		g_debug("DHT STORE averages for \"%s\" %s "
			"between republish=%s, replication=%s",
			dht_value_type_to_string(vd->type),
			kuid_to_hex_string(&vd->id),
			compact_time(avg_publish), short_time_ascii(avg_replicate));
	}
}
/**
 * Remember that a value has expired, if we did not already know about it.
 *
 * Reconsider recorded candidates at reclamation time, rather than
 * perturbing the caller's data structures.  Only the main thread
 * records or reclaims candidates for now.
 */
static void
values_expire(uint64 dbkey, const struct valuedata *vd)
{
	const uint64 *dbatom;

	if (hset_contains(expired, &dbkey))
		return;

	if (GNET_PROPERTY(dht_storage_debug))
		log_expired_value_stats(dbkey, vd);

	if (GNET_PROPERTY(dht_storage_debug) > 2)
		g_debug("DHT value DB-key %s expired", uint64_to_string(dbkey));

	dbatom = atom_uint64_get(&dbkey);
	hset_insert(expired, dbatom);
}

/**
 * Un-expire a value which was recorded as being expired.
 *
 * This can happen when we detect a value has expired and then it is
 * republished before it could be logically detached from the key.
 * Once detached, its DB key cannot be reused.
 */
static void
values_unexpire(uint64 dbkey)
{
	if (
		values_forget_expired(dbkey) &&
		GNET_PROPERTY(dht_storage_debug) > 2
	)
		g_debug("DHT value DB-key %s un-expired", uint64_to_string(dbkey));
}

/**
 * Check whether a value identified by its 64-bit DB key has expired.
 * If it has, mark it for deletion.
 *
 * @return TRUE if the value has expired and is a candidate for reclamation
 * the next time values_reclaim_expired() is called.
 * The actual expiration time is returned through `expire', if not NULL.
 */
bool
values_has_expired(uint64 dbkey, time_t now, time_t *expire)
{
	struct valuedata vd;
	bool found;

	found = get_valuedata(dbkey, &vd);

	if (expire != NULL)
		*expire = found ? vd.expire : 0;

	if (!found)
		return FALSE;		/* I/O error or corrupted database */

	if (delta_time(now, vd.expire) >= 0)  {
		values_expire(dbkey, &vd);
		return TRUE;
	}

	return FALSE;
}

/**
 * Validate that sender and valued's creator agree on other things than
 * just the KUID: they must agree on everything.
 */
static bool
validate_creator(const knode_t *sender, const dht_value_t *v)
{
	const knode_t *creator = v->creator;
	const char *what;

	if (sender->vcode.u32 != creator->vcode.u32) {
		what = "vendor code";
		goto mismatch;
	}
	if (
		sender->major != creator->major ||
		sender->minor != creator->major
	) {
		what = "version number";
		goto mismatch;
	}
	if (!host_addr_is_ipv4(creator->addr)) {
		what = "creator must use an IPv4 address";
		goto wrong;
	}
	if (!host_addr_equiv(sender->addr, creator->addr)) {
		what = "IP address";
		goto mismatch;
	}
	if (sender->port != creator->port) {
		what = "port number";
		goto mismatch;
	}
	if (sender->flags & KNODE_F_FOREIGN_IP) {
		what = "source IP mismatch";
		goto mismatch;
	}

	return TRUE;

mismatch:
	if (GNET_PROPERTY(dht_storage_debug))
		g_debug("DHT STORE rejecting \"%s\": "
			"%s mismatch between sender %s and creator %s",
			dht_value_to_string(v), what,
			knode_to_string(sender), knode_to_string2(creator));

	return FALSE;

wrong:
	if (GNET_PROPERTY(dht_storage_debug))
		g_debug("DHT STORE rejecting \"%s\": %s: sender %s and creator %s",
			dht_value_to_string(v), what,
			knode_to_string(sender), knode_to_string2(creator));

	return FALSE;
}

/**
 * Check key status: full and loaded attributes.
 *
 * @return error code, STORE_SC_OK meaning we are neither full nor loaded.
 */
static uint16
validate_load(const dht_value_t *v)
{
	bool full;
	bool loaded;

	keys_get_status(v->id, &full, &loaded, TRUE);

	if (full && loaded)
		return STORE_SC_FULL_LOADED;
	else if (full)
		return STORE_SC_FULL;
	else if (loaded)
		return STORE_SC_LOADED;
	else
		return STORE_SC_OK;
}

/**
 * Check creator's quota: amount of values held from his IP or from
 * the class C network derived from the IP.
 *
 * @return error code, STORE_SC_OK meaning quotas are not reached yet.
 */
static uint16
validate_quotas(const dht_value_t *v)
{
	uint count;
	const knode_t *c = v->creator;
	size_t max_ip = values_max_per_ip();
	size_t max_net = values_max_per_net();

	/* Specifications say: creator address must be IPv4 */
	if (!host_addr_is_ipv4(c->addr))
		return STORE_SC_BAD_CREATOR;

	count = acct_net_get(values_per_class_c, c->addr, NET_CLASS_C_MASK);

	if (GNET_PROPERTY(dht_storage_debug) > 2) {
		uint32 net = host_addr_ipv4(c->addr) & NET_CLASS_C_MASK;

		g_debug("DHT STORE has %u/%zu value%s for class C network %s",
			count, max_net, plural(count),
			host_addr_to_string(host_addr_get_ipv4(net)));
	}

	if (count >= max_net) {
		if (GNET_PROPERTY(dht_storage_debug)) {
			uint32 net = host_addr_ipv4(c->addr) & NET_CLASS_C_MASK;

			g_debug("DHT STORE rejecting \"%s\": "
				"has %u/%zu value%s for class C network %s",
				dht_value_to_string(v),
				count, max_net, plural(count),
				host_addr_to_string(host_addr_get_ipv4(net)));
		}
		goto reject;
	}

	count = acct_net_get(values_per_ip, c->addr, NET_IPv4_MASK);

	if (GNET_PROPERTY(dht_storage_debug) > 2)
		g_debug("DHT STORE has %u/%zu value%s for IP %s",
			count, max_ip, plural(count),
			host_addr_to_string(c->addr));

	if (count >= max_ip) {
		if (GNET_PROPERTY(dht_storage_debug)) {
			g_debug("DHT STORE rejecting \"%s\": has %u/%zu value%s for IP %s",
				dht_value_to_string(v),
				count, max_ip, plural(count), host_addr_to_string(c->addr));
		}
		goto reject;
	}

	return STORE_SC_OK;

reject:
	gnet_stats_inc_general(GNR_DHT_REJECTED_VALUE_ON_QUOTA);
	return STORE_SC_QUOTA;
}

/**
 * Validate that we can accept a new value for the key with that creator.
 *
 * @return error code, STORE_SC_OK meaning we can accept the value, any
 * other code being an error condition that must be propagated back.
 */
static uint16
validate_new_acceptable(const dht_value_t *v)
{
	uint16 status;

	/*
	 * Check whether we have already reached the maximum amount of values
	 * that we accept to store within our node.
	 */

	if (values_managed >= MAX_VALUES)
		return STORE_SC_EXHAUSTED;

	status = validate_load(v);			/* Check key load */

	if (STORE_SC_OK == status)
		status = validate_quotas(v);	/* Check creator's quotas */

	return status;
}

/**
 * Compute value's expiration time based on the proximity we have with the key,
 * the status of our k-ball at the time of publication and the type of data.
 *
 * @param key		the primary key
 * @param type		the value type
 * @param cn		the creator node, NULL if not an original
 * @param created	the creation date (first publish from creator)
 */
static time_t
values_expire_time(const kuid_t *key, dht_value_type_t type,
	const knode_t *cn, time_t created)
{
	time_delta_t lifetime = dht_value_lifetime(type);
	double decimation = keys_decimation_factor(key);

	g_assert(decimation > 0.0);
	g_assert(lifetime > 0);

	/*
	 * If value is an original and it's being republished, augment its
	 * default lifetime proportionally to the expected probability of
	 * presence in one republishing period, given the known node's lifetime,
	 * as long as this probability is greater than 0.5.
	 *
	 * This strategy avoid too early expiration of values republished by
	 * stable nodes, provided we are one of the k-closest nodes (decimation
	 * is 1.0).  It favors stable data by "reserving" one of the limited
	 * value slots for the key.
	 */

	if (cn != NULL && decimation <= 1.0) {	/* Signals an original, for us */
		time_delta_t alive = delta_time(tm_time(), created);
		double p = stable_alive_probability(alive, DHT_VALUE_REPUBLISH);

		if (p > 0.5) {
			lifetime += lifetime * 3.0 * (p - 0.5);

			if (GNET_PROPERTY(dht_storage_debug)) {
				g_debug("DHT STORE boosted expire of \"%s\" %s to %s, "
					"life=%s for creator %s", dht_value_type_to_string(type),
					kuid_to_hex_string(key),
					compact_time(lifetime), compact_time2(alive),
					knode_to_string(cn));
			}
		}
	}

	return time_advance(tm_time(), (ulong) (lifetime / decimation));
}

/**
 * Record valuedata information extracted from creator and DHT value.
 *
 * @param vd		the valuedata structure to fill
 * @param cn		the creator node
 * @param v			the DHT value we're going to store
 */
static void
fill_valuedata(struct valuedata *vd, const knode_t *cn, const dht_value_t *v)
{
	/*
	 * If the IP address of the creator changes during a republishing,
	 * update the quotas accordingly.  Initially, the address is not
	 * initialized, and therefore will never be equal to the creator's, hence
	 * we will enter the if() below at the first publish .
	 */

	if (!host_addr_equiv(vd->addr, cn->addr)) {
		if (host_addr_initialized(vd->addr)) {
			/* Republished from a different IP address */
			acct_net_update(values_per_class_c, vd->addr, NET_CLASS_C_MASK, -1);
			acct_net_update(values_per_ip, vd->addr, NET_IPv4_MASK, -1);
		}
		/* First publish or republishing from a different IP address */
		acct_net_update(values_per_class_c, cn->addr, NET_CLASS_C_MASK, +1);
		acct_net_update(values_per_ip, cn->addr, NET_IPv4_MASK, +1);
	}

	vd->vcode = cn->vcode;			/* struct copy */
	vd->addr = cn->addr;			/* struct copy */
	vd->port = cn->port;
	vd->major = cn->major;
	vd->minor = cn->minor;
	vd->type = v->type;
	vd->value_major = v->major;
	vd->value_minor = v->minor;
	vd->length = v->length;

	vd->expire = values_expire_time(v->id, v->type,
		vd->original ? cn : NULL, vd->created);
}

/**
 * Remove a value from our local data store.
 *
 * A "remove" operation happens when a STORE request comes for data
 * with a length of 0 bytes.  It can only be done by the creator of the
 * value, naturally.
 *
 * If the value is found under the key (we don't care about its type), it
 * is removed.  Otherwise nothing happens and all is well since we do not
 * hold the value...
 *
 * @return store status code that will be relayed back to the remote node.
 */
static uint16
values_remove(const knode_t *kn, const dht_value_t *v)
{
	const knode_t *cn = v->creator;
	const char *reason = NULL;
	uint64 dbkey;

	if (!kuid_eq(kn->id, cn->id)) {
		reason = "not from creator";
		goto done;
	}

	if (!validate_creator(kn, v)) {
		reason = "invalid creator";
		goto done;
	}

	dbkey = keys_has(v->id, v->creator->id, FALSE);
	if (0 == dbkey) {
		reason = "value not found";
		goto done;
	}

	/*
	 * If we reach this point, we hold the value and we made sure it is
	 * its creator who is asking for its removal.
	 */

	if (GNET_PROPERTY(dht_storage_debug) > 1) {
		struct valuedata vd;

		if (get_valuedata(dbkey, &vd)) {
			g_assert(kuid_eq(&vd.id, v->id));		/* Primary key */
			g_assert(kuid_eq(&vd.cid, cn->id));	/* Secondary key */

			g_debug("DHT STORE creator %s deleting %u-byte %s value %s"
				" (life %s)",
				kuid_to_hex_string(cn->id), vd.length,
				dht_value_type_to_string(vd.type),
				kuid_to_hex_string2(v->id),
				short_time_ascii(delta_time(tm_time(), vd.created)));
		}
	}

	if (delete_valuedata(dbkey))		/* Voluntary removal */
		gnet_stats_inc_general(GNR_DHT_REMOVED);

done:
	if (reason && GNET_PROPERTY(dht_storage_debug))
		g_debug("DHT STORE refusing deletion of %s: %s",
			dht_value_to_string(v), reason);

	/*
	 * I've seen LimeWire nodes re-iterate the removal requests when something
	 * other than STORE_SC_OK is returned.  Removal is special anyway in that
	 * the requestor is going to be helpless if we return an error.  So let
	 * them believe everything is fine even if it wasn't.
	 */

	return STORE_SC_OK;		/* Always succeeds */
}

/**
 * Update statistics by counting a value republishing.
 *
 * @attention
 * Must be called before updating vd->publish again.
 */
static void
value_count_republish(struct valuedata *vd)
{
	time_t now = tm_time();

	STATIC_ASSERT(DHT_VALUE_EXPIRE < MAX_INT_VAL(int32));

	/*
	 * We only count a republishing if the value was an original, i.e. not
	 * obtained through replication or caching.
	 */

	if (vd->original) {
		uint32 elapsed = (uint32) delta_time(now, vd->publish);

		vd->n_republish++;
		vd->s_elapsed_publish =
			uint32_saturate_add(vd->s_elapsed_publish, elapsed);

		if (GNET_PROPERTY(dht_storage_debug)) {
			g_debug("DHT STORE republishing of \"%s\" %s #%u after %s, "
				"life=%s", dht_value_type_to_string(vd->type),
				kuid_to_hex_string(&vd->id), (unsigned) vd->n_republish,
				compact_time(elapsed),
				compact_time2(delta_time(tm_time(), vd->created)));
		}
	}

	vd->publish = now;
	gnet_stats_inc_general(GNR_DHT_REPUBLISH);
}

/**
 * Update statistics by counting a value replication.
 */
static void
value_count_replication(struct valuedata *vd)
{
	time_t now = tm_time();

	STATIC_ASSERT(DHT_VALUE_EXPIRE < MAX_INT_VAL(int32));

	/*
	 * Only update the sum of the elapsed time between replications if
	 * we already replicated the value.
	 */

	vd->n_replication++;

	if (0 != vd->replicated) {
		uint32 elapsed = (uint32) delta_time(now, vd->replicated);
		vd->s_elapsed_replicat =
			uint32_saturate_add(vd->s_elapsed_replicat, elapsed);

		if (GNET_PROPERTY(dht_storage_debug))
			g_debug("DHT STORE replication of \"%s\" %s #%u after %s",
				dht_value_type_to_string(vd->type),
				kuid_to_hex_string(&vd->id), (unsigned) vd->n_replication,
				compact_time(elapsed));
	}

	vd->replicated = now;
	gnet_stats_inc_general(GNR_DHT_REPLICATION);
}

/**
 * Publish or replicate value in our local data store.
 *
 * @return store status code that will be relayed back to the remote node.
 */
static uint16
values_publish(const knode_t *kn, const dht_value_t *v)
{
	uint64 dbkey;
	const char *what;
	struct valuedata vd;
	bool check_data = FALSE;

	/*
	 * Look whether we already hold this value (in which case it could
	 * be either a replication or a republishing from the original creator).
	 */

	dbkey = keys_has(v->id, v->creator->id, TRUE);

	if (0 == dbkey) {
		const knode_t *cn = v->creator;
		uint16 acceptable;

		acceptable = validate_new_acceptable(v);
		if (acceptable != STORE_SC_OK)
			return acceptable;

		ZERO(&vd);

		/*
		 * We don't have the value, but if this is not an original, we
		 * need to check whether we already expired the key tuple (primary,
		 * secondary) and naturaly refuse the replication in that case.
		 */

		if (kuid_eq(kn->id, cn->id)) {
			if (!validate_creator(kn, v)) {
				gnet_stats_inc_general(GNR_DHT_REJECTED_VALUE_ON_CREATOR);
				return STORE_SC_BAD_CREATOR;
			}
			vd.original = TRUE;
		} else {
			if (kuid_pair_was_expired(kn->id, cn->id))
				goto expired;
			vd.original = FALSE;
		}

		dbkey = dht_storage_allocate_dbkey();
		if (0 == dbkey)
			return STORE_SC_DB_IO;	/* No durably reserved ID available */
		vd.id = *v->id;				/* struct copy */
		vd.cid = *cn->id;				/* struct copy */
		vd.created = tm_time();		/* First time we see this value */
		vd.publish = vd.created;
		fill_valuedata(&vd, cn, v);

		keys_add_value(v->id, cn->id, dbkey, vd.expire);

		values_managed++;
		gnet_stats_inc_general(GNR_DHT_VALUES_HELD);
		gnet_stats_inc_general(GNR_DHT_PUBLISHED);
	} else {
		bool is_original = kuid_eq(kn->id, v->creator->id);

		if (!get_valuedata(dbkey, &vd))
			return STORE_SC_DB_IO;		/* I/O error or corrupted DB */

		/*
		 * If one the following assertions fails, then it means our data
		 * management is wrong and we messed up severely somewhere.
		 */

		g_assert(kuid_eq(&vd.id, v->id));				/* Primary key */
		g_assert(kuid_eq(&vd.cid, v->creator->id));	/* Secondary key */

		/*
		 * If it's not republished by the creator, then it's a replication
		 * from a k-neighbour (or a caching by a node which did not find the
		 * value here, but we got it from someone else in between).
		 *
		 * We make sure data is consistent with what we have.
		 */

		if (!is_original) {
			if (v->type != vd.type) {
				what = "DHT value type";
				goto mismatch;
			}
			if (
				v->major != vd.value_major ||
				v->minor != vd.value_minor
			) {
				what = "value format version";
				goto mismatch;
			}
			if (v->length != vd.length) {
				what = "value length";
				goto mismatch;
			}
			check_data = TRUE;
		} else {
			const knode_t *cn = v->creator;

			if (!validate_creator(kn, v)) {
				gnet_stats_inc_general(GNR_DHT_REJECTED_VALUE_ON_CREATOR);
				return STORE_SC_BAD_CREATOR;
			}

			/*
			 * They cannot change vendor codes without at least changing
			 * their KUID...  This check can of course only be conducted
			 * when we had an original value already, not second-hand info.
			 */

			if (vd.original && vd.vcode.u32 != cn->vcode.u32) {
				what = "creator's vendor code";
				goto mismatch;
			}

			if (GNET_PROPERTY(dht_storage_debug) > 1)
				g_debug("DHT STORE creator superseding old %u-byte %s value "
					"with %s", vd.length, dht_value_type_to_string(vd.type),
					dht_value_to_string(v));

			/*
			 * Update statistics before changing the old valuedata structure.
			 */

			value_count_republish(&vd);

			vd.original = TRUE;
			fill_valuedata(&vd, cn, v);

			values_unexpire(dbkey);
			kuid_pair_was_republished(&vd.id, &vd.cid);
			keys_update_value(&vd.id, &vd.cid, vd.expire);
		}
	}

	/*
	 * Check data if sent by someone other than the creator.
	 */

	if (check_data) {
		size_t length;
		const void *data;

		if (values_has_expired(dbkey, tm_time(), NULL))
			goto expired;

		/* The thread-private payload is only used within this block. */
		data = dbmw_read_private(db_rawdata, &dbkey, &length);

		if G_UNLIKELY(NULL == data) {
			s_warning_once_per(LOG_PERIOD_MINUTE,
				"DBMW \"%s\" I/O error, %s() aborted",
				dbmw_name(db_rawdata), G_STRFUNC);
			return STORE_SC_DB_IO;		/* I/O error or corrupted DB */
		}

		if (length != vd.length) {
			/*
			 * Our bookkeeping is faulty, or the data has been corrupted.
			 */

			s_critical(
				"DBMW \"%s\" inconsistent length %u for %s in DB (expected %zu) "
				"for key %s, published %s ago by %s -- "
				"%s() aborted and data cleared",
				dbmw_name(db_rawdata), vd.length,
				dht_value_type_to_string(vd.type), length,
				kuid_to_hex_string(&vd.id),
				compact_time(delta_time(tm_time(), vd.publish)),
				host_addr_port_to_string(vd.addr, vd.port),
				G_STRFUNC
			);

			delete_valuedata_at_key(dbkey, &vd, FALSE);
			return STORE_SC_DB_IO;		/* I/O error or corrupted DB */
		}

		g_assert(v->length == vd.length);	/* Ensured by preceding code */

		if (0 != memcmp(data, v->data, v->length)) {
			if (GNET_PROPERTY(dht_storage_debug) > 15) {
				LOG_FOREACH(fd,
					dump_hex_fd(fd, "Old value payload", data, length);
				);
			}
			what = "value data";
			goto mismatch;
		}

		/*
		 * Here we checked everything the remote node sent us and it
		 * exactly matches what we have already.  Everything is thus fine
		 * and we're done.
		 */

		value_count_replication(&vd);
	} else {
		/*
		 * We got either new data or something republished by the creator.
		 */

		g_assert(v->length == vd.length);	/* Ensured by preceding code */

		values_db_write(db_rawdata, &dbkey,
			deconstify_pointer(v->data), v->length);
	}

	values_db_write(db_valuedata, &dbkey, VARLEN(vd));

	return STORE_SC_OK;

mismatch:
	if (GNET_PROPERTY(dht_storage_debug) > 1) {
		g_debug("DHT STORE spotted %s mismatch: got %s from %s {creator: %s}",
			what, dht_value_to_string(v), knode_to_string(kn),
			knode_to_string2(v->creator));
		g_debug("DHT STORE had (pk=%s, sk=%s) %s v%u.%u %u byte%s (%s)",
			kuid_to_hex_string(&vd.id), kuid_to_hex_string2(&vd.cid),
			dht_value_type_to_string(vd.type),
			vd.value_major, vd.value_minor,
			PLURAL(vd.length),
			vd.original ? "original" : "copy");
	}

	return STORE_SC_DATA_MISMATCH;

expired:
	gnet_stats_inc_general(GNR_DHT_STALE_REPLICATION);

	if (GNET_PROPERTY(dht_storage_debug))
		g_debug("DHT STORE detected replication of expired data %s from %s",
			dht_value_to_string(v), knode_to_string(kn));

	return STORE_SC_OK;		/* No error reported, data is stale and must die */
}

/**
 * Check the raw database count against the logical value count.
 *
 * A retired value may still have its raw record, or its deletion may
 * have completed without the main thread having been notified yet.
 * With no retirements outstanding the two counts must match exactly.
 */
static void
values_check_count(void)
{
	size_t retired = dht_storage_retired_count();
	size_t count = dbmw_count(db_rawdata);

	g_assert_log(
		count >= (size_t) values_managed &&
		count - values_managed <= retired,
		"rawdata count=%zu, values_managed=%d, retired=%zu",
		count, values_managed, retired);
}

/**
 * Store DHT value sent out by remote node.
 *
 * @param kn		the node who sent out the STORE request
 * @param v			the DHT value to store
 * @param token		whether a valid token was provided
 *
 * @return store status code that will be relayed back to the remote node.
 */
uint16
values_store(const knode_t *kn, const dht_value_t *v, bool token)
{
	uint16 status = STORE_SC_OK;

	knode_check(kn);
	g_assert(v);

	values_check_count();

	if (GNET_PROPERTY(dht_storage_debug) > 1) {
		g_debug("DHT STORE %s as %s v%u.%u (%u byte%s) created by %s (%s)",
			kuid_to_hex_string(v->id), dht_value_type_to_string(v->type),
			v->major, v->minor, PLURAL(v->length),
			knode_to_string(v->creator),
			kuid_eq(v->creator->id, kn->id) ? "original" : "copy");

		/* v->data can be NULL if DHT value is larger than our maximum */
		if (v->data && GNET_PROPERTY(dht_storage_debug) > 15) {
			LOG_FOREACH(fd,
				dump_hex_fd(fd, "Value payload", v->data, v->length);
			);
		}
	}

	/*
	 * If we haven't got a valid token, report error.
	 *
	 * We come thus far with invalid tokens only to get consistent debugging
	 * traces.
	 */

	if (!token) {
		status = STORE_SC_BAD_TOKEN;
		goto done;
	}

	/*
	 * Reject too large a value.
	 */

	if (v->length >= DHT_VALUE_MAX_LEN) {
		status = STORE_SC_TOO_LARGE;
		goto done;
	}

	/*
	 * Reject improper value types (ANY).
	 */

	if (DHT_VT_ANY == v->type) {
		status = STORE_SC_BAD_TYPE;
		goto done;
	}

	/*
	 * Check for unusable addresses.
	 *
	 * We don't use knode_is_usable() because we do allow port = 0 here.
	 * This is used to indicate firewalled hosts, usually.
	 */

	if (!knode_addr_is_usable(v->creator)) {
		status = STORE_SC_BAD_CREATOR;
		goto done;
	}

	/*
	 * We can attempt to publish/remove the value.
	 */

	if (!dht_storage_ready()) {
		status = STORE_SC_DB_IO;	/* Still opening/restoring storage */
		goto done;
	}

	status =  0 == v->length ? values_remove(kn, v) : values_publish(kn, v);

	values_check_count();

	/* FALL THROUGH */

done:
	if (GNET_PROPERTY(dht_storage_debug) > 1)
		g_debug("DHT STORE status for \"%s\" %s is %u (%s)",
			dht_value_type_to_string(v->type),
			kuid_to_hex_string(v->id), status,
			dht_store_error_to_string(status));

	return status;
}

/**
 * Get DHT value from 64-bit DB key if of proper type.
 *
 * @param dbkey		the 64-bit DB key
 * @param type		either DHT_VT_ANY or the type we want
 *
 * @return the DHT value, or NULL if type is not matching.
 */
dht_value_t *
values_get(uint64 dbkey, dht_value_type_t type)
{
	struct valuedata vd;
	void *vdata = NULL;
	knode_t *creator;
	dht_value_t *v;

	g_assert(dbkey != 0);		/* 0 is a special marker, not a valid key */

	if (!get_valuedata(dbkey, &vd))
		return NULL;			/* DB failure */

	if (type != DHT_VT_ANY && type != vd.type)
		return NULL;

	/*
	 * Lazy expiration: when we detect a value has expired, we record
	 * its DB key in the "expired" table, if not already present.
	 *
	 * Value are collected asynchronously every 30 secs.  Until then the
	 * key will appear as still holding the value, but the value will no
	 * longer be returned.
	 */

	if (tm_time() >= vd.expire) {
		values_expire(dbkey, &vd);
		return NULL;
	}

	/*
	 * OK, we have a value and its type matches.  Build the DHT value.
	 */

	vd.n_requests++;
	values_db_write(db_valuedata, &dbkey, VARLEN(vd));

	if (vd.length) {
		size_t length;
		const void *data;

		/* The thread-private payload is only used within this block. */
		data = dbmw_read_private(db_rawdata, &dbkey, &length);

		if G_UNLIKELY(NULL == data) {
			s_warning_once_per(LOG_PERIOD_MINUTE,
				"DBMW \"%s\" I/O error, %s() aborted",
				dbmw_name(db_rawdata), G_STRFUNC);
			return NULL;		/* I/O error or corrupted DB */
		}

		if (length != vd.length) {
			/*
			 * Our bookkeeping is faulty, or the data has been corrupted.
			 */

			s_critical(
				"DBMW \"%s\" inconsistent length %u for %s in DB (expected %zu) "
				"for key %s, published %s ago by %s -- "
				"%s() aborted and data cleared",
				dbmw_name(db_rawdata), vd.length,
				dht_value_type_to_string(vd.type), length,
				kuid_to_hex_string(&vd.id),
				compact_time(delta_time(tm_time(), vd.publish)),
				host_addr_port_to_string(vd.addr, vd.port),
				G_STRFUNC
			);

			delete_valuedata_at_key(dbkey, &vd, FALSE);
			return NULL;
		}

		vdata = wcopy(data, length);
	}

	creator = knode_new(&vd.cid, 0, vd.addr, vd.port, vd.vcode,
		vd.major, vd.minor);

	v = dht_value_make(creator, &vd.id, vd.type,
		vd.value_major, vd.value_minor, vdata, vd.length);

	knode_free(creator);
	return v;
}

enum values_recovery_magic { VALUES_RECOVERY_MAGIC = 0x2d0b72e1U };

/**
 * Private value accounting built by the startup job.  The set records
 * exactly the DB keys which survived the key database traversal.
 */
struct values_recovery {
	enum values_recovery_magic magic;
	acct_net_t *per_ip;
	acct_net_t *per_class_c;
	hset_t *dbkeys;
	size_t count;
};

static inline void
values_recovery_check(const struct values_recovery *vr)
{
	g_assert(vr != NULL);
	g_assert(VALUES_RECOVERY_MAGIC == vr->magic);
}

/**
 * Release a DB key atom held in a set.
 */
static void
values_free_dbkey(const void *key, void *u_data)
{
	const uint64 *dbkey = key;

	(void) u_data;

	atom_uint64_free(dbkey);
}

/**
 * Allocate accounting independent from the currently installed store.
 */
struct values_recovery *
values_recovery_create(void)
{
	struct values_recovery *vr;

	WALLOC0(vr);
	vr->magic = VALUES_RECOVERY_MAGIC;
	vr->per_ip = acct_net_create();
	vr->per_class_c = acct_net_create();
	vr->dbkeys = hset_create(HASH_KEY_FIXED, sizeof(uint64));
	return vr;
}

/**
 * Distinguish invalid or missing data from a failed database read.
 * An I/O error must not cause us to discard otherwise valid records.
 */
static enum values_recovery_status
values_recovery_missing(const dbmw_t *dw)
{
	if (dbmw_get_ioerr(dw) != 0 || (errno != 0 && EINVAL != errno))
		return DHT_RECOVERY_ERROR;

	return DHT_RECOVERY_DROP;
}

/**
 * Check a persisted association against both value databases.  Only count
 * values which actually belong to the supplied primary and secondary keys,
 * have not expired, and have their complete raw data.
 *
 * The databases are private to the startup job.  No DBMW lock is held
 * whilst accessing another database.
 */
enum values_recovery_status
values_recovery_retain(struct values_recovery *vr,
	const struct values_storage *vs, const kuid_t *id, const kuid_t *cid,
	uint64 dbkey, time_t now, time_t *expire)
{
	const struct valuedata *data;
	struct valuedata vd;
	size_t len;
	enum values_recovery_status status;

	values_recovery_check(vr);

	if (vr->count >= MAX_VALUES || hset_contains(vr->dbkeys, &dbkey))
		return DHT_RECOVERY_DROP;

	data = dbmw_read_lock(vs->value, &dbkey, &len);
	if (NULL == data) {
		status = values_recovery_missing(vs->value);
		dbmw_key_unlock(vs->value, &dbkey);
		return status;
	}

	if (len != sizeof vd) {
		dbmw_key_unlock(vs->value, &dbkey);
		return DHT_RECOVERY_DROP;
	}

	vd = *data;
	dbmw_key_unlock(vs->value, &dbkey);

	if (
		!kuid_eq(id, &vd.id) || !kuid_eq(cid, &vd.cid) ||
		delta_time(now, vd.expire) >= 0 ||
		0 == vd.length || vd.length >= DHT_VALUE_MAX_LEN
	)
		return DHT_RECOVERY_DROP;

	if (NULL == dbmw_read_lock(vs->raw, &dbkey, &len)) {
		status = values_recovery_missing(vs->raw);
		dbmw_key_unlock(vs->raw, &dbkey);
		return status;
	}
	dbmw_key_unlock(vs->raw, &dbkey);

	if (len != vd.length)
		return DHT_RECOVERY_DROP;

	hset_insert(vr->dbkeys, atom_uint64_get(&dbkey));
	acct_net_update(vr->per_ip, vd.addr, NET_IPv4_MASK, +1);
	acct_net_update(vr->per_class_c, vd.addr, NET_CLASS_C_MASK, +1);
	vr->count++;
	*expire = vd.expire;

	return DHT_RECOVERY_KEEP;
}

struct values_purge_context {
	dbmw_t *dw;
	const hset_t *keep;
	size_t removed;
	bool ok;
};

/**
 * Delete a value or raw data record that no retained key references.
 */
static void
values_recovery_purge_key(void *key, void *arg)
{
	struct values_purge_context *ctx = arg;

	if (ctx->ok && !hset_contains(ctx->keep, key)) {
		dbmw_lock(ctx->dw);
		dbmw_delete(ctx->dw, key);
		dbmw_unlock(ctx->dw);
		ctx->ok = 0 == dbmw_get_ioerr(ctx->dw);
		if (ctx->ok)
			ctx->removed++;
	}
}

/**
 * Purge a private database once we have a complete set of retained IDs.
 * Snapshot the keys rather than deserialize every orphan.  Flush the
 * deletions and verify that no write was lost and the count matches.
 */
static bool
values_recovery_purge(struct values_recovery *vr, dbmw_t *dw, size_t *removed)
{
	struct values_purge_context ctx;
	pslist_t *list;

	list = dbmw_all_keys(dw);
	if (NULL == list && errno != 0)
		return FALSE;

	ctx.dw = dw;
	ctx.keep = vr->dbkeys;
	ctx.removed = 0;
	ctx.ok = TRUE;
	pslist_foreach(list, values_recovery_purge_key, &ctx);
	dbmw_free_all_keys(dw, list);

	if (
		ctx.ok &&
		dbmw_sync(dw, DBMW_SYNC_CACHE | DBMW_SYNC_MAP) >= 0 &&
		0 == dbmw_get_ioerr(dw) &&
		0 == dbmw_dirty_count(dw) && 0 == dbmw_lost_writes(dw) &&
		vr->count == dbmw_count(dw) && 0 == dbmw_get_ioerr(dw)
	) {
		*removed = ctx.removed;
		return TRUE;
	}

	return FALSE;
}

/**
 * Release retained ID atoms.  They are no longer needed once all three
 * databases have matching references.
 */
static void
values_recovery_free_ids(struct values_recovery *vr)
{
	if (vr->dbkeys != NULL) {
		hset_foreach(vr->dbkeys, values_free_dbkey, NULL);
		hset_free_null(&vr->dbkeys);
	}
}

/**
 * Finish recovery by purging unreferenced raw data and value metadata.
 * Called only after key recovery has completed successfully.
 */
bool
values_recovery_finish(struct values_recovery *vr,
	const struct values_storage *vs)
{
	size_t removed;

	values_recovery_check(vr);

	if (!values_recovery_purge(vr, vs->raw, &removed))
		return FALSE;

	DHT_STATS_ADD(recovery_raw_purged, removed);

	if (!values_recovery_purge(vr, vs->value, &removed))
		return FALSE;

	DHT_STATS_ADD(recovery_values_purged, removed);

	values_recovery_free_ids(vr);
	return TRUE;
}

/**
 * Free accounting not handed off to the main thread.
 */
void
values_recovery_free(struct values_recovery **vrp)
{
	struct values_recovery *vr = *vrp;

	if (NULL == vr)
		return;

	values_recovery_check(vr);
	values_recovery_free_ids(vr);
	if (vr->per_ip != NULL)
		acct_net_free_null(&vr->per_ip);
	if (vr->per_class_c != NULL)
		acct_net_free_null(&vr->per_class_c);
	vr->magic = 0;
	WFREE(vr);
	*vrp = NULL;
}

/**
 * Install the recovered accounting in the main thread.  The temporary
 * store has remained empty, so there is no accounting to merge.
 */
void
values_recovery_adopt(struct values_recovery **vrp)
{
	struct values_recovery *vr = *vrp;

	values_recovery_check(vr);
	g_assert(NULL == vr->dbkeys);
	g_assert(0 == values_managed);
	g_assert(vr->count <= MAX_VALUES);

	acct_net_free_null(&values_per_ip);
	acct_net_free_null(&values_per_class_c);
	values_per_ip = vr->per_ip;
	values_per_class_c = vr->per_class_c;
	vr->per_ip = vr->per_class_c = NULL;
	values_managed = vr->count;
	gnet_stats_set_general(GNR_DHT_VALUES_HELD, values_managed);
	values_recovery_free(vrp);
}

/**
 * Open or create the two value databases.  A NULL directory requests
 * temporary in-core databases, used before the startup job has finished.
 * No global database pointer is modified here: the caller owns the result.
 * Both DBMW objects are made thread-safe before being used by the DHT.
 * A failed open leaves the corresponding database pointer NULL.
 */
void
values_storage_open(struct values_storage *vs, const char *dir, bool incore)
{
	dbstore_kv_t value_kv =
		{ sizeof(uint64), NULL, sizeof(struct valuedata), 0 };
	dbstore_kv_t raw_kv = { sizeof(uint64), NULL, DHT_VALUE_MAX_LEN, 0 };
	dbstore_packing_t value_packing =
		{ serialize_valuedata, deserialize_valuedata, NULL };
	dbstore_packing_t no_packing = { NULL, NULL, NULL };

	g_assert(NULL == vs->value);
	g_assert(NULL == vs->raw);

	if (NULL == dir) {
		vs->value = dbstore_create(db_valwhat, NULL,
			db_valbase, value_kv, value_packing, VALUES_DB_CACHE_SIZE,
			uint64_mem_hash, uint64_mem_eq, TRUE);
		vs->raw = dbstore_create(db_rawwhat, NULL,
			db_rawbase, raw_kv, no_packing, RAW_DB_CACHE_SIZE,
			uint64_mem_hash, uint64_mem_eq, TRUE);
	} else {
		vs->value = dbstore_open_strict(db_valwhat, dir,
			db_valbase, value_kv, value_packing, VALUES_DB_CACHE_SIZE,
			uint64_mem_hash, uint64_mem_eq, incore);
		vs->raw = dbstore_open_strict(db_rawwhat, dir,
			db_rawbase, raw_kv, no_packing, RAW_DB_CACHE_SIZE,
			uint64_mem_hash, uint64_mem_eq, incore);
	}

	if (vs->value != NULL)
		dbmw_thread_safe(vs->value);
	if (vs->raw != NULL)
		dbmw_thread_safe(vs->raw);
}

/**
 * Durably discard both persisted value databases before initializing a
 * new superblock.  Called only by the startup job, with no open handles.
 */
bool
values_storage_reset(const char *dir)
{
	return dbstore_reset(dir, db_valbase) && dbstore_reset(dir, db_rawbase);
}

/**
 * Close unpublished databases without saving temporary in-core contents.
 */
void
values_storage_discard(struct values_storage *vs)
{
	dbmw_unref(&vs->value);
	dbmw_unref(&vs->raw);
}

/**
 * Detach the live V/R database handles in the main thread.
 * The storage session will close them after outstanding DBSTORE jobs.
 * No persistence or reference release takes place here.
 */
void
values_storage_detach(struct values_storage *vs)
{
	g_assert(db_valuedata != NULL);
	g_assert(db_rawdata != NULL);
	vs->value = db_valuedata;
	vs->raw = db_rawdata;
	db_valuedata = db_rawdata = NULL;
}

/**
 * Close detached value databases, persisting them only if a directory is
 * supplied.  The caller must own the original, sole DBMW references and
 * exclude further access.  NULL handles are allowed after a handoff.
 */
void
values_storage_close(struct values_storage *vs, const char *dir)
{
	if (dir != NULL) {
		dbstore_close(vs->value, dir, db_valbase);
		dbstore_close(vs->raw, dir, db_rawbase);
		vs->value = vs->raw = NULL;
	} else {
		values_storage_discard(vs);
	}
}

/**
 * Replace the empty startup databases with the privately opened ones.
 * Only the main thread may change the live database pointers.
 */
void
values_storage_adopt(struct values_storage *vs)
{
	g_assert(0 == values_managed);
	g_assert(vs->value != NULL);
	g_assert(vs->raw != NULL);
	g_assert(thread_is_main());

	dbmw_unref(&db_valuedata);
	dbmw_unref(&db_rawdata);
	db_valuedata = vs->value;
	db_rawdata = vs->raw;
	vs->value = vs->raw = NULL;
}

/**
 * Initialize values management with empty, temporary value databases.
 * The persisted databases are opened by the startup job and adopted later.
 */
void G_COLD
values_init(void)
{
	struct values_storage vs;
	dbstore_kv_t expired_kv = { 2 * KUID_RAW_SIZE, NULL, 0, 0 };
	dbstore_packing_t no_packing = { NULL, NULL, NULL };

	g_assert(NULL == db_valuedata);
	g_assert(NULL == db_rawdata);
	g_assert(NULL == db_expired);
	g_assert(NULL == values_per_ip);
	g_assert(NULL == values_per_class_c);
	g_assert(NULL == expired);
	g_assert(NULL == values_expire_ev);
	g_assert(NULL == values_compact_ev);

	ZERO(&vs);
	values_storage_open(&vs, NULL, TRUE);
	values_storage_adopt(&vs);

	db_expired = dbstore_create(db_expwhat, settings_dht_db_dir(), db_expbase,
		expired_kv, no_packing, 0, kuid_pair_hash, kuid_pair_eq,
		GNET_PROPERTY(dht_storage_in_memory));

	values_per_ip = acct_net_create();
	values_per_class_c = acct_net_create();
	expired = hset_create_any(uint64_hash, NULL, uint64_eq);

	values_expire_ev = cq_periodic_main_add(EXPIRE_PERIOD * 1000,
		values_periodic_expire, NULL);

	values_compact_ev = cq_periodic_main_add(VALUES_COMPACT_PERIOD * 1000,
		values_periodic_compact, NULL);
}

/**
 * Close main-thread values management after detaching the persistent
 * databases.  The expiration history and accounting are never shared
 * with background storage jobs, hence can be freed immediately.
 */
void G_COLD
values_close(void)
{
	g_assert(NULL == db_valuedata);
	g_assert(NULL == db_rawdata);
	dbstore_delete(db_expired);
	db_expired = NULL;
	acct_net_free_null(&values_per_ip);
	acct_net_free_null(&values_per_class_c);
	cq_periodic_remove(&values_expire_ev);
	cq_periodic_remove(&values_compact_ev);
	values_managed = 0;

	gnet_stats_set_general(GNR_DHT_VALUES_HELD, 0);

	hset_foreach(expired, values_free_dbkey, NULL);
	hset_free_null(&expired);
}

/* vi: set ts=4 sw=4 cindent: */
