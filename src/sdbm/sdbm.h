/*
 * sdbm - ndbm work-alike hashed database library
 * based on Per-Ake Larson's Dynamic Hashing algorithms. BIT 18 (1978).
 * author: oz@nexus.yorku.ca
 * status: public domain.
 */

#ifndef _sdbm_h_
#define _sdbm_h_

#define DBM_DBLKSIZ 4096		/* size of a page within ".dir" files */
#define DBM_PBLKSIZ 1024		/* size of a page within ".pag" files */
#define DBM_BBLKSIZ 1024		/* size of a page within ".dat" files */
#define DBM_PAIRMAX 1008		/* arbitrary on DBM_PBLKSIZ-N */
#define DBM_SPLTMAX	10			/* maximum allowed splits for an insertion */
#define DBM_DIRFEXT	".dir"
#define DBM_PAGFEXT	".pag"
#define DBM_DATFEXT	".dat"		/* for large keys or values */

typedef struct DBM DBM;

#define DBM_RDONLY		(1 << 0)	/* data base open read-only */
#define DBM_IOERR		(1 << 1)	/* data base I/O error (any) */
#define DBM_IOERR_W		(1 << 2)	/* data base write I/O error */
#define DBM_KEYCHECK	(1 << 3)	/* safe mode during iteration */
#define DBM_ITERATING	(1 << 4)	/* within an iteration */
#define DBM_BROKEN		(1 << 5)	/* broken database, do not use */

/*
 * SDBM-specific open flag, also retained in the database status flags.
 * Must not overlap the native open() flags used by SDBM.
 */
#define DBM_SYNC		(1 << 28)	/* synchronize critical writes to disk */

typedef struct {
	char *dptr;
	size_t dsize;
} datum;

extern const datum nullitem;

/*
 * flags to sdbm_store
 */
#define DBM_INSERT	0
#define DBM_REPLACE	1

/*
 * flags to sdbm_*foreach() and sdbm_*foreach_remove().
 */
#define DBM_F_SAFE		(1 << 1)	/* activate keycheck during iteration */
#define DBM_F_SKIP		(1 << 2)	/* skip unreadable keys/values */

/*
 * flags to sdbm_loose_foreach*() routines.
 */
#define DBM_F_ALLKEYS	(1 << 3)	/* ensure we iterate on all keys */

typedef void (*sdbm_cb_t)(const datum key, const datum value, void *arg);
typedef bool (*sdbm_cbr_t)(const datum key, const datum value, void *arg);

/*
 * ndbm interface
 */
DBM *sdbm_open(const char *, int, int);
void sdbm_close(DBM *);
datum sdbm_fetch(DBM *, datum);
int sdbm_delete(DBM *, datum);
int sdbm_store(DBM *, datum, datum, int);
int sdbm_replace(DBM *, datum, datum, bool *);
datum sdbm_firstkey(DBM *);
datum sdbm_firstkey_safe(DBM *);
datum sdbm_nextkey(DBM *);
void sdbm_endkey(DBM *);
datum sdbm_value(DBM *);
int sdbm_deletekey(DBM *);
int sdbm_exists(DBM *, datum);

/*
 * other
 */
DBM *sdbm_prep(const char *, const char *, const char *, int, int);
long sdbm_hash(const char *, size_t) G_PURE;
bool sdbm_rdonly(const DBM *);
bool sdbm_error(const DBM *);
int sdbm_get_ioerr(const DBM *);
void sdbm_clear_ioerr(DBM *);
void sdbm_clearerr(DBM *);
int sdbm_dirfno(DBM *);
int sdbm_pagfno(DBM *);
int sdbm_datfno(DBM *);
bool sdbm_mtime(DBM *, time_t *);
bool sdbm_is_storable(size_t, size_t);
void sdbm_set_name(DBM *, const char *);
const char *sdbm_name(const DBM *);
ssize_t sdbm_sync(DBM *);
int sdbm_set_cache(DBM *db, long pages);
long sdbm_get_cache(const DBM *) G_PURE;
int sdbm_set_wdelay(DBM *db, bool on);
bool sdbm_get_wdelay(const DBM *) G_PURE;
int sdbm_set_volatile(DBM *db, bool yes);
bool sdbm_is_volatile(const DBM *) G_PURE;
bool sdbm_shrink(DBM *db);
ssize_t sdbm_count(const DBM *db);
ssize_t sdbm_delta(const DBM *db);
void sdbm_delta_reset(DBM *db);
int sdbm_clear(DBM *db);
int sdbm_clear_extended(DBM *db, bool *discarded);
void sdbm_unlink(DBM *);
int sdbm_rename(DBM *, const char *);
int sdbm_rename_files(DBM *, const char *, const char *, const char *);
int sdbm_rebuild(DBM *);
int sdbm_rebuild_async(DBM *);
size_t sdbm_foreach(DBM *db, int flags, sdbm_cb_t cb, void *arg);
size_t sdbm_foreach_remove(DBM *db, int flags, sdbm_cbr_t cb, void *arg);

/*
 * only defined if compiled with THREADS set in "tune.h".
 */
bool sdbm_thread_safe(DBM *db, bool on);
void sdbm_lock(DBM *db);
void sdbm_unlock(DBM *db);
bool sdbm_is_thread_safe(const DBM *db);
bool sdbm_is_locked(const DBM *db);
DBM *sdbm_ref(const DBM *db);
bool sdbm_unref(DBM **db_ptr);
int sdbm_refcnt(const DBM *db);

/*
 * Internal routines with clean semantics that can be used by user code.
 * These are not documented.
 */
bool sdbm_chkpage(const char *);
bool sdbm_warn_if_not_separate(const DBM *db, const char *caller);

/*
 * Offline recovery into a separate database (never modifies the source).
 * All counters describe physical occurrences, except recovered_pairs and
 * the block counters (which count distinct blocks).
 */
struct sdbm_fsck_stats {
	uint64 source_dir_bytes;	/* Logical file lengths at source opening */
	uint64 source_pag_bytes;
	uint64 source_dat_bytes;
	uint64 output_dir_bytes;	/* Logical file lengths after output verification */
	uint64 output_pag_bytes;
	uint64 output_dat_bytes;
	uint64 pages;				/* Physical pages attempted, including short tail */
	uint64 empty_pages;
	uint64 unreadable_pages;	/* I/O failure or short read */
	uint64 malformed_pages;	/* Invalid offset table: whole page skipped */
	uint64 pairs;				/* Candidates on structurally valid pages */
	uint64 recovered_pairs;	/* Distinct keys in the output */
	uint64 rejected_pairs;	/* Candidates whose key or value could not be used */
	uint64 unreadable_keys;
	uint64 unreadable_values;
	uint64 unstorable_pairs;
	uint64 misplaced_keys;	/* Known directory placement disagrees */
	uint64 directory_errors;	/* Keys whose placement could not be determined */
	uint64 duplicate_pairs;	/* Identical to the value retained at encounter */
	uint64 conflicting_pairs;	/* Different from the value retained at encounter */
	uint64 duplicate_replaced; /* Conflicts resolved in favour of current page */
	uint64 big_keys;
	uint64 big_values;
	uint64 invalid_references; /* Malformed/out-of-range big datum (per datum) */
	uint64 payload_read_errors; /* Big datums with incomplete payload reads */
	uint64 missing_data;	/* Big datums with references to absent payload bytes */
	uint64 bad_key_signatures; /* Big key head/tail mismatch */
	uint64 shared_blocks;		/* Blocks referred to at least twice */
	uint64 referenced_free_blocks;
	uint64 unreferenced_blocks; /* Set bitmap bits without observed references */
	uint64 rejected_pair_blocks; /* Blocks referenced only by rejected pairs */
	uint64 allocated_past_eof; /* Set bits beyond last physical data block */
	uint64 unreadable_bitmaps;
	uint64 invalid_bitmaps;	/* Bitmap's own allocation bit is clear */
	bool missing_directory;
	int directory_open_error; /* Non-ENOENT error opening optional .dir */
	bool partial_directory;
	bool missing_dat_file;	/* Absent or empty .dat with big data references */
	int data_open_error;	/* Non-ENOENT error opening optional .dat */
	bool scan_complete;		/* All physical pages structurally inspected */
	bool reference_scan_complete; /* No unknown references on skipped pages/vectors */
	bool possible_data_loss;	/* Detected loss or unresolved record conflicts */
	bool uncertain_payloads;	/* Allocation/ownership evidence is ambiguous */
	bool suspicious_recovery; /* Possible data loss or uncertain payloads */
	uint64 output_cleanup_errors; /* Failed unlinks after a fatal error */
	bool output_complete;	/* Output flushed and independently verified */
};

int sdbm_fsck(const char *source, const char *dest, int flags,
	struct sdbm_fsck_stats *stats);

/*
 * Loose iteration support.
 */

struct sdbm_loose_stats {
	size_t pages;			/* Pages seen in database */
	size_t restarted;		/* Pages that required some restarting */
	size_t locked;			/* Pages whose traversal was done with a lock */
	size_t avoided;			/* Avoided (duplicate) keys on restarts */
	size_t traversals;		/* All traversals made (including all restarts) */
	size_t empty;			/* Empty pages seen */
	size_t deletions;		/* Requested item deletions */
	size_t deletion_errors;	/* Deletion errors */
	size_t deletion_refused;/* Deletions refused due to concurrent update */
	size_t kept;			/* Kept items */
	size_t items;			/* Callbacks invoked */
	size_t big_keys;		/* Big keys seen */
	size_t big_values;		/* Big values seen */
	size_t thread_yields;	/* Amount of thread voluntary yields */
	size_t thread_sleeps;	/* Amount of thread voluntary sleeps */
	/* Unreadable (big) keys and values are silently skipped during traversals */
	size_t unreadable_keys;
	size_t unreadable_values;
	size_t unreadable_pages;	/* Pages skipped on I/O failure */
	size_t malformed_pages;	/* Pages skipped on structural failure */
	int error;				/* First traversal-level failure, or zero */
};

size_t sdbm_loose_foreach(DBM *, int, sdbm_cb_t, void *);
size_t sdbm_loose_foreach_remove(DBM *, int, sdbm_cbr_t, void *);

/*
 * Undocumented calls (not listed in sdbm.3) -- RAM, 2015-09-23
 */

typedef void (*sdbm_loose_guard_t)(bool lock, void *arg);
size_t sdbm_loose_foreach_guarded(DBM *, int, sdbm_cb_t, sdbm_cbr_t,
	void *, struct sdbm_loose_stats *, sdbm_loose_guard_t, void *);
size_t sdbm_loose_foreach_stats(DBM *, int, sdbm_cb_t, void *,
	struct sdbm_loose_stats *);
size_t sdbm_loose_foreach_remove_stats(DBM *, int, sdbm_cbr_t, void *,
	struct sdbm_loose_stats *);
int sdbm_rebuild_async_stats(DBM *, struct sdbm_loose_stats *);

#endif /* _sdbm_h_ */

/* vi: set ts=4 sw=4 cindent: */
