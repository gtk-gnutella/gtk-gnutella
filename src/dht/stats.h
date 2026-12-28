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
 * Low-level DHT statistics.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#ifndef _dht_stats_h_
#define _dht_stats_h_

#include "lib/atomic.h"
#include "lib/log.h"

/*
 * Cumulative process-wide counters, independent of the lifetime of a DHT
 * storage session.  All accesses must be atomic, including the dump.
 *
 * This list defines both the counters and their order in the shell dump.
 */
#define DHT_STATS_LIST(X) \
	/* Session and startup */ \
	X(sessions_started) /* New storage sessions */ \
	X(sessions_closed) /* Logical session closures */ \
	X(sessions_released) /* Last reference released */ \
	X(startup_attempts) /* Worker initialization attempts */ \
	X(startup_opened) /* Recovered stores published for adoption */ \
	X(startup_failed) /* Failed initialization attempts (may be retried) */ \
	X(startup_cancelled) /* Attempts discarded on closure */ \
	X(startup_adopted) /* Recovered stores installed by main thread */ \
	X(startup_db_opens) /* K/V/R open attempts */ \
	X(startup_reconciliations) /* Persisted-data reconciliation attempts */ \
	X(startup_worker_us) /* Total worker startup time, in us */ \
	X(startup_db_open_us) /* K/V/R open time, in us */ \
	X(startup_reconcile_us) /* Reconciliation time, in us */ \
	X(startup_adopt_delay_us) /* Time from publication to adoption, in us */ \
	X(recovery_keys_retained) /* Keys in stores actually adopted */ \
	X(recovery_values_retained) /* Values in stores actually adopted */ \
	X(recovery_key_removals) /* Accepted K deletions during recovery */ \
	X(recovery_associations_expired) /* Rejected due to expiration in K */ \
	X(recovery_associations_dropped) /* Other rejections (incl. V expiry) */ \
	X(recovery_values_purged) /* V records purged and verified in recovery */ \
	X(recovery_raw_purged) /* R records purged and verified in recovery */ \
	/* Superblock and DB key allocator */ \
	X(superblock_invalid) /* Missing or invalid superblocks */ \
	X(superblock_read_errors) /* Superblock read I/O errors */ \
	X(superblock_created) /* Created and directory synced */ \
	X(superblock_repaired) /* Invalid slots repaired by skipping a range */ \
	X(dbkey_reserve_attempts) /* Range extension attempts */ \
	X(dbkey_reserve_failed) /* Failed reservation attempts */ \
	X(dbkey_reserve_time_us) /* Time extending reservations, in us */ \
	X(dbkeys_allocated) /* DB keys issued to the main thread */ \
	X(dbkey_allocation_failed) /* Allocation calls returning zero */ \
	X(dbkey_job_refused) /* Refused submissions (incl. duplicates) */ \
	/* Expiration */ \
	X(scan_queued) /* Background scan submissions accepted */ \
	X(scan_busy) /* Scan requests while already busy */ \
	X(scan_refused) /* Background scan submissions refused */ \
	X(scan_runs) /* Loose value traversals run (best effort) */ \
	X(scan_time_us) /* Loose traversal time, in us */ \
	X(scan_values_visited) /* Callback invocations during loose traversals */ \
	X(scan_candidates) /* Collected candidates (may include duplicates) */ \
	X(scan_truncated) /* Scans that overflowed the candidate vector */ \
	X(scan_reclaim_slices) /* Main-thread scan reclamation slices */ \
	X(scan_candidates_checked) /* Scanned candidates revalidated */ \
	X(scan_values_reclaimed) /* Scanned candidates actually reclaimed */ \
	X(scan_reclaim_completed) /* Candidate vectors fully reconsidered */ \
	X(recorded_candidates_checked) /* Recorded candidates reconsidered */ \
	X(recorded_values_reclaimed) /* Recorded candidates actually reclaimed */ \
	/* Asynchronous retirement */ \
	X(retired_values) /* Value retirements enqueued */ \
	X(retired_keys) /* Key retirements enqueued */ \
	X(retirement_batches) /* Batches processed, including close-time drain */ \
	X(retirement_job_refused) /* Deletion submissions refused */ \
	X(retirement_values_deleted) /* V/R retirements confirmed gone */ \
	X(retirement_keys_deleted) /* K retirements completed without a skip */ \
	X(retirement_keys_republished) /* K retirements skipped after republishing */ \
	X(retirement_failed_attempts) /* Retirement attempts requiring retry */ \
	X(retirement_cache_pressure) /* Admission slices hitting cache pressure */ \
	X(retirement_busy_entries) /* Busy entries during cache admission */ \
	X(retirement_flush_failed) /* Deletion flushes failed or lost writes */ \
	X(retirement_time_us) /* Batch processing time, in us */ \
	/* Periodic maintenance */ \
	X(sync_queued) /* Periodic sync submissions accepted */ \
	X(sync_refused) /* Sync submissions refused (incl. duplicates) */ \
	X(sync_runs) /* Sync passes actually executed */ \
	X(sync_time_us) /* Sync pass time, in us */ \
	X(compaction_queued) /* SDBM compaction submissions accepted */ \
	X(compaction_not_queued) /* No SDBM or submission refused */ \
	X(compaction_completed) /* Notifications, regardless of result */ \
	X(close_jobs_run) /* Asynchronous database close jobs run */ \
	X(close_job_refused) /* Asynchronous close submissions refused */

struct dht_stats {
#define DHT_STAT_FIELD(name) AU64(name);
	DHT_STATS_LIST(DHT_STAT_FIELD)
#undef DHT_STAT_FIELD
};

extern struct dht_stats dht_stats;

#define DHT_STATS_INC(name)		AU64_INC(&dht_stats.name)
/*
 * The 32-bit AU64_ADD() takes a positive signed long.  A duration in
 * microseconds can exceed that range, so add it in representable chunks.
 * Each bulk counter has a single writer at a time (main thread, allocator
 * or serialized DBSTORE work), even across storage sessions.
 */
#if 4 == LONGSIZE
#define DHT_STATS_ADD(name, n) G_STMT_START { \
	uint64 amount_ = (n); \
	while (amount_ != 0) { \
		long chunk_ = MIN(amount_, 0x7ffffffeU); \
		AU64_ADD(&dht_stats.name, chunk_); \
		amount_ -= chunk_; \
	} \
} G_STMT_END
#else
#define DHT_STATS_ADD(name, n) G_STMT_START { \
	uint64 amount_ = (n); \
	if (amount_ != 0) \
		AU64_ADD(&dht_stats.name, amount_); \
} G_STMT_END
#endif

struct tmval;

uint64 dht_stats_elapsed_us(const struct tmval *start);
void dht_dump_stats_log(logagent_t *la, unsigned options);

#endif /* _dht_stats_h_ */

/* vi: set ts=4 sw=4 cindent: */
