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

#include "common.h"

#include "stats.h"

#include "lib/dump_options.h"
#include "lib/stringify.h"
#include "lib/tm.h"

#include "lib/override.h"		/* Must be the last header included */

struct dht_stats dht_stats;

/**
 * Elapsed wall-clock time in microseconds, ignoring a backwards clock
 * adjustment.  Use 64-bit arithmetic even on a 32-bit machine.
 *
 * Timing statistics are approximate and must not affect database logic.
 */
uint64
dht_stats_elapsed_us(const tm_t *start)
{
	tm_t now, elapsed;

	tm_current_time(&now);
	tm_elapsed(&elapsed, &now, start);

	if (elapsed.tv_sec < 0)
		return 0;

	return (uint64) elapsed.tv_sec * 1000000 + elapsed.tv_usec;
}

/**
 * Dump cumulative DHT statistics through the supplied logging agent.
 *
 * Read each counter atomically, without accessing any storage session or
 * taking its locks.  As with thread statistics, the counters may evolve
 * during the dump: this is not a transactionally consistent snapshot.
 */
void G_COLD
dht_dump_stats_log(logagent_t *la, unsigned options)
{
	bool groupped = booleanize(options & DUMP_OPT_PRETTY);

#define DUMP(name) \
	log_info(la, "DHT %s = %s", #name, \
		uint64_to_string_grp(AU64_VALUE(&dht_stats.name), groupped));
	DHT_STATS_LIST(DUMP)
#undef DUMP
}

/* vi: set ts=4 sw=4 cindent: */
