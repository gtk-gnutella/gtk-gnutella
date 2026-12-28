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
 * @ingroup shell
 * @file
 *
 * The "dht" command.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#include "common.h"

#include "cmd.h"
#include "syntax.h"

#include "dht/stats.h"

#include "lib/ascii.h"
#include "lib/dump_options.h"
#include "lib/log.h"

#include "lib/override.h"		/* Must be the last header included */

/**
 * Show the low-level DHT statistics.
 */
static enum shell_reply
shell_exec_dht_stats(struct gnutella_shell *sh, const shell_invocation_t *inv)
{
	unsigned opt = shell_invocation_option(inv, "stats", 'p') ?
		DUMP_OPT_PRETTY : 0;
	logagent_t *la = log_agent_string_make(0, "DHT ");

	shell_check(sh);

	dht_dump_stats_log(la, opt);

	shell_write(sh, "100~\n");
	shell_write(sh, log_agent_string_get(la));
	shell_write(sh, ".\n");

	log_agent_free_null(&la);

	return REPLY_READY;
}

const char *
shell_summary_dht(void)
{
	return "DHT monitoring interface";
}

const char *
shell_help_dht(int argc, const char *argv[])
{
	g_assert(argv);
	g_assert(argc > 0);

	if (argc > 1) {
		if (0 == ascii_strcasecmp(argv[1], "stats")) {
			return "dht stats [-p]\n"
				"show cumulative low-level DHT statistics\n"
				"-p : pretty-print numbers with thousands separators\n";
		}
		return NULL;
	}

	return "dht stats [-p]\n";
}

static const shell_option_desc_t dht_stats_options[] = {
	{ "p" }			/* pretty-print numbers */
};

static const shell_grammar_t dht_commands[] = {
	SHELL_LEAF_OPTS("stats", dht_stats_options, shell_exec_dht_stats)
};

const shell_grammar_t *
shell_grammar_dht(void)
{
	static const shell_grammar_t grammar =
		SHELL_BRANCH("dht", dht_commands);

	return &grammar;
}

/* vi: set ts=4 sw=4 cindent: */
