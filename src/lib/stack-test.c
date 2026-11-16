/*
 * stack-test -- tests the stack tracing functions.
 *
 * Copyright (c) 2018, 2026 Raphael Manfredi <Raphael_Manfredi@pobox.com>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the authors nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "common.h"

#include "log.h"
#include "progname.h"
#include "stacktrace.h"
#include "str.h"
#include "stringify.h"
#include "tm.h"

static void G_NORETURN
usage(void)
{
	fprintf(stderr,
			"Usage: %s [-h] [-b] [-c] [-n count]\n"
			"  -b : benchmark stack unwinding and caller retrieval\n"
			"  -c : also time two complete s_carp() stack traces (implies -b)\n"
			"  -n : number of additional warm-cache unwinds (default: 100)\n"
			"  -h : prints this help message\n"
			, getprogname());
	exit(EXIT_FAILURE);
}

/*
 * Our own printf() for Windows which does not support "%zu" for instance.
 */
static void G_PRINTF(1, 2)
my_printf(const char *fmt, ...)
{
	va_list args;
	str_t *s = str_new(0);

	va_start(args, fmt);
	str_vprintf(s, fmt, args);
	va_end(args);

	puts(str_2c(s));
	str_destroy_null(&s);
}

static double
benchmark_time_ns(void)
{
	tm_nano_t tn;

	tm_precise_time(&tn);
	return tn.tv_sec * 1e9 + tn.tv_nsec;
}

/*
 * Keep a single return address for all benchmark iterations: on MinGW this
 * exercises the same routine/prologue LRU entries on successive unwinds.
 *
 * Call mingw_backtrace() directly on Windows to exercise the actual MinGW
 * unwinder (not a possible fallback chosen by stacktrace_unwind()).
 */
static NO_INLINE size_t
benchmark_unwind(void **frames, size_t capacity)
{
	return stacktrace_unwind(frames, capacity, 0);
}

/* Keep the caller-PC retrieval at precisely the same instruction. */
static NO_INLINE const void *
benchmark_caller(void)
{
	return stacktrace_caller(2);
}

/* Keep s_carp() at the same call site, too. */
static NO_INLINE void
benchmark_carp(void)
{
	s_carp("stack-test: timed complete stack trace");
}

static NO_INLINE void
benchmark_stack(size_t warm_count, bool with_carp)
{
	void *frames[2][STACKTRACE_DEPTH_MAX];
	volatile size_t i;
	size_t counts[2] = { 0, 0 };
	size_t different = 0;
	double times[2] = { 0, 0 };
	double total = 0, minimum = 0, maximum = 0;
	const void *callers[2] = { NULL, NULL };
	double caller_times[2] = { 0, 0 };
	double carp_times[2] = { 0, 0 };

	/*
	 * All iterations enter the unwinder from one machine-code call site.
	 * No logging or formatting occurs inside a timed interval.
	 */
	for (i = 0; i < 2 + warm_count; i++) {
		double begin = benchmark_time_ns();
		size_t count = benchmark_unwind(frames[i < 2 ? i : 1],
			N_ITEMS(frames[0]));
		double elapsed = benchmark_time_ns() - begin;

		if (i < 2) {
			counts[i] = count;
			times[i] = elapsed;
		} else {
			if (count != counts[1])
				different++;
			total += elapsed;
			if (2 == i || elapsed < minimum)
				minimum = elapsed;
			if (elapsed > maximum)
				maximum = elapsed;
		}
	}

	my_printf("Stack unwinding: %s", "stacktrace_unwind()");
	my_printf("  first:  %.3f us, %zu frames", times[0] / 1000.0, counts[0]);
	my_printf("  second: %.3f us, %zu frames", times[1] / 1000.0, counts[1]);
	if (times[1] > 0)
		my_printf("  first/second: %.2f x", times[0] / times[1]);
	if (counts[0] != counts[1])
		my_printf("  WARNING: different frame counts (%zu vs %zu)",
			counts[0], counts[1]);
	else if (counts[0] == 0)
		my_printf("  WARNING: no frames were captured");
	else if (0 != memcmp(frames[0], frames[1], counts[0] * sizeof(void *)))
		my_printf("  WARNING: the first and second frame PCs differ");

	if (warm_count != 0) {
		my_printf("  warm (%zu more): mean %.3f us, min %.3f us, max %.3f us",
			warm_count, total / warm_count / 1000.0,
			minimum / 1000.0, maximum / 1000.0);
		if (different != 0)
			my_printf("  WARNING: %zu warm runs had a different frame count",
				different);
	}

	/*
	 * Benchmark the real caller-retrieval operation used by the logging
	 * layer before its direct-return-address optimization.
	 */
	for (i = 0; i < 2; i++) {
		double begin = benchmark_time_ns();
		const void *pc = benchmark_caller();
		caller_times[i] = benchmark_time_ns() - begin;
		callers[i] = pc;
	}

	my_printf("stacktrace_caller(2): first %.3f us, second %.3f us (%s)",
		caller_times[0] / 1000.0, caller_times[1] / 1000.0,
		callers[0] == callers[1] ? "same PC" : "different PCs");

	/*
	 * This measures the entire path, including symbol resolution,
	 * formatting and I/O, not just frame unwinding.
	 */
	if (with_carp) {
		my_printf("Timing two s_carp() traces (includes formatting and I/O):");
		for (i = 0; i < 2; i++) {
			double begin = benchmark_time_ns();
			benchmark_carp();
			carp_times[i] = benchmark_time_ns() - begin;
		}
		my_printf("  first: %.3f ms, second: %.3f ms",
			carp_times[0] / 1.0e6, carp_times[1] / 1.0e6);
		if (carp_times[1] > 0)
			my_printf("  first/second: %.2f x",
				carp_times[0] / carp_times[1]);
	}
}

static int done;

static NO_INLINE void
benchmark_stack_lastone(
	size_t warm_count, bool with_carp,
	void (*fn)(size_t, bool))
{
	(*fn)(warm_count, with_carp);
	done++;		/* Prevents tail optimization */
}

static NO_INLINE void
benchmark_stack_indirect3(
	size_t warm_count, bool with_carp,
	void (*fn)(size_t, bool))
{
	benchmark_stack_lastone(warm_count, with_carp, fn);
	done++;		/* Prevents tail optimization */
}

static NO_INLINE void
benchmark_stack_indirect2(
	size_t warm_count, bool with_carp,
	void (*fn)(size_t, bool))
{
	benchmark_stack_indirect3(warm_count, with_carp, fn);
	done++;		/* Prevents tail optimization */
}

static NO_INLINE void
benchmark_stack_indirect(
	size_t warm_count, bool with_carp,
	void (*fn)(size_t, bool))
{
	s_info("calling benchmark_stack(warm_count=%zu, with_carp=%s)",
		warm_count, bool_to_string(with_carp));
	benchmark_stack_indirect2(warm_count, with_carp, fn);
	s_info("done for %s(), counter=%d", stacktrace_function_name(fn), done);
}

static NO_INLINE void
test_caller(void)
{
	size_t i;

	for (i = 0; i < 3; i++) {
		const void *caller = stacktrace_caller(i);
		const char *name = stacktrace_caller_name(i);

		my_printf("%s(): caller[%zu]=%p (%s)",
			G_STRFUNC, i, caller, name);
	}
}

static NO_INLINE void
test_caller_fast(void)
{
	size_t i;

	for (i = 0; i < 3; i++) {
		const void *caller = stacktrace_caller(i);
		const void *fast = stacktrace_caller_fast(i);

		my_printf("%s(): caller[%zu]=%p (fast=%p) %s",
			G_STRFUNC, i, caller, fast,
			caller == fast ? "OK" : "DIFFERS");
	}

	for (i = 0; i < 3; i++) {
		const void *caller = stacktrace_caller_fast(i);
		const char *name = stacktrace_routine_name(caller, FALSE);

		my_printf("%s(): caller[%zu]=%p (%s)",
			G_STRFUNC, i, caller, name);
	}
}

static NO_INLINE void
test_routine_name(void)
{
	size_t i;

	for (i = 0; i < 3; i++) {
		const void *caller = stacktrace_caller(i);
		const char *name = stacktrace_routine_name(caller, FALSE);
		const char *name2 = stacktrace_caller_name(i);

		if (0 != strcmp(name, name2)) {
			s_warning("%s(): caller[%zu] differs (name=%s, name2=%s)",
				G_STRFUNC, i, name, name2);
		}

		my_printf("%s(): caller[%zu]=%p (%s)",
			G_STRFUNC, i, caller, name);
	}
}

static NO_INLINE void
test_basics(void)
{
	test_caller();
	test_caller_fast();
	test_routine_name();
	test_caller();			/* Witness effect of tail call optimization */
}

int
main(int argc, char **argv)
{
	extern int optind;
	extern char *optarg;
	int c;
	bool benchmark = FALSE, carp = FALSE;
	size_t warm_count = 100;
	const char options[] = "hbcn:";

	progstart(argc, argv);
	stacktrace_init(argv[0], FALSE);

	while ((c = getopt(argc, argv, options)) != EOF) {
		switch (c) {
		case 'b':
			benchmark = TRUE;
			break;
		case 'c':
			benchmark = carp = TRUE;
			break;
		case 'n':
			{
				char *end;
				unsigned long n = strtoul(optarg, &end, 10);

				if ('\0' != *end || end == optarg || n > 1000000UL)
					usage();
				warm_count = n;
			}
			break;
		case 'h':			/* show help */
			/* FALL THROUGH */
		default:
			usage();
			break;
		}
	}

	if (0 != (argc -= optind))
		usage();

	/* Benchmark first, before the basic tests warm the unwind cache. */
	if (benchmark)
		benchmark_stack_indirect(warm_count, carp, benchmark_stack);

	test_basics();

	return 0;
}

/* vi: set ts=4 sw=4 cindent: */
