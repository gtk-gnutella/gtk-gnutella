/*
 * Deterministic SDBM recovery tests for dbt.
 * status: public domain.
 */

#include "common.h"

#include "sdbm.h"
#include "tune.h"
#include "pair.h"
#include "install.h"
#ifdef BIGDATA
#include "big.h"
#include "lib/bit_field.h"
#endif

#include "lib/compat_pio.h"
#include "lib/fd.h"
#include "lib/file.h"
#include "lib/halloc.h"
#include "lib/hstrfn.h"

#include "lib/override.h"		/* Must be the last header included */

extern void oops(char *fmt, ...) G_PRINTF(1, 2);

/* Use the same field list for reports and exact regression assertions. */
#define FSCK_STATS_FIELDS(X) \
	X(source_dir_bytes) X(source_pag_bytes) X(source_dat_bytes) \
	X(output_dir_bytes) X(output_pag_bytes) X(output_dat_bytes) \
	X(pages) X(empty_pages) X(unreadable_pages) X(malformed_pages) \
	X(pairs) X(recovered_pairs) X(rejected_pairs) X(unreadable_keys) \
	X(unreadable_values) X(unstorable_pairs) X(misplaced_keys) \
	X(directory_errors) X(duplicate_pairs) X(conflicting_pairs) \
	X(duplicate_replaced) X(big_keys) X(big_values) X(invalid_references) \
	X(payload_read_errors) X(missing_data) X(bad_key_signatures) X(shared_blocks) \
	X(referenced_free_blocks) X(unreferenced_blocks) X(rejected_pair_blocks) \
	X(allocated_past_eof) X(unreadable_bitmaps) X(invalid_bitmaps) \
	X(missing_directory) X(directory_open_error) X(partial_directory) \
	X(missing_dat_file) X(data_open_error) X(scan_complete) \
	X(reference_scan_complete) X(possible_data_loss) X(uncertain_payloads) \
	X(suspicious_recovery) X(output_cleanup_errors) X(output_complete)

void dbt_fsck_report(const char *, const char *, int flags);
void dbt_fsck_test(const char *);

static void
fsck_print_stats(const struct sdbm_fsck_stats *s)
{
#define PRINT_FIELD(f) printf("  %-25s %zu\n", #f, (size_t) s->f);
	FSCK_STATS_FIELDS(PRINT_FIELD)
#undef PRINT_FIELD
}

void
dbt_fsck_report(const char *source, const char *dest, int flags)
{
	struct sdbm_fsck_stats s;
	int r = sdbm_fsck(source, dest, flags, &s);
	int error = errno;

	fsck_print_stats(&s);
	if (-1 == r) {
		errno = error;
		oops("sdbm_fsck() failed");
	}
	printf("Recovered database: %s\n", dest);
	printf("Recovery assessment: %s\n", s.suspicious_recovery ?
		"suspicious (review possible loss and payload uncertainty)" :
		"no evidence of record loss or payload uncertainty");
}

static void
fsck_expect_stats(const char *what, const struct sdbm_fsck_stats *got,
	const struct sdbm_fsck_stats *expected)
{
#define CHECK_FIELD(f) \
	if (got->f != expected->f) { \
		fsck_print_stats(got); \
		errno = 0; \
		oops("fsck %s: %s = %zu, expected %zu", what, #f, \
			(size_t) got->f, (size_t) expected->f); \
	}
	FSCK_STATS_FIELDS(CHECK_FIELD)
#undef CHECK_FIELD
}

/** Independently measure the actual logical lengths, not disk usage. */
static uint64
fsck_test_size(const char *name, const char *ext, bool optional)
{
	char *path = h_strconcat(name, ext, NULL_PTR);
	filestat_t st;
	uint64 size = 0;

	if (-1 == stat(path, &st)) {
		if (!optional || ENOENT != errno)
			oops("cannot stat fsck test file %s", path);
	} else {
		if (st.st_size < 0)
			oops("invalid length of fsck test file %s", path);
		size = st.st_size;
	}
	hfree(path);
	return size;
}

/** Count the pages of a clean generated source without using fsck. */
static void
fsck_expect_source_pages(const char *source, struct sdbm_fsck_stats *expect)
{
	char *path = h_strconcat(source, DBM_PAGFEXT, NULL_PTR);
	int fd = file_open(path, O_RDONLY, 0);
	uint64 offset;

	if (-1 == fd)
		oops("cannot open fsck test page file %s", path);
	if (expect->source_pag_bytes % DBM_PBLKSIZ != 0)
		oops("fsck generated test: partial source page");

	expect->pages = expect->source_pag_bytes / DBM_PBLKSIZ;
	expect->empty_pages = 0;
	for (offset = 0; offset < expect->source_pag_bytes; offset += DBM_PBLKSIZ) {
		unsigned short count;

		/* The first native unsigned short holds the offset count. */
		if ((ssize_t) sizeof count != compat_pread(fd, &count,
				sizeof count, offset))
			oops("cannot read fsck test page header in %s", path);
		if (0 == count)
			expect->empty_pages++;
	}
	fd_forget_and_close(&fd);
	hfree(path);
}

static void
fsck_expect_output_sizes(const char *dest, struct sdbm_fsck_stats *expect)
{
	expect->output_dir_bytes = fsck_test_size(dest, DBM_DIRFEXT, FALSE);
	expect->output_pag_bytes = fsck_test_size(dest, DBM_PAGFEXT, FALSE);
	expect->output_dat_bytes = fsck_test_size(dest, DBM_DATFEXT, TRUE);
}

#ifdef BIGDATA
static void
fsck_test_write(const char *name, const char *ext, const void *buf, size_t len)
{
	char *path = h_strconcat(name, ext, NULL_PTR);
	int fd = file_open(path, O_CREAT | O_EXCL | O_RDWR, 0600);

	if (-1 == fd)
		oops("cannot create fsck fixture %s", path);
	if (len != 0 && (ssize_t) len != compat_pwrite(fd, buf, len, 0))
		oops("cannot write fsck fixture %s", path);
	fd_forget_and_close(&fd);
	hfree(path);
}

/** Assert unchanged source bytes, including file length or absence. */
static void
fsck_test_file(const char *name, const char *ext, const void *buf, size_t len,
	bool present)
{
	char *path = h_strconcat(name, ext, NULL_PTR);
	filestat_t st;
	int fd;

	if (!present) {
		if (0 == stat(path, &st) || ENOENT != errno)
			oops("fsck unexpectedly created %s", path);
	} else {
		char *copy = halloc(len != 0 ? len : 1);

		fd = file_open(path, O_RDONLY, 0);
		if (fd == -1 || -1 == fstat(fd, &st) || st.st_size < 0 ||
			(uint64) st.st_size != len ||
			(len != 0 && ((ssize_t) len != compat_pread(fd, copy, len, 0) ||
			0 != memcmp(copy, buf, len))))
			oops("fsck changed %s", path);
		fd_forget_and_close(&fd);
		hfree(copy);
	}
	hfree(path);
}

#endif /* BIGDATA */

static void
fsck_test_remove(const char *name, const char *ext)
{
	char *path = h_strconcat(name, ext, NULL_PTR);

	if (-1 == unlink(path) && ENOENT != errno)
		oops("cannot remove fsck test file %s", path);
	hfree(path);
}

static void
fsck_test_remove_db(const char *name)
{
	fsck_test_remove(name, DBM_PAGFEXT);
	fsck_test_remove(name, DBM_DIRFEXT);
	fsck_test_remove(name, DBM_DATFEXT);
}

#ifdef BIGDATA
union fsck_test_page {
	unsigned short ino[DBM_PBLKSIZ / sizeof(unsigned short)];
	char data[DBM_PBLKSIZ];
};

struct fsck_fixture {
	union fsck_test_page pages[2];
	uint8 dir[DBM_DBLKSIZ];
	bit_field_t dat[6 * DBM_BBLKSIZ];
	size_t paglen, dirlen, datlen;
	bool has_dir, has_dat;
};

/** Construct an already encoded pair without involving the SDBM writer. */
static void
fsck_fixture_pair(union fsck_test_page *p, const char *key, size_t kl,
	bool bk, const char *val, size_t vl, bool bv)
{
	unsigned n = p->ino[0];
	unsigned end = n != 0 ? poffset(p->ino[n]) : DBM_PBLKSIZ;
	unsigned ko, vo;

	if (end < kl + vl || end - kl - vl < (n + 3) * sizeof(unsigned short))
		oops("fsck fixture page overflow");
	ko = end - kl;
	vo = ko - vl;
	memcpy(p->data + ko, key, kl);
	memcpy(p->data + vo, val, vl);
	p->ino[n + 1] = ko | (bk ? BIG_FLAG : 0);
	p->ino[n + 2] = vo | (bv ? BIG_FLAG : 0);
	p->ino[0] += 2;
}

/**
 * A clean two-page database.  The root split sends even hashes to page 0
 * and odd hashes to page 1.  The value of d spans non-consecutive blocks.
 */
static void
fsck_fixture_init(struct fsck_fixture *f)
{
	char key[16], val[12];
	unsigned i;

	memset(f, 0, sizeof *f);
	f->paglen = sizeof f->pages;
	f->dirlen = sizeof f->dir;
	f->datlen = 5 * DBM_BBLKSIZ;
	f->has_dir = f->has_dat = TRUE;
	f->dir[0] = 1;
	for (i = 0; i < 5; i++)
		bit_field_set(f->dat, i);
	memset(f->dat + DBM_BBLKSIZ, 'X', DBM_BBLKSIZ);
	memset(f->dat + 2 * DBM_BBLKSIZ, 'K', DBM_BBLKSIZ);
	memset(f->dat + 3 * DBM_BBLKSIZ, 'Y', DBM_BBLKSIZ);
	memset(f->dat + 4 * DBM_BBLKSIZ, 'Z', DBM_BBLKSIZ);

	fsck_fixture_pair(&f->pages[0], "b", 1, FALSE, "", 0, FALSE);
	poke_be32(val, DBM_BBLKSIZ + 1);
	poke_be32(val + 4, 1);
	poke_be32(val + 8, 3);
	fsck_fixture_pair(&f->pages[0], "d", 1, FALSE, val, 12, TRUE);
	poke_be32(key, DBM_BBLKSIZ);
	memset(key + 4, 'K', 8);
	poke_be32(key + 12, 2);
	fsck_fixture_pair(&f->pages[0], key, 16, TRUE, "key", 3, FALSE);

	fsck_fixture_pair(&f->pages[1], "a", 1, FALSE, "old", 3, FALSE);
	fsck_fixture_pair(&f->pages[1], "c", 1, FALSE, "x", 1, FALSE);
	poke_be32(val, DBM_BBLKSIZ);
	poke_be32(val + 4, 4);
	fsck_fixture_pair(&f->pages[1], "e", 1, FALSE, val, 8, TRUE);
}

static void
fsck_fixture_write(const struct fsck_fixture *f, const char *name)
{
	fsck_test_write(name, DBM_PAGFEXT, f->pages, f->paglen);
	if (f->has_dir)
		fsck_test_write(name, DBM_DIRFEXT, f->dir, f->dirlen);
	else
		fsck_test_file(name, DBM_DIRFEXT, NULL, 0, FALSE);
	if (f->has_dat)
		fsck_test_write(name, DBM_DATFEXT, f->dat, f->datlen);
	else
		fsck_test_file(name, DBM_DATFEXT, NULL, 0, FALSE);
}

static void
fsck_fixture_unchanged(const struct fsck_fixture *f, const char *name)
{
	fsck_test_file(name, DBM_PAGFEXT, f->pages, f->paglen, TRUE);
	fsck_test_file(name, DBM_DIRFEXT, f->dir, f->dirlen, f->has_dir);
	fsck_test_file(name, DBM_DATFEXT, f->dat, f->datlen, f->has_dat);
}

static void
fsck_fixture_verify(const char *what, const char *name, unsigned retained,
	bool stale)
{
	char keybuf[DBM_BBLKSIZ], dval[DBM_BBLKSIZ + 1], eval[DBM_BBLKSIZ];
	datum keys[7], vals[7];
	DBM *db = sdbm_open(name, O_RDONLY, 0);
	unsigned i, count = 0;

	if (NULL == db)
		oops("fsck %s: cannot reopen output", what);
	memset(keybuf, 'K', sizeof keybuf);
	memset(dval, 'X', DBM_BBLKSIZ);
	dval[DBM_BBLKSIZ] = 'Y';
	memset(eval, 'Z', sizeof eval);
	keys[0].dptr = "b"; keys[0].dsize = 1;
	keys[1].dptr = "d"; keys[1].dsize = 1;
	keys[2].dptr = keybuf; keys[2].dsize = sizeof keybuf;
	keys[3].dptr = "a"; keys[3].dsize = 1;
	keys[4].dptr = "c"; keys[4].dsize = 1;
	keys[5].dptr = "e"; keys[5].dsize = 1;
	vals[0].dptr = ""; vals[0].dsize = 0;
	vals[1].dptr = dval; vals[1].dsize = sizeof dval;
	vals[2].dptr = "key"; vals[2].dsize = 3;
	vals[3].dptr = stale ? "stale" : "old"; vals[3].dsize = stale ? 5 : 3;
	vals[4].dptr = "x"; vals[4].dsize = 1;
	vals[5].dptr = eval; vals[5].dsize = sizeof eval;
	keys[6].dptr = "g"; keys[6].dsize = 1;
	vals[6].dptr = dval; vals[6].dsize = sizeof dval;

	for (i = 0; i < 7; i++) {
		datum got = sdbm_fetch(db, keys[i]);

		if (retained & (1U << i)) {
			count++;
			if (NULL == got.dptr || got.dsize != vals[i].dsize ||
				0 != memcmp(got.dptr, vals[i].dptr, got.dsize))
				oops("fsck %s: wrong value for item %u", what, i);
		} else if (got.dptr != NULL) {
			oops("fsck %s: rejected item %u survived", what, i);
		}
	}
	if (sdbm_error(db) || (ssize_t) count != sdbm_count(db))
		oops("fsck %s: wrong record count or read error", what);
	sdbm_close(db);
	if (!(retained & ((1U << 1) | (1U << 2) | (1U << 5) | (1U << 6))))
		fsck_test_file(name, DBM_DATFEXT, NULL, 0, FALSE);
}

enum fsck_case {
	FSCK_CLEAN, FSCK_DIR_WRONG, FSCK_DIR_MISSING, FSCK_DIR_SHORT,
	FSCK_ORPHAN, FSCK_PAST_EOF, FSCK_FREE, FSCK_DUPLICATE,
	FSCK_CONFLICT, FSCK_CONFLICT_NO_DIR, FSCK_MALFORMED, FSCK_SHORT_PAGE,
	FSCK_BAD_BLOCK, FSCK_NO_DAT, FSCK_BAD_SIGNATURE, FSCK_BITMAP_SELF,
	FSCK_UNSORTED, FSCK_FAR_BLOCK, FSCK_SHORT_PAYLOAD, FSCK_BAD_LENGTH,
	FSCK_SHORT_BITMAP, FSCK_EMPTY, FSCK_SHARED, FSCK_BAD_OFFSET,
	FSCK_HOLE, FSCK_REJECTED_VALUE, FSCK_EMPTY_DAT, FSCK_INLINE_NO_DAT,
	FSCK_INLINE_EMPTY_DAT,
	FSCK_BAD_TAIL, FSCK_MISSING_BOTH, FSCK_MULTIPLE_MISSING_BLOCKS,
	FSCK_INLINE_DUPLICATE
};

static const char * const fsck_case_names[] = {
	"clean", "wrong directory", "missing directory", "short directory",
	"orphan block", "allocation past EOF", "referenced free block",
	"identical duplicate", "conflict with directory", "conflict without directory",
	"malformed page", "short page", "bitmap as payload", "missing data",
	"bad key signature", "bitmap self bit", "unordered block vector",
	"out-of-range block", "short payload", "bad length", "short bitmap", "empty",
	"shared payload between distinct keys", "bad offset", "empty page",
	"references in rejected pair", "empty data file",
	"inline pairs without data file", "inline pairs with empty data file",
	"bad key tail signature", "missing key and value in same pair",
	"multiple missing blocks in one value", "identical inline duplicate"
};

static void
fsck_fixture_case(enum fsck_case which, const char *source, const char *dest)
{
	struct fsck_fixture f;
	struct sdbm_fsck_stats got, expect;
	const char *what = fsck_case_names[which];
	char *d, *e, *k;
	unsigned retained = 0x3f;
	bool stale = FALSE;

	fsck_fixture_init(&f);
	memset(&expect, 0, sizeof expect);
	expect.pages = 2;
	expect.pairs = expect.recovered_pairs = 6;
	expect.big_keys = 1;
	expect.big_values = 2;
	expect.scan_complete = expect.reference_scan_complete = TRUE;
	expect.output_complete = TRUE;
	d = f.pages[0].data + poffset(f.pages[0].ino[4]);
	k = f.pages[0].data + poffset(f.pages[0].ino[5]);
	e = f.pages[1].data + poffset(f.pages[1].ino[6]);

	switch (which) {
	case FSCK_CLEAN:
		break;
	case FSCK_DIR_WRONG:
		f.dir[0] = 0;
		expect.misplaced_keys = 3;
		break;
	case FSCK_DIR_MISSING:
		f.has_dir = FALSE;
		expect.missing_directory = TRUE;
		expect.directory_errors = 6;
		break;
	case FSCK_DIR_SHORT:
		f.dirlen = 1;
		expect.partial_directory = TRUE;
		expect.directory_errors = 6;
		break;
	case FSCK_ORPHAN:
		f.datlen += DBM_BBLKSIZ;
		bit_field_set(f.dat, 5);
		expect.unreferenced_blocks = 1;
		break;
	case FSCK_PAST_EOF:
		bit_field_set(f.dat, 5);
		expect.unreferenced_blocks = expect.allocated_past_eof = 1;
		break;
	case FSCK_FREE:
		bit_field_clear(f.dat, 1);
		expect.referenced_free_blocks = 1;
		expect.uncertain_payloads = TRUE;
		break;
	case FSCK_DUPLICATE:
		fsck_fixture_pair(&f.pages[1], "d", 1, FALSE, d, 12, TRUE);
		expect.pairs++;
		expect.big_values++;
		expect.duplicate_pairs = expect.misplaced_keys = 1;
		expect.shared_blocks = 2;
		expect.uncertain_payloads = TRUE;
		break;
	case FSCK_INLINE_DUPLICATE:
		/* Duplicate an empty inline value on the wrong physical page. */
		fsck_fixture_pair(&f.pages[1], "b", 1, FALSE, "", 0, FALSE);
		expect.pairs++;
		expect.duplicate_pairs = expect.misplaced_keys = 1;
		break;
	case FSCK_SHARED:
		fsck_fixture_pair(&f.pages[1], "g", 1, FALSE, d, 12, TRUE);
		expect.pairs++;
		expect.recovered_pairs++;
		expect.big_values++;
		expect.shared_blocks = 2;
		expect.uncertain_payloads = TRUE;
		retained |= 1U << 6;
		break;
	case FSCK_CONFLICT_NO_DIR:
		f.has_dir = FALSE;
		expect.missing_directory = TRUE;
		expect.directory_errors = 7;
		stale = TRUE;
		/* FALL THROUGH */
	case FSCK_CONFLICT:
		fsck_fixture_pair(&f.pages[0], "a", 1, FALSE, "stale", 5, FALSE);
		expect.pairs++;
		expect.conflicting_pairs = 1;
		expect.possible_data_loss = TRUE;
		if (!stale)
			expect.misplaced_keys = expect.duplicate_replaced = 1;
		break;
	case FSCK_MALFORMED:
	case FSCK_BAD_OFFSET:
	case FSCK_HOLE:
	case FSCK_SHORT_PAGE:
		if (FSCK_MALFORMED == which) {
			f.pages[1].ino[0] = 7;
			expect.malformed_pages = 1;
		} else if (FSCK_BAD_OFFSET == which) {
			f.pages[1].ino[2] = 2;
			expect.malformed_pages = 1;
		} else if (FSCK_HOLE == which) {
			memset(&f.pages[1], 0, sizeof f.pages[1]);
			expect.empty_pages = 1;
		} else {
			f.paglen = DBM_PBLKSIZ + 100;
			expect.unreadable_pages = 1;
		}
		expect.pairs = expect.recovered_pairs = 3;
		expect.big_values = 1;
		expect.unreferenced_blocks = 1;
		if (FSCK_HOLE != which) {
			expect.scan_complete = expect.reference_scan_complete = FALSE;
			expect.possible_data_loss = TRUE;
		}
		retained = 0x07;
		break;
	case FSCK_BAD_BLOCK:
	case FSCK_FAR_BLOCK:
	case FSCK_BAD_LENGTH:
		if (FSCK_BAD_LENGTH == which)
			poke_be32(e, (uint32) -1);
		else
			poke_be32(e + 4, FSCK_BAD_BLOCK == which ? 0 : (uint32) -1);
		expect.recovered_pairs--;
		expect.rejected_pairs = expect.unreadable_values = 1;
		expect.invalid_references = expect.unreferenced_blocks = 1;
		if (FSCK_FAR_BLOCK == which)
			expect.missing_data = 1;
		expect.reference_scan_complete = FALSE;
		expect.possible_data_loss = TRUE;
		retained &= ~(1U << 5);
		break;
	case FSCK_MISSING_BOTH:
		{
			char key[16], val[12];

			/* Isolate one pair with two missing datums (three blocks). */
			memcpy(key, k, sizeof key);
			memcpy(val, d, sizeof val);
			memset(f.pages, 0, sizeof f.pages);
			fsck_fixture_pair(&f.pages[0], key, sizeof key, TRUE,
				val, sizeof val, TRUE);
			f.has_dat = FALSE;
			f.datlen = 0;
			expect.empty_pages = 1;
			expect.pairs = expect.rejected_pairs = 1;
			expect.recovered_pairs = 0;
			expect.big_values = 1;
			expect.unreadable_keys = expect.unreadable_values = 1;
			expect.invalid_references = expect.missing_data = 2;
			expect.missing_dat_file = TRUE;
			expect.reference_scan_complete = FALSE;
			expect.possible_data_loss = TRUE;
			retained = 0;
		}
		break;
	case FSCK_MULTIPLE_MISSING_BLOCKS:
		/* Both blocks of d are absent, but only one datum is missing. */
		poke_be32(d + 4, 5);
		poke_be32(d + 8, 6);
		expect.recovered_pairs--;
		expect.rejected_pairs = expect.unreadable_values = 1;
		expect.invalid_references = expect.missing_data = 1;
		expect.unreferenced_blocks = 2;
		expect.reference_scan_complete = FALSE;
		expect.possible_data_loss = TRUE;
		retained &= ~(1U << 1);
		break;
	case FSCK_NO_DAT:
	case FSCK_EMPTY_DAT:
	case FSCK_SHORT_BITMAP:
		if (FSCK_NO_DAT == which) {
			f.has_dat = FALSE;
			expect.missing_dat_file = TRUE;
		} else if (FSCK_EMPTY_DAT == which) {
			f.datlen = 0;
			expect.missing_dat_file = TRUE;
		} else {
			f.datlen = 64;
			expect.unreadable_bitmaps = 1;
			expect.uncertain_payloads = TRUE;
		}
		expect.recovered_pairs = expect.rejected_pairs = 3;
		expect.unreadable_keys = 1;
		expect.unreadable_values = 2;
		expect.invalid_references = 3;
		expect.missing_data = 3;
		expect.reference_scan_complete = FALSE;
		expect.possible_data_loss = TRUE;
		retained = (1U << 0) | (1U << 3) | (1U << 4);
		break;
	case FSCK_BAD_SIGNATURE:
	case FSCK_BAD_TAIL:
		k[FSCK_BAD_TAIL == which ? 8 : 4] = 'Q';
		expect.recovered_pairs--;
		expect.rejected_pairs = expect.unreadable_keys = 1;
		expect.bad_key_signatures = expect.rejected_pair_blocks = 1;
		expect.possible_data_loss = TRUE;
		retained &= ~(1U << 2);
		break;
	case FSCK_REJECTED_VALUE:
		{
			char key[16], val[8];

			/* Replace the last pair on page 0, keeping both references. */
			memcpy(key, k, sizeof key);
			key[4] = 'Q';
			f.pages[0].ino[0] -= 2;
			f.datlen += DBM_BBLKSIZ;
			bit_field_set(f.dat, 5);
			memset(f.dat + 5 * DBM_BBLKSIZ, 'W', DBM_BBLKSIZ);
			poke_be32(val, DBM_BBLKSIZ);
			poke_be32(val + 4, 5);
			fsck_fixture_pair(&f.pages[0], key, sizeof key, TRUE,
				val, sizeof val, TRUE);
			expect.big_values++;
			expect.recovered_pairs--;
			expect.rejected_pairs = expect.unreadable_keys = 1;
			expect.bad_key_signatures = 1;
			expect.rejected_pair_blocks = 2;
			expect.possible_data_loss = TRUE;
			retained &= ~(1U << 2);
		}
		break;
	case FSCK_BITMAP_SELF:
		bit_field_clear(f.dat, 0);
		expect.invalid_bitmaps = 1;
		break;
	case FSCK_UNSORTED:
		poke_be32(d + 4, 3);
		poke_be32(d + 8, 1);
		expect.recovered_pairs--;
		expect.rejected_pairs = expect.unreadable_values = 1;
		expect.invalid_references = 1;
		expect.rejected_pair_blocks = 2;
		expect.reference_scan_complete = FALSE;
		expect.possible_data_loss = TRUE;
		retained &= ~(1U << 1);
		break;
	case FSCK_SHORT_PAYLOAD:
		f.datlen--;
		expect.recovered_pairs--;
		expect.rejected_pairs = expect.unreadable_values = 1;
		expect.invalid_references = expect.rejected_pair_blocks = 1;
		expect.missing_data = 1;
		expect.reference_scan_complete = FALSE;
		expect.possible_data_loss = TRUE;
		retained &= ~(1U << 5);
		break;
	case FSCK_EMPTY:
		f.paglen = f.dirlen = 0;
		f.has_dat = FALSE;
		memset(&expect, 0, sizeof expect);
		expect.scan_complete = expect.reference_scan_complete = TRUE;
		expect.output_complete = TRUE;
		retained = 0;
		break;
	case FSCK_INLINE_NO_DAT:
	case FSCK_INLINE_EMPTY_DAT:
		/* Remove all indirect pairs, leaving the inline records intact. */
		memset(f.pages, 0, sizeof f.pages);
		fsck_fixture_pair(&f.pages[0], "b", 1, FALSE, "", 0, FALSE);
		fsck_fixture_pair(&f.pages[1], "a", 1, FALSE, "old", 3, FALSE);
		fsck_fixture_pair(&f.pages[1], "c", 1, FALSE, "x", 1, FALSE);
		expect.pairs = expect.recovered_pairs = 3;
		expect.big_keys = expect.big_values = 0;
		retained = (1U << 0) | (1U << 3) | (1U << 4);
		f.has_dat = FSCK_INLINE_EMPTY_DAT == which;
		f.datlen = 0;
		break;
	}

	printf("fsck: %s\n", what);
	fsck_fixture_write(&f, source);
	if (-1 == sdbm_fsck(source, dest, 0, &got))
		oops("fsck %s: recovery failed", what);
	/* Expected confidence is explicit for each class of fixture. */
	switch (which) {
	case FSCK_CLEAN: case FSCK_DIR_WRONG: case FSCK_DIR_MISSING:
	case FSCK_DIR_SHORT: case FSCK_ORPHAN: case FSCK_PAST_EOF:
	case FSCK_BITMAP_SELF: case FSCK_EMPTY: case FSCK_HOLE:
	case FSCK_INLINE_NO_DAT:
	case FSCK_INLINE_EMPTY_DAT: case FSCK_INLINE_DUPLICATE:
		expect.suspicious_recovery = FALSE;
		break;
	default:
		expect.suspicious_recovery = TRUE;
		break;
	}
	expect.source_pag_bytes = f.paglen;
	expect.source_dir_bytes = f.has_dir ? f.dirlen : 0;
	expect.source_dat_bytes = f.has_dat ? f.datlen : 0;
	fsck_expect_output_sizes(dest, &expect);
	fsck_expect_stats(what, &got, &expect);
	fsck_fixture_unchanged(&f, source);
	fsck_fixture_verify(what, dest, retained, stale);
	fsck_test_remove_db(source);
	fsck_test_remove_db(dest);
}

/** Exercise a second allocation bitmap, not just the first 8192 blocks. */
static void
fsck_second_bitmap_test(const char *source, const char *dest)
{
	struct fsck_fixture f;
	struct sdbm_fsck_stats got, expect;
	const unsigned first = DBM_BBLKSIZ * 8;
	size_t len = (first + 2) * (size_t) DBM_BBLKSIZ;
	bit_field_t *data = halloc0(len);
	bit_field_t *bitmap = data + first * (size_t) DBM_BBLKSIZ;
	char *e;

	fsck_fixture_init(&f);
	e = f.pages[1].data + poffset(f.pages[1].ino[6]);
	poke_be32(e + 4, first + 1);
	bit_field_clear(f.dat, 4);
	memcpy(data, f.dat, f.datlen);
	bit_field_set(bitmap, 0);
	/* Referenced block is free, while the next block is set past EOF. */
	bit_field_set(bitmap, 2);
	memset(bitmap + DBM_BBLKSIZ, 'Z', DBM_BBLKSIZ);
	fsck_test_write(source, DBM_PAGFEXT, f.pages, f.paglen);
	fsck_test_write(source, DBM_DIRFEXT, f.dir, f.dirlen);
	fsck_test_write(source, DBM_DATFEXT, data, len);
	memset(&expect, 0, sizeof expect);
	expect.pages = 2;
	expect.pairs = expect.recovered_pairs = 6;
	expect.big_keys = 1;
	expect.big_values = 2;
	expect.referenced_free_blocks = 1;
	expect.unreferenced_blocks = expect.allocated_past_eof = 1;
	expect.scan_complete = expect.reference_scan_complete = TRUE;
	expect.uncertain_payloads = expect.output_complete = TRUE;
	if (-1 == sdbm_fsck(source, dest, 0, &got))
		oops("fsck second bitmap: recovery failed");
	expect.suspicious_recovery = TRUE;
	expect.source_pag_bytes = f.paglen;
	expect.source_dir_bytes = f.dirlen;
	expect.source_dat_bytes = len;
	fsck_expect_output_sizes(dest, &expect);
	fsck_expect_stats("second bitmap", &got, &expect);
	fsck_test_file(source, DBM_PAGFEXT, f.pages, f.paglen, TRUE);
	fsck_test_file(source, DBM_DIRFEXT, f.dir, f.dirlen, TRUE);
	fsck_test_file(source, DBM_DATFEXT, data, len, TRUE);
	fsck_fixture_verify("second bitmap", dest, 0x3f, FALSE);
	fsck_test_remove_db(source);
	fsck_test_remove_db(dest);
	hfree(data);
	printf("fsck: second allocation bitmap test passed\n");
}

/** A readable descriptor which cannot be represented by the writer. */
static void
fsck_unstorable_test(const char *source, const char *dest)
{
	union fsck_test_page page;
	struct sdbm_fsck_stats got, expect;
	uint8 dir[DBM_DBLKSIZ];
	char val[DBM_PAIRMAX];
	const unsigned blocks = sizeof val / sizeof(uint32) - 1;
	size_t len = (blocks + 1) * (size_t) DBM_BBLKSIZ;
	bit_field_t *data = halloc0(len);
	unsigned i;

	/* The value descriptor alone occupies DBM_PAIRMAX bytes.  The
	 * physical page can contain it plus a one-byte key, but the writer
	 * cannot represent that pair under its DBM_PAIRMAX limit. */
	memset(&page, 0, sizeof page);
	memset(dir, 0, sizeof dir);
	poke_be32(val, blocks * DBM_BBLKSIZ);
	for (i = 0; i <= blocks; i++)
		bit_field_set(data, i);
	for (i = 1; i <= blocks; i++)
		poke_be32(val + i * sizeof(uint32), i);
	memset(data + DBM_BBLKSIZ, 'Z', len - DBM_BBLKSIZ);
	fsck_fixture_pair(&page, "e", 1, FALSE, val, sizeof val, TRUE);
	fsck_test_write(source, DBM_PAGFEXT, page.data, sizeof page.data);
	fsck_test_write(source, DBM_DIRFEXT, dir, sizeof dir);
	fsck_test_write(source, DBM_DATFEXT, data, len);

	memset(&expect, 0, sizeof expect);
	expect.source_pag_bytes = sizeof page.data;
	expect.source_dir_bytes = sizeof dir;
	expect.source_dat_bytes = len;
	expect.pages = expect.pairs = 1;
	expect.big_values = 1;
	expect.rejected_pairs = expect.unstorable_pairs = 1;
	expect.rejected_pair_blocks = blocks;
	expect.scan_complete = expect.reference_scan_complete = TRUE;
	expect.possible_data_loss = expect.suspicious_recovery = TRUE;
	expect.output_complete = TRUE;
	if (-1 == sdbm_fsck(source, dest, 0, &got))
		oops("fsck unstorable pair: recovery failed");
	fsck_expect_output_sizes(dest, &expect);
	fsck_expect_stats("unstorable pair", &got, &expect);
	fsck_test_file(source, DBM_PAGFEXT, page.data, sizeof page.data, TRUE);
	fsck_test_file(source, DBM_DIRFEXT, dir, sizeof dir, TRUE);
	fsck_test_file(source, DBM_DATFEXT, data, len, TRUE);
	fsck_fixture_verify("unstorable pair", dest, 0, FALSE);
	fsck_test_remove_db(source);
	fsck_test_remove_db(dest);
	hfree(data);
	printf("fsck: unstorable pair test passed\n");
}

/** Existing destination components and the source itself must not be changed. */
static void
fsck_collision_test(const char *source, const char *dest)
{
	struct fsck_fixture f;
	struct sdbm_fsck_stats st, expect;
	const char marker[] = "must not be touched";
	const char * const ext[] = {
		DBM_PAGFEXT, DBM_DIRFEXT, DBM_DATFEXT, ".tmp",
		DBM_PAGFEXT INSTALL_SUFFIX
	};
	unsigned i, j;

	fsck_fixture_init(&f);
	fsck_fixture_write(&f, source);
	/* A collision occurs after source opening but before scanning. */
	memset(&expect, 0, sizeof expect);
	expect.source_pag_bytes = f.paglen;
	expect.source_dir_bytes = f.dirlen;
	expect.source_dat_bytes = f.datlen;
	if (-1 != sdbm_fsck(source, source, 0, &st) || EEXIST != errno)
		oops("fsck accepted source as destination");
	fsck_expect_stats("source collision", &st, &expect);
	fsck_fixture_unchanged(&f, source);
	for (i = 0; i < N_ITEMS(ext); i++) {
		fsck_test_write(dest, ext[i], marker, sizeof marker);
		if (-1 != sdbm_fsck(source, dest, 0, &st) || EEXIST != errno)
			oops("fsck accepted existing destination %s", ext[i]);
		fsck_expect_stats(ext[i], &st, &expect);
		for (j = 0; j < N_ITEMS(ext); j++)
			fsck_test_file(dest, ext[j], marker, sizeof marker, i == j);
		fsck_fixture_unchanged(&f, source);
		fsck_test_remove(dest, ext[i]);
	}
	fsck_test_remove_db(source);
	printf("fsck: destination collision tests passed\n");
}
#endif /* BIGDATA */

/** Test a real, split database written through the ordinary API as well. */
static void
fsck_generated_test(const char *source, const char *dest)
{
	struct sdbm_fsck_stats st;
	DBM *db = sdbm_open(source, O_CREAT | O_EXCL | O_RDWR, 0600);
	unsigned pass, i;
	const unsigned count = 256;

	if (NULL == db)
		oops("cannot create fsck generated test database");
	for (pass = 0; pass < 2; pass++) {
		for (i = 0; i < count; i++) {
			char kbuf[DBM_PBLKSIZ], vbuf[DBM_PBLKSIZ + 13];
			datum key, val;
			unsigned j;

			memset(kbuf, 'K', sizeof kbuf);
			/* Unique binary keys, even when they have common head/tail. */
			kbuf[4] = (char) i;
			for (j = 0; j < sizeof vbuf; j++)
				vbuf[j] = (char) ((i + j) & 0x7f);
			key.dptr = kbuf;
			val.dptr = vbuf;
#ifdef BIGDATA
			key.dsize = i % 2 ? sizeof kbuf : 16;
			val.dsize = i % 3 ? sizeof vbuf : 0;
#else
			key.dsize = 16;
			val.dsize = i % 3 ? 32 : 0;
#endif
			if (0 == pass) {
				if (0 != sdbm_store(db, key, val, DBM_INSERT))
					oops("fsck generated test: store %u failed", i);
			} else {
				datum got = sdbm_fetch(db, key);

				if (NULL == got.dptr || got.dsize != val.dsize ||
					0 != memcmp(got.dptr, val.dptr, val.dsize))
					oops("fsck generated test: value %u changed", i);
			}
		}
		if (sdbm_error(db) || (ssize_t) count != sdbm_count(db))
			oops("fsck generated test: wrong count");
		sdbm_close(db);
		if (0 == pass) {
			struct sdbm_fsck_stats expect;

			memset(&expect, 0, sizeof expect);
			expect.pairs = expect.recovered_pairs = count;
			expect.scan_complete = expect.reference_scan_complete = TRUE;
			expect.output_complete = TRUE;
#ifdef BIGDATA
			expect.big_keys = count / 2;
			expect.big_values = count - (count + 2) / 3;
#endif
			expect.source_pag_bytes = fsck_test_size(source, DBM_PAGFEXT, FALSE);
			expect.source_dir_bytes = fsck_test_size(source, DBM_DIRFEXT, FALSE);
			expect.source_dat_bytes = fsck_test_size(source, DBM_DATFEXT, TRUE);
			fsck_expect_source_pages(source, &expect);
			if (-1 == sdbm_fsck(source, dest, 0, &st))
				oops("fsck generated test: recovery failed");
			fsck_expect_output_sizes(dest, &expect);
			fsck_expect_stats("generated database", &st, &expect);
			db = sdbm_open(dest, O_RDONLY, 0);
			if (NULL == db)
				oops("fsck generated test: cannot reopen output");
		}
	}
	fsck_test_remove_db(source);
	fsck_test_remove_db(dest);
	printf("fsck: generated database test passed\n");
}

void
dbt_fsck_test(const char *prefix)
{
	char *source = h_strconcat(prefix, ".fsck-input", NULL_PTR);
	char *dest = h_strconcat(prefix, ".fsck-output", NULL_PTR);
#ifdef BIGDATA
	unsigned i;

	for (i = 0; i < N_ITEMS(fsck_case_names); i++)
		fsck_fixture_case((enum fsck_case) i, source, dest);
	fsck_second_bitmap_test(source, dest);
	fsck_unstorable_test(source, dest);
	fsck_collision_test(source, dest);
#endif
	fsck_generated_test(source, dest);
	hfree(source);
	hfree(dest);
	printf("Deterministic SDBM recovery tests passed.\n");
}

/* vi: set ts=4 sw=4 cindent: */
