/*
 * Deterministic restart tests for rebuilt database installation.
 * status: public domain.
 */

#include "common.h"

#include "sdbm.h"
#include "install.h"
#include "tmp.h"

#include "lib/fd.h"
#include "lib/file.h"
#include "lib/halloc.h"
#include "lib/hstrfn.h"
#include "lib/str.h"

#include "lib/override.h"		/* Must be the last header included */

extern void oops(char *fmt, ...) G_PRINTF(1, 2);

void dbt_install_test(const char *, unsigned, unsigned, bool);

#define INSTALL_TEST_OLD	3
#define INSTALL_TEST_NEW	129
#define INSTALL_TEST_EXTRA	".12345678~"
#define INSTALL_TEST_BIG	(2 * DBM_BBLKSIZ + 37)

struct install_test_paths {
	char *pag, *dir, *dat, *tmp;
	char *newpag, *newdir, *newdat;
	char *journal, *unpublished;
};

static void
install_test_paths(struct install_test_paths *p, const char *name,
	unsigned variant)
{
	ZERO(p);
	if (4 == variant) {
		/* Exercise sdbm_prep() with arbitrary names and no big data. */
		p->pag = h_strconcat(name, ".pages", NULL_PTR);
		p->dir = h_strconcat(name, ".index", NULL_PTR);
		p->tmp = h_strconcat(p->pag, ".tmp", NULL_PTR);
	} else {
		p->pag = h_strconcat(name, DBM_PAGFEXT, NULL_PTR);
		p->dir = h_strconcat(name, DBM_DIRFEXT, NULL_PTR);
		p->dat = h_strconcat(name, DBM_DATFEXT, NULL_PTR);
		p->tmp = h_strconcat(name, ".tmp", NULL_PTR);
	}

	p->newpag = h_strconcat(p->pag, INSTALL_TEST_EXTRA, NULL_PTR);
	p->newdir = h_strconcat(p->dir, INSTALL_TEST_EXTRA, NULL_PTR);
	if (p->dat != NULL)
		p->newdat = h_strconcat(p->dat, INSTALL_TEST_EXTRA, NULL_PTR);
	p->journal = h_strconcat(p->pag, INSTALL_SUFFIX, NULL_PTR);
	p->unpublished = h_strconcat(p->newpag, INSTALL_SUFFIX, NULL_PTR);
}

static void
install_test_free(struct install_test_paths *p)
{
	HFREE_NULL(p->pag);
	HFREE_NULL(p->dir);
	HFREE_NULL(p->dat);
	HFREE_NULL(p->tmp);
	HFREE_NULL(p->newpag);
	HFREE_NULL(p->newdir);
	HFREE_NULL(p->newdat);
	HFREE_NULL(p->journal);
	HFREE_NULL(p->unpublished);
}

static void
install_test_exists(const char *file, bool expected)
{
	filestat_t st;

	if (NULL == file) {
		g_assert(!expected);
		return;
	}

	if (0 == stat(file, &st)) {
		if (!expected)
			oops("install: unexpected file %s", file);
	} else if (expected || ENOENT != errno) {
		oops("install: cannot stat %s", file);
	}
}

static fileoffset_t
install_test_size(const char *file)
{
	filestat_t st;

	if (-1 == stat(file, &st))
		oops("install: cannot stat %s", file);

	return st.st_size;
}

static void
install_test_rename(const char *from, const char *to)
{
	if (-1 == rename(from, to))
		oops("install: cannot rename %s to %s", from, to);
}

static void
install_test_unlink(const char *file)
{
	if (file != NULL && -1 == unlink(file) && ENOENT != errno)
		oops("install: cannot unlink %s", file);
}

/** Store or verify distinct old and new generations, including big data. */
static void
install_test_records(DBM *db, bool newer, bool big, bool store)
{
	unsigned i, count = newer ? INSTALL_TEST_NEW : INSTALL_TEST_OLD;

	for (i = 0; i < count; i++) {
		char keybuf[INSTALL_TEST_BIG], valbuf[INSTALL_TEST_BIG];
		datum key, val;

		memset(keybuf, newer ? 'N' : 'O', sizeof keybuf);
		memset(valbuf, (int) (i ^ (newer ? 0x55 : 0xaa)), sizeof valbuf);
		str_bprintf(keybuf, sizeof keybuf, "%s-%u", newer ? "new" : "old", i);

		key.dptr = keybuf;
		key.dsize = big && 0 == (i & 1) ? sizeof keybuf : strlen(keybuf);
		val.dptr = valbuf;
		val.dsize = big && 0 != (i & 1) ? sizeof valbuf : 40;

		if (store) {
			if (0 != sdbm_store(db, key, val, DBM_INSERT))
				oops("install: cannot store record #%u", i);
		} else {
			datum got = sdbm_fetch(db, key);

			if (NULL == got.dptr || got.dsize != val.dsize ||
				0 != memcmp(got.dptr, val.dptr, val.dsize))
				oops("install: wrong %s record #%u", newer ? "new" : "old", i);
		}
	}

	if (sdbm_count(db) != (ssize_t) count || sdbm_error(db))
		oops("install: wrong count for %s generation", newer ? "new" : "old");
}

static DBM *
install_test_open(const char *name, const struct install_test_paths *p,
	int flags)
{
	if (p->dat != NULL)
		return sdbm_open(name, flags, 0600);

	return sdbm_prep(p->dir, p->pag, NULL, flags, 0600);
}

/**
 * Check pathname and descriptor metadata while a rebuilt file remains open.
 *
 * In particular, stat() must not return a stale file length retrieved
 * from the directory entry.
 */
static void
install_test_open_stat(int fd, const char *path)
{
	filestat_t st, fst;
	fileoffset_t pos, size;

	pos = lseek(fd, 0, SEEK_CUR);
	if ((fileoffset_t) -1 == pos)
		oops("install: cannot seek %s", path);
	size = lseek(fd, 0, SEEK_END);
	if ((fileoffset_t) -1 == size || pos != lseek(fd, pos, SEEK_SET))
		oops("install: cannot determine open file length of %s", path);

	if (-1 == stat(path, &st) || -1 == fstat(fd, &fst))
		oops("install: cannot stat open file %s", path);
	if (size != st.st_size || size != fst.st_size) {
		oops("install: wrong length of open file %s:"
			" stat=%zu, fstat=%zu, expected=%zu",
			path, (size_t) st.st_size,
			(size_t) fst.st_size, (size_t) size);
	}
	if (st.st_ino != fst.st_ino || (st.st_ino != 0 && st.st_dev != fst.st_dev))
		oops("install: inconsistent identity of open file %s", path);
}

/**
 * Leave precisely the files that could remain following an interruption.
 * This process exits before the verifier runs, leaving a genuinely dead
 * PID in .tmp.  No test hooks are needed in the production rebuild path.
 *
 * Step 0: unpublished (partial) journal.
 * Step 1: published journal, no replacements yet.
 * Step 2: page file replaced.
 * Step 3: directory file replaced.
 * Step 4: data file replaced, deleted, or absent.
 * Step 5: journal removed, .tmp not yet cleaned.
 */
static void
install_test_stage(const char *name, const struct install_test_paths *p,
	bool olddata, bool newdata, unsigned step)
{
	DBM *db;

	db = install_test_open(name, p, O_RDWR | O_CREAT | O_EXCL);
	if (NULL == db)
		oops("install: cannot create old generation");
	install_test_records(db, FALSE, olddata, TRUE);
	tmp_add(db, INSTALL_TEST_EXTRA);
	sdbm_close(db);
	install_test_exists(p->tmp, TRUE);

	db = sdbm_prep(p->newdir, p->newpag, p->newdat,
		O_RDWR | O_CREAT | O_EXCL, 0600);
	if (NULL == db)
		oops("install: cannot create rebuilt generation");

	if (-1 == sdbm_set_wdelay(db, TRUE))
		oops("install: cannot configure delayed writes");
	install_test_records(db, TRUE, newdata, TRUE);
	if ((-1 != sdbm_datfno(db)) != newdata)
		oops("install: unexpected state of rebuilt data descriptor");
	if (-1 == sdbm_sync(db))
		oops("install: cannot flush rebuilt generation");

	install_test_open_stat(sdbm_pagfno(db), p->newpag);
	install_test_open_stat(sdbm_dirfno(db), p->newdir);
	if (newdata)
		install_test_open_stat(sdbm_datfno(db), p->newdat);

	/*
	 * Like sdbm_replace_descriptor(), publish the journal whilst the
	 * flushed rebuilt files are still open.
	 */

	if (-1 == install_prepare(p->dir, p->pag, p->dat,
		INSTALL_TEST_EXTRA, newdata, TRUE))
		oops("install: cannot publish journal");

	sdbm_close(db);

	if (0 == step) {
		int fd;

		/* Simulate interruption while the private journal was written. */
		install_test_rename(p->journal, p->unpublished);
		fd = file_open(p->unpublished, O_WRONLY, 0);
		if (-1 == fd || -1 == ftruncate(fd, 7))
			oops("install: cannot make partial unpublished journal");
		fd_forget_and_close(&fd);
		return;
	}

	if (step >= 2)
		install_test_rename(p->newpag, p->pag);
	if (step >= 3)
		install_test_rename(p->newdir, p->dir);
	if (step >= 4) {
		if (newdata)
			install_test_rename(p->newdat, p->dat);
		else
			install_test_unlink(p->dat);
	}
	if (step >= 5)
		install_test_unlink(p->journal);
}

/** A broken journal must prevent even a destructive open. */
static void
install_test_bad_journal(const char *name, const struct install_test_paths *p)
{
	char *hold = h_strconcat(p->journal, ".hold", NULL_PTR);
	fileoffset_t size = install_test_size(p->pag);
	int fd;

	install_test_rename(p->journal, hold);
	fd = file_open(p->journal, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (-1 == fd || 1 != write(fd, "!", 1))
		oops("install: cannot create invalid journal");
	fd_forget_and_close(&fd);

	if (NULL != install_test_open(name, p, O_RDWR | O_TRUNC) ||
		EINVAL != errno)
		oops("install: accepted malformed journal");
	if (size != install_test_size(p->pag))
		oops("install: truncated the old page file");
	install_test_exists(p->newpag, TRUE);
	install_test_exists(p->newdir, TRUE);
	install_test_unlink(p->journal);
	install_test_rename(hold, p->journal);
	hfree(hold);
}

/**
 * A missing staged file is not evidence of a completed rename unless the
 * installed file has the expected identity.  No new rename may take place
 * while preflight detects this problem.
 */
static void
install_test_missing_stage(const char *name, const struct install_test_paths *p)
{
	char *hold = h_strconcat(p->newdir, ".hold", NULL_PTR);
	fileoffset_t size = install_test_size(p->pag);

	install_test_rename(p->newdir, hold);
	if (NULL != install_test_open(name, p, O_RDWR | O_TRUNC) ||
		ESTALE != errno)
		oops("install: accepted a missing rebuilt directory");
	if (size != install_test_size(p->pag))
		oops("install: truncated the old page file");
	install_test_exists(p->journal, TRUE);
	install_test_exists(p->newpag, TRUE);
	install_test_rename(hold, p->newdir);
	hfree(hold);
}

/** Replaying a deletion must not unlink an unrelated .dat filename. */
static void
install_test_wrong_data(const struct install_test_paths *p)
{
	char *wrong = h_strconcat(p->dat, ".wrong", NULL_PTR);
	int fd = file_open(wrong, O_WRONLY | O_CREAT | O_EXCL, 0600);
	fileoffset_t size = install_test_size(p->dat);

	if (-1 == fd || 1 != write(fd, "!", 1))
		oops("install: cannot create wrong data file");
	fd_forget_and_close(&fd);

	if (NULL != sdbm_prep(p->dir, p->pag, wrong, O_RDWR, 0600) ||
		ESTALE != errno)
		oops("install: accepted wrong data filename");
	if (1 != install_test_size(wrong) || size != install_test_size(p->dat))
		oops("install: changed the wrong data file");
	install_test_exists(p->journal, TRUE);
	install_test_exists(p->newpag, TRUE);
	install_test_unlink(wrong);
	hfree(wrong);
}

/** A real rename failure after the page replacement must be retryable. */
static void
install_test_blocked_rename(const char *name, const struct install_test_paths *p)
{
	char *hold = h_strconcat(p->dir, ".hold", NULL_PTR);

	install_test_rename(p->dir, hold);
	if (-1 == mkdir(p->dir, 0700))
		oops("install: cannot make rename obstruction");
	if (NULL != install_test_open(name, p, O_RDWR))
		oops("install: accepted a blocked rename");
	install_test_exists(p->journal, TRUE);
	install_test_exists(p->newdir, TRUE);
	install_test_exists(p->newdat, TRUE);
	if (-1 == rmdir(p->dir))
		oops("install: cannot remove rename obstruction");
	install_test_rename(hold, p->dir);
	hfree(hold);
}

static void
install_test_verify(const char *name, const struct install_test_paths *p,
	unsigned variant, unsigned step, bool olddata, bool newdata)
{
	bool committed = step != 0;
	bool pending = committed && step < 5;
	bool big = committed ? newdata : olddata;
	DBM *db;

	if (install_pending(p->pag) != (int) pending)
		oops("install: wrong initial journal state");

	if (pending) {
		/* Exclusive creation must not accidentally complete installation. */
		if (NULL != install_test_open(name, p, O_RDWR | O_CREAT | O_EXCL) ||
			EEXIST != errno)
			oops("install: exclusive create accepted a pending rebuild");
		install_test_exists(p->journal, TRUE);
	}

	if (0 == variant && 1 == step)
		install_test_bad_journal(name, p);
	if (1 == variant && 1 == step)
		install_test_wrong_data(p);
	if (3 == variant && 1 == step)
		install_test_missing_stage(name, p);
	if (3 == variant && 2 == step) {
		struct sdbm_fsck_stats stats;
		char *dest = h_strconcat(name, ".fsck", NULL_PTR);

		if (-1 != sdbm_fsck(name, dest, 0, &stats) || EBUSY != errno)
			oops("install: fsck accepted a pending rebuild");

		db = sdbm_open(dest, O_RDWR | O_CREAT | O_EXCL, 0600);
		if (NULL == db)
			oops("install: cannot create rename source");
		if (-1 != sdbm_rename(db, name) || EBUSY != errno)
			oops("install: rename accepted a pending rebuild");
		sdbm_unlink(db);
		hfree(dest);

		install_test_blocked_rename(name, p);
	}

	/*
	 * Even O_RDONLY must complete any published installation before
	 * opening files.  It must also clean the abandoned private rebuild
	 * when no installation was committed.
	 */

	db = install_test_open(name, p, O_RDONLY);
	if (NULL == db)
		oops("install: cannot reopen fixture");
	install_test_records(db, committed, big, FALSE);
	sdbm_close(db);

	install_test_exists(p->dat, big);
	install_test_exists(p->newpag, FALSE);
	install_test_exists(p->newdir, FALSE);
	install_test_exists(p->newdat, FALSE);
	install_test_exists(p->journal, FALSE);
	install_test_exists(p->unpublished, FALSE);
	install_test_exists(p->tmp, FALSE);

	/* Reopening again must not need any journal or stale file. */
	db = install_test_open(name, p, O_RDWR);
	if (NULL == db)
		oops("install: cannot reopen recovered fixture");
	install_test_records(db, committed, big, FALSE);
	sdbm_unlink(db);

	printf("install: variant %u, interruption step %u passed\n", variant, step);
}

void
dbt_install_test(const char *name, unsigned variant, unsigned step, bool verify)
{
	struct install_test_paths p;
	bool olddata = 0 != (variant & 1), newdata = 0 != (variant & 2);

	if (variant > 4 || step > 5)
		oops("install: expected variant 0..4 and step 0..5");

	install_test_paths(&p, name, variant);
	if (verify)
		install_test_verify(name, &p, variant, step, olddata, newdata);
	else
		install_test_stage(name, &p, olddata, newdata, step);
	install_test_free(&p);
}

/* vi: set ts=4 sw=4 cindent: */
