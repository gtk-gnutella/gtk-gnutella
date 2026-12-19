/*
 * sdbm - ndbm work-alike hashed database library
 *
 * Restartable installation of a rebuilt database.
 * status: public domain.
 */

#include "common.h"

#include "install.h"

#include "lib/compat_pio.h"
#include "lib/fd.h"
#include "lib/file.h"
#include "lib/halloc.h"
#include "lib/hstrfn.h"
#include "lib/log.h"

#include "lib/override.h"		/* Must be the last header included */

/*
 * A published journal is the commit point.  Before that point the original
 * names are untouched.  Afterwards we MUST finish installing the rebuilt
 * files, even if the process dies or one of the renames fails.
 *
 * The journal is itself published by rename(), from a temporary name
 * associated with the rebuild extension (and hence tracked by .tmp).
 *
 * A successful rename consumes its source.  On replay, a missing source
 * is therefore expected, but the destination must match the recorded file
 * identity and length.  Where stat() supplies no inode number (e.g. some
 * Windows implementations), only the length can be checked.
 *
 * This protocol assumes exclusive ownership of the database namespace and
 * protects against process termination, not loss of kernel/filesystem state.
 * It is not a transaction log for ordinary stores and deletes.
 */

enum install_data {
	INSTALL_NO_DATA = 'N',		/* No .dat filename configured */
	INSTALL_ABSENT_DATA = 'A',	/* Both generations lack a .dat file */
	INSTALL_DROP_DATA = 'D',	/* Remove the recorded old .dat */
	INSTALL_MOVE_DATA = 'M'		/* Replace with the rebuilt .dat */
};

enum install_file {
	INSTALL_PAG,
	INSTALL_DIR,
	INSTALL_DAT,
	INSTALL_FILES
};

/* Fixed-width, endian-independent journal format, version 1. */
struct install_identity {
	uint8 size[8];
	uint8 dev[8];
	uint8 ino[8];
};

struct install_record {
	char magic[8];					/* "SDBMIN1" including NUL */
	char ext[INSTALL_EXT_SIZE];		/* ".xxxxxxxx" or ".xxxxxxxx~" */
	char data;						/* enum install_data */
	struct install_identity file[INSTALL_FILES];
};

static const char install_magic[] = "SDBMIN1";

static void
install_put64(uint8 *p, uint64 v)
{
	int i;

	for (i = 7; i >= 0; i--) {
		p[i] = v & 0xff;
		v >>= 8;
	}
}

static uint64
install_get64(const uint8 *p)
{
	uint64 v = 0;
	unsigned i;

	for (i = 0; i < 8; i++)
		v = (v << 8) | p[i];

	return v;
}

/** Validate the extension before ever deriving a filename from the journal. */
static bool
install_valid_ext(const char *ext)
{
	unsigned i;

	if (ext[0] != '.' || ext[10] != '\0')
		return FALSE;

	for (i = 1; i <= 8; i++) {
		char c = ext[i];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return FALSE;
	}

	return ext[9] == '\0' || ext[9] == '~';
}

/**
 * Stat an expected regular file.
 *
 * @return 1 if present, 0 if absent, -1 on error with errno set.
 */
static int
install_stat(const char *path, filestat_t *st)
{
	if (-1 == stat(path, st))
		return ENOENT == errno ? 0 : -1;

	if (!S_ISREG(st->st_mode) || st->st_size < 0) {
		errno = EINVAL;
		return -1;
	}

	/*
	 * On Windows, the st->ino number is computed but seems unreliable
	 * for the journal use. Ignore the field by forcing a 0.
	 */

	if (is_running_on_mingw())
		st->st_ino = 0;

	return 1;
}

static void
install_record_file(struct install_identity *id, const filestat_t *st)
{
	install_put64(id->size, (uint64) st->st_size);
	install_put64(id->dev, (uint64) st->st_dev);
	install_put64(id->ino, (uint64) st->st_ino);
}

static bool
install_matches(const struct install_identity *id, const filestat_t *st,
	const char *path)
{
	uint64 size = install_get64(id->size);
	uint64 dev = install_get64(id->dev);
	uint64 ino = install_get64(id->ino);

	if (
		size == (uint64) st->st_size &&
		ino == (uint64) st->st_ino &&
		dev == (uint64) st->st_dev
	)
		return TRUE;

	s_warning("%s(): file \"%s\" does not match rebuild journal:"
		" size=%zu (expected %zu), dev=%zu (expected %zu),"
		" ino=%zu (expected %zu)",
		G_STRFUNC, path,
		(size_t) st->st_size, (size_t) size,
		(size_t) st->st_dev, (size_t) dev,
		(size_t) st->st_ino, (size_t) ino);

	return FALSE;
}

/**
 * Check for a published journal, including an invalid one.
 *
 * @return 1 if present, 0 if absent, -1 on error with errno set.
 */
int
install_pending(const char *pagname)
{
	char *name = h_strconcat(pagname, INSTALL_SUFFIX, NULL_PTR);
	filestat_t st;
	int r, error;

	r = stat(name, &st);
	error = errno;
	hfree(name);

	if (0 == r)
		return 1;

	errno = error;
	return ENOENT == error ? 0 : -1;
}

/**
 * Publish a journal for a completely flushed rebuilt database.
 *
 * No original file is modified in this routine.  A failure leaves the
 * caller free to discard the rebuilt database.
 *
 * @return 0 if published, -1 on error with errno set.
 */
int
install_prepare(const char *dirname, const char *pagname,
	const char *datname, const char *ext, bool dat_opened, bool sync)
{
	const char *path[INSTALL_FILES] = { pagname, dirname, datname };
	struct install_record rec;
	char *name = NULL, *temp = NULL;
	int fd = -1, r = -1, error, i, pending;
	bool created = FALSE;
	size_t len = strlen(ext);

	STATIC_ASSERT(sizeof(struct install_record) == 92);

	ZERO(&rec);
	if (len >= sizeof rec.ext || (dat_opened && NULL == datname)) {
		errno = EINVAL;
		return -1;
	}
	memcpy(rec.ext, ext, len + 1);
	if (!install_valid_ext(rec.ext)) {
		errno = EINVAL;
		return -1;
	}

	pending = install_pending(pagname);
	if (pending != 0) {
		if (pending > 0)
			errno = EEXIST;
		return -1;
	}

	memcpy(rec.magic, install_magic, sizeof rec.magic);
	rec.data = NULL == datname ? INSTALL_NO_DATA :
		dat_opened ? INSTALL_MOVE_DATA : INSTALL_DROP_DATA;

	for (i = 0; i < INSTALL_FILES; i++) {
		filestat_t st;
		char *file;
		int exists;

		if (NULL == path[i])
			continue;

		file = h_strconcat(path[i], ext, NULL_PTR);
		exists = install_stat(file, &st);
		error = errno;
		hfree(file);
		errno = error;

		if (-1 == exists)
			goto done;

		if (INSTALL_DAT == i && INSTALL_DROP_DATA == rec.data) {
			if (exists) {
				errno = EEXIST;	/* Unexpected staged .dat */
				goto done;
			}

			/*
			 * Record the old file itself before authorizing its deletion.
			 * An unrelated .dat supplied to sdbm_prep() on replay must
			 * not be removed.
			 */
			exists = install_stat(datname, &st);
			if (-1 == exists)
				goto done;
			if (exists)
				install_record_file(&rec.file[i], &st);
			else
				rec.data = INSTALL_ABSENT_DATA;

			continue;
		}

		if (!exists) {
			errno = ENOENT;
			goto done;
		}

		install_record_file(&rec.file[i], &st);
	}

	name = h_strconcat(pagname, INSTALL_SUFFIX, NULL_PTR);
	temp = h_strconcat(pagname, ext, INSTALL_SUFFIX, NULL_PTR);

	fd = file_open(temp, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (-1 == fd)
		goto done;
	created = TRUE;

	{
		ssize_t w = compat_pwrite(fd, &rec, sizeof rec, 0);

		if (w != (ssize_t) sizeof rec) {
			if (w >= 0)
				errno = EIO;
			goto done;
		}
	}

	if (sync && -1 == fd_fdatasync(fd))
		goto done;
	if (-1 == fd_forget_and_close(&fd))
		goto done;

	if (-1 == rename(temp, name))
		goto done;

	r = 0;						/* Committed */

done:
	error = errno;
	fd_forget_and_close(&fd);
	if (-1 == r && created)
		(void) unlink(temp);
	HFREE_NULL(temp);
	HFREE_NULL(name);
	errno = error;

	return r;
}

/** Read and strictly validate a published journal. */
static int
install_read(const char *name, struct install_record *rec)
{
	filestat_t st;
	ssize_t n;
	int fd, r = -1, error;

	r = install_stat(name, &st);
	if (r <= 0) {
		if (0 == r)
			errno = ENOENT;
		return -1;
	}
	if (st.st_size != (fileoffset_t) sizeof *rec) {
		errno = EINVAL;
		return -1;
	}

	fd = file_open(name, O_RDONLY, 0);
	if (-1 == fd)
		return -1;

	n = compat_pread(fd, rec, sizeof *rec, 0);
	r = -1;
	if (n != (ssize_t) sizeof *rec) {
		if (n >= 0)
			errno = EIO;
	} else if (
		0 != memcmp(rec->magic, install_magic, sizeof rec->magic) ||
		!install_valid_ext(rec->ext) ||
		(
			rec->data != INSTALL_NO_DATA &&
			rec->data != INSTALL_ABSENT_DATA &&
			rec->data != INSTALL_DROP_DATA &&
			rec->data != INSTALL_MOVE_DATA
		)
	) {
		errno = EINVAL;
	} else {
		r = 0;
	}

	error = errno;
	fd_forget_and_close(&fd);
	errno = error;

	return r;
}

/**
 * Finish installing a committed rebuild.  Stop at the first error and
 * leave the journal in place for a later retry.
 *
 * Preflight all replacement files before making any more changes, checking
 * either the staged file (not yet renamed) or the installed file.
 *
 * @param ext	optional INSTALL_EXT_SIZE-byte buffer for the installed suffix
 *
 * @return 0 if complete, -1 on error with errno set.
 */
int
install_finish(const char *dirname, const char *pagname, const char *datname,
	char *ext)
{
	const char *path[INSTALL_FILES] = { pagname, dirname, datname };
	char *temp[INSTALL_FILES] = { NULL, NULL, NULL };
	bool move[INSTALL_FILES] = { FALSE, FALSE, FALSE };
	char *name = h_strconcat(pagname, INSTALL_SUFFIX, NULL_PTR);
	struct install_record rec;
	int r = -1, error, i;

	if (-1 == install_read(name, &rec))
		goto done;

	if ((NULL == datname) != (INSTALL_NO_DATA == rec.data)) {
		errno = EINVAL;		/* Must reopen with the same filename setup */
		goto done;
	}

	for (i = 0; i < INSTALL_FILES; i++) {
		filestat_t st;
		int exists;

		if (NULL == path[i])
			continue;

		temp[i] = h_strconcat(path[i], rec.ext, NULL_PTR);
		exists = install_stat(temp[i], &st);
		if (-1 == exists)
			goto done;

		if (INSTALL_DAT == i && INSTALL_MOVE_DATA != rec.data) {
			if (exists) {
				errno = EINVAL;
				goto done;
			}
			exists = install_stat(path[i], &st);
			if (-1 == exists)
				goto done;
			if (exists && (INSTALL_ABSENT_DATA == rec.data ||
				!install_matches(&rec.file[i], &st, path[i])))
			{
				errno = ESTALE;
				goto done;
			}
			continue;
		}

		move[i] = exists != 0;
		if (!exists) {
			exists = install_stat(path[i], &st);
			if (-1 == exists)
				goto done;
			if (!exists) {
				errno = ENOENT;
				goto done;
			}
		}

		if (!install_matches(&rec.file[i], &st, move[i] ? temp[i] : path[i])) {
			errno = ESTALE;
			goto done;
		}
	}

	/*
	 * Keep the journal until every replacement (and possible .dat
	 * removal) has completed.  No component may be reopened until then.
	 */

	for (i = 0; i < INSTALL_FILES; i++) {
		if (move[i] && -1 == rename(temp[i], path[i])) {
			error = errno;
			s_warning("%s(): cannot rename \"%s\" as \"%s\": %m",
				G_STRFUNC, temp[i], path[i]);
			errno = error;
			goto done;
		}
	}

	if (INSTALL_DROP_DATA == rec.data) {
		if (-1 == unlink(datname) && ENOENT != errno)
			goto done;
	}

	if (-1 == unlink(name))
		goto done;

	if (ext != NULL)
		memcpy(ext, rec.ext, sizeof rec.ext);

	r = 0;

done:
	error = errno;
	if (-1 == r) {
		s_warning("%s(): cannot finish installation from \"%s\": errno=%d (%m)",
			G_STRFUNC, name, error);
	}
	for (i = 0; i < INSTALL_FILES; i++)
		HFREE_NULL(temp[i]);
	hfree(name);
	errno = error;

	return r;
}

/**
 * Complete any interrupted installation before opening the database.
 *
 * An exclusive creation must not modify a previously existing database.
 * Even a read-only open otherwise requires recovery first: if the caller
 * cannot finish the renames, it must not read a mixture of generations.
 *
 * @return 1 if recovered (ext filled), 0 if not needed, -1 on error.
 */
int
install_recover(const char *dirname, const char *pagname,
	const char *datname, int flags, char *ext)
{
	int pending = install_pending(pagname);

	if (pending <= 0)
		return pending;

	if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
		errno = EEXIST;
		return -1;
	}

	if (-1 == install_finish(dirname, pagname, datname, ext)) {
		int error = errno;

		s_warning("sdbm: cannot finish interrupted rebuild of \"%s\": %m",
			pagname);
		errno = error;
		return -1;
	}

	s_warning("sdbm: completed interrupted rebuild of \"%s\"", pagname);
	return 1;
}

/* vi: set ts=4 sw=4 cindent: */
