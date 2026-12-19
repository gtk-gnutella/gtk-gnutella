/*
 * sdbm - ndbm work-alike hashed database library
 *
 * Offline salvage of an inconsistent database into a new database.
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
#include "lib/log.h"

#include "lib/override.h"		/* Must be the last header included */

#define FSCK_BITMAP_BITS (DBM_BBLKSIZ * 8U)
#define FSCK_MODE 0600

/*
 * A sparse table of reference bitmaps.  The top-level vector has at most
 * 2^32 / 8192 entries; allocate maps only for groups actually referenced.
 * We keep references from rejected candidates, too, so they cannot be
 * mistaken for harmless orphans.
 */
#ifdef BIGDATA
struct fsck_map {
	bit_field_t seen[DBM_BBLKSIZ];
	bit_field_t shared[DBM_BBLKSIZ];
	bit_field_t accepted[DBM_BBLKSIZ];
};

struct fsck_item {
	datum data;
	char *allocated;
	const char *vector;
	size_t blocks;
};
#endif

struct fsck_source {
	int pagf, dirf, datf;
	uint64 pagsize, dirsize, datsize;
	uint64 dirbase;
	bool dir_cached;
	uint8 dirbuf[DBM_DBLKSIZ];
#ifdef BIGDATA
	struct fsck_map **maps;
	size_t map_count;
#endif
	struct sdbm_fsck_stats *stats;
};

/* Native unsigned short offsets require an aligned page buffer. */
union fsck_page {
	unsigned short ino[DBM_PBLKSIZ / sizeof(unsigned short)];
	char data[DBM_PBLKSIZ];
};

/** Open a raw file without ever creating it. */
static int
fsck_open_file(const char *name, const char *ext, int *fd, uint64 *size,
	bool optional, int *open_error)
{
	char *path = h_strconcat(name, ext, NULL_PTR);
	filestat_t st;
	int error;

	if (NULL == path) {
		errno = ENOMEM;
		return -1;
	}
	/* Avoid opening non-regular objects (e.g. a FIFO) or logging ENOENT
	 * for the normally absent .dat.  The caller owns a quiescent namespace. */
	if (-1 == stat(path, &st)) {
		error = errno;
		goto unavailable;
	}
	if (!S_ISREG(st.st_mode)) {
		error = EINVAL;
		goto unavailable;
	}
	*fd = file_open(path, O_RDONLY, 0);
	if (-1 == *fd) {
		error = errno;
		goto unavailable;
	}
	hfree(path);
	if (-1 == fstat(*fd, &st))
		return -1;
	if (!S_ISREG(st.st_mode) || st.st_size < 0) {
		errno = EINVAL;
		return -1;
	}
	*size = st.st_size;
	return 0;

unavailable:
	hfree(path);
	if (optional) {
		if (ENOENT == error)
			return 0;
		if (EACCES == error || EPERM == error || EIO == error) {
			*open_error = error;
			return 0;
		}
	}
	errno = error;
	return -1;
}

static void
fsck_source_close(struct fsck_source *s)
{
#ifdef BIGDATA
	size_t i;

	if (s->maps != NULL) {
		for (i = 0; i < s->map_count; i++) {
			HFREE_NULL(s->maps[i]);
		}
		HFREE_NULL(s->maps);
	}
#endif
	if (s->pagf != -1) fd_forget_and_close(&s->pagf);
	if (s->dirf != -1) fd_forget_and_close(&s->dirf);
	if (s->datf != -1) fd_forget_and_close(&s->datf);
}

static int
fsck_source_open(struct fsck_source *s, const char *name,
	struct sdbm_fsck_stats *stats)
{
	ZERO(s);
	ZERO(stats);
	s->pagf = s->dirf = s->datf = -1;
	s->stats = stats;

	/*
	 * Do not interpret a partly installed generation as corruption.
	 * The source is read-only here: the caller must reopen it normally
	 * to finish a committed rebuild before asking for offline salvage.
	 */

	{
		char *pagname = h_strconcat(name, DBM_PAGFEXT, NULL_PTR);
		int pending = install_pending(pagname);
		int error = errno;

		hfree(pagname);
		if (pending != 0) {
			errno = pending > 0 ? EBUSY : error;
			return -1;
		}
	}

	if (
		-1 == fsck_open_file(name, DBM_PAGFEXT, &s->pagf, &s->pagsize,
			FALSE, NULL)
	)
		return -1;
	stats->source_pag_bytes = s->pagsize;
	if (
		-1 == fsck_open_file(name, DBM_DIRFEXT, &s->dirf, &s->dirsize,
			TRUE, &stats->directory_open_error)
	)
		return -1;
	stats->source_dir_bytes = s->dirsize;
	stats->missing_directory = -1 == s->dirf && 0 == stats->directory_open_error;
	stats->partial_directory = 0 != s->dirsize % DBM_DBLKSIZ;
#ifdef BIGDATA
	if (
		-1 == fsck_open_file(name, DBM_DATFEXT, &s->datf, &s->datsize,
			TRUE, &stats->data_open_error)
	)
		return -1;
	stats->source_dat_bytes = s->datsize;
	/* Block numbers on disk are 32-bit unsigned integers. */
	if (s->datsize > ((uint64) 1 << 32) * DBM_BBLKSIZ) {
		errno = EFBIG;
		return -1;
	}
	if (s->datsize != 0) {
		uint64 span = (uint64) FSCK_BITMAP_BITS * DBM_BBLKSIZ;

		s->map_count = (size_t) (1 + (s->datsize - 1) / span);
		s->maps = halloc0(s->map_count * sizeof s->maps[0]);
		if (NULL == s->maps) {
			errno = ENOMEM;
			return -1;
		}
	}
#endif
	return 0;
}

/**
 * Interpret directory placement only as evidence.  Bound the trie walk to
 * the same 31 hash bits supported by the ordinary SDBM masks[] table.
 * Never call getpageb() on corrupt directory contents.
 */
static bool
fsck_placement(struct fsck_source *s, datum key, uint64 *page)
{
	uint64 node = 0;
	uint32 hash = (uint32) sdbm_hash(key.dptr, key.dsize);
	unsigned depth = 0;

	if (-1 == s->dirf || s->stats->partial_directory)
		return FALSE;

	while (node / 8 < s->dirsize) {
		uint64 byte = node / 8;
		uint64 base = byte - byte % DBM_DBLKSIZ;

		if (!s->dir_cached || base != s->dirbase) {
			s->dir_cached = FALSE;
			if (DBM_DBLKSIZ != compat_pread(s->dirf, s->dirbuf,
				DBM_DBLKSIZ, base))
				return FALSE;
			s->dirbase = base;
			s->dir_cached = TRUE;
		}
		if (!(s->dirbuf[byte - base] & (1U << (node % 8))))
			break;
		if (31 == depth)
			return FALSE;
		node = 2 * node + ((hash & ((uint32) 1 << depth)) ? 2 : 1);
		depth++;
	}
	*page = hash & (((uint32) 1 << depth) - 1);
	return TRUE;
}

#ifdef BIGDATA
static struct fsck_map *
fsck_map_get(struct fsck_source *s, uint32 bno)
{
	size_t i = bno / FSCK_BITMAP_BITS;

	if (NULL == s->maps[i])
		s->maps[i] = halloc0(sizeof *s->maps[i]);
	return s->maps[i];
}

/**
 * Decode a big-data descriptor, ignoring the original allocation bitmap.
 * The vector must fit entirely inside the pair, and all referenced bytes
 * must be physically present.  Mark all identifiable references even when
 * the vector or payload is subsequently rejected.
 *
 * @return 1 if readable, 0 for source corruption, -1 for resource failure.
 */
static int
fsck_big_read(struct fsck_source *s, const char *p, size_t plen, bool key,
	struct fsck_item *item)
{
	struct sdbm_fsck_stats *st = s->stats;
	size_t header = sizeof(uint32) + (key ? 2 * BIG_KEYSAVED : 0);
	size_t count, i, len, remain;
	uint32 previous = 0;
	bool valid = TRUE, vector_valid = TRUE, missing = FALSE;

	if (plen < header + sizeof(uint32) || (plen - header) % sizeof(uint32))
		goto invalid_layout;

	len = big_length(p);
	count = (plen - header) / sizeof(uint32);

	/* Avoid overflowing size_t when rounding a corrupt 32-bit length. */
	if (
		0 == len || (key && len < 2 * BIG_KEYSAVED) ||
		count != 1 + (len - 1) / DBM_BBLKSIZ
	)
		goto invalid_layout;

	item->vector = p + header;
	item->blocks = count;
	remain = len;
	for (i = 0; i < count; i++) {
		uint32 bno = peek_be32(item->vector + i * sizeof(uint32));
		uint64 offset = (uint64) bno * DBM_BBLKSIZ;
		size_t amount = MIN(remain, DBM_BBLKSIZ);

		if (bno <= previous || 0 == bno % FSCK_BITMAP_BITS)
			vector_valid = FALSE;
		previous = bno;
		if (0 == bno % FSCK_BITMAP_BITS) {
			valid = FALSE;
		} else if (offset >= s->datsize) {
			valid = FALSE;
			missing = TRUE;
		} else {
			struct fsck_map *map = fsck_map_get(s, bno);
			unsigned bit = bno % FSCK_BITMAP_BITS;

			if (NULL == map) {
				errno = ENOMEM;
				return -1;
			}
			if (bit_field_get(map->seen, bit)) {
				if (!bit_field_get(map->shared, bit)) {
					bit_field_set(map->shared, bit);
					st->shared_blocks++;
				}
			} else {
				bit_field_set(map->seen, bit);
			}
			if (amount > s->datsize - offset) {
				valid = FALSE;
				missing = TRUE;
			}
		}
		remain -= amount;
	}
	if (!valid || !vector_valid) {
		/* An invalid vector or an inaccessible file is not proof of absence. */
		if (vector_valid && missing && 0 == st->data_open_error)
			st->missing_data++;
		st->invalid_references++;
		st->reference_scan_complete = FALSE;
		return 0;
	}

	item->allocated = halloc(len);
	if (NULL == item->allocated) {
		errno = ENOMEM;
		return -1;
	}
	remain = len;
	for (i = 0; i < count; i++) {
		uint32 bno = peek_be32(item->vector + i * sizeof(uint32));
		size_t amount = MIN(remain, DBM_BBLKSIZ);
		ssize_t n;

		n = compat_pread(s->datf, item->allocated + (len - remain),
			amount, (uint64) bno * DBM_BBLKSIZ);
		if ((ssize_t) amount != n) {
			if (n >= 0 && n < (ssize_t) amount)
				st->missing_data++;
			st->payload_read_errors++;
			return 0;
		}
		remain -= amount;
	}
	if (
		key && (
			0 != memcmp(item->allocated, bigkey_head(p), BIG_KEYSAVED) ||
			0 != memcmp(item->allocated + len - BIG_KEYSAVED,
				bigkey_tail(p), BIG_KEYSAVED)
		)
	) {
		st->bad_key_signatures++;
		return 0;
	}
	item->data.dptr = item->allocated;
	item->data.dsize = len;
	return 1;

invalid_layout:
	st->invalid_references++;
	st->reference_scan_complete = FALSE;
	return 0;
}

static void
fsck_mark_accepted(struct fsck_source *s, const struct fsck_item *item)
{
	size_t i;

	for (i = 0; i < item->blocks; i++) {
		uint32 bno = peek_be32(item->vector + i * sizeof(uint32));
		struct fsck_map *map = s->maps[bno / FSCK_BITMAP_BITS];

		bit_field_set(map->accepted, bno % FSCK_BITMAP_BITS);
	}
}

/** Compare original allocation bits with the independently collected map. */
static void
fsck_bitmaps(struct fsck_source *s)
{
	struct sdbm_fsck_stats *st = s->stats;
	uint64 blocks = s->datsize / DBM_BBLKSIZ + (0 != s->datsize % DBM_BBLKSIZ);
	size_t i;

	for (i = 0; i < s->map_count; i++) {
		bit_field_t bitmap[DBM_BBLKSIZ];
		struct fsck_map *map = s->maps[i];
		uint64 base = (uint64) i * FSCK_BITMAP_BITS;
		bool readable = DBM_BBLKSIZ == compat_pread(
			s->datf, bitmap, DBM_BBLKSIZ, base * DBM_BBLKSIZ);
		unsigned bit;

		if (!readable)
			st->unreadable_bitmaps++;
		else if (!bit_field_get(bitmap, 0))
			st->invalid_bitmaps++;

		for (bit = 1; bit < FSCK_BITMAP_BITS; bit++) {
			bool seen = map != NULL && bit_field_get(map->seen, bit);

			if (seen && !bit_field_get(map->accepted, bit))
				st->rejected_pair_blocks++;
			if (!readable)
				continue;
			if (bit_field_get(bitmap, bit)) {
				if (!seen)
					st->unreferenced_blocks++;
				if (base + bit >= blocks)
					st->allocated_past_eof++;
			} else if (seen) {
				st->referenced_free_blocks++;
			}
		}
	}
}
#endif /* BIGDATA */

/** Copy one candidate, or verify its exact contents in the output database. */
static int
fsck_pair(struct fsck_source *s, DBM *out, uint64 page,
	const char *pag, unsigned i, bool verify)
{
	struct sdbm_fsck_stats *st = s->stats;
	const unsigned short *ino = INO(pag);
	unsigned end = i > 1 ? poffset(ino[i - 1]) : DBM_PBLKSIZ;
	unsigned ko = poffset(ino[i]), vo = poffset(ino[i + 1]);
	datum key = { (char *) pag + ko, end - ko };
	datum val = { (char *) pag + vo, ko - vo };
	bool placed = FALSE;
	uint64 expected;
	int r = 0;
#ifdef BIGDATA
	struct fsck_item k = { { NULL, 0 }, NULL, NULL, 0 };
	struct fsck_item v = { { NULL, 0 }, NULL, NULL, 0 };
	int kr = 1, vr = 1;
#endif

	st->pairs++;
#ifdef BIGDATA
	if (is_big(ino[i])) {
		st->big_keys++;
		kr = fsck_big_read(s, key.dptr, key.dsize, TRUE, &k);
		key = k.data;
		if (0 == kr) st->unreadable_keys++;
	}
	if (is_big(ino[i + 1])) {
		st->big_values++;
		vr = fsck_big_read(s, val.dptr, val.dsize, FALSE, &v);
		val = v.data;
		if (0 == vr) st->unreadable_values++;
	}
	if (kr < 0 || vr < 0) {
		errno = ENOMEM;
		r = -1;
		goto done;
	}
#endif
	if (key.dptr != NULL) {
		if (fsck_placement(s, key, &expected)) {
			placed = expected == page;
			if (!placed) st->misplaced_keys++;
		} else {
			st->directory_errors++;
		}
	}
	if (NULL == key.dptr || NULL == val.dptr) {
		st->rejected_pairs++;
		goto done;
	}
	if (!sdbm_is_storable(key.dsize, val.dsize)) {
		st->unstorable_pairs++;
		st->rejected_pairs++;
		goto done;
	}

	errno = 0;
	if (verify) {
		datum old = sdbm_fetch(out, key);

		if (
			NULL == old.dptr ||
			old.dsize != val.dsize ||
			0 != memcmp(old.dptr, val.dptr, val.dsize) ||
			sdbm_error(out)
		) {
			errno = EIO;
			r = -1;
			goto done;
		}
		st->recovered_pairs++;
	} else {
		r = sdbm_store(out, key, val, DBM_INSERT);
		if (r < 0 || sdbm_error(out)) {
			if (r >= 0 || 0 == errno) errno = EIO;
			r = -1;
			goto done;
		}
		if (0 == r) {
			st->recovered_pairs++;
		} else {
			datum old = sdbm_fetch(out, key);

			if (NULL == old.dptr || sdbm_error(out)) {
				errno = EIO;
				r = -1;
				goto done;
			}
			if (
				old.dsize == val.dsize &&
				0 == memcmp(old.dptr, val.dptr, val.dsize)
			) {
				st->duplicate_pairs++;
			} else {
				st->conflicting_pairs++;
				/* Prefer the directory's page; otherwise keep first copy. */
				if (placed) {
					errno = 0;
					if (0 != sdbm_store(out, key, val, DBM_REPLACE) ||
						sdbm_error(out)) {
						if (0 == errno) errno = EIO;
						r = -1;
						goto done;
					}
					st->duplicate_replaced++;
				}
			}
		}
	}
#ifdef BIGDATA
	/* Accepted = readable and storable, including duplicate candidates. */
	fsck_mark_accepted(s, &k);
	fsck_mark_accepted(s, &v);
#endif
	r = 0;

done:
#ifdef BIGDATA
	{
		int saved_errno = errno;
		HFREE_NULL(k.allocated);
		HFREE_NULL(v.allocated);
		errno = saved_errno;
	}
#endif
	return r;
}

/** Scan physical pages, never consulting the directory to select pages. */
static int
fsck_scan(struct fsck_source *s, DBM *out, bool verify)
{
	struct sdbm_fsck_stats *st = s->stats;
	uint64 offset = 0;

	st->reference_scan_complete = TRUE;
	while (offset < s->pagsize) {
		union fsck_page page;
		unsigned i;
		uint64 n = offset / DBM_PBLKSIZ;

		st->pages++;
		if (
			s->pagsize - offset < DBM_PBLKSIZ ||
			DBM_PBLKSIZ != compat_pread(s->pagf, page.data, DBM_PBLKSIZ, offset)
		) {
			st->unreadable_pages++;
		} else if (!sdbm_chkpage(page.data)) {
			st->malformed_pages++;
		} else {
			if (0 == page.ino[0]) st->empty_pages++;
			for (i = 1; i < page.ino[0]; i += 2) {
				if (-1 == fsck_pair(s, out, n, page.data, i, verify)) {
					st->reference_scan_complete = FALSE;
					return -1;
				}
			}
		}
		offset += DBM_PBLKSIZ;
	}
	st->scan_complete = 0 == st->unreadable_pages && 0 == st->malformed_pages;
	if (!st->scan_complete)
		st->reference_scan_complete = FALSE;

#ifdef BIGDATA
	/*
	 * An absent or empty .dat file is normal unless the database
	 * contains references to big keys or values.
	 */
	st->missing_dat_file =
		0 == s->datsize &&
		0 == st->data_open_error &&
		(st->big_keys != 0 || st->big_values != 0);
	fsck_bitmaps(s);
#endif

	st->possible_data_loss =
		!st->scan_complete ||
		st->rejected_pairs != 0 ||
		st->conflicting_pairs != 0;

	st->uncertain_payloads =
		st->referenced_free_blocks != 0 ||
		st->shared_blocks != 0 ||
		st->unreadable_bitmaps != 0 ||
		st->data_open_error != 0;

	st->suspicious_recovery =
		st->possible_data_loss ||
		st->uncertain_payloads;

	return 0;
}

/** Verify the flushed output from independent descriptors and ordinary fetches. */
static int
fsck_verify(const char *name, struct sdbm_fsck_stats *stats)
{
	struct fsck_source source;
	struct sdbm_fsck_stats st;
	DBM *db = NULL;
	int r = -1, error;

	if (-1 == fsck_source_open(&source, name, &st))
		goto done;
	db = sdbm_open(name, O_RDONLY, 0);
	if (NULL == db || -1 == fsck_scan(&source, db, TRUE))
		goto done;
	if (
		!st.scan_complete || !st.reference_scan_complete ||
		st.recovered_pairs != stats->recovered_pairs ||
		st.pairs != stats->recovered_pairs ||
		st.rejected_pairs || st.misplaced_keys || st.directory_errors ||
		st.missing_directory ||
		st.partial_directory || st.directory_open_error ||
		st.data_open_error || st.shared_blocks ||
		st.referenced_free_blocks || st.unreferenced_blocks ||
		st.invalid_bitmaps || st.unreadable_bitmaps ||
		st.suspicious_recovery || sdbm_error(db)
	) {
		errno = EIO;
		goto done;
	}
	stats->output_dir_bytes = source.dirsize;
	stats->output_pag_bytes = source.pagsize;
	stats->output_dat_bytes = source.datsize;
	r = 0;

done:
	error = errno;
	if (db != NULL) sdbm_close(db);
	fsck_source_close(&source);
	errno = error;
	return r;
}

/**
 * Recover a closed database into a new, exclusively owned set of files.
 *
 * The caller must prevent all other access to both file sets throughout.
 * A missing .dir or .dat is permitted on the source, not a missing .pag.
 * Source corruption is reported in stats; destination failures are fatal.
 * On failure, remove only destination files that this call created.
 * The source is never opened for writing, even for bitmap inspection.
 *
 * @param source		the source "basename" (without .dir/.pag extentions)
 * @param dest			the destination "basename" (without .dir/.pag extentions)
 * @param flags			if DBM_SYNC is set, will wait for data sync
 * @param stats			if non-NULL, where to write statistics
 *
 * @return 0 on success, -1 on failure with errno set.
 */
int
sdbm_fsck(const char *source, const char *dest, int flags,
	struct sdbm_fsck_stats *stats)
{
	struct fsck_source input;
	struct sdbm_fsck_stats dummy;
	static const char * const ext[] = {
		DBM_PAGFEXT, DBM_DIRFEXT, DBM_DATFEXT, ".tmp"
	};
	char *paths[4] = { NULL, NULL, NULL, NULL };
	bool created[4] = { FALSE, FALSE, FALSE, FALSE };
	DBM *out = NULL;
	int r = -1, error = 0, i;
	bool used_data = FALSE;

	if (NULL == stats) stats = &dummy;
	ZERO(stats);
	if (NULL == source || NULL == dest || !source[0] || !dest[0]) {
		errno = EINVAL;
		return -1;
	}
	if (-1 == fsck_source_open(&input, source, stats))
		goto done;

	/*
	 * A published installation journal reserves the destination namespace,
	 * even if all of its ordinary components happen to be absent.
	 */
	{
		char *pagname = h_strconcat(dest, DBM_PAGFEXT, NULL_PTR);
		int pending = install_pending(pagname);

		error = errno;
		hfree(pagname);
		if (pending != 0) {
			errno = pending > 0 ? EEXIST : error;
			goto done;
		}
	}

	/*
	 * Reserve every name with O_EXCL, including the lazy .dat and .tmp.
	 * A pre-existing .tmp could otherwise trigger tmp_clean() on opening
	 * the output.  The caller owns the destination namespace exclusively.
	 */
	for (i = 0; i < 4; i++) {
		int fd;

		paths[i] = h_strconcat(dest, ext[i], NULL_PTR);
		if (NULL == paths[i]) {
			errno = ENOMEM;
			goto done;
		}
		/*
		 * Don't use file_open() here, since an error is possible and getting
		 * a warning logged would be noisy.
		 */
		fd = open(paths[i], O_CREAT | O_EXCL | O_RDWR, FSCK_MODE);
		if (-1 == fd)
			goto done;
		created[i] = TRUE;
		if (-1 == fd_forget_and_close(&fd))
			goto done;
	}
	if (-1 == unlink(paths[3]))
		goto done;
	created[3] = FALSE;
	out = sdbm_open(dest, O_RDWR, 0);
	if (NULL == out)
		goto done;
#ifdef LRU
	if (-1 == sdbm_set_wdelay(out, TRUE))
		goto done;
#endif
	if (-1 == fsck_scan(&input, out, FALSE))
		goto done;
	errno = 0;
	if (-1 == sdbm_sync(out) || sdbm_error(out))
		goto done;
	used_data = -1 != sdbm_datfno(out);
	if (flags & DBM_SYNC) {
		if (
			(used_data && -1 == fd_fdatasync(sdbm_datfno(out))) ||
			-1 == fd_fdatasync(sdbm_pagfno(out)) ||
			-1 == fd_fdatasync(sdbm_dirfno(out))
		)
			goto done;
	}
	sdbm_close(out);
	out = NULL;
	if (!used_data) {
		if (-1 == unlink(paths[2]))
			goto done;
		created[2] = FALSE;
	}
	/* Release the source maps before allocating the verification maps. */
	fsck_source_close(&input);
	if (-1 == fsck_verify(dest, stats))
		goto done;
	stats->output_complete = TRUE;
	r = 0;

done:
	error = errno != 0 ? errno : EIO;
	if (out != NULL) sdbm_close(out);
	fsck_source_close(&input);
	for (i = 0; i < 4; i++) {
		if (r != 0 && created[i] && -1 == unlink(paths[i]) && ENOENT != errno) {
			stats->output_cleanup_errors++;
			s_warning("%s(): cannot remove incomplete output \"%s\": %m",
				G_STRFUNC, paths[i]);
		}
		HFREE_NULL(paths[i]);
	}
	if (r != 0) {
		errno = error;
	} else {
		errno = 0;
	}
	return r;
}

/* vi: set ts=4 sw=4 cindent: */
