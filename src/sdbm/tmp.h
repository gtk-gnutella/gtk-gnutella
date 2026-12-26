/* Mini EMBED (tmp.c) */
#define tmp_add sdbm__tmp_add
#define tmp_remove sdbm__tmp_remove
#define tmp_clean sdbm__tmp_clean
#define tmp_remove_base sdbm__tmp_remove_base

void tmp_add(const DBM *, const char *);
void tmp_remove(const DBM *, const char *);
void tmp_clean(const DBM *);
void tmp_remove_base(const char *, const char *);
