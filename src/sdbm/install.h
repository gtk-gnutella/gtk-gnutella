/*
 * Private rebuild installation protocol.
 * status: public domain.
 */

#ifndef _sdbm_install_h_
#define _sdbm_install_h_

/* Appended to the complete page filename, including any .pag suffix. */
#define INSTALL_SUFFIX ".rebuild"
#define INSTALL_EXT_SIZE 11

#define install_pending sdbm__install_pending
#define install_prepare sdbm__install_prepare
#define install_finish sdbm__install_finish
#define install_recover sdbm__install_recover

int install_pending(const char *pagname);
int install_prepare(const char *dirname, const char *pagname,
	const char *datname, const char *ext, bool dat_opened, bool sync);
int install_finish(const char *dirname, const char *pagname,
	const char *datname, char *ext);
int install_recover(const char *dirname, const char *pagname,
	const char *datname, int flags, char *ext);

#endif /* _sdbm_install_h_ */
