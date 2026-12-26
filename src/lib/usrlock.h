/*
 * Copyright (c) 2014 Raphael Manfredi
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
 *      59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *----------------------------------------------------------------------
 */

/**
 * @ingroup lib
 * @file
 *
 * User locks (recursive or not).
 *
 * These locks are opaque and meant to be used for high-level locks which can
 * be grabbed and released out-of-order with respect to other lower-level locks.
 *
 * Deadlock conditions between user locks are formally detected at runtime.
 *
 * @author Raphael Manfredi
 * @date 2014
 */

#ifndef _usrlock_h_
#define _usrlock_h_

struct usrlock;
typedef struct usrlock usrlock_t;

/**
 * Status code for usrlock_grab_from().
 */
typedef enum usrlock_status {
	USRLOCK_OK = 0,
	USRLOCK_WAIT,
	USRLOCK_DEADLOCK
} usrlock_status_t;

#define USRLOCK_WHERE		_WHERE_, __LINE__

#define usrlock_lock(x)		usrlock_grab_from((x), USRLOCK_WHERE)
#define usrlock_lock_try(x)	usrlock_grab_try_from((x), USRLOCK_WHERE)
#define usrlock_unlock(x)	usrlock_ungrab_from((x), USRLOCK_WHERE)

#define usrlock_plain_create_lock(x) \
	usrlock_create_grab_from((x), FALSE, USRLOCK_WHERE)

#define usrlock_recursive_create_lock(x) \
	usrlock_create_grab_from((x), TRUE, USRLOCK_WHERE)

/*
 * Protected, never call these directly.
 */

usrlock_status_t usrlock_grab_from(usrlock_t *u, const char *f, unsigned l)
	WARN_UNUSED_RESULT;
NON_NULL_PARAM((1, 3))
usrlock_status_t usrlock_create_grab_from(usrlock_t **u_ptr, bool recursive,
	const char *f, unsigned l) WARN_UNUSED_RESULT;
bool usrlock_grab_try_from(usrlock_t *u, const char *f, unsigned l);
void usrlock_ungrab_from(usrlock_t *u, const char *f, unsigned l);

/*
 * Public interface.
 */

usrlock_t *usrlock_plain_create(void);
usrlock_t *usrlock_recursive_create(void);
void usrlock_destroy_null(usrlock_t **u_ptr);
bool usrlock_free_null(usrlock_t **u_ptr);
const char *usrlock_type(const usrlock_t *u);

void usrlock_wait(void);

bool usrlock_is_owned(const usrlock_t *u);
bool usrlock_is_held(const usrlock_t *u);
bool usrlock_is_busy(const usrlock_t *u);
size_t usrlock_depth(const usrlock_t *u);
time_t usrlock_locktime(const usrlock_t *u);
unsigned usrlock_owner(const usrlock_t *u);

NON_NULL_PARAM((1, 2))
void usrlock_not_owned(const usrlock_t *u, const char *file, unsigned line)
	G_GNUC_NORETURN;

#define assert_usrlock_is_owned(u) G_STMT_START {	\
	if G_UNLIKELY(!usrlock_is_owned(u))				\
		usrlock_not_owned((q), USRLOCK_WHERE);		\
} G_STMT_END

#endif /* _usrlock_h_ */

/* vi: set ts=4 sw=4 cindent: */
