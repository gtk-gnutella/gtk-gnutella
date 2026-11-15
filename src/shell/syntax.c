/*
 * Copyright (c) 2026, Raphael Manfredi
 *
 * This file is part of gtk-gnutella.
 *
 * gtk-gnutella is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License, version 2 or later.
 */

/**
 * @ingroup shell
 * @file
 *
 * Lazy construction and execution of declarative shell grammars.
 *
 * The main shell command table contains legacy handlers or grammar callbacks.
 * On the first received, nonempty command, shell.c's ONCE_FLAG_RUNWAIT()
 * initializer passes the table to shell_parser_create(), if not already
 * done via shell_init().
 *
 * Callback packs return static command descriptions: this module constructs
 * an indexed, validated tree and precomputes each sibling's minimum unique
 * prefix.
 *
 * Neither a command callback nor an execution handler initializes the tree.
 *
 * Resolution is always completed in the main thread: keywords are matched
 * independently at each level (exact name wins over a prefix), options are
 * parsed at the node which declares them, and typed positional arguments are
 * validated before selecting a final leaf handler.	A successful resolution
 * owns a small invocation object, which borrows the argv vector allocated by
 * shell.c.	The worker, if any, receives that already parsed invocation.
 * The compiled tree is never mutated, freed or locked after publication.
 *
 * Commands without a grammar callback use their old argc/argv handlers and
 * continue to parse their own subcommands and options.	This is deliberately
 * supported so that migration can proceed one command at a time.
 *
 * @author Raphael Manfredi
 * @date 2026
 */

#include "common.h"

#include "syntax.h"

#include "lib/ascii.h"
#include "lib/halloc.h"
#include "lib/hstrfn.h"
#include "lib/omalloc.h"
#include "lib/parse.h"
#include "lib/pslist.h"
#include "lib/str.h"
#include "lib/walloc.h"

#include "lib/override.h"	  /* Must be the last header included */

typedef struct shell_compiled {
	const char *name;
	const shell_grammar_t *desc;		/* Original static grammar description */
	struct shell_compiled *children;	/* Array of children (NULL if none) */
	size_t count;						/* Amount of children */
	size_t min_prefix;
	const shell_command_def_t *command; /* Only for the root commands */
} shell_compiled_t;

struct shell_parser {
	shell_compiled_t *roots;
	size_t count;
};

typedef struct shell_option_result {
	const char *node;
	char letter;
	const char *value;		 /* Points inside argv or static empty string */
} shell_option_result_t;

typedef struct shell_value {
	shell_syntax_type_t type;
	union {
		size_t size;
		const void *pointer;
	} value;
} shell_value_t;

enum shell_invocation_magic { SHELL_INVOCATION_MAGIC = 0x7c28fb09 };

struct shell_invocation {
	enum shell_invocation_magic magic;
	int argc;
	const char **argv;		 /* Borrowed: shell.c owns and frees the tokens */
	shell_syntax_handler_t handler;
	shell_cmd_handler_t legacy;
	unsigned leaf_index;
	bool threadable;
	bool expanded;
	shell_value_t *values;
	shell_option_result_t *options;
	size_t option_count;
};

void shell_invocation_check(const struct shell_invocation * const inv)
{
	g_assert(inv != NULL);
	g_assert(SHELL_INVOCATION_MAGIC == inv->magic);
}

static bool
shell_prefix(const char *word, const char *abbrev)
{
	size_t len = strlen(abbrev);
	return len > 0 && len <= strlen(word) &&
		0 == ascii_strncasecmp(word, abbrev, len);
}

/* Used in case we fail a static validation, to provide better context */
struct shell_grammar_parent {
	const shell_grammar_t *node;
	struct shell_grammar_parent *prev;	/* NULL if none */
};

/**
 * Generate command name, from the start up to the current node.
 *
 * This is used during parsing of the grammar static descriptions, in case
 * we notice a problem and need to issue a precise diagnostic: such a
 * validation error causes an immediate crash since it is a bug.
 *
 * @return pointer to static data.
 */
static const char *
shell_grammar_where(const struct shell_grammar_parent *current)
{
	const char *res = "";
	char *s;
	pslist_t *sl, *list = NULL;
	size_t n = 0;
	char **vec;
	const char *file;
	unsigned line;
	const shell_grammar_t *node;

	g_assert(current != NULL);

	node = current->node;
	file = node->file;
	line = node->line;

	while (current != NULL) {
		node = current->node;
		list = pslist_prepend_const(list, node->name);
		current = current->prev;
		n++;
	}
	list = pslist_reverse(list);

	HALLOC_ARRAY(vec, n + 1);
	vec[n--] = NULL;
	PSLIST_FOREACH(list, sl) {
		vec[n--] = sl->data;
	}
	g_assert(0 == n + 1);
	pslist_free(list);

	s = h_strjoinv(" ", vec);
	res = str_smsg("\"%s\" (see \"%s:%u\")", s, file, line);

	hfree(vec);
	hfree(s);

	return res;
}

/**
 * Validate the grammar entry, including any registered options.
 *
 * @param g			grammar structure to validate for a node
 * @param parent	full node parents set-up via recursion (for error report)
 */
static void
shell_validate_grammar(
	const shell_grammar_t *g, struct shell_grammar_parent *parent)
{
	size_t i, j;

	g_assert(g != NULL);
	g_assert(g->name != NULL && g->name[0] != '\0');
	g_assert((g->children != NULL) == (g->child_count != 0));
	g_assert((g->options != NULL) == (g->option_count != 0));
	g_assert(!(g->handler != NULL && g->legacy_leaf != NULL));
	g_assert(!(g->child_count != 0 &&
		(g->handler != NULL || g->legacy_leaf != NULL)));
	g_assert(!(g->child_count == 0 &&
		g->handler == NULL && g->legacy_leaf == NULL));
	g_assert(g->type == SHELL_SYNTAX_KEYWORD || g->option_count == 0);

	for (i = 0; i < g->option_count; i++) {
		const char *name = g->options[i].name;
		g_assert(name != NULL);
		g_assert(name[0] > 0 && name[0] < 127);
		g_assert_log(
			is_ascii_alnum(name[0]),
			"%s(): option name '%s' for node \"%s\" in %s is not alphanumeric",
			G_STRFUNC, name, g->name, shell_grammar_where(parent));
		g_assert_log(
			name[1] == '\0' || (name[1] == ':' && name[2] == '\0'),
			"%s(): option name '%s' for node \"%s\" in %s "
				"is not a letter/digit optionally followed by ':'",
			G_STRFUNC, name, g->name, shell_grammar_where(parent));
		for (j = 0; j < i; j++) {
			g_assert_log(
				g->options[j].name[0] != name[0],
				"%s(): duplicate option '%s' for node \"%s\" in %s",
				G_STRFUNC, name, g->name, shell_grammar_where(parent));
		}
	}
}

/**
 * Compile static grammar description into a runtime data structure.
 *
 * @param dst		compiled structure destination (allocated with count items)
 * @param src		static shell grammar node holding known children
 * @param count		amount of children to compile in source
 * @param parent	full node parents set-up via recursion (for error report)
 */
static void
shell_compile_siblings(shell_compiled_t *dst,
	const shell_grammar_t *src, size_t count,
	struct shell_grammar_parent *parent)
{
	size_t i, j;
	unsigned values = 0;
	struct shell_grammar_parent current;

	g_assert(parent->node != NULL);
	g_assert(parent->node->child_count == count);

	current.prev = parent;

	for (i = 0; i < count; i++) {
		size_t n;

		current.node = &src[i];

		shell_validate_grammar(&src[i], &current);
		dst[i].name = src[i].name;
		dst[i].desc = &src[i];
		if (src[i].type != SHELL_SYNTAX_KEYWORD) {
			values++;
			continue;
		}
		for (j = 0; j < i; j++) {
			if (src[j].type == SHELL_SYNTAX_KEYWORD)
				g_assert_log(
					0 != ascii_strcasecmp(src[i].name, src[j].name),
					"%s(): duplicate entry \"%s\" in %s",
					G_STRFUNC, src[i].name, shell_grammar_where(&current));
		}
		for (n = 1; n < strlen(src[i].name); n++) {
			bool unique = TRUE;
			for (j = 0; j < count; j++) {
				if (
					i != j &&
					src[j].type == SHELL_SYNTAX_KEYWORD &&
					0 == ascii_strncasecmp(src[i].name, src[j].name, n)
				) {
					unique = FALSE;
					break;
				}
			}
			if (unique)
				break;
		}
		dst[i].min_prefix = n; /* Exact full words always take precedence */
	}
	g_assert(values <= 1);	/* No competing positional value parsers */

	for (i = 0; i < count; i++) {
		const shell_grammar_t *g = &src[i];
		if (g->child_count != 0) {
			current.node = g;
			OMALLOC0_ARRAY(dst[i].children, g->child_count);
			dst[i].count = g->child_count;
			shell_compile_siblings(
				dst[i].children, g->children, g->child_count, &current);
		}
	}
}

/*
 * Declarative shell command syntax and parsing.
 *
 * Shell commands defined via SHELL_GRAMMAR_CMD() in cmd.inc are now
 * described by immutable grammar structures declared in their respective
 * command implementation files.
 *
 * The cmd.inc table identifies top-level commands and provides
 * the callback used to retrieve each command's grammar.
 *
 * The parser is built lazily, upon receipt of the first nonempty
 * shell command, using the thread-safe "once" mechanism.
 *
 * Parser construction:
 *
 *   - Invokes each command's grammar callback exactly once.
 *   - Builds an internal tree of recognized command keywords.
 *   - Validates command and option declarations.
 *   - Computes the minimum unambiguous keyword prefixes.
 *   - Publishes an immutable parsing structure.
 *
 * Grammar callbacks must return static, immutable descriptions.
 * They must not depend on the current shell invocation, perform
 * command execution, or invoke the shell parser recursively.
 *
 * Command processing:
 *
 *   - Tokenization is performed by the main shell driver.
 *   - Keywords are resolved through unique-prefix matching.
 *   - Exact keyword matches take precedence over prefixes.
 *   - Options are parsed according to the current grammar node.
 *   - Typed arguments are validated when so declared.
 *   - Ambiguous or invalid input is rejected before execution.
 *   - A successful parse produces a shell_invocation_t.
 *
 * All parsing takes place in the main thread, before a command
 * handler is invoked or asynchronous execution is scheduled.
 *
 * The resulting invocation is owned by the command execution
 * context and remains valid until execution is completed.
 *
 * Once constructed, the parser is read-only and requires no
 * locking during command resolution.
 *
 * Command implementations retain ownership of their grammar
 * declarations and the semantics of their options.
 */

/**
 * Initialize parsing data strutures from static grammar definitions.
 *
 * The memory allocated here is never freed.
 *
 * @param defs		array of known top-level commands (from "cmd.inc")
 * @param count		amount of entries in array
 *
 * @return a data structure used to parse incoming shell commands.
 */
shell_parser_t *
shell_parser_create(const shell_command_def_t *defs, size_t count)
{
	shell_parser_t *p;
	size_t i, j;

	g_assert(defs != NULL);
	g_assert(count > 0);
	OMALLOC0(p);
	OMALLOC0_ARRAY(p->roots, count);
	p->count = count;

	for (i = 0; i < count; i++) {
		const shell_grammar_t *g = defs[i].grammar ? (*defs[i].grammar)() : NULL;
		shell_compiled_t *entry = &p->roots[i];
		struct shell_grammar_parent current;

		current.node = g;
		current.prev = NULL;

		g_assert(defs[i].name != NULL);
		g_assert(defs[i].legacy_handler != NULL || g != NULL);
		for (j = 0; j < i; j++)
			g_assert(0 != ascii_strcasecmp(defs[i].name, defs[j].name));

		entry->name = defs[i].name;
		entry->command = &defs[i];
		entry->desc = g;
		if (g == NULL)
			continue;		/* Unmigrated: original parser owns the arguments */

		/*
		 * We are dealing with a new SHELL_GRAMMAR_CMD() type.
		 */

		g_assert(g->type == SHELL_SYNTAX_KEYWORD);
		g_assert(0 == ascii_strcasecmp(g->name, defs[i].name));
		g_assert(g->handler == NULL && g->legacy_leaf == NULL);
		g_assert(g->option_count == 0);
		g_assert(g->child_count != 0);

		entry->count = g->child_count;
		OMALLOC0_ARRAY(entry->children, g->child_count);
		shell_compile_siblings(entry->children, g->children, g->child_count,
			&current);

		entry->min_prefix = strlen(entry->name);
	}

	/* Root commands also participate in the same exact-before-prefix policy. */
	for (i = 0; i < count; i++) {
		size_t n;
		for (n = 1; n < strlen(p->roots[i].name); n++) {
			bool unique = TRUE;
			for (j = 0; j < count; j++) {
				if (
					i != j &&
					0 == ascii_strncasecmp(p->roots[i].name, p->roots[j].name, n)
				) {
					unique = FALSE;
					break;
				}
			}
			if (unique)
				break;
		}
		p->roots[i].min_prefix = n;
	}

	return p;
}

/*
 * Resolve siblings.  An exact keyword always wins, even when it is also a
 * prefix of another command (e.g. "node" and "nodes").	Positional value
 * parsers are used only when no keyword matches.
 *
 * On ambiguity, report every possible continuation, in declaration order.
 */
static const shell_compiled_t *
shell_find_child(struct gnutella_shell *sh, const shell_compiled_t *siblings,
	size_t count, const char *word, const char *parent)
{
	const shell_compiled_t *exact = NULL, *prefix = NULL, *value = NULL;
	size_t i, matches = 0;

	for (i = 0; i < count; i++) {
		const shell_compiled_t *c = &siblings[i];
		if (c->desc != NULL && c->desc->type != SHELL_SYNTAX_KEYWORD) {
			value = c;
			continue;
		}
		if (0 == ascii_strcasecmp(word, c->name)) {
			exact = c;
			break;
		}
		if (shell_prefix(c->name, word)) {
			prefix = c;
			matches++;
		}
	}
	if (exact != NULL)
		return exact;
	if (matches == 1)
		return prefix;
	if (matches > 1) {
		shell_write(sh, "400-Ambiguous keyword \"");
		shell_write(sh, word);
		shell_write(sh, "\" after \"");
		shell_write(sh, parent);
		shell_write(sh, "\":\n");
		for (i = 0; i < count; i++) {
			const shell_compiled_t *c = &siblings[i];
			if (shell_prefix(c->name, word)) {
				shell_write(sh, "400-  ");
				shell_write(sh, c->name);
				shell_write(sh, "\n");
			}
		}
		shell_set_msg(sh, "Specify more characters");
		return NULL;
	}
	if (value != NULL)
		return value;
	shell_set_formatted(sh, "Unknown keyword \"%s\" after \"%s\"",
		word, parent);
	return NULL;
}

static bool
shell_parse_options(struct gnutella_shell *sh, shell_invocation_t *inv,
	const shell_compiled_t *node, unsigned *pos)
{
	const shell_grammar_t *g = node->desc;
	option_t *vec;
	const char **values;
	int parsed;
	size_t i, old;

	shell_check(sh);
	shell_invocation_check(inv);

	if (g == NULL || g->option_count == 0)
		return TRUE;

	WALLOC_ARRAY(vec, g->option_count);
	WALLOC0_ARRAY(values, g->option_count);
	for (i = 0; i < g->option_count; i++) {
		vec[i].letter = g->options[i].name;
		vec[i].value = &values[i];
	}

	/* The parser starts at argv[1], so start at this command keyword. */
	parsed = shell_options_parse(sh, &inv->argv[*pos - 1],
		vec, g->option_count);
	if (parsed >= 0) {
		old = inv->option_count;
		HREALLOC_ARRAY(inv->options, old + g->option_count);
		for (i = 0; i < g->option_count; i++) {
			shell_option_result_t *o = &inv->options[old + i];
			o->node = node->name;
			o->letter = g->options[i].name[0];
			o->value = values[i];
		}
		inv->option_count += g->option_count;
		*pos += parsed - 1;
	}
	WFREE_ARRAY(values, g->option_count);
	WFREE_ARRAY(vec, g->option_count);
	return parsed >= 0;
}

static bool
shell_parse_value(struct gnutella_shell *sh, shell_invocation_t *inv,
	const shell_compiled_t *node, unsigned index)
{
	const char *endptr;
	int error;
	const char *str = inv->argv[index];
	shell_value_t *v = &inv->values[index];

	shell_check(sh);
	shell_invocation_check(inv);

	v->type = node->desc->type;
	switch (v->type) {
	case SHELL_SYNTAX_VALUE_AS_SIZE:
		v->value.size = parse_size(str, &endptr, 10, &error);
		if (error || '\0' != *endptr)
			break;
		return TRUE;
	case SHELL_SYNTAX_VALUE_AS_POINTER:
		v->value.pointer = parse_pointer(str, &endptr, &error);
		if (error || NULL == v->value.pointer || '\0' != *endptr)
			break;
		return TRUE;
	case SHELL_SYNTAX_KEYWORD:
		g_assert_not_reached();
	}
	shell_set_formatted(sh, "Invalid %s: \"%s\"", node->name, str);
	return FALSE;
}

bool
shell_parser_resolve(const shell_parser_t *p, struct gnutella_shell *sh,
	int argc, const char **argv, shell_invocation_t **result)
{
	shell_invocation_t *inv;
	const shell_compiled_t *node;
	unsigned i, leaf_index = 0;

	shell_check(sh);
	g_assert(p != NULL && sh != NULL && argc > 0 && argv != NULL);
	g_assert(result != NULL);

	*result = NULL;
	WALLOC0(inv);
	inv->magic = SHELL_INVOCATION_MAGIC;
	inv->argv = argv;
	inv->argc = argc;
	WALLOC0_ARRAY(inv->values, argc);

	node = shell_find_child(sh, p->roots, p->count, argv[0], "root");
	if (node == NULL)
		goto failed;

	if (0 != strcasecmp(argv[0], node->name)) {
		char *old = deconstify_char(argv[0]);
		argv[0] = h_strdup(node->name);
		HFREE_NULL(old);
		inv->expanded = TRUE;
	}
	inv->threadable = node->command->threadable;
	inv->legacy = node->command->legacy_handler;
	inv->leaf_index = 0;

	if (node->desc == NULL) {
		*result = inv;
		return TRUE;  /* The rest belongs to the unconverted handler */
	}

	for (i = 1; /* until leaf */; ) {
		const shell_compiled_t *child;
		const shell_grammar_t *g;

		if (i == (unsigned) argc) {
			if (node->count != 0) {
				shell_set_formatted(sh, "Incomplete command after \"%s\"",
					node->name);
				goto failed;
			}
			break;
		}
		if (node->count == 0) {
			shell_set_formatted(sh, "Unexpected argument \"%s\"",
				argv[i]);
			goto failed;
		}

		child = shell_find_child(sh, node->children, node->count,
			argv[i], node->name);
		if (child == NULL)
			goto failed;
		g = child->desc;
		leaf_index = i;
		if (g->type == SHELL_SYNTAX_KEYWORD) {
			if (0 != strcasecmp(argv[i], child->name)) {
				char *old = deconstify_char(argv[i]);
				argv[i] = h_strdup(child->name);
				HFREE_NULL(old);
				inv->expanded = TRUE;
			}
		} else if (!shell_parse_value(sh, inv, child, i)) {
			goto failed;
		}

		node = child;
		i++;
		if (!shell_parse_options(sh, inv, node, &i))
			goto failed;
	}

	g_assert(node->desc != NULL);
	inv->handler = node->desc->handler;
	inv->legacy = node->desc->legacy_leaf;
	inv->leaf_index = leaf_index; /* Index of the selected leaf word */
	g_assert(inv->handler != NULL || inv->legacy != NULL);
	*result = inv;
	return TRUE;

failed:
	shell_invocation_free(&inv);
	return FALSE;
}

enum shell_reply
shell_invocation_execute(struct gnutella_shell *sh,
	const shell_invocation_t *inv)
{
	shell_check(sh);
	shell_invocation_check(inv);
	g_assert(inv != NULL);

	if (inv->handler != NULL)
		return (*inv->handler)(sh, inv);

	g_assert(inv->legacy != NULL);

	return (*inv->legacy)(sh, inv->argc - inv->leaf_index,
		inv->argv + inv->leaf_index);
}

void
shell_invocation_free(shell_invocation_t **ptr)
{
	shell_invocation_t *inv;

	g_assert(ptr != NULL);

	if (NULL == (inv = *ptr))
		return;

	shell_invocation_check(inv);

	if (inv->options != NULL)
		hfree(inv->options);
	WFREE_ARRAY(inv->values, inv->argc);
	WFREE0(inv);
	*ptr = NULL;
}

bool
shell_invocation_threadable(const shell_invocation_t *inv)
{
	shell_invocation_check(inv);
	return inv->threadable;
}

bool
shell_invocation_expanded(const shell_invocation_t *inv)
{
	shell_invocation_check(inv);
	return inv->expanded;
}

const char *
shell_invocation_command(const shell_invocation_t *inv)
{
	shell_invocation_check(inv);
	return inv->argv[0];
}

const char **
shell_invocation_argv(const shell_invocation_t *inv)
{
	shell_invocation_check(inv);
	return inv->argv;
}

/**
 * Get the value associated with option letter for given node, NULL if no
 * such option was registered for the given node.
 */
const char *
shell_invocation_option_value(const shell_invocation_t *inv,
	const char *node_name, char letter)
{
	size_t i;

	shell_invocation_check(inv);

	for (i = 0; i < inv->option_count; i++) {
		const shell_option_result_t *o = &inv->options[i];
		if (o->letter == letter && 0 == strcmp(o->node, node_name))
			return o->value;
	}
	return NULL;
}

/**
 * Check whether node has set an option letter (for instance "stats"
 * in a "memory stats -p vmm", where we would query for 'p').
 */
bool
shell_invocation_option(const shell_invocation_t *inv,
	const char *node_name, char letter)
{
	shell_invocation_check(inv);

	return NULL != shell_invocation_option_value(inv, node_name, letter);
}

static const char *
shell_syntax_type_as_string(shell_syntax_type_t type)
{
	switch (type) {
	case SHELL_SYNTAX_KEYWORD:          return "keyword";
	case SHELL_SYNTAX_VALUE_AS_SIZE:    return "size";
	case SHELL_SYNTAX_VALUE_AS_POINTER: return "pointer";
	}

	return "UNKNOWN";
}

static void
shell_invocation_valid_arg(const shell_invocation_t *inv,
	const char *caller, unsigned idx, shell_syntax_type_t type)
{
	shell_invocation_check(inv);

	/*
	 * If we have to call s_error(), don't bother with h_strjoinv() whose
	 * result will never be freed!
	 */

	if (idx >= (unsigned) inv->argc) {
		s_error("%s(): no argument at idx=%u (has only %d): %s",
			caller, idx, inv->argc, h_strjoinv(" ", (char **) inv->argv));
	}

	if (inv->values[idx].type != type) {
		s_error("%s(): argument at idx=%u is a %s, not a %s as requested: %s",
			caller, idx,
			shell_syntax_type_as_string(inv->values[idx].type),
			shell_syntax_type_as_string(type),
			h_strjoinv(" ", (char **) inv->argv));
	}
}

/**
 * Fetch argument idx in command, which must have been declared as a size.
 */
size_t
shell_invocation_size(const shell_invocation_t *inv, unsigned idx)
{
	shell_invocation_valid_arg(inv, G_STRFUNC,
		idx, SHELL_SYNTAX_VALUE_AS_SIZE);

	return inv->values[idx].value.size;
}

/**
 * Fetch argument idx in command, which must have been declared as a pointer
 * (an hexadecimal value for instance).
 */
const void *
shell_invocation_pointer(const shell_invocation_t *inv, unsigned idx)
{
	shell_invocation_valid_arg(inv, G_STRFUNC,
		idx, SHELL_SYNTAX_VALUE_AS_POINTER);

	return inv->values[idx].value.pointer;
}

/* vi: set ts=4 sw=4 cindent: */
