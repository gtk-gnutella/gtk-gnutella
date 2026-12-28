/**
 * Initially generated from the command implementation filenames via:
 *
 *     ls *.c | grep -v shell.c | sed 's,^\(.*\)[.]c,SHELL_CMD(\1),'
 *
 * Migrated entries to the new shell command parser are marked
 * SHELL_GRAMMAR_CMD rather than SHELL_CMD; do NOT discard those markers
 * when updating this list.
 */

/*       Name		Multi-threaded? */

SHELL_CMD(command,		FALSE)
SHELL_CMD(date,			FALSE)
SHELL_GRAMMAR_CMD(dht,		TRUE)
SHELL_CMD(download,		FALSE)
SHELL_CMD(downloads,	FALSE)
SHELL_CMD(echo,			FALSE)
SHELL_CMD(help,			FALSE)
SHELL_CMD(horizon,		FALSE)
SHELL_CMD(intr,			FALSE)
SHELL_CMD(lib,			TRUE)
SHELL_CMD(log,			FALSE)
SHELL_GRAMMAR_CMD(memory,	TRUE)
SHELL_CMD(node,			FALSE)
SHELL_CMD(nodes,		FALSE)
SHELL_CMD(offline,		FALSE)
SHELL_CMD(online,		FALSE)
SHELL_CMD(pid,			FALSE)
SHELL_CMD(print,		TRUE)
SHELL_CMD(props,		TRUE)
SHELL_CMD(quit,			FALSE)
SHELL_CMD(random,		TRUE)
SHELL_CMD(rescan,		FALSE)
SHELL_CMD(search,		FALSE)
SHELL_CMD(set,			FALSE)
SHELL_CMD(shutdown,		FALSE)
SHELL_CMD(stats,		TRUE)
SHELL_CMD(status,		FALSE)
SHELL_CMD(task,			TRUE)
SHELL_CMD(thread,		TRUE)
SHELL_CMD(uploads,		FALSE)
SHELL_CMD(version,		FALSE)
SHELL_CMD(whatis,		TRUE)
