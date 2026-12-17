/* Copyright (C) 2026 DiamaneOS
 * SPDX-License-Identifier: Apache-2.0
 */

/* The older host sysroot needs socket types before linux/vm_sockets.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/socket.h>

/* The real guest READDIR on a folder of the host, without starting PID 1 or mounting a filesystem. The guest
 * selftest runs the same listing on the guest kernel's FAT and exFAT (fsvm_guest_init_selftest). */
#define MNT "fsvm-readdir-test"
#define FSVM_LISTING_CHECK
#define main fsvm_guest_main
#include "fsvm_guest.c"
#undef main

static int failures;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); failures++; } } while (0)

#define FILES 2000

int main(void)
{
	int s[2];
	char path[PATH_MAX];
	/* What a run that stopped early left. */
	CHECK(system("rm -rf " MNT) == 0);
	CHECK(mkdir(MNT, 0700) == 0);
	for (int i = 0; i < FILES; i++) {
		/* Long names, so that a page holds fewer than all of them. */
		snprintf(path, sizeof(path), "%s/a-file-with-a-long-name-to-fill-the-page-%04d.txt", MNT, i);
		int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
		CHECK(fd >= 0);
		close(fd);
	}
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
	fs_kind = FSVM_FS_VFAT;
	node_path[1] = strdup("");
	path_bytes = 1;
	slot_insert(1);

	/* Every name once, in more than one page. */
	uint64_t next = 0;
	int32_t status = 0;
	int pages = 0;
	CHECK(listing_page(s, "", 0, 0, &next, &status) < FILES && next != 0);
	CHECK(listing(s, "", 0, &pages) == FILES && pages > 1);
	/* A cookie past what the guest can seek to is refused, never a listing from elsewhere. */
	CHECK(listing_page(s, "", (uint64_t)LONG_MAX + 1, 0, &next, &status) < 0 && status == -EINVAL);
	/* Each name deleted while the folder is listed: every name is still listed once, and the folder ends empty. */
	CHECK(listing(s, "", 1, &pages) == FILES);
	CHECK(listing(s, "", 0, &pages) == 0);
	CHECK(rmdir(MNT) == 0);
	close(s[0]);
	close(s[1]);
	printf("guest READDIR with deletes while listing: %d failures\n", failures);
	return failures != 0;
}
