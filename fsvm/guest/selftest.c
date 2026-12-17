/* Copyright (C) 2026 DiamaneOS
 * SPDX-License-Identifier: Apache-2.0
 */

/* Included at the end of fsvm_guest.c, never built alone: the self test the host harness drives
 * (guest/selftest_harness.py) and the READDIR listing check it shares with fsvm_guest_readdir_test. */

#if defined(FSVM_SELFTEST) || defined(FSVM_LISTING_CHECK)
/* One READDIR page of folder `rel` at `cookie`, asked through handle() as fsvmd asks, answered on the socket pair `s`.
 * Deletes each listed name when `unlink_each`, as `rm -r` does while it lists. Answers the page's entry count and the
 * next cookie in `next`, or -1, with the answer's status in `status` (0 when the page was malformed). */
static int listing_page(int s[2], const char *rel, uint64_t cookie, int unlink_each, uint64_t *next, int32_t *status)
{
	static uint8_t buf[FSVM_MAX_DIR_PAYLOAD];
	struct fsvm_req q = { .op = FSVM_READDIR, .id = 3, .node = node_id(node_get(rel)), .arg = cookie };
	struct fsvm_rsp rsp;
	*status = 0;
	if (handle(s[0], &q, "", "", NULL) || read(s[1], &rsp, sizeof(rsp)) != (ssize_t)sizeof(rsp))
		return -1;
	*status = rsp.status;
	if (rsp.status || rsp.len < sizeof(struct fsvm_dir_page) || rsp.len > sizeof(buf))
		return -1;
	for (size_t got = 0; got < rsp.len;) {
		ssize_t n = read(s[1], buf + got, rsp.len - got);
		if (n <= 0)
			return -1;
		got += (size_t)n;
	}
	struct fsvm_dir_page h;
	memcpy(&h, buf, sizeof(h));
	*next = h.next_cookie;
	size_t at = sizeof(h);
	for (uint32_t i = 0; i < h.count; i++) {
		uint16_t nl;
		if (at + sizeof(struct fsvm_attr) + 2 > rsp.len)
			return -1;
		memcpy(&nl, buf + at + sizeof(struct fsvm_attr), 2);
		const char *name = (const char *)buf + at + sizeof(struct fsvm_attr) + 2;
		at += sizeof(struct fsvm_attr) + 2 + nl;
		if (nl > FSVM_MAX_NAME || at > rsp.len)
			return -1;
		char path[PATH_MAX];
		snprintf(path, sizeof(path), "%s%s%s/%.*s", MNT, *rel ? "/" : "", rel, (int)nl, name);
		if (unlink_each && unlink(path))
			return -1;
	}
	return at == rsp.len ? (int)h.count : -1;
}

/* Folder `rel` whole, page by page: how many names, or -1 when a page failed or a cookie went back (fsvmd refuses a
 * listing that does). `pages` gets the page count. */
static int listing(int s[2], const char *rel, int unlink_each, int *pages)
{
	uint64_t cookie = 0, next = 0;
	int32_t status;
	int total = 0;
	for (*pages = 0; *pages < 1000;) {
		int n = listing_page(s, rel, cookie, unlink_each, &next, &status);
		if (n < 0 || (next && next <= cookie))
			return -1;
		total += n;
		++*pages;
		if (!next)
			return total;
		cookie = next;
	}
	return -1;
}
#endif

#ifdef FSVM_SELFTEST

/* What follows `key` (such as "fsvm.selftest=") on the kernel command line, or NULL. Valid until the next call. pvmfw
 * passes no such argument to a real VM. */
static const char *cmdline_value(const char *key)
{
	static char buf[1024];
	int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return NULL;
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	buf[n > 0 ? n : 0] = 0;
	const char *p = strstr(buf, key);
	return p ? p + strlen(key) : NULL;
}

/* The value of `fsvm.selftest=`, or -1. */
static int selftest_arg(void)
{
	const char *v = cmdline_value("fsvm.selftest=");
	return v ? atoi(v) : -1;
}

/* A harness with no console this kernel drives (QEMU's virt board) passes fsvm.logdisk=N: the log goes to the start
 * of disk N instead, which the harness reads once the VM is off. */
static void selftest_log_to_disk(void)
{
	const char *v = cmdline_value("fsvm.logdisk=");
	char dev[16];
	if (!v || fsvm_disk_path((uint32_t)atoi(v), dev, sizeof(dev)))
		return;
	for (int wait = 0; wait < 50 && access(dev, F_OK); wait++)
		usleep(100 * 1000);
	int fd = open(dev, O_WRONLY | O_CLOEXEC);
	if (fd > 2) {
		(void)dup2(fd, 2);
		close(fd);
	}
}

/* `rm -r` on this kernel's FAT or exFAT: a folder of 2000 long names (more than one page) listed while each listed
 * name is deleted lists every name once and ends empty. 1 when it did. */
static int selftest_listing(char *line, size_t size)
{
	enum { FILES = 2000 };
	char path[PATH_MAX];
	int s[2] = { -1, -1 }, made = 0, listed = -1, left = -1, pages = 0, again = 0;
	if (!mkdir(MNT "/fsvm-listing", 0770))
		for (; made < FILES; made++) {
			snprintf(path, sizeof(path), "%s/fsvm-listing/a-file-with-a-long-name-to-fill-the-page-%04d.txt", MNT,
				 made);
			int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0660);
			if (fd < 0)
				break;
			close(fd);
		}
	if (made == FILES && !socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s)) {
		listed = listing(s, "fsvm-listing", 1, &pages);
		left = listing(s, "fsvm-listing", 0, &again);
		close(s[0]);
		close(s[1]);
	}
	int gone = !rmdir(MNT "/fsvm-listing");
	snprintf(line, size, "%d of %d names in %d pages while deleting, %d left, folder removed %d", listed, made, pages,
		 left, gone);
	return listed == FILES && pages > 1 && left == 0 && gone;
}

/* Reads the layout, mounts a partition, writes, reads back and lists, and logs one result line for the harness. */
static void selftest(int want)
{
	char line[160];
	/* fsvm.format=1 or 2: format the disk in the VM first (FAT32 or exFAT), as FSVM_FORMAT does for vold. */
	const char *fmt = cmdline_value("fsvm.format=");
	if (fmt) {
		snprintf(line, sizeof(line), "%d", do_format((uint32_t)atoi(fmt), 60000));
		logline("selftest format", line, 0);
	}
	int r = read_layout();
	snprintf(line, sizeof(line), "%d table %u count %u", r, layout.h.table, layout.h.count);
	logline("selftest layout", line, 0);
	for (uint32_t i = 0; !r && i < layout.h.count; i++) {
		const struct fsvm_layout_entry *e = &layout.e[i];
		snprintf(line, sizeof(line), "%u start %llu length %llu fs %u label %.*s", e->index,
			 (unsigned long long)e->start, (unsigned long long)e->length, e->fs_kind, e->label_len, e->label);
		logline("selftest part", line, 0);
	}
	const struct fsvm_layout_entry *pick = NULL;
	for (uint32_t i = 0; !r && i < layout.h.count; i++)
		if (layout.e[i].fs_kind && (want == 255 || layout.e[i].index == (uint32_t)want))
			pick = pick ? pick : &layout.e[i];
	if (!pick) {
		logline("selftest result", r ? "layout refused" : "nothing to mount", 0);
		return;
	}
	/* fsvm.checklater=1: as fsvmd mounts cards now (MOUNT flags bit 1), a dirty volume read-only first, then the
	 * check, a handle open across the switch, and the switch. */
	int later = cmdline_value("fsvm.checklater=1") != NULL;
	int64_t t0 = now_ms();
	r = do_mount(pick->index, pick->start, pick->length, 0, later ? 0 : 20000, later);
	snprintf(line, sizeof(line), "%d after %lld ms, read-only %d, was dirty %d, check pending %d", r,
		 (long long)(now_ms() - t0), read_only, was_dirty, check_pending);
	logline("selftest mount", line, 0);
	if (r) {
		logline("selftest result", "mount failed", 0);
		return;
	}
	if (check_pending) {
		/* The window: no write reaches the volume. */
		int fd = open(MNT "/fsvm-window.txt", O_CREAT | O_WRONLY | O_CLOEXEC, 0660);
		snprintf(line, sizeof(line), "%d errno %d", fd >= 0, fd >= 0 ? 0 : errno);
		logline("selftest write while checking", line, 0);
		if (fd >= 0)
			close(fd);
		/* A file open across the switch, read-only as everything in the window. */
		uint64_t h = 0;
		DIR *rd = opendir(MNT);
		struct dirent *de0;
		char first[256] = "";
		while (rd && (de0 = readdir(rd)))
			if (de0->d_type == DT_REG) {
				snprintf(first, sizeof(first), "%s", de0->d_name);
				break;
			}
		if (rd)
			closedir(rd);
		int have = first[0] && !handle_open(first, 0, &h);
		struct fsvm_check c = { 0, 0 };
		while (!check_poll(&c) && c.state == FSVM_CHECK_RUNNING)
			usleep(100 * 1000);
		snprintf(line, sizeof(line), "state %u after %u ms", c.state, c.elapsed_ms);
		logline("selftest check", line, 0);
		int sr = check_switch(20000);
		uint8_t one;
		int readable = have && handle_lookup(h) > 0 && pread(handle_lookup(h), &one, 1, 0) >= 0;
		snprintf(line, sizeof(line), "%d read-only %d, open file %s", sr, read_only,
			 !have ? "none" : readable ? "readable" : "lost");
		logline("selftest switch", line, 0);
		if (have)
			handle_close(h);
	}
	int ok = 1;
	if (!read_only) {
		ok = selftest_listing(line, sizeof(line));
		logline("selftest listing", line, 0);
		static const char msg[] = "fsvm selftest\n";
		char back[sizeof(msg)];
		int fd = open(MNT "/fsvm-selftest.txt", O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0660);
		ok = ok && fd >= 0 && write(fd, msg, sizeof(msg)) == (ssize_t)sizeof(msg) && !fsync(fd) &&
		     pread(fd, back, sizeof(back), 0) == (ssize_t)sizeof(back) && !memcmp(back, msg, sizeof(msg));
		if (fd >= 0)
			close(fd);
		/* An open file stays readable and writable through its handle after its name went (OPEN, CLOSE). */
		uint64_t h = 0;
		int hfd = -1;
		ok = ok && !handle_open("fsvm-selftest.txt", 1, &h) && (hfd = handle_lookup(h)) > 0 &&
		     !unlink(MNT "/fsvm-selftest.txt") && pwrite(hfd, "x", 1, 0) == 1 && pread(hfd, back, 1, 0) == 1 &&
		     back[0] == 'x' && !handle_close(h) && handle_lookup(h) < 0;
	}
	unsigned entries = 0;
	DIR *d = opendir(MNT);
	struct dirent *de;
	while (d && (de = readdir(d)))
		entries++;
	if (d)
		closedir(d);
	struct statfs sf;
	ok = ok && d && !statfs(MNT, &sf);
	snprintf(line, sizeof(line), "%s, %u entries, %llu free blocks", ok ? "ok" : "failed", entries,
		 ok ? (unsigned long long)sf.f_bfree : 0ULL);
	logline("selftest result", line, 0);
	/* The orderly stop fsvmd asks for: written back, unmounted, clean. */
	snprintf(line, sizeof(line), "%d", do_unmount());
	logline("selftest unmount", line, 0);
}

/* PID 1's self test when the command line asks for one (fsvm.selftest=): runs it on disk 0, then powers off. */
static void selftest_main(void)
{
	int want = selftest_arg();
	if (want < 0)
		return;
	selftest_log_to_disk();
	if (!select_disk(0))
		selftest(want);
	sync();
	reboot(RB_POWER_OFF);
}
#endif
