/*
 * Copyright (C) 2026 DiamaneOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * The filesystem VM protocol, version 7, the guest's side. The definitions and limits mirror fsvm_proto
 * (proto/src/lib.rs), which is the reference. Little endian, one request and one reply.
 */
#ifndef FSVM_PROTO_H
#define FSVM_PROTO_H

#include <stdint.h>

#define FSVM_PORT 5690u
#define FSVM_VERSION 8u
#define FSVM_REQ_MAGIC 0x32564d46u /* "FMV2" */
#define FSVM_RSP_MAGIC 0x32524d46u /* "FMR2" */

enum {
	FSVM_HELLO = 1,
	FSVM_LOOKUP = 2,
	FSVM_GETATTR = 3,
	FSVM_READDIR = 4, /* entries carry the node id and kind only, size and time are 0 (LOOKUP has them) */
	FSVM_READ = 5,
	FSVM_WRITE = 6,
	FSVM_CREATE = 7,
	FSVM_MKDIR = 8,
	FSVM_UNLINK = 9,
	FSVM_RMDIR = 10,
	FSVM_RENAME = 11,
	FSVM_TRUNCATE = 12,
	FSVM_SETMTIME = 13,
	FSVM_STATFS = 14,
	FSVM_FSYNC = 15,
	FSVM_FORGET = 16,
	FSVM_LAYOUT = 17, /* the partitions this VM read from its disk (layout.rs) */
	FSVM_MOUNT = 18,  /* arg: partition index (0: whole disk) in bits 0-31, a FAT volume's time offset in minutes east
			   * of UTC in bits 32-63 (signed, at most a day), node: start, node2: length, flags bit 0: read-only,
			   * bit 1: check later (a volume marked dirty is mounted read-only at once and checked through
			   * FSVM_CHECK), len: milliseconds the filesystem check before the mount may take (0: no check) */
	FSVM_UNMOUNT = 19, /* write everything back and unmount (the filesystem is marked clean), before a stop */
	FSVM_DIRTY = 20,   /* the bytes still to be written to the disk (u64): dirty plus under write back */
	FSVM_OPEN = 21,    /* node, flags bit 0: for writing. Answers a handle (u64) that READ, WRITE and FSYNC take in
			    * node2, and that keeps serving the file after it was unlinked or renamed over */
	FSVM_CLOSE = 22,   /* node2: the handle */
	FSVM_CHECK = 23,   /* the check after a mount (MOUNT flags bit 1). arg 0: start it or ask how it goes, answers
			    * struct fsvm_check. arg 1: the switch once it ended, len: milliseconds a repair may take.
			    * Unmounts, repairs when needed, marks the volume clean and mounts it writable: 0, or an errno
			    * and the volume stays read-only */
	FSVM_FORMAT = 24,  /* arg: FSVM_FS_VFAT or FSVM_FS_EXFAT, len: milliseconds it may take. Formats the whole disk
			    * (a partition's range, or a whole-disk volume) with the pinned tree's newfs_msdos or mkfs.exfat,
			    * as vold did on Android. Only with nothing mounted. 0, or an errno */
	FSVM_DISK = 25,    /* the first request of every connection, and only there: node: the host's FSVM_VERSION,
			    * arg: the disk index (0: vda). A server of its own then serves that disk on this connection,
			    * and answers struct fsvm_hello. Another version is refused (-EPROTO), and so is a disk that
			    * has no device. A disk's earlier server is ended first: one server per disk */
};
/* FSVM_CHECK arg 0 states */
enum {
	FSVM_CHECK_RUNNING = 0,
	FSVM_CHECK_PASSED = 1,  /* no error, only the dirty mark: the switch marks it clean */
	FSVM_CHECK_ERRORS = 2,  /* errors the switch repairs */
	FSVM_CHECK_FAILED = 3,  /* the checker did not run or did not finish: stays read-only */
	FSVM_CHECK_NONE = 4,    /* no check pending */
};
struct fsvm_check {
	uint32_t state;
	uint32_t elapsed_ms; /* how long the read-only check ran */
} __attribute__((packed));
/* FSVM_FSYNC flags bit 0: data only (fdatasync). */
#define FSVM_FSYNC_DATA 1u

#define FSVM_MAX_IO (128u * 1024u)
#define FSVM_MAX_NAME 1020u
#define FSVM_MAX_DIR_PAYLOAD (64u * 1024u)
#define FSVM_MAX_DIR_PAGE_ENTRIES 512u

/* The node id of a listed name that has no slot (READDIR): Android looks it up before it uses it. */
#define FSVM_NODE_LISTED UINT64_MAX

#define FSVM_KIND_FILE 1u
#define FSVM_KIND_DIR 2u
#define FSVM_FS_VFAT 1u
#define FSVM_FS_EXFAT 2u
/* Layout entry flags bit 1: no filesystem found, but a FAT or exFAT boot sector that fails the checks (damaged). */
#define FSVM_LAYOUT_DAMAGED 2u

#define FSVM_TABLE_NONE 0u
#define FSVM_TABLE_MBR 1u
#define FSVM_TABLE_GPT 2u
#define FSVM_MAX_LAYOUT_ENTRIES 16u
#define FSVM_MAX_LABEL 47u

struct fsvm_req {
	uint32_t magic;
	uint16_t op;
	uint16_t flags;
	uint32_t id;
	uint32_t name_len;
	uint64_t node;
	uint64_t node2;
	uint64_t arg;
	uint32_t len;
	uint32_t name2_len;
} __attribute__((packed));

struct fsvm_rsp {
	uint32_t magic;
	uint32_t id;
	int32_t status;
	uint32_t len;
} __attribute__((packed));

struct fsvm_attr {
	uint64_t node;
	uint64_t size;
	int64_t mtime_s;
	uint32_t mtime_ns;
	uint8_t kind;
	uint8_t pad[3];
} __attribute__((packed));

struct fsvm_hello {
	uint32_t version;
	uint32_t fs_kind;
	uint32_t flags; /* bit 0: mounted read-only, bit 1: the filesystem was marked dirty when mounted,
			 * bit 2: read-only until the check after the mount passes (FSVM_CHECK) */
	uint32_t reserved;
	uint64_t root;
} __attribute__((packed));

struct fsvm_statfs {
	uint64_t blocks;
	uint64_t bfree;
	uint64_t bavail;
	uint32_t bsize;
	uint32_t namemax;
} __attribute__((packed));

struct fsvm_dir_page {
	uint64_t next_cookie; /* the directory position (telldir) of the next page, 0 at the end */
	uint32_t count;
	uint32_t reserved;
} __attribute__((packed));

struct fsvm_layout_header {
	uint64_t disk_sectors;
	uint32_t table;
	uint32_t count;
	uint8_t reserved[16];
} __attribute__((packed));

struct fsvm_layout_entry {
	uint32_t index;
	uint32_t flags; /* bit 0: serial is valid, bit 1: FSVM_LAYOUT_DAMAGED */
	uint64_t start;
	uint64_t length;
	uint8_t mbr_type;
	uint8_t pad[3];
	uint8_t type_guid[16];
	uint8_t part_guid[16];
	uint32_t fs_kind;
	uint32_t serial;
	uint64_t meta_bytes;
	uint8_t label_len;
	uint8_t label[FSVM_MAX_LABEL];
	uint8_t reserved[4];
} __attribute__((packed));

_Static_assert(sizeof(struct fsvm_req) == 48, "request header");
_Static_assert(sizeof(struct fsvm_layout_header) == 32, "layout header");
_Static_assert(sizeof(struct fsvm_layout_entry) == 128, "layout entry");
_Static_assert(sizeof(struct fsvm_rsp) == 16, "reply header");
_Static_assert(sizeof(struct fsvm_attr) == 32, "attr");
_Static_assert(sizeof(struct fsvm_hello) == 24, "hello");
_Static_assert(sizeof(struct fsvm_statfs) == 32, "statfs");
_Static_assert(sizeof(struct fsvm_dir_page) == 16, "dir page");

#endif
