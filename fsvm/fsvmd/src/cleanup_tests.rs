// Copyright (C) 2026 DiamaneOS
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::io::{Read, Write};

struct Ended;
impl Session for Ended {
    fn restart(&mut self, _deadline: Instant) -> anyhow::Result<(Client<StreamTransport<UnixStream>>, Hello)> {
        anyhow::bail!("failed cleanup must not restart")
    }
    fn stop_vm(&mut self, _within: Duration) {}
    fn give_up(&mut self) {}
}

#[test]
fn shutdown_retains_unacknowledged_handle_custody() {
    let (a, mut peer) = UnixStream::pair().unwrap();
    let (eof_tx, eof) = mpsc::channel();
    let (finish, resume) = mpsc::channel();
    let guest = std::thread::spawn(move || {
        let handles = [17u64];
        let mut request = [0; 48];
        peer.read_exact(&mut request).unwrap();
        assert_eq!(u16::from_le_bytes(request[4..6].try_into().unwrap()), 22);
        // Withhold CLOSE and keep the handle after EOF until guest-side teardown is allowed.
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
        eof_tx.send(handles[0]).unwrap();
        resume.recv_timeout(Duration::from_secs(2)).unwrap();
    });
    let deadlines = fsvm_proto::Deadlines { meta: Duration::from_millis(10), io: Duration::from_millis(10), mutate: Duration::from_millis(10), ..Default::default() };
    let fs = FsvmFs::new(Client::new(StreamTransport(a), deadlines), 1, false, false, 0, false, false, Box::new(Ended));
    fs.state.lock().unwrap().remote_cleanup.push_back(RemoteCleanup::Close { generation: 0, handle: 17 });
    fs.cleanup.kick();
    assert_eq!(eof.recv_timeout(Duration::from_secs(2)).unwrap(), 17);
    let pending = {
        let state = fs.state.lock().unwrap();
        assert!(state.failed);
        state.remote_cleanup.front().copied()
    };
    finish.send(()).unwrap();
    guest.join().unwrap();
    drop(fs);
    assert!(matches!(pending, Some(RemoteCleanup::Close { generation: 0, handle: 17 })),
        "local shutdown discarded custody before the guest closed its handle");
}

/// A CLOSE the VM answers with an error is done, whatever the error. Only a CLOSE without an answer keeps its custody
/// and ends the volume (shutdown_retains_unacknowledged_handle_custody).
#[test]
fn close_answered_with_an_error_is_done() {
    let (a, mut peer) = UnixStream::pair().unwrap();
    let guest = std::thread::spawn(move || {
        let mut closes = 0;
        let mut request = [0; 48];
        while peer.read_exact(&mut request).is_ok() {
            assert_eq!(u16::from_le_bytes(request[4..6].try_into().unwrap()), 22);
            closes += 1;
            let mut rsp = fsvm_proto::RSP_MAGIC.to_le_bytes().to_vec();
            rsp.extend_from_slice(&request[8..12]);
            rsp.extend_from_slice(&(-libc::EINVAL).to_le_bytes());
            rsp.extend_from_slice(&0u32.to_le_bytes());
            peer.write_all(&rsp).unwrap();
        }
        closes
    });
    let fs = FsvmFs::new(Client::new(StreamTransport(a), fsvm_proto::Deadlines::default()), 1, false, false, 0, false,
        false, Box::new(Ended));
    fs.state.lock().unwrap().remote_cleanup.push_back(RemoteCleanup::Close { generation: 0, handle: 17 });
    fs.cleanup.kick();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !fs.state.lock().unwrap().remote_cleanup.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let (left, failed) = {
        let state = fs.state.lock().unwrap();
        (state.remote_cleanup.len(), state.failed)
    };
    drop(fs);
    assert_eq!(guest.join().unwrap(), 1);
    assert_eq!((left, failed), (0, false), "a CLOSE answered EINVAL was kept or ended the volume");
}

/// A session that breaks again in the request that brought up its VM owes the next request a new VM. Until then the
/// cleanup worker calls the broken one for nothing, not even for that VM's own handle, so it does not end the volume.
#[test]
fn second_break_in_a_request_owes_a_new_vm() {
    let (a, mut peer) = UnixStream::pair().unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = calls.clone();
    let guest = std::thread::spawn(move || {
        let mut request = [0; 48];
        while peer.read_exact(&mut request).is_ok() { seen.fetch_add(1, Ordering::SeqCst); }
    });
    // Short deadlines: without the owed VM, the worker's CLOSE runs out of time at once and ends the volume.
    let deadlines = fsvm_proto::Deadlines { meta: Duration::from_millis(10), io: Duration::from_millis(10), mutate: Duration::from_millis(10), ..Default::default() };
    let fs = FsvmFs::new(Client::new(StreamTransport(a), deadlines), 1, false, false, 0, false, false, Box::new(Ended));
    {
        let mut state = fs.state.lock().unwrap();
        state.recovered = true;
        state.broken("a second break");
        assert!(state.restart_owed.is_some(), "a second break in a request owes no new VM");
        let generation = state.generation;
        state.remote_cleanup.push_back(RemoteCleanup::Close { generation, handle: 17 });
    }
    fs.cleanup.kick();
    std::thread::sleep(Duration::from_millis(200));
    let (failed, left) = {
        let state = fs.state.lock().unwrap();
        (state.failed, state.remote_cleanup.len())
    };
    drop(fs);
    guest.join().unwrap();
    assert_eq!((calls.load(Ordering::SeqCst), failed, left), (0, false, 1),
        "the cleanup worker called the broken session or ended the volume");
}

#[test]
fn resource_pressure_refuses_create_and_mkdir_before_guest_mutation() {
    use fuse::filesystem::{Context, FileSystem};
    for nodes_full in [true, false] {
        let (a, mut peer) = UnixStream::pair().unwrap();
        let observed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let requests = observed.clone();
        let guest = std::thread::spawn(move || {
            let mut header = [0; 48];
            if peer.read_exact(&mut header).is_ok() { requests.fetch_add(1, Ordering::SeqCst); }
        });
        let fs = FsvmFs::new(Client::new(StreamTransport(a), fsvm_proto::Deadlines::default()),
            1, false, false, 0, false, false, Box::new(Ended));
        {
            let mut state = fs.state.lock().unwrap();
            if nodes_full {
                for id in 2..=32768 {
                    state.map(ROOT, format!("held{id}").as_bytes(), &Attr {
                        node: id, kind: Kind::File, size: 0, mtime_s: 0, mtime_ns: 0,
                    }).unwrap();
                }
            } else {
                for id in 1..=8192 { state.files.insert(id, OpenFile { generation: 0, guest: id, kind: Kind::File }); }
            }
        }
        let ctx = Context { uid: 0, gid: 0, pid: 1 };
        let create = fs.create(ctx, ROOT, c"new", 0o600, libc::O_RDWR as u32, 0, None);
        let create_errno = create.err().and_then(|e| e.raw_os_error());
        let mkdir_errno = if nodes_full {
            fs.mkdir(ctx, ROOT, c"dir", 0o700, 0, None).err().and_then(|e| e.raw_os_error())
        } else { None };
        drop(fs);
        guest.join().unwrap();
        assert_eq!(observed.load(Ordering::SeqCst), 0, "pressure reached a guest mutation");
        assert_eq!(create_errno, Some(if nodes_full { libc::EAGAIN } else { libc::EMFILE }));
        if nodes_full { assert_eq!(mkdir_errno, Some(libc::EAGAIN)); }
    }
}

#[test]
fn full_node_table_allows_a_validated_existing_lookup() {
    use fuse::filesystem::{Context, FileSystem};
    use fsvm_proto::{encode_attr, Op, RSP_MAGIC};

    let (a, mut peer) = UnixStream::pair().unwrap();
    let guest = std::thread::spawn(move || {
        for (name, node) in [(b"held2".as_slice(), 2), (b"new".as_slice(), 32769)] {
            let mut header = [0; 48];
            if peer.read_exact(&mut header).is_err() { return; }
            assert_eq!(u16::from_le_bytes(header[4..6].try_into().unwrap()), Op::Lookup as u16);
            let mut requested = vec![0; u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize];
            peer.read_exact(&mut requested).unwrap();
            assert_eq!(requested, name);
            let attr = encode_attr(&Attr { node, kind: Kind::File, size: 0, mtime_s: 0, mtime_ns: 0 });
            peer.write_all(&RSP_MAGIC.to_le_bytes()).unwrap();
            peer.write_all(&header[8..12]).unwrap();
            peer.write_all(&0u32.to_le_bytes()).unwrap();
            peer.write_all(&(attr.len() as u32).to_le_bytes()).unwrap();
            peer.write_all(&attr).unwrap();
        }
    });
    let fs = FsvmFs::new(Client::new(StreamTransport(a), fsvm_proto::Deadlines::default()),
        1, false, false, 0, false, false, Box::new(Ended));
    let existing = {
        let mut state = fs.state.lock().unwrap();
        for node in 2..=32768 {
            state.map(ROOT, format!("held{node}").as_bytes(),
                &Attr { node, kind: Kind::File, size: 0, mtime_s: 0, mtime_ns: 0 }).unwrap();
        }
        state.by_name[&(ROOT, b"held2".to_vec())]
    };
    let ctx = Context { uid: 0, gid: 0, pid: 1 };
    let repeat = fs.lookup(ctx, ROOT, c"held2").map(|entry| entry.inode);
    let new = fs.lookup(ctx, ROOT, c"new").err().and_then(|e| e.raw_os_error());
    let create = fs.create(ctx, ROOT, c"new", 0o600, libc::O_RDWR as u32, 0, None)
        .err().and_then(|e| e.raw_os_error());
    assert_eq!(fs.state.lock().unwrap().nodes.len(), 32768);
    drop(fs);
    guest.join().unwrap();
    assert_eq!(repeat.unwrap(), existing);
    assert_eq!(new, Some(libc::EAGAIN));
    assert_eq!(create, Some(libc::EAGAIN));
}

/// A full node table: from PRUNE_AT nodes on, the kernel is asked once per PRUNE_EVERY to drop PRUNE_BATCH nodes that
/// no other node sits below, in one FUSE_NOTIFY_PRUNE as the kernel reads it: the oldest first, then on from where the
/// last prune stopped and round again, never while half a prune's forgets are still on their way.
#[test]
fn full_node_table_asks_the_kernel_to_drop_the_oldest_leaves() {
    let (a, _peer) = UnixStream::pair().unwrap();
    let fs = FsvmFs::new(Client::new(StreamTransport(a), fsvm_proto::Deadlines::default()),
        1, false, false, 0, false, false, Box::new(Ended));
    let (tx, rx) = mpsc::channel();
    let mut state = fs.state.lock().unwrap();
    state.kernel = Some(tx);
    let attr = |node, kind| Attr { node, kind, size: 0, mtime_s: 0, mtime_ns: 0 };
    let dir = state.map(ROOT, b"dir", &attr(2, Kind::Dir)).unwrap();
    let mut node = 3;
    while state.nodes.len() < PRUNE_AT - 1 {
        state.map(dir, format!("f{node}").as_bytes(), &attr(node, Kind::File)).unwrap();
        node += 1;
    }
    state.node_capacity().unwrap();
    assert!(rx.try_recv().is_err(), "a prune below PRUNE_AT");
    state.map(dir, format!("f{node}").as_bytes(), &attr(node, Kind::File)).unwrap();
    state.node_capacity().unwrap();
    let batch = rx.try_recv().unwrap();
    let [Notice::Prune(inos)] = &batch[..] else { panic!("{} notices, not one prune", batch.len()) };
    let mut oldest: Vec<u64> = state.nodes.keys().copied().filter(|&i| i != ROOT && i != dir).collect();
    oldest.sort_unstable();
    oldest.truncate(PRUNE_BATCH);
    assert_eq!(inos, &oldest, "not the oldest leaves");
    // struct fuse_out_header (len, error: the notice's code, unique 0), struct fuse_notify_prune_out (count, padding,
    // spare), then the node ids.
    let b = notice_bytes(&batch[0]);
    let le32 = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    assert_eq!(b.len(), 32 + 8 * PRUNE_BATCH);
    assert_eq!((le32(0) as usize, le32(4) as i32, &b[8..16]), (b.len(), 9, &[0u8; 8][..]));
    assert_eq!((le32(16) as usize, &b[20..32]), (PRUNE_BATCH, &[0u8; 12][..]));
    assert_eq!(u64::from_le_bytes(b[32..40].try_into().unwrap()), oldest[0]);
    // Not again before PRUNE_EVERY: the kernel's forgets come first.
    state.node_capacity().unwrap();
    assert!(rx.try_recv().is_err(), "a prune again at once");
    // The kernel keeps them all (in use): the next prune asks for the ones after, then round again.
    let mut leaves: Vec<u64> = state.nodes.keys().copied().filter(|&i| i != ROOT && i != dir).collect();
    leaves.sort_unstable();
    let mut went_round = false;
    for _ in 0..(leaves.len() / PRUNE_BATCH + 1) {
        state.pruned_at = Some(Instant::now() - PRUNE_EVERY);
        state.node_capacity().unwrap();
        let batch = rx.try_recv().expect("no prune after PRUNE_EVERY");
        let [Notice::Prune(inos)] = &batch[..] else { panic!("{} notices, not one prune", batch.len()) };
        let mut expected = leaves.clone();
        expected.rotate_left(leaves.partition_point(|&i| i <= *oldest.last().unwrap()));
        expected.truncate(PRUNE_BATCH);
        assert_eq!(inos, &expected, "not the leaves after the last prune");
        went_round |= inos.contains(&leaves[0]);
        oldest = inos.clone();
    }
    assert!(went_round, "the prunes never went round to the oldest");
    // Half a prune's forgets on their way, for the VM or still in the inbox: no prune until they are done.
    for node in 0..PRUNE_BATCH as u64 / 2 {
        state.remote_cleanup.push_back(RemoteCleanup::Forget { generation: 0, node: 1_000_000 + node });
    }
    state.pruned_at = Some(Instant::now() - PRUNE_EVERY);
    state.node_capacity().unwrap();
    assert!(rx.try_recv().is_err(), "a prune while half a prune's forgets are pending for the VM");
    state.remote_cleanup.clear();
    for ino in 0..PRUNE_BATCH as u64 / 2 {
        fs.cleanup.inbox.lock().unwrap().forgets.insert(2_000_000 + ino, 1);
    }
    state.node_capacity().unwrap();
    assert!(rx.try_recv().is_err(), "a prune while half a prune's forgets are in the inbox");
    fs.cleanup.inbox.lock().unwrap().forgets.clear();
    state.node_capacity().unwrap();
    assert!(matches!(&rx.try_recv().unwrap()[..], [Notice::Prune(_)]), "no prune once the forgets went");
}
