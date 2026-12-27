//! Race-free multi-netns TCP listener for Tesla INFOZ Chromium namespaces.
//!
//! Never calls `setns(CLONE_NEWNET)` inside a multi-threaded Tokio worker.
//! Instead forks a tiny single-threaded child that calls `setns`, binds
//! `127.0.0.1:<port>`, and passes the listening FD back over an anonymous
//! `AF_UNIX` `SCM_RIGHTS` socketpair.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::mpsc;

pub const WATCHED_NETNS: [&str; 4] = [
    "/var/run/netns/chromium",
    "/var/run/netns/chromium-nointernet",
    "/var/run/netns/chromium-card",
    "/var/run/netns/chromium-card-nointernet",
];

fn bind_loopback_raw(port: u16) -> io::Result<RawFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
        },
        sin_zero: [0; 8],
    };
    let rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if unsafe { libc::listen(fd, 128) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

#[repr(C)]
union CmsgStackBuf {
    bytes: [u8; 64],
    _align: libc::cmsghdr,
}

fn send_fd(sock: RawFd, fd_to_send: RawFd) -> bool {
    // Async-signal-safe: stack-only control buffer (zero heap allocation after fork()).
    let mut byte = [1u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    if cmsg_space > std::mem::size_of::<CmsgStackBuf>() {
        return false;
    }
    let mut cmsg_buf = CmsgStackBuf { bytes: [0u8; 64] };

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr().cast() };
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return false;
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &fd_to_send as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
        libc::sendmsg(sock, &msg, 0) == 1
    }
}

fn recv_fd(sock: RawFd) -> io::Result<OwnedFd> {
    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        let _ = libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    if cmsg_space > std::mem::size_of::<CmsgStackBuf>() {
        return Err(io::Error::other("CMSG_SPACE exceeds stack buffer"));
    }
    let mut cmsg_buf = CmsgStackBuf { bytes: [0u8; 64] };

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr().cast() };
    msg.msg_controllen = cmsg_space as _;

    let n = loop {
        let r = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break r;
    };
    if n <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "netns child exited without returning listening socket",
        ));
    }
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing SCM_RIGHTS control message",
            ));
        }
        let mut received: RawFd = -1;
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            &mut received as *mut RawFd as *mut u8,
            std::mem::size_of::<RawFd>(),
        );
        if received < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid received fd"));
        }
        Ok(OwnedFd::from_raw_fd(received))
    }
}

/// Binds `127.0.0.1:<port>` inside `ns_path` via a single-threaded `fork()` helper.
pub fn bind_tcp_in_netns(ns_path: &str, port: u16) -> io::Result<StdTcpListener> {
    let c_path = CString::new(ns_path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid netns path"))?;

    let mut fds = [-1 as RawFd; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        return Err(err);
    }

    if pid == 0 {
        // Single-threaded child process: safe to call setns(CLONE_NEWNET).
        unsafe { libc::close(fds[0]) };
        let ns_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if ns_fd < 0 {
            unsafe { libc::_exit(2) };
        }
        if unsafe { libc::setns(ns_fd, libc::CLONE_NEWNET) } != 0 {
            unsafe { libc::_exit(3) };
        }
        unsafe { libc::close(ns_fd) };
        let lfd = match bind_loopback_raw(port) {
            Ok(fd) => fd,
            Err(_) => unsafe { libc::_exit(4) },
        };
        let ok = send_fd(fds[1], lfd);
        unsafe {
            libc::close(lfd);
            libc::close(fds[1]);
            libc::_exit(if ok { 0 } else { 5 });
        }
    }

    // Parent process
    unsafe { libc::close(fds[1]) };
    let res = recv_fd(fds[0]);
    unsafe { libc::close(fds[0]) };
    if res.is_err() {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let mut status: libc::c_int = 0;
    loop {
        let w = unsafe { libc::waitpid(pid, &mut status, 0) };
        if w < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }

    let owned = res?;
    Ok(unsafe { StdTcpListener::from_raw_fd(owned.into_raw_fd()) })
}

/// Bind host loopback `127.0.0.1:<port>` directly, retrying briefly on transient `AddrInUse`
/// during rapid hot-upgrade / service restarts while the previous process finishes teardown.
pub fn bind_host_loopback(port: u16) -> io::Result<TcpListener> {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut last_err = None;
    for attempt in 0..12 {
        match StdTcpListener::bind(addr) {
            Ok(std_listener) => {
                std_listener.set_nonblocking(true)?;
                return TcpListener::from_std(std_listener);
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempt < 11 => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrInUse, "host loopback bind failed")))
}

/// Live netns attachment summary for `/api/status`.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct NetnsStatus {
    pub host_port: u16,
    pub attached_netns: Vec<String>,
}

/// Spawns a watcher that dynamically binds `127.0.0.1:<port>` in every Tesla Chromium
/// network namespace and forwards newly accepted streams to `tx`.
pub fn spawn_multi_netns_acceptor(
    port: u16,
    tx: mpsc::Sender<(tokio::net::TcpStream, SocketAddr)>,
    status: Arc<parking_lot::RwLock<NetnsStatus>>,
) -> io::Result<()> {
    let host_listener = bind_host_loopback(port)?;
    {
        let mut s = status.write();
        s.host_port = port;
    }
    let tx_host = tx.clone();
    tokio::spawn(async move {
        loop {
            match host_listener.accept().await {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    if tx_host.send((stream, peer)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    tracing::warn!("[netns] host accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut active: HashMap<String, (u64, u64, tokio::task::JoinHandle<()>)> = HashMap::new();
        loop {
            if tx.is_closed() {
                for (_, (_, _, old)) in active.drain() {
                    old.abort();
                    let _ = old.await;
                }
                break;
            }

            let scanned = tokio::task::spawn_blocking(|| {
                let mut candidates: HashSet<String> = WATCHED_NETNS.iter().map(|s| s.to_string()).collect();
                if let Ok(entries) = std::fs::read_dir("/var/run/netns") {
                    for entry in entries.flatten() {
                        if let Some(name) = entry.file_name().to_str() {
                            if name.starts_with("chromium") {
                                candidates.insert(format!("/var/run/netns/{name}"));
                            }
                        }
                    }
                }
                let mut meta_map: HashMap<String, (u64, u64)> = HashMap::new();
                for ns_path in candidates {
                    if let Ok(meta) = std::fs::metadata(Path::new(&ns_path)) {
                        meta_map.insert(ns_path, (meta.dev(), meta.ino()));
                    }
                }
                meta_map
            })
            .await
            .unwrap_or_default();

            let stale_keys: Vec<String> = active
                .keys()
                .filter(|k| !scanned.contains_key(*k))
                .cloned()
                .collect();
            for sk in stale_keys {
                if let Some((_, _, old)) = active.remove(&sk) {
                    old.abort();
                    let _ = old.await;
                }
            }

            for (ns_path, sig) in scanned {
                let needs_bind = match active.get(&ns_path) {
                    Some((d, i, handle)) => *d != sig.0 || *i != sig.1 || handle.is_finished(),
                    None => true,
                };
                if needs_bind {
                    if let Some((_, _, old)) = active.remove(&ns_path) {
                        old.abort();
                        let _ = old.await;
                    }
                    let path_owned = ns_path.clone();
                    let bind_res = tokio::task::spawn_blocking(move || bind_tcp_in_netns(&path_owned, port))
                        .await
                        .ok()
                        .and_then(|r| r.ok());
                    if let Some(std_l) = bind_res {
                        if let Ok(tokio_l) = TcpListener::from_std(std_l) {
                            tracing::info!("[netns] attached 127.0.0.1:{port} inside {ns_path} (ino={})", sig.1);
                            let tx_ns = tx.clone();
                            let ns_label = ns_path.clone();
                            let handle = tokio::spawn(async move {
                                loop {
                                    match tokio_l.accept().await {
                                        Ok((stream, peer)) => {
                                            let _ = stream.set_nodelay(true);
                                            if tx_ns.send((stream, peer)).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {
                                            tokio::time::sleep(Duration::from_millis(20)).await;
                                        }
                                        Err(e) => {
                                            tracing::debug!("[netns] accept error in {ns_label}: {e}");
                                            break;
                                        }
                                    }
                                }
                            });
                            active.insert(ns_path, (sig.0, sig.1, handle));
                        }
                    }
                }
            }

            {
                let mut names: Vec<String> = active.keys().cloned().collect();
                names.sort();
                status.write().attached_netns = names;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    Ok(())
}
