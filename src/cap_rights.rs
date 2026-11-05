use libredox::error::{Error, Result};
use libredox::Fd;
use syscall::data::TypedCapRights;
use syscall::error::EPERM;
use syscall::flag::{CapRights, F_GETCAP, F_SETCAP};

fn get_typed_caps(fd: usize) -> Result<TypedCapRights> {
    let mut caps = TypedCapRights::default();
    libredox::call::fcntl(fd, F_GETCAP, (&mut caps as *mut TypedCapRights) as usize)?;
    Ok(caps)
}

fn get_caps(fd: usize) -> Result<CapRights> {
    Ok(get_typed_caps(fd)?.rights)
}

fn set_caps(fd: usize, caps: &TypedCapRights) -> Result<()> {
    libredox::call::fcntl(fd, F_SETCAP, (caps as *const TypedCapRights) as usize)?;
    Ok(())
}

fn without_right(fd: usize, required: CapRights, name: &str) -> Fd {
    let original = get_typed_caps(fd).expect("F_GETCAP failed");
    assert!(
        original.rights.contains(required),
        "{name}: missing initial right {required:?}: {:?}",
        original.rights,
    );

    let restricted = Fd::new(libredox::call::dup(fd, &[]).expect("dup failed"));
    let duplicated = get_typed_caps(restricted.raw()).expect("F_GETCAP on dup failed");
    assert_eq!(
        duplicated.fd_type, original.fd_type,
        "{name}: duplicated FD type changed"
    );

    let expected = TypedCapRights {
        fd_type: original.fd_type,
        rights: original.rights & !required,
    };
    set_caps(restricted.raw(), &expected).expect("F_SETCAP failed");

    let actual = get_typed_caps(restricted.raw()).expect("F_GETCAP after F_SETCAP failed");
    assert_eq!(actual.fd_type, expected.fd_type, "{name}: FD type changed");
    assert_eq!(actual.rights, expected.rights, "{name}: unexpected rights");

    let parent = get_typed_caps(fd).expect("F_GETCAP on original failed");
    assert_eq!(parent.fd_type, original.fd_type);
    assert_eq!(parent.rights, original.rights);
    restricted
}

fn expect_eperm<T>(name: &str, result: Result<T>) {
    match result {
        Err(e) if e.errno() == EPERM => println!("PASS: {name} => EPERM"),
        Err(e) => panic!("{name}: expected EPERM, got {e:?}"),
        Ok(_) => panic!("{name}: unexpectedly succeeded"),
    }
}

fn libc_result(ret: libc::ssize_t) -> Result<usize> {
    if ret < 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        Err(Error::new(errno))
    } else {
        Ok(ret as usize)
    }
}

fn check_right<T>(
    fd: usize,
    required: CapRights,
    name: &str,
    mut op: impl FnMut(usize) -> Result<T>,
) {
    let original = get_caps(fd).expect("F_GETCAP failed");
    op(fd).unwrap_or_else(|e| panic!("{name}: positive control failed: {e:?}"));
    let restricted = without_right(fd, required, name);
    expect_eperm(name, op(restricted.raw()));
    assert_eq!(
        get_caps(fd).expect("F_GETCAP failed"),
        original,
        "{name}: parent rights changed"
    );
    op(fd).unwrap_or_else(|e| panic!("{name}: original FD no longer works: {e:?}"));
}

struct RemovePath(String);
impl Drop for RemovePath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

mod fs {
    use super::*;
    use libredox::protocol::rights::StdFsRights;
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    fn run_test(right: StdFsRights, name: &str, op: impl FnMut(usize) -> Result<()>) {
        let path = format!("./acid-cap-test-{}-{}", std::process::id(), right.bits());
        let _cleanup = RemovePath(path.clone());
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("create {path}: {e}"));
        check_right(file.as_raw_fd() as usize, right.into_cap_rights(), name, op);
    }

    pub fn fstat() {
        run_test(StdFsRights::CAP_FSTAT, "fstat", |fd| {
            libredox::call::fstat(fd).map(|_| ())
        });
    }
    pub fn fsync() {
        run_test(StdFsRights::CAP_FSYNC, "fsync", libredox::call::fsync);
    }
    pub fn ftruncate() {
        run_test(StdFsRights::CAP_FTRUNCATE, "ftruncate", |fd| {
            libredox::call::ftruncate(fd, 0)
        });
    }
    pub fn fchmod() {
        run_test(StdFsRights::CAP_FCHMOD, "fchmod", |fd| {
            libredox::call::fchmod(fd, 0o600)
        });
    }
    pub fn fchown() {
        let uid = unsafe { libc::geteuid() } as u32;
        let gid = unsafe { libc::getegid() } as u32;
        run_test(StdFsRights::CAP_FCHOWN, "fchown", |fd| {
            libredox::call::fchown(fd, uid, gid)
        });
    }

    pub fn fstatvfs() {
        run_test(StdFsRights::CAP_FSTATVFS, "fstatvfs", |fd| {
            libredox::call::fstatvfs(fd).map(|_| ())
        });
    }

    pub fn futimens() {
        let times: [libredox::data::TimeSpec; 2] = unsafe { std::mem::zeroed() };
        run_test(StdFsRights::CAP_FUTIMENS, "futimens", |fd| {
            libredox::call::futimens(fd, &times)
        });
    }

    pub fn getdents() {
        let path = format!("./acid-cap-dir-{}", std::process::id());
        std::fs::create_dir(&path).expect("create test directory");
        struct RemoveDir(String);
        impl Drop for RemoveDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir(&self.0);
            }
        }
        let _cleanup = RemoveDir(path.clone());
        let dir = std::fs::File::open(&path).expect("open test directory");
        check_right(
            dir.as_raw_fd() as usize,
            StdFsRights::CAP_GETDENTS.into_cap_rights(),
            "getdents",
            |fd| {
                let mut buf = [0u8; 4096];
                libredox::call::getdents(fd, &mut buf, 0).map(|_| ())
            },
        );
    }

    fn directory() -> (String, Fd) {
        let path = format!("./acid-cap-dir-{}", std::process::id());
        std::fs::create_dir(&path).expect("create test directory");
        let dir = std::fs::File::open(&path).expect("open test directory");
        use std::os::fd::IntoRawFd;
        (path, Fd::new(dir.into_raw_fd() as usize))
    }

    pub fn unlinkat() {
        let (path, dir) = directory();
        let child = format!("{path}/child");
        std::fs::write(&child, b"x").expect("create child");
        let denied = without_right(
            dir.raw(),
            StdFsRights::CAP_UNLINKAT.into_cap_rights(),
            "unlinkat",
        );
        expect_eperm(
            "unlinkat",
            libredox::call::unlinkat(denied.raw(), "child", 0),
        );
        assert!(
            std::path::Path::new(&child).exists(),
            "denied unlink removed child"
        );
        libredox::call::unlinkat(dir.raw(), "child", 0).expect("unlinkat control");
        drop(denied);
        drop(dir);
        std::fs::remove_dir(path).expect("remove test directory");
    }

    pub fn run_all() {
        fchmod();
        // TODO: fchown();
        getdents();
        fstat();
        fstatvfs();
        fsync();
        ftruncate();
        futimens();
        unlinkat();
        // TODO: relpathat
        // TODO: flock
        // TODO: frenameat
        // TODO: flinkat
    }
}

mod socket {
    use super::*;
    use libredox::protocol::rights::SocketRights;
    use std::os::fd::RawFd;

    fn socket() -> Fd {
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        Fd::new(fd as usize)
    }

    fn socket_pair() -> (Fd, Fd) {
        let mut pair = [-1; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) },
            0,
            "socketpair: {}",
            std::io::Error::last_os_error()
        );
        (Fd::new(pair[0] as usize), Fd::new(pair[1] as usize))
    }

    fn unix_addr(path: &str) -> (libc::sockaddr_un, libc::socklen_t) {
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let bytes = path.as_bytes();
        assert!(bytes.len() < addr.sun_path.len(), "AF_UNIX path too long");
        for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = *src as libc::c_char;
        }
        let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        (addr, len)
    }

    fn bind(fd: usize, path: &str) -> Result<()> {
        let (addr, len) = unix_addr(path);
        libc_result(unsafe {
            libc::bind(fd as RawFd, (&addr as *const libc::sockaddr_un).cast(), len)
        } as _)
        .map(|_| ())
    }

    fn connect(fd: usize, path: &str) -> Result<()> {
        let (addr, len) = unix_addr(path);
        libc_result(unsafe {
            libc::connect(fd as RawFd, (&addr as *const libc::sockaddr_un).cast(), len)
        } as _)
        .map(|_| ())
    }

    fn setsockopt(fd: usize) -> Result<()> {
        let enabled: libc::c_int = 1;
        libc_result(unsafe {
            libc::setsockopt(
                fd as RawFd,
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        } as _)
        .map(|_| ())
    }

    fn getsockopt(fd: usize) -> Result<()> {
        let mut size: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&size) as libc::socklen_t;
        libc_result(unsafe {
            libc::getsockopt(
                fd as RawFd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&mut size as *mut libc::c_int).cast(),
                &mut len,
            )
        } as _)
        .map(|_| ())
    }

    fn check_stateful_right(
        fd: usize,
        right: CapRights,
        name: &str,
        mut op: impl FnMut(usize) -> Result<()>,
    ) {
        let original = get_caps(fd).expect("F_GETCAP failed");
        let restricted = without_right(fd, right, name);
        expect_eperm(name, op(restricted.raw()));
        assert_eq!(get_caps(fd).expect("F_GETCAP failed"), original);
        op(fd).unwrap_or_else(|e| panic!("{name}: positive control failed: {e:?}"));
    }

    pub fn run_all() {
        let path = format!("/tmp/redox-cap-{}-bind.sock", std::process::id());
        assert!(
            !std::path::Path::new(&path).exists(),
            "test path already exists: {path}"
        );
        let _cleanup = RemovePath(path.clone());

        let server = socket();
        check_stateful_right(
            server.raw(),
            SocketRights::CAP_BIND.into_cap_rights(),
            "bind",
            |fd| bind(fd, &path),
        );

        let client = socket();
        check_stateful_right(
            client.raw(),
            SocketRights::CAP_CONNECT.into_cap_rights(),
            "connect",
            |fd| connect(fd, &path),
        );
        check_right(
            client.raw(),
            SocketRights::CAP_SET_SOCK_OPT.into_cap_rights(),
            "setsockopt SO_PASSCRED",
            setsockopt,
        );
        check_right(
            client.raw(),
            SocketRights::CAP_GET_SOCK_OPT.into_cap_rights(),
            "getsockopt SO_SNDBUF",
            getsockopt,
        );
        // TODO: shutdown
    }
}

pub fn fs_all() {
    fs::run_all();
}
pub fn socket_all() {
    socket::run_all();
}
pub fn run_all() {
    fs_all();
    socket_all();
}
