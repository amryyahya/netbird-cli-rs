//! Keeps a second daemon away from the same settings and key.
//!
//! The kernel holds the lock and names its owner, so nothing is left to clean up after a
//! crash, and nobody can make up the process that `--stop` ends.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const FILE_NAME: &str = "nb-rs.lock";
const STOP_LIMIT: Duration = Duration::from_secs(5);
const STOP_POLL: Duration = Duration::from_millis(50);

/// Held until the process ends. Closing any other handle of the file would release it,
/// so the file is opened once.
pub struct Lock(#[allow(dead_code)] File);

fn open(directory: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join(FILE_NAME))
}

fn whole_file() -> libc::flock {
    // All fields are numbers. Zero for the range stands for the whole file.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    lock
}

/// Returns the process that holds the lock, if another one does.
fn holder(file: &File) -> io::Result<Option<libc::pid_t>> {
    let mut lock = whole_file();
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let free = lock.l_type == libc::F_UNLCK as libc::c_short;
    Ok((!free && lock.l_pid > 0).then_some(lock.l_pid))
}

impl Lock {
    pub fn acquire(directory: &Path) -> Result<Self, String> {
        let fail = |e: io::Error| format!("lock {}: {e}", directory.display());
        let file = open(directory).map_err(fail)?;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &whole_file()) } == 0 {
            return Ok(Self(file));
        }
        let error = io::Error::last_os_error();
        match holder(&file) {
            Ok(Some(pid)) => Err(format!(
                "another nb-daemon (process {pid}) already uses {}",
                directory.display()
            )),
            _ => Err(fail(error)),
        }
    }
}

/// Ends the daemon that uses the directory and waits until it is gone. Returns whether
/// there was one.
pub fn stop_holder(directory: &Path) -> Result<bool, String> {
    let fail = |e: io::Error| format!("stop the daemon: {e}");
    if !directory.join(FILE_NAME).exists() {
        return Ok(false);
    }
    let file = open(directory).map_err(fail)?;
    let Some(pid) = holder(&file).map_err(fail)? else {
        return Ok(false);
    };
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        return Err(fail(io::Error::last_os_error()));
    }
    let deadline = Instant::now() + STOP_LIMIT;
    while Instant::now() < deadline {
        if holder(&file).map_err(fail)?.is_none() {
            return Ok(true);
        }
        std::thread::sleep(STOP_POLL);
    }
    Err(format!("process {pid} did not stop in time"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_without_a_daemon_has_nothing_to_stop() {
        let directory = std::env::temp_dir().join(format!("nb-lock-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        assert_eq!(stop_holder(&directory), Ok(false));
        // A lock never blocks its own process, so only the free state can be seen here.
        let _lock = Lock::acquire(&directory).unwrap();
        assert_eq!(stop_holder(&directory), Ok(false));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_planted_link_is_not_followed() {
        let directory = std::env::temp_dir().join(format!("nb-link-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let target = directory.join("target");
        std::os::unix::fs::symlink(&target, directory.join(FILE_NAME)).unwrap();
        assert!(Lock::acquire(&directory).is_err());
        assert!(!target.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
