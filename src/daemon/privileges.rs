//! Gives up root once it is no longer needed. The daemon goes on as the user who owns the
//! Termux files, and keeps only the right to manage network interfaces.
//!
//! All of this has to happen before the first thread starts: the kernel tracks these
//! rights for each thread, and new threads inherit them.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Android's group for apps that may use the network.
const INTERNET_GROUP: libc::gid_t = 3003;
const CAP_NET_ADMIN: u32 = 12;
const CAPABILITY_VERSION: u32 = 0x2008_0522;

#[derive(Debug)]
pub struct Owner {
    uid: libc::uid_t,
    gid: libc::gid_t,
    /// The SELinux label of the owner's files. Android gives each app its own, and an app
    /// cannot open files that carry another one.
    label: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Keep {
    Nothing,
    NetworkAdministration,
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Finds the owner of a path, or of the closest directory above it that exists.
pub fn owner_of(path: &Path) -> Result<Owner, String> {
    let existing = path
        .ancestors()
        .find(|p| p.exists())
        .ok_or_else(|| format!("{} does not exist", path.display()))?;
    let fail = |e: io::Error| format!("look at {}: {e}", existing.display());
    let about = existing.metadata().map_err(fail)?;
    Ok(Owner {
        uid: about.uid(),
        gid: about.gid(),
        label: label_of(existing).map_err(fail)?,
    })
}

fn label_of(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut label = vec![0u8; 512];
    let length = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"security.selinux".as_ptr(),
            label.as_mut_ptr().cast(),
            label.len(),
        )
    };
    if length < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            // The system does not use SELinux.
            Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(None),
            _ => Err(error),
        };
    }
    label.truncate(length as usize);
    Ok(Some(label))
}

#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapabilitySet {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

pub fn drop_to(owner: &Owner, keep: Keep) -> Result<(), String> {
    let step = |what: &str, done: bool| match done {
        true => Ok(()),
        false => Err(format!("{what}: {}", io::Error::last_os_error())),
    };
    if let Some(label) = &owner.label {
        std::fs::write("/proc/thread-self/attr/fscreate", label)
            .map_err(|e| format!("set the SELinux label for new files: {e}"))?;
    }
    let groups = [INTERNET_GROUP];
    unsafe {
        step(
            "set the groups",
            libc::setgroups(groups.len() as _, groups.as_ptr()) == 0,
        )?;
        step(
            "change the group",
            libc::setresgid(owner.gid, owner.gid, owner.gid) == 0,
        )?;
        step(
            "keep capabilities",
            libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) == 0,
        )?;
        step(
            "change the user",
            libc::setresuid(owner.uid, owner.uid, owner.uid) == 0,
        )?;
    }
    let wanted = match keep {
        Keep::Nothing => 0,
        Keep::NetworkAdministration => 1 << CAP_NET_ADMIN,
    };
    let header = CapabilityHeader {
        version: CAPABILITY_VERSION,
        pid: 0,
    };
    let mut sets = [CapabilitySet::default(); 2];
    sets[0].effective = wanted;
    sets[0].permitted = wanted;
    unsafe {
        step(
            "reduce the capabilities",
            libc::syscall(libc::SYS_capset, &header, sets.as_ptr()) == 0,
        )?;
        step(
            "forbid new privileges",
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_path_takes_the_owner_of_the_directory_above() {
        let directory = std::env::temp_dir();
        let above = owner_of(&directory).unwrap();
        let below = owner_of(&directory.join("nb-missing/state")).unwrap();
        assert_eq!((above.uid, above.gid), (below.uid, below.gid));
    }
}
