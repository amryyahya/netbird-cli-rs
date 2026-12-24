//! The local user a command acts for.

use std::os::unix::fs::MetadataExt;

/// Returns the invoking user's name: the user behind sudo, else the owner of this
/// process. The daemon uses it only to find profiles, never to authorize: that relies
/// on the socket's kernel credentials.
pub fn invoking_user() -> String {
    let uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX);
    if uid == 0 {
        if let Ok(name) = std::env::var("SUDO_USER") {
            if !name.is_empty() {
                return name;
            }
        }
    }
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    name_in_passwd(&passwd, uid).unwrap_or_else(|| uid.to_string())
}

/// Android has no /etc/passwd, so callers fall back to the numeric uid there.
fn name_in_passwd(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        (fields.nth(1)?.parse() == Ok(uid)).then(|| name.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_name_by_uid() {
        let passwd = "root:x:0:0::/root:/bin/sh\nbroken\nana:x:1000:1000::/home/ana:/bin/sh\n";
        assert_eq!(name_in_passwd(passwd, 1000).as_deref(), Some("ana"));
        assert_eq!(name_in_passwd(passwd, 42), None);
    }
}
