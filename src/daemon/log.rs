//! Leveled logging to stderr. Peer addresses and names belong at debug level only, and
//! keys and tokens at no level.

use std::io::Write;
use std::sync::OnceLock;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub fn debug_enabled() -> bool {
    static DEBUG: OnceLock<bool> = OnceLock::new();
    *DEBUG.get_or_init(|| {
        std::env::var("NB_LOG_LEVEL").is_ok_and(|v| matches!(v.as_str(), "debug" | "trace"))
    })
}

pub fn write(level: &str, message: std::fmt::Arguments) {
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default();
    // Servers and peers supply parts of messages, so keep them from forging log lines.
    let text: String = message
        .to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    // The terminal may be gone, which must not keep the daemon from cleaning up.
    let _ = writeln!(std::io::stderr(), "{now} {level} {text}");
}

macro_rules! info {
    ($($arg:tt)*) => { $crate::log::write("INFO", format_args!($($arg)*)) };
}
macro_rules! warning {
    ($($arg:tt)*) => { $crate::log::write("WARN", format_args!($($arg)*)) };
}
macro_rules! debug {
    ($($arg:tt)*) => {
        if $crate::log::debug_enabled() { $crate::log::write("DEBG", format_args!($($arg)*)) }
    };
}
pub(crate) use {debug, info, warning};
