//! Error type and rendering of the refusals the daemon explains.

use prost::Message;
use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(Error(message.into()))
}

const ERROR_DOMAIN: &str = "daemon.netbird.io";
const ERROR_INFO_TYPE: &str = "google.rpc.ErrorInfo";

/// google.rpc.Status, as carried in the grpc-status-details-bin trailer.
#[derive(Clone, PartialEq, Message)]
struct RpcStatus {
    #[prost(message, repeated, tag = "3")]
    details: Vec<prost_types::Any>,
}

/// google.rpc.ErrorInfo.
#[derive(Clone, PartialEq, Message)]
struct ErrorInfo {
    #[prost(string, tag = "2")]
    domain: String,
    #[prost(map = "string, string", tag = "3")]
    metadata: std::collections::HashMap<String, String>,
}

/// Returns a mapper that turns a gRPC status into an error naming the failed action.
/// A refusal the daemon explained is shown in its own words instead.
pub fn rpc(action: &'static str) -> impl Fn(tonic::Status) -> Error {
    move |status| match refusal(&status) {
        Some(text) => Error(text),
        None => Error(format!("{action}: {}", printable(status.message()))),
    }
}

fn refusal(status: &tonic::Status) -> Option<String> {
    let details = RpcStatus::decode(status.details()).ok()?.details;
    let info = details
        .iter()
        .filter(|any| any.type_url.ends_with(ERROR_INFO_TYPE))
        .filter_map(|any| ErrorInfo::decode(any.value.as_slice()).ok())
        .find(|info| info.domain == ERROR_DOMAIN)?;

    let field = |key| {
        info.metadata
            .get(key)
            .map(String::as_str)
            .unwrap_or_default()
    };
    let summary = match field("summary") {
        "" => status.message().trim(),
        summary => summary,
    };
    Some(match field("command") {
        "" => printable(summary),
        command => format!("{}\n\n    {}\n", printable(summary), printable(command)),
    })
}

/// Drops control characters other than newlines, so names and messages that come
/// from the network cannot send escape sequences to the terminal.
pub fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(info: ErrorInfo) -> tonic::Status {
        let details = RpcStatus {
            details: vec![prost_types::Any {
                type_url: format!("type.googleapis.com/{ERROR_INFO_TYPE}"),
                value: info.encode_to_vec(),
            }],
        };
        tonic::Status::with_details(
            tonic::Code::PermissionDenied,
            "raw",
            details.encode_to_vec().into(),
        )
    }

    #[test]
    fn explained_refusal_is_shown_with_its_command() {
        let metadata = [
            ("summary", "Root is required."),
            ("command", "sudo netbird down"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into();
        let text = rpc("down")(status(ErrorInfo {
            domain: ERROR_DOMAIN.into(),
            metadata,
        }))
        .0;
        assert_eq!(text, "Root is required.\n\n    sudo netbird down\n");
    }

    #[test]
    fn foreign_details_fall_back_to_the_message() {
        let info = ErrorInfo {
            domain: "elsewhere".into(),
            metadata: Default::default(),
        };
        assert_eq!(rpc("down")(status(info)).0, "down: raw");
    }

    #[test]
    fn control_characters_are_dropped() {
        assert_eq!(printable("a\x1b[31mb\nc"), "a[31mb\nc");
    }
}
