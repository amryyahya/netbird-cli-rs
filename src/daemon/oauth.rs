//! The OAuth device flow (RFC 8628), used for single sign-on.

use crate::net::{Dialer, Server};
use crate::proto::management::ProviderConfig;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{header, Request, StatusCode};
use serde::Deserialize;
use std::time::Duration;
use tokio::time::{timeout, Instant};
use url::Url;

const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REPLY: usize = 1024 * 1024;
const DEFAULT_LIFETIME: u64 = 600;
const MAX_LIFETIME: u64 = 3600;

pub struct DeviceLogin {
    client_id: String,
    token_endpoint: Url,
    use_id_token: bool,
    code: DeviceCode,
    expires: Instant,
}

#[derive(Deserialize, Clone)]
pub struct DeviceCode {
    device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: String,
    #[serde(default)]
    expires_in: u64,
    #[serde(default)]
    interval: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TokenReply {
    error: String,
    error_description: String,
    access_token: String,
    id_token: String,
}

impl DeviceLogin {
    /// `allow_http` is for test setups whose Management server has no TLS either.
    pub async fn start(
        dialer: &Dialer,
        provider: ProviderConfig,
        allow_http: bool,
    ) -> Result<Self, String> {
        let device_endpoint = endpoint(&provider.device_auth_endpoint, allow_http)?;
        let token_endpoint = endpoint(&provider.token_endpoint, allow_http)?;
        let scope = match provider.scope.as_str() {
            "" => "openid",
            scope => scope,
        };
        let form = [
            ("client_id", provider.client_id.as_str()),
            ("audience", &provider.audience),
            ("scope", scope),
        ];
        let (status, body) = post(dialer, &device_endpoint, &form).await?;
        if status != StatusCode::OK {
            return Err(format!("the identity provider answered {status}"));
        }
        let mut code: DeviceCode = serde_json::from_slice(&body)
            .map_err(|e| format!("the identity provider sent an unexpected reply: {e}"))?;
        if code.verification_uri_complete.is_empty() {
            code.verification_uri_complete = code.verification_uri.clone();
        }
        let lifetime = match code.expires_in {
            0 => DEFAULT_LIFETIME,
            seconds => seconds.min(MAX_LIFETIME),
        };
        Ok(Self {
            client_id: provider.client_id,
            token_endpoint,
            use_id_token: provider.use_id_token,
            expires: Instant::now() + Duration::from_secs(lifetime),
            code,
        })
    }

    pub fn code(&self) -> &DeviceCode {
        &self.code
    }

    /// Polls until the user has logged in, and returns the token for Management.
    pub async fn wait(&self, dialer: &Dialer) -> Result<String, String> {
        // RFC 8628 3.2 and 3.5: five seconds unless told otherwise, five more to slow down.
        let mut interval = Duration::from_secs(self.code.interval.clamp(1, 60));
        if self.code.interval == 0 {
            interval = Duration::from_secs(5);
        }
        let form = [
            ("client_id", self.client_id.as_str()),
            ("grant_type", GRANT_TYPE),
            ("device_code", &self.code.device_code),
        ];
        loop {
            if Instant::now() + interval > self.expires {
                return Err("the login was not completed in time".into());
            }
            tokio::time::sleep(interval).await;
            // A brief network loss must not throw away a login in progress.
            let Ok((status, body)) = post(dialer, &self.token_endpoint, &form).await else {
                continue;
            };
            if status.is_server_error() {
                continue;
            }
            let reply: TokenReply = serde_json::from_slice(&body)
                .map_err(|_| format!("the identity provider answered {status}"))?;
            match reply.error.as_str() {
                "" => {}
                "authorization_pending" => continue,
                "slow_down" => {
                    interval += Duration::from_secs(5);
                    continue;
                }
                error if reply.error_description.is_empty() => return Err(error.into()),
                _ => return Err(reply.error_description),
            }
            let token = if self.use_id_token {
                reply.id_token
            } else {
                reply.access_token
            };
            if token.is_empty() {
                return Err("the identity provider sent no token".into());
            }
            return Ok(token);
        }
    }
}

fn endpoint(text: &str, allow_http: bool) -> Result<Url, String> {
    let url = Url::parse(text).map_err(|_| "the login endpoint is not a valid URL")?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_http => Ok(url),
        _ => Err("the login endpoint does not use https".into()),
    }
}

async fn post(
    dialer: &Dialer,
    url: &Url,
    form: &[(&str, &str)],
) -> Result<(StatusCode, Vec<u8>), String> {
    timeout(REQUEST_TIMEOUT, async {
        let server = Server {
            host: url
                .host_str()
                .ok_or("the login endpoint has no host")?
                .into(),
            port: url
                .port_or_known_default()
                .ok_or("the login endpoint has no port")?,
            tls: url.scheme() == "https",
        };
        let stream = dialer
            .dial(&server, b"http/1.1")
            .await
            .map_err(|e| format!("connect to {}: {e}", server.host))?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|e| e.to_string())?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let host = match url.port() {
            Some(port) => format!("{}:{port}", server.host),
            None => server.host,
        };
        let request = Request::post(&url[url::Position::BeforePath..url::Position::AfterQuery])
            .header(header::HOST, host)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(bytes::Bytes::from(body)))
            .map_err(|e| e.to_string())?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_REPLY)
                .collect()
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((status, body.to_bytes().to_vec()))
        };
        tokio::pin!(connection);
        tokio::pin!(exchange);
        tokio::select! {
            result = &mut exchange => result,
            // The connection may finish first, with the reply already delivered.
            _ = &mut connection => exchange.await,
        }
    })
    .await
    .map_err(|_| "the identity provider did not answer in time".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_endpoints_need_https() {
        assert!(endpoint("https://idp.example/token", false).is_ok());
        assert!(endpoint("http://idp.example/token", false).is_err());
        assert!(endpoint("http://idp.example/token", true).is_ok());
        assert!(endpoint("file:///etc/passwd", true).is_err());
    }
}
