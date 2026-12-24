//! A small DNS client. Android has no /etc/resolv.conf for libc to read, and overlay
//! names have to be asked for through the tunnel, so the system resolver cannot be used.

use rand::Rng;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const HEADER_LEN: usize = 12;
const ATTEMPTS: usize = 2;
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Debug, PartialEq)]
struct Answer {
    addresses: Vec<IpAddr>,
    truncated: bool,
}

/// Resolves a name for connections made outside the overlay, IPv4 first.
pub async fn resolve_host(name: &str) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = name.trim_matches(['[', ']']).parse() {
        return Ok(vec![ip]);
    }
    if name.eq_ignore_ascii_case("localhost") {
        return Ok(vec![Ipv4Addr::LOCALHOST.into()]);
    }
    if let Some(ip) = etc_file("hosts").and_then(|text| find_in_hosts(&text, name)) {
        return Ok(vec![ip]);
    }
    let servers = etc_file("resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default();
    if servers.is_empty() {
        return Err(io::Error::other(
            "no DNS server configured, install the resolv-conf package",
        ));
    }

    let mut last = io::Error::other("name not found");
    for server in servers {
        let (v4, v6) = tokio::join!(
            ask_host(server, name, Family::V4),
            ask_host(server, name, Family::V6)
        );
        let mut all = Vec::new();
        for result in [v4, v6] {
            match result {
                Ok(addresses) => all.extend(addresses),
                Err(error) => last = error,
            }
        }
        if !all.is_empty() {
            return Ok(all);
        }
    }
    Err(last)
}

/// Asks one server outside the overlay, over UDP and then TCP if the answer is cut short.
pub async fn ask_host(server: SocketAddr, name: &str, family: Family) -> io::Result<Vec<IpAddr>> {
    let mut last = io::Error::from(io::ErrorKind::TimedOut);
    for _ in 0..ATTEMPTS {
        match timeout(QUERY_TIMEOUT, ask_udp(server, name, family)).await {
            Ok(Ok(answer)) if answer.truncated => {
                return timeout(QUERY_TIMEOUT, async {
                    ask_stream(TcpStream::connect(server).await?, name, family).await
                })
                .await?;
            }
            Ok(Ok(answer)) => return Ok(answer.addresses),
            Ok(Err(error)) => last = error,
            Err(_) => {}
        }
    }
    Err(last)
}

async fn ask_udp(server: SocketAddr, name: &str, family: Family) -> io::Result<Answer> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    let id = rand::thread_rng().gen();
    socket.send(&encode_query(id, name, family)?).await?;
    let mut buffer = [0u8; 4096];
    loop {
        let n = socket.recv(&mut buffer).await?;
        // A late or forged reply carries another ID, so keep waiting for the right one.
        if buffer[..n].starts_with(&id.to_be_bytes()) {
            return decode_answer(&buffer[..n], id, family);
        }
    }
}

/// Asks over an established stream, with the two-byte length prefix of RFC 1035 4.2.2.
pub async fn ask_stream(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    name: &str,
    family: Family,
) -> io::Result<Vec<IpAddr>> {
    let id = rand::thread_rng().gen();
    let query = encode_query(id, name, family)?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend(query);
    stream.write_all(&framed).await?;
    stream.flush().await?;
    let length = stream.read_u16().await?;
    let mut reply = vec![0u8; length.into()];
    stream.read_exact(&mut reply).await?;
    Ok(decode_answer(&reply, id, family)?.addresses)
}

fn encode_query(id: u16, name: &str, family: Family) -> io::Result<Vec<u8>> {
    let mut out = id.to_be_bytes().to_vec();
    // Recursion desired, one question.
    out.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let name = name.trim_end_matches('.');
    if name.len() > 253 {
        return Err(invalid("name is too long"));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid("name is not valid"));
        }
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out.extend(record_type(family).to_be_bytes());
    out.extend([0, 1]);
    Ok(out)
}

fn decode_answer(message: &[u8], id: u16, family: Family) -> io::Result<Answer> {
    let word = |at: usize| -> io::Result<u16> {
        let bytes = message
            .get(at..at + 2)
            .ok_or(invalid("DNS reply is too short"))?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    };
    let flags = word(2)?;
    if word(0)? != id || flags & 0x8000 == 0 {
        return Err(invalid("not a reply to this DNS query"));
    }
    match flags & 0xf {
        0 => {}
        3 => return Err(io::Error::new(io::ErrorKind::NotFound, "name not found")),
        code => return Err(io::Error::other(format!("DNS server error {code}"))),
    }

    let mut at = HEADER_LEN;
    for _ in 0..word(4)? {
        at = skip_name(message, at)? + 4;
    }
    let mut addresses = Vec::new();
    for _ in 0..word(6)? {
        at = skip_name(message, at)?;
        let (kind, length) = (word(at)?, usize::from(word(at + 8)?));
        let data = message
            .get(at + 10..at + 10 + length)
            .ok_or(invalid("DNS reply is too short"))?;
        at += 10 + length;
        if kind != record_type(family) {
            continue;
        }
        if let Ok(v4) = <[u8; 4]>::try_from(data) {
            addresses.push(v4.into());
        } else if let Ok(v6) = <[u8; 16]>::try_from(data) {
            addresses.push(v6.into());
        }
    }
    Ok(Answer {
        addresses,
        truncated: flags & 0x0200 != 0,
    })
}

/// Returns the offset after a name. A compression pointer always ends the name.
fn skip_name(message: &[u8], mut at: usize) -> io::Result<usize> {
    loop {
        match *message.get(at).ok_or(invalid("DNS reply is too short"))? {
            0 => return Ok(at + 1),
            length if length & 0xc0 == 0xc0 => return Ok(at + 2),
            length => at += 1 + usize::from(length),
        }
    }
}

fn record_type(family: Family) -> u16 {
    match family {
        Family::V4 => TYPE_A,
        Family::V6 => TYPE_AAAA,
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads a file from the Termux etc directory, or the system one elsewhere.
fn etc_file(name: &str) -> Option<String> {
    let prefix = std::env::var_os("PREFIX").map(PathBuf::from);
    prefix
        .into_iter()
        .chain([PathBuf::from("/")])
        .find_map(|root| std::fs::read_to_string(root.join("etc").join(name)).ok())
}

fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

fn find_in_hosts(text: &str, name: &str) -> Option<IpAddr> {
    text.lines().find_map(|line| {
        let mut fields = line.split('#').next()?.split_whitespace();
        let ip = fields.next()?.parse().ok()?;
        fields.any(|f| f.eq_ignore_ascii_case(name)).then_some(ip)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(flags: u16, records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = encode_query(7, "a.example", Family::V4).unwrap();
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        out[7] = records.len() as u8;
        for (kind, data) in records {
            out.extend([0xc0, 12]);
            out.extend(kind.to_be_bytes());
            out.extend([0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            out.extend(*data);
        }
        out
    }

    #[test]
    fn answers_skip_aliases_and_other_types() {
        let message = reply(0x8180, &[(5, &[0xc0, 12]), (1, &[10, 0, 0, 1])]);
        let answer = decode_answer(&message, 7, Family::V4).unwrap();
        assert_eq!(answer.addresses, [IpAddr::from([10, 0, 0, 1])]);
        assert!(!answer.truncated);
        assert!(
            decode_answer(&reply(0x8380, &[]), 7, Family::V4)
                .unwrap()
                .truncated
        );
    }

    #[test]
    fn bad_replies_are_errors_and_never_panic() {
        let good = reply(0x8180, &[(1, &[10, 0, 0, 1])]);
        assert!(decode_answer(&good, 8, Family::V4).is_err());
        for end in 0..good.len() {
            assert!(decode_answer(&good[..end], 7, Family::V4).is_err());
        }
        let missing = decode_answer(&reply(0x8183, &[]), 7, Family::V4).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn invalid_names_are_refused() {
        assert!(encode_query(1, "a..b", Family::V4).is_err());
        assert!(encode_query(1, &"a".repeat(64), Family::V4).is_err());
    }

    #[test]
    fn system_files_are_parsed() {
        assert_eq!(
            parse_resolv_conf("# x\nnameserver 8.8.8.8\noptions rotate\nnameserver ::1\n"),
            ["8.8.8.8:53".parse().unwrap(), "[::1]:53".parse().unwrap()]
        );
        assert_eq!(
            find_in_hosts("10.0.0.1 nb.lan nb # me\n", "NB"),
            Some([10, 0, 0, 1].into())
        );
        assert_eq!(find_in_hosts("10.0.0.1 nb.lan # nb\n", "nb"), None);
    }
}
