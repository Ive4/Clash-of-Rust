//! Shared private capture transport wire constants and framing helpers.
//!
//! Both Windows named pipes (`CWP1` / `ACT1` / `MAF1`) and Unix capture adapters
//! share this exact byte framing so managed flow attribution stays aligned with
//! Meow's trusted ingress contract.

use anyhow::{Context, Result, bail, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use uuid::Uuid;

/// Environment variable passing the serialized Windows capture instance token
/// from the privileged Windows service to the managed core child process.
pub const ENV_CAPTURE_INSTANCE: &str = "MEOW_CLASH_CAPTURE_INSTANCE";

/// Environment variable passing the `AF_UNIX` `SOCK_STREAM` capture socket path
/// from a privileged Unix supervisor to the managed core child process.
pub const ENV_UNIX_CAPTURE_SOCKET: &str = "MEOW_CLASH_CAPTURE_SOCKET";

/// Optional environment variable pinning the expected Unix capture peer PID
/// verified via `SO_PEERCRED` (Linux) or `LOCAL_PEERPID` (macOS).
pub const ENV_UNIX_CAPTURE_PEER_PID: &str = "MEOW_CLASH_CAPTURE_PEER_PID";

/// Control handshake prefix: `CWP1` + generation UUID (16 bytes) + `restricted` flag (1 byte).
pub const MAGIC_CONTROL: &[u8; 4] = b"CWP1";
/// Control activation prefix: `ACT1` (followed by peer replying with 16-byte generation UUID).
pub const MAGIC_ACTIVATE: &[u8; 4] = b"ACT1";
/// Managed flow header prefix: `MAF1`.
pub const MAGIC_FLOW: &[u8; 4] = b"MAF1";

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const MAX_IMAGE_LEN: usize = 128 * 1024;
pub const MAX_FRAME: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportContract {
    pub instance_env: &'static str,
    pub control_magic: &'static [u8; 4],
    pub activate_magic: &'static [u8; 4],
    pub flow_magic: &'static [u8; 4],
    pub max_frame: usize,
    pub max_image_len: usize,
}

pub const CAPTURE_WIRE_CONTRACT: TransportContract = TransportContract {
    instance_env: ENV_CAPTURE_INSTANCE,
    control_magic: MAGIC_CONTROL,
    activate_magic: MAGIC_ACTIVATE,
    flow_magic: MAGIC_FLOW,
    max_frame: MAX_FRAME,
    max_image_len: MAX_IMAGE_LEN,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixTransportContract {
    pub socket_env: &'static str,
    pub peer_pid_env: &'static str,
    pub control_magic: &'static [u8; 4],
    pub activate_magic: &'static [u8; 4],
    pub flow_magic: &'static [u8; 4],
    pub max_frame: usize,
    pub max_image_len: usize,
}

pub const UNIX_CAPTURE_WIRE_CONTRACT: UnixTransportContract = UnixTransportContract {
    socket_env: ENV_UNIX_CAPTURE_SOCKET,
    peer_pid_env: ENV_UNIX_CAPTURE_PEER_PID,
    control_magic: MAGIC_CONTROL,
    activate_magic: MAGIC_ACTIVATE,
    flow_magic: MAGIC_FLOW,
    max_frame: MAX_FRAME,
    max_image_len: MAX_IMAGE_LEN,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowHeader {
    pub generation: Uuid,
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub image: Option<String>,
}

/// Encodes the initial control handshake frame (`CWP1 || generation || restricted`).
#[must_use]
pub fn encode_control_hello(generation: Uuid, restricted: bool) -> [u8; 21] {
    let mut frame = [0u8; 21];
    frame[..4].copy_from_slice(MAGIC_CONTROL);
    frame[4..20].copy_from_slice(generation.as_bytes());
    frame[20] = u8::from(restricted);
    frame
}

/// Encodes the activation control signal (`ACT1`).
#[must_use]
pub const fn encode_activate() -> [u8; 4] {
    *MAGIC_ACTIVATE
}

/// Encodes a `MAF1` managed flow attribution frame header.
pub fn encode_flow_header(
    generation: Uuid,
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
    image: Option<&str>,
) -> Result<Vec<u8>> {
    ensure!(
        matches!(protocol, PROTO_TCP | PROTO_UDP),
        "Unsupported capture flow protocol {protocol}"
    );
    let image = image.unwrap_or_default().as_bytes();
    ensure!(image.len() <= MAX_IMAGE_LEN, "Capture image is too large");
    let mut frame = Vec::with_capacity(4 + 16 + 1 + 2 * 19 + 4 + image.len());
    frame.extend_from_slice(MAGIC_FLOW);
    frame.extend_from_slice(generation.as_bytes());
    frame.push(protocol);
    for address in [source, destination] {
        match address {
            SocketAddr::V4(ip) => {
                frame.push(4);
                frame.extend_from_slice(&ip.ip().octets());
            }
            SocketAddr::V6(ip) => {
                frame.push(6);
                frame.extend_from_slice(&ip.ip().octets());
            }
        }
        frame.extend_from_slice(&address.port().to_be_bytes());
    }
    frame.extend_from_slice(&u32::try_from(image.len())?.to_be_bytes());
    frame.extend_from_slice(image);
    Ok(frame)
}

/// Decodes and validates a complete `MAF1` managed flow attribution header.
pub fn decode_flow_header(frame: &[u8]) -> Result<FlowHeader> {
    let mut cursor = frame;
    ensure!(
        cursor.get(..4) == Some(MAGIC_FLOW.as_slice()),
        "Invalid capture flow header magic"
    );
    cursor = &cursor[4..];
    let generation_bytes: [u8; 16] = take(&mut cursor, 16)
        .context("Truncated capture generation")?
        .try_into()?;
    let generation = Uuid::from_bytes(generation_bytes);
    let protocol = take(&mut cursor, 1).context("Truncated capture protocol")?[0];
    ensure!(
        matches!(protocol, PROTO_TCP | PROTO_UDP),
        "Unsupported capture flow protocol {protocol}"
    );
    let source = take_addr(&mut cursor)?;
    let destination = take_addr(&mut cursor)?;
    let image_len_bytes: [u8; 4] = take(&mut cursor, 4)
        .context("Truncated capture image length")?
        .try_into()?;
    let image_len = usize::try_from(u32::from_be_bytes(image_len_bytes))?;
    ensure!(image_len <= MAX_IMAGE_LEN, "Capture image is too large");
    ensure!(
        cursor.len() == image_len,
        "Capture image length does not match frame size"
    );
    let image = if image_len == 0 {
        None
    } else {
        Some(
            std::str::from_utf8(cursor)
                .context("Capture image path is not valid UTF-8")?
                .to_owned(),
        )
    };
    Ok(FlowHeader {
        generation,
        protocol,
        source,
        destination,
        image,
    })
}

fn take<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = cursor.split_at_checked(len)?;
    *cursor = tail;
    Some(head)
}

fn take_addr(cursor: &mut &[u8]) -> Result<SocketAddr> {
    let family = take(cursor, 1).context("Truncated capture address family")?[0];
    let ip = match family {
        4 => {
            let bytes: [u8; 4] = take(cursor, 4)
                .context("Truncated capture IPv4 address")?
                .try_into()?;
            IpAddr::V4(Ipv4Addr::from(bytes))
        }
        6 => {
            let bytes: [u8; 16] = take(cursor, 16)
                .context("Truncated capture IPv6 address")?
                .try_into()?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        other => bail!("Unsupported capture address family {other}"),
    };
    let port_bytes: [u8; 2] = take(cursor, 2)
        .context("Truncated capture port")?
        .try_into()?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port_bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_hello_and_activate_frames_match_wire_contract() {
        let generation = Uuid::from_u128(0x01020304_0506_0708_090a_0b0c0d0e0f10);
        let restricted = encode_control_hello(generation, true);
        assert_eq!(&restricted[..4], b"CWP1");
        assert_eq!(&restricted[4..20], generation.as_bytes());
        assert_eq!(restricted[20], 1);

        let unrestricted = encode_control_hello(generation, false);
        assert_eq!(unrestricted[20], 0);
        assert_eq!(&encode_activate(), b"ACT1");
    }

    #[test]
    fn flow_header_round_trips_tcp_v4_and_udp_v6() {
        let generation = Uuid::from_u128(0x11121314_1516_1718_191a_1b1c1d1e1f20);
        let v4_frame = encode_flow_header(
            generation,
            PROTO_TCP,
            "127.0.0.1:51234".parse().unwrap(),
            "93.184.216.34:443".parse().unwrap(),
            Some(r"C:\Program Files\Example\app.exe"),
        )
        .unwrap();
        assert_eq!(
            decode_flow_header(&v4_frame).unwrap(),
            FlowHeader {
                generation,
                protocol: PROTO_TCP,
                source: "127.0.0.1:51234".parse().unwrap(),
                destination: "93.184.216.34:443".parse().unwrap(),
                image: Some(r"C:\Program Files\Example\app.exe".into()),
            }
        );

        let v6_frame = encode_flow_header(
            generation,
            PROTO_UDP,
            "[::1]:5353".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(
            decode_flow_header(&v6_frame).unwrap(),
            FlowHeader {
                generation,
                protocol: PROTO_UDP,
                source: "[::1]:5353".parse().unwrap(),
                destination: "[2001:db8::1]:443".parse().unwrap(),
                image: None,
            }
        );
    }

    #[test]
    fn flow_header_rejects_oversized_image_and_malformed_frames() {
        let generation = Uuid::nil();
        let oversized = "a".repeat(MAX_IMAGE_LEN + 1);
        assert!(
            encode_flow_header(
                generation,
                PROTO_TCP,
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:2".parse().unwrap(),
                Some(&oversized),
            )
            .is_err()
        );

        let mut valid = encode_flow_header(
            generation,
            PROTO_TCP,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            Some("/usr/bin/curl"),
        )
        .unwrap();
        valid[0] = b'X';
        assert!(decode_flow_header(&valid).is_err());

        valid[0] = b'M';
        valid[20] = 99;
        assert!(decode_flow_header(&valid).is_err());

        let mut truncated = valid[..valid.len() - 1].to_vec();
        truncated[20] = PROTO_TCP;
        assert!(decode_flow_header(&truncated).is_err());
    }

    #[test]
    fn windows_and_unix_contracts_match_meow_bridge_env_and_framing() {
        assert_eq!(
            CAPTURE_WIRE_CONTRACT.instance_env,
            "MEOW_CLASH_CAPTURE_INSTANCE"
        );
        assert_eq!(
            UNIX_CAPTURE_WIRE_CONTRACT.socket_env,
            "MEOW_CLASH_CAPTURE_SOCKET"
        );
        assert_eq!(
            UNIX_CAPTURE_WIRE_CONTRACT.peer_pid_env,
            "MEOW_CLASH_CAPTURE_PEER_PID"
        );
        assert_eq!(
            CAPTURE_WIRE_CONTRACT.control_magic,
            UNIX_CAPTURE_WIRE_CONTRACT.control_magic
        );
        assert_eq!(
            CAPTURE_WIRE_CONTRACT.activate_magic,
            UNIX_CAPTURE_WIRE_CONTRACT.activate_magic
        );
        assert_eq!(
            CAPTURE_WIRE_CONTRACT.flow_magic,
            UNIX_CAPTURE_WIRE_CONTRACT.flow_magic
        );
        assert_eq!(
            CAPTURE_WIRE_CONTRACT.max_frame,
            UNIX_CAPTURE_WIRE_CONTRACT.max_frame
        );
        assert_eq!(
            CAPTURE_WIRE_CONTRACT.max_image_len,
            UNIX_CAPTURE_WIRE_CONTRACT.max_image_len
        );
    }
}
