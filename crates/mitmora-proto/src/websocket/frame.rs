//! WebSocket frames (RFC 6455 section 5).

use bytes::{Buf, Bytes, BytesMut};

use super::{close_code, protocol_error};
use crate::Error;

/// Largest payload of a control frame.
const MAX_CONTROL_PAYLOAD: usize = 125;

/// A frame opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    /// Continues a fragmented message.
    Continuation,
    /// First frame of a text message.
    Text,
    /// First frame of a binary message.
    Binary,
    /// Starts the closing handshake.
    Close,
    /// Keep-alive request.
    Ping,
    /// Keep-alive answer.
    Pong,
}

impl Opcode {
    fn from_bits(bits: u8) -> Option<Self> {
        Some(match bits {
            0x0 => Opcode::Continuation,
            0x1 => Opcode::Text,
            0x2 => Opcode::Binary,
            0x8 => Opcode::Close,
            0x9 => Opcode::Ping,
            0xA => Opcode::Pong,
            _ => return None,
        })
    }

    fn bits(self) -> u8 {
        match self {
            Opcode::Continuation => 0x0,
            Opcode::Text => 0x1,
            Opcode::Binary => 0x2,
            Opcode::Close => 0x8,
            Opcode::Ping => 0x9,
            Opcode::Pong => 0xA,
        }
    }

    /// Whether this is a control opcode (close, ping, pong).
    pub fn is_control(self) -> bool {
        matches!(self, Opcode::Close | Opcode::Ping | Opcode::Pong)
    }
}

/// A single frame, with its payload unmasked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Whether this is the last frame of its message.
    pub fin: bool,
    /// The RSV1 bit, which marks a compressed message under `permessage-deflate`.
    pub compressed: bool,
    /// The opcode.
    pub opcode: Opcode,
    /// The payload.
    pub payload: Bytes,
}

impl Frame {
    /// A final, uncompressed frame.
    pub fn new(opcode: Opcode, payload: impl Into<Bytes>) -> Self {
        Self {
            fin: true,
            compressed: false,
            opcode,
            payload: payload.into(),
        }
    }
}

/// Removes the next complete frame from `buf`, or returns `None` if more bytes are needed.
///
/// `masked` is whether the peer must mask its frames (clients must, servers must not).
/// Payloads above `max_payload` are rejected before they are buffered completely.
pub fn decode_frame(
    buf: &mut BytesMut,
    masked: bool,
    max_payload: usize,
) -> Result<Option<Frame>, Error> {
    let Some(header) = parse_header(buf)? else {
        return Ok(None);
    };
    if header.masked != masked {
        return Err(protocol_error(if masked {
            "client frames must be masked"
        } else {
            "server frames must not be masked"
        }));
    }
    let length = usize::try_from(header.length)
        .ok()
        .filter(|length| *length <= max_payload)
        .ok_or(Error::WebSocket {
            code: close_code::MESSAGE_TOO_BIG,
            message: "frame payload is too large",
        })?;
    let mask_len = if masked { 4 } else { 0 };
    if buf.len() < header.len + mask_len + length {
        return Ok(None);
    }
    buf.advance(header.len);
    let key = masked.then(|| {
        let key = [buf[0], buf[1], buf[2], buf[3]];
        buf.advance(4);
        key
    });
    let mut payload = buf.split_to(length);
    if let Some(key) = key {
        apply_mask(&mut payload, key);
    }
    Ok(Some(Frame {
        fin: header.fin,
        compressed: header.rsv1,
        opcode: header.opcode,
        payload: payload.freeze(),
    }))
}

/// Appends the encoded frame to `out`, masking the payload with `mask` if given.
pub fn encode_frame(frame: &Frame, mask: Option<[u8; 4]>, out: &mut Vec<u8>) {
    let fin = if frame.fin { 0x80 } else { 0 };
    let rsv1 = if frame.compressed { 0x40 } else { 0 };
    out.push(fin | rsv1 | frame.opcode.bits());
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    let length = frame.payload.len();
    match length {
        0..=125 => out.push(mask_bit | length as u8),
        126..=0xFFFF => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(length as u16).to_be_bytes());
        }
        _ => {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    let start = out.len();
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend_from_slice(&frame.payload);
            apply_mask(&mut out[start + 4..], key);
        }
        None => out.extend_from_slice(&frame.payload),
    }
}

/// The fixed part of a frame header.
struct Header {
    fin: bool,
    rsv1: bool,
    opcode: Opcode,
    masked: bool,
    length: u64,
    /// Header size without the masking key.
    len: usize,
}

fn parse_header(buf: &[u8]) -> Result<Option<Header>, Error> {
    let [first, second, ..] = *buf else {
        return Ok(None);
    };
    if first & 0x30 != 0 {
        return Err(protocol_error("reserved bits RSV2 and RSV3 must be zero"));
    }
    let opcode = Opcode::from_bits(first & 0x0F).ok_or(protocol_error("unknown opcode"))?;
    let fin = first & 0x80 != 0;
    let (length, len) = match second & 0x7F {
        126 => match buf.get(2..4) {
            Some(bytes) => (u64::from(u16::from_be_bytes([bytes[0], bytes[1]])), 4),
            None => return Ok(None),
        },
        127 => match buf.get(2..10).map(<[u8; 8]>::try_from) {
            Some(Ok(bytes)) => (u64::from_be_bytes(bytes), 10),
            _ => return Ok(None),
        },
        length => (u64::from(length), 2),
    };
    let minimal = match len {
        4 => length > 125,
        10 => length > 0xFFFF && length >> 63 == 0,
        _ => true,
    };
    if !minimal {
        return Err(protocol_error("payload length is not minimally encoded"));
    }
    if opcode.is_control() && (!fin || length > MAX_CONTROL_PAYLOAD as u64) {
        return Err(protocol_error("control frames must be final and short"));
    }
    Ok(Some(Header {
        fin,
        rsv1: first & 0x40 != 0,
        opcode,
        masked: second & 0x80 != 0,
        length,
        len,
    }))
}

fn apply_mask(payload: &mut [u8], key: [u8; 4]) {
    for (byte, mask) in payload.iter_mut().zip(key.iter().cycle()) {
        *byte ^= mask;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(frame: &Frame, mask: Option<[u8; 4]>) -> Frame {
        let mut out = Vec::new();
        encode_frame(frame, mask, &mut out);
        let mut buf = BytesMut::from(&out[..]);
        let decoded = decode_frame(&mut buf, mask.is_some(), usize::MAX)
            .unwrap()
            .unwrap();
        assert!(buf.is_empty());
        decoded
    }

    #[test]
    fn frames_roundtrip_with_every_length_encoding() {
        for length in [0, 125, 126, 0xFFFF, 0x10000] {
            let frame = Frame {
                fin: false,
                compressed: true,
                opcode: Opcode::Binary,
                payload: vec![7; length].into(),
            };
            assert_eq!(roundtrip(&frame, None), frame);
            assert_eq!(roundtrip(&frame, Some([1, 2, 3, 4])), frame);
        }
    }

    #[test]
    fn masked_client_frame_from_rfc_6455_decodes() {
        let mut buf = BytesMut::from(
            &[
                0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
            ][..],
        );
        let frame = decode_frame(&mut buf, true, 125).unwrap().unwrap();
        assert_eq!(frame, Frame::new(Opcode::Text, "Hello"));
    }

    #[test]
    fn partial_frames_wait_for_more_bytes() {
        let mut out = Vec::new();
        encode_frame(&Frame::new(Opcode::Binary, vec![1; 300]), None, &mut out);
        for end in 0..out.len() {
            let mut buf = BytesMut::from(&out[..end]);
            assert_eq!(decode_frame(&mut buf, false, usize::MAX).unwrap(), None);
            assert_eq!(buf.len(), end);
        }
    }

    #[test]
    fn invalid_frames_are_protocol_errors() {
        let cases: [&[u8]; 6] = [
            &[0x81, 0x80, 0, 0, 0, 0], // masked frame from a server
            &[0xA1, 0x00],             // RSV2 set
            &[0x83, 0x00],             // reserved opcode
            &[0x09, 0x00],             // fragmented ping
            &[0x89, 0x7E, 0x00, 0x7E], // ping with a 126 byte payload
            &[0x82, 0x7E, 0x00, 0x05], // non-minimal length
        ];
        for case in cases {
            let error = decode_frame(&mut BytesMut::from(case), false, usize::MAX).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::WebSocket {
                        code: close_code::PROTOCOL_ERROR,
                        ..
                    }
                ),
                "{case:?}: {error}"
            );
        }
    }

    #[test]
    fn oversized_payloads_are_rejected_from_the_header() {
        let mut buf = BytesMut::from(&[0x82, 0x7F, 0, 0, 0, 1, 0, 0, 0, 0][..]);
        let error = decode_frame(&mut buf, false, 1024).unwrap_err();
        assert!(matches!(
            error,
            Error::WebSocket {
                code: close_code::MESSAGE_TOO_BIG,
                ..
            }
        ));
    }
}
