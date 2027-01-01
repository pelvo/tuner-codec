//! MPEG-2 transport-stream packet parsing and framing.
//!
//! Semantics are pinned exactly to the wire format, so the implementation can
//! be differentially tested against a recorded capture.
//!
//! This module is platform-neutral: no OS APIs, no allocation beyond the
//! payload/buffer vectors, so it compiles unchanged for the Linux port.

use std::fmt;

use crate::pes::{TransportStreamPacketView, transport_stream_packet_view};

/// Errors raised while decoding a single 188-byte transport packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportStreamPacketError {
    /// Input slice length was not [`TransportStreamPacket::BYTE_COUNT`].
    InvalidPacketLength(usize),
    /// First byte was not [`TransportStreamPacket::SYNC_BYTE`] (`0x47`).
    InvalidSyncByte(u8),
    /// `adaptation_field_control` had the reserved value `0`.
    ReservedAdaptationFieldControl,
    /// `adaptation_field_length` extended past the end of the 188-byte packet.
    AdaptationFieldTooLarge(usize),
}

impl fmt::Display for TransportStreamPacketError {
    #[cold]
    #[optimize(size)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPacketLength(length) => write!(
                formatter,
                "invalid transport-stream packet length {length} (expected {})",
                TransportStreamPacket::BYTE_COUNT
            ),
            Self::InvalidSyncByte(byte) => write!(
                formatter,
                "invalid transport-stream sync byte 0x{byte:02x} (expected 0x{:02x})",
                TransportStreamPacket::SYNC_BYTE
            ),
            Self::ReservedAdaptationFieldControl => {
                formatter.write_str("reserved adaptation field control value 0")
            }
            Self::AdaptationFieldTooLarge(length) => {
                write!(formatter, "adaptation field length {length} exceeds packet")
            }
        }
    }
}

impl std::error::Error for TransportStreamPacketError {}

/// A decoded transport-stream packet header plus its payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "fields mirror the ISO/IEC 13818-1 TS packet header flags directly"
)]
pub struct TransportStreamPacket {
    /// `transport_error_indicator` bit from header byte 1.
    pub transport_error_indicator: bool,
    /// `payload_unit_start_indicator` bit from header byte 1.
    pub payload_unit_start_indicator: bool,
    /// `transport_priority` bit from header byte 1.
    pub transport_priority: bool,
    /// 13-bit packet identifier (PID).
    pub packet_identifier: u16,
    /// 2-bit `transport_scrambling_control` field.
    pub scrambling_control: u8,
    /// 4-bit `continuity_counter` field.
    pub continuity_counter: u8,
    /// Whether an adaptation field is present (`adaptation_field_control & 2 != 0`).
    pub has_adaptation_field: bool,
    /// Whether a payload is present (`adaptation_field_control & 1 != 0`).
    pub has_payload: bool,
    /// Payload bytes following the header and any adaptation field.
    pub payload: Vec<u8>,
}

impl TransportStreamPacket {
    /// Fixed byte length of one MPEG-TS packet.
    pub const BYTE_COUNT: usize = 188;
    /// Leading MPEG-TS sync byte (`0x47`).
    pub const SYNC_BYTE: u8 = 0x47;

    /// Decodes one packet. `bytes` must be exactly [`Self::BYTE_COUNT`] long.
    ///
    /// # Errors
    ///
    /// Returns [`TransportStreamPacketError::InvalidPacketLength`] when `bytes`
    /// is not 188 bytes long, [`TransportStreamPacketError::InvalidSyncByte`]
    /// when `bytes[0] != 0x47`,
    /// [`TransportStreamPacketError::ReservedAdaptationFieldControl`] when the
    /// adaptation field control bits are `0`, or
    /// [`TransportStreamPacketError::AdaptationFieldTooLarge`] when the
    /// adaptation field overflows the packet.
    #[inline]
    #[optimize(speed)]
    pub fn parse(bytes: &[u8]) -> Result<Self, TransportStreamPacketError> {
        if bytes.len() != Self::BYTE_COUNT {
            std::hint::cold_path();
            return Err(TransportStreamPacketError::InvalidPacketLength(bytes.len()));
        }
        if bytes[0] != Self::SYNC_BYTE {
            std::hint::cold_path();
            return Err(TransportStreamPacketError::InvalidSyncByte(bytes[0]));
        }

        let adaptation_field_control = (bytes[3] >> 4) & 0x03;
        if adaptation_field_control == 0 {
            std::hint::cold_path();
            return Err(TransportStreamPacketError::ReservedAdaptationFieldControl);
        }
        let has_adaptation_field = adaptation_field_control & 0x02 != 0;
        let has_payload = adaptation_field_control & 0x01 != 0;

        let mut payload_offset = 4usize;
        if has_adaptation_field {
            let adaptation_field_length = usize::from(bytes[4]);
            let next_offset = 5 + adaptation_field_length;
            if next_offset > Self::BYTE_COUNT {
                std::hint::cold_path();
                return Err(TransportStreamPacketError::AdaptationFieldTooLarge(
                    adaptation_field_length,
                ));
            }
            payload_offset = next_offset;
        }

        Ok(Self {
            transport_error_indicator: bytes[1] & 0x80 != 0,
            payload_unit_start_indicator: bytes[1] & 0x40 != 0,
            transport_priority: bytes[1] & 0x20 != 0,
            packet_identifier: (u16::from(bytes[1] & 0x1F) << 8) | u16::from(bytes[2]),
            scrambling_control: bytes[3] >> 6,
            continuity_counter: bytes[3] & 0x0F,
            has_adaptation_field,
            has_payload,
            payload: if has_payload {
                bytes[payload_offset..].to_vec()
            } else {
                Vec::new()
            },
        })
    }
}

/// Errors raised by the framer when its bounded buffer would be exceeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportStreamFramerError {
    /// Appending the chunk would exceed [`TransportStreamFramer::MAXIMUM_INPUT_BYTE_COUNT`].
    InputTooLarge {
        /// Configured buffer capacity in bytes.
        maximum: usize,
        /// Combined byte count that was rejected (saturating on overflow).
        actual: usize,
    },
}

impl fmt::Display for TransportStreamFramerError {
    #[cold]
    #[optimize(size)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { maximum, actual } => write!(
                formatter,
                "transport-stream framer input size {actual} exceeds maximum {maximum} bytes"
            ),
        }
    }
}

impl std::error::Error for TransportStreamFramerError {}

/// Re-synchronizing framer that turns an arbitrary byte stream into packets.
///
/// The buffer is bounded so a desynchronized feed cannot grow without limit.
#[derive(Debug, Default)]
pub struct TransportStreamFramer {
    buffered_bytes: Vec<u8>,
    pos: usize,
}

impl TransportStreamFramer {
    /// Maximum buffered input size before [`Self::append`] rejects further data.
    pub const MAXIMUM_INPUT_BYTE_COUNT: usize = TransportStreamPacket::BYTE_COUNT * 1_024;
    const COMPACT_THRESHOLD: usize = 16 * 1_024;

    /// Creates an empty transport-stream framer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `bytes` and drains every complete, synchronized packet.
    ///
    /// # Errors
    ///
    /// Returns [`TransportStreamFramerError::InputTooLarge`] when buffering
    /// `bytes` would exceed [`Self::MAXIMUM_INPUT_BYTE_COUNT`].
    #[optimize(speed)]
    pub fn append(
        &mut self,
        bytes: &[u8],
    ) -> Result<Vec<TransportStreamPacket>, TransportStreamFramerError> {
        let combined = self.checked_combined_len(bytes.len())?;
        let mut packets = Vec::with_capacity(combined / TransportStreamPacket::BYTE_COUNT);
        self.append_synchronized(bytes, |raw| {
            if let Ok(packet) = TransportStreamPacket::parse(raw) {
                packets.push(packet);
            }
        });
        Ok(packets)
    }

    /// Appends `bytes` and delivers each complete, synchronized packet as a
    /// borrowed view without allocating per-packet payload vectors.
    ///
    /// # Errors
    ///
    /// Returns [`TransportStreamFramerError::InputTooLarge`] when buffering
    /// `bytes` would exceed [`Self::MAXIMUM_INPUT_BYTE_COUNT`].
    #[optimize(speed)]
    pub fn append_views(
        &mut self,
        bytes: &[u8],
        mut on_packet: impl FnMut(TransportStreamPacketView<'_>),
    ) -> Result<(), TransportStreamFramerError> {
        self.checked_combined_len(bytes.len())?;
        self.append_synchronized(bytes, |raw| {
            if let Some(view) = transport_stream_packet_view(raw) {
                on_packet(view);
            }
        });
        Ok(())
    }

    #[inline]
    fn checked_combined_len(
        &self,
        incoming_len: usize,
    ) -> Result<usize, TransportStreamFramerError> {
        let unread = self.buffered_bytes.len() - self.pos;
        let Some(combined) = unread.checked_add(incoming_len) else {
            std::hint::cold_path();
            return Err(TransportStreamFramerError::InputTooLarge {
                maximum: Self::MAXIMUM_INPUT_BYTE_COUNT,
                actual: usize::MAX,
            });
        };
        if incoming_len > Self::MAXIMUM_INPUT_BYTE_COUNT
            || combined > Self::MAXIMUM_INPUT_BYTE_COUNT
        {
            std::hint::cold_path();
            return Err(TransportStreamFramerError::InputTooLarge {
                maximum: Self::MAXIMUM_INPUT_BYTE_COUNT,
                actual: combined,
            });
        }
        Ok(combined)
    }

    #[optimize(speed)]
    fn append_synchronized(&mut self, bytes: &[u8], on_packet: impl FnMut(&[u8])) {
        let unread = self.buffered_bytes.len() - self.pos;
        if unread == 0 {
            let consumed = Self::drain_synchronized_slice(bytes, on_packet);
            if consumed < bytes.len() {
                self.buffered_bytes.clear();
                self.pos = 0;
                self.buffered_bytes.extend_from_slice(&bytes[consumed..]);
            }
            return;
        }

        if self.pos > 0
            && self.buffered_bytes.len().saturating_add(bytes.len())
                > Self::MAXIMUM_INPUT_BYTE_COUNT
        {
            self.compact();
        }
        self.buffered_bytes.extend_from_slice(bytes);
        let consumed_rel =
            Self::drain_synchronized_slice(&self.buffered_bytes[self.pos..], on_packet);
        self.pos += consumed_rel;

        if self.pos == self.buffered_bytes.len() {
            self.buffered_bytes.clear();
            self.pos = 0;
        } else if self.pos >= Self::COMPACT_THRESHOLD {
            self.compact();
        }
    }

    #[optimize(speed)]
    fn drain_synchronized_slice(source: &[u8], mut on_packet: impl FnMut(&[u8])) -> usize {
        let mut consumed = 0usize;
        while source.len() - consumed >= TransportStreamPacket::BYTE_COUNT {
            let remaining = source.len() - consumed;
            let aligned = source[consumed] == TransportStreamPacket::SYNC_BYTE
                && (remaining == TransportStreamPacket::BYTE_COUNT
                    || source[consumed + TransportStreamPacket::BYTE_COUNT]
                        == TransportStreamPacket::SYNC_BYTE);
            if !aligned {
                std::hint::cold_path();
                let Some(offset) = Self::find_synchronized_packet_offset(source, consumed) else {
                    return Self::possible_packet_prefix_offset(source, consumed);
                };
                consumed = offset;
                if source.len() - consumed < TransportStreamPacket::BYTE_COUNT {
                    break;
                }
            }
            let end = consumed + TransportStreamPacket::BYTE_COUNT;
            on_packet(&source[consumed..end]);
            consumed = end;
        }
        consumed
    }

    fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        if self.pos >= self.buffered_bytes.len() {
            self.buffered_bytes.clear();
        } else {
            self.buffered_bytes.drain(..self.pos);
        }
        self.pos = 0;
    }

    #[cold]
    #[inline(never)]
    fn find_synchronized_packet_offset(source: &[u8], start_offset: usize) -> Option<usize> {
        let mut cursor = start_offset;
        while let Some(rel) = source[cursor..]
            .iter()
            .position(|&byte| byte == TransportStreamPacket::SYNC_BYTE)
        {
            let offset = cursor + rel;
            let next_offset = offset + TransportStreamPacket::BYTE_COUNT;
            if (offset == start_offset
                && source.len() - start_offset == TransportStreamPacket::BYTE_COUNT)
                || (next_offset < source.len()
                    && source[next_offset] == TransportStreamPacket::SYNC_BYTE)
            {
                return Some(offset);
            }
            cursor = offset + 1;
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn possible_packet_prefix_offset(source: &[u8], start_offset: usize) -> usize {
        source[start_offset..]
            .iter()
            .rposition(|&byte| byte == TransportStreamPacket::SYNC_BYTE)
            .map_or(source.len(), |rel| start_offset + rel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(pid: u16, adaptation_field_control: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; TransportStreamPacket::BYTE_COUNT];
        bytes[0] = TransportStreamPacket::SYNC_BYTE;
        bytes[1] = ((pid >> 8) & 0x1F) as u8;
        bytes[2] = (pid & 0xFF) as u8;
        bytes[3] = (adaptation_field_control & 0x03) << 4;
        bytes
    }

    #[test]
    fn parses_header_fields() {
        let mut bytes = packet(0x0100, 0x01);
        bytes[1] |= 0xE0;
        bytes[3] |= 0xC0 | 0x0B;

        let parsed = TransportStreamPacket::parse(&bytes).unwrap();

        assert!(parsed.transport_error_indicator);
        assert!(parsed.payload_unit_start_indicator);
        assert!(parsed.transport_priority);
        assert_eq!(parsed.packet_identifier, 0x0100);
        assert_eq!(parsed.scrambling_control, 3);
        assert_eq!(parsed.continuity_counter, 11);
        assert!(!parsed.has_adaptation_field);
        assert!(parsed.has_payload);
        assert_eq!(parsed.payload.len(), 184);
    }

    #[test]
    fn rejects_wrong_length() {
        let error = TransportStreamPacket::parse(&[0x47; 187]).unwrap_err();
        assert_eq!(error, TransportStreamPacketError::InvalidPacketLength(187));
        assert!(error.to_string().contains("187"));
    }

    #[test]
    fn rejects_bad_sync_byte() {
        let mut bytes = packet(0x0100, 0x01);
        bytes[0] = 0x46;
        let error = TransportStreamPacket::parse(&bytes).unwrap_err();
        assert_eq!(error, TransportStreamPacketError::InvalidSyncByte(0x46));
        assert!(error.to_string().contains("0x46"));
    }

    #[test]
    fn rejects_reserved_adaptation_field_control() {
        let error = TransportStreamPacket::parse(&packet(0x0100, 0x00)).unwrap_err();
        assert_eq!(
            error,
            TransportStreamPacketError::ReservedAdaptationFieldControl
        );
        assert!(error.to_string().contains("reserved"));
    }

    #[test]
    fn rejects_oversized_adaptation_field() {
        let mut bytes = packet(0x0100, 0x03);
        bytes[4] = 200;
        let error = TransportStreamPacket::parse(&bytes).unwrap_err();
        assert_eq!(
            error,
            TransportStreamPacketError::AdaptationFieldTooLarge(200)
        );
        assert!(error.to_string().contains("200"));
    }

    #[test]
    fn adaptation_only_packet_has_no_payload() {
        let mut bytes = packet(0x0100, 0x02);
        bytes[4] = 10;
        let parsed = TransportStreamPacket::parse(&bytes).unwrap();
        assert!(parsed.has_adaptation_field);
        assert!(!parsed.has_payload);
        assert_eq!(parsed.payload, Vec::<u8>::new());
    }

    #[test]
    fn framer_drains_whole_packets_and_keeps_remainder() {
        let mut framer = TransportStreamFramer::new();
        let mut feed = packet(0x0100, 0x01);
        feed.extend_from_slice(&packet(0x0101, 0x01));
        feed.extend_from_slice(&[0x47, 0x00]);

        let packets = framer.append(&feed).unwrap();

        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].packet_identifier, 0x0100);
        assert_eq!(packets[1].packet_identifier, 0x0101);
    }

    #[test]
    fn framer_resynchronizes_after_leading_garbage() {
        let mut framer = TransportStreamFramer::new();
        let mut feed = vec![0xFFu8; 7];
        feed.extend_from_slice(&packet(0x0160, 0x01));
        feed.extend_from_slice(&packet(0x0160, 0x01));

        let packets = framer.append(&feed).unwrap();

        assert_eq!(packets.len(), 2);
        assert!(packets.iter().all(|p| p.packet_identifier == 0x0160));
    }

    #[test]
    fn framer_rejects_input_beyond_its_bound() {
        let mut framer = TransportStreamFramer::new();
        let oversized = vec![0u8; TransportStreamFramer::MAXIMUM_INPUT_BYTE_COUNT + 1];

        let error = framer.append(&oversized).unwrap_err();
        assert_eq!(
            error,
            TransportStreamFramerError::InputTooLarge {
                maximum: 192_512,
                actual: TransportStreamFramer::MAXIMUM_INPUT_BYTE_COUNT + 1,
            }
        );
        assert!(error.to_string().contains("192512"));
    }

    #[test]
    fn framer_accepts_input_across_multiple_appends() {
        let mut framer = TransportStreamFramer::new();
        let one = packet(0x1FFF, 0x01);

        assert_eq!(framer.append(&one[..100]).unwrap().len(), 0);
        let mut rest = one[100..].to_vec();
        rest.extend_from_slice(&packet(0x1FFF, 0x01));
        let packets = framer.append(&rest).unwrap();

        assert_eq!(packets.len(), 2);
    }

    #[test]
    fn framer_compacts_cursor_past_threshold_without_losing_alignment() {
        let mut framer = TransportStreamFramer::new();
        let mut total = 0usize;
        let mut chunk = Vec::with_capacity(TransportStreamPacket::BYTE_COUNT * 2);
        for index in 0..120u16 {
            let p = packet(0x0100 + (index & 0x0F), 0x01);
            chunk.clear();
            if index == 0 {
                chunk.extend_from_slice(&p);
            } else {
                chunk.extend_from_slice(&p[2..]);
            }
            chunk.extend_from_slice(&[0x47, 0x00]);
            total += framer.append(&chunk).unwrap().len();
        }
        assert_eq!(total, 120);
        assert!(framer.pos < TransportStreamFramer::COMPACT_THRESHOLD);
    }

    #[test]
    fn framer_append_views_matches_append_across_resync_splits_and_invalid_packets() {
        let mut feed = vec![0xAAu8; 9];

        let mut p1 = packet(0x0100, 0x01);
        p1[1] |= 0x40;
        p1[3] |= 0x05;
        p1[4..8].copy_from_slice(&[0x10, 0x20, 0x30, 0x40]);
        feed.extend_from_slice(&p1);

        let reserved_afc = packet(0x0101, 0x00);
        feed.extend_from_slice(&reserved_afc);

        let mut af_only = packet(0x0102, 0x02);
        af_only[4] = 12;
        feed.extend_from_slice(&af_only);

        let mut oversized_af = packet(0x0103, 0x03);
        oversized_af[4] = 200;
        feed.extend_from_slice(&oversized_af);

        let mut p2 = packet(0x0104, 0x03);
        p2[3] |= 0x80 | 0x0A;
        p2[4] = 3;
        p2[8..12].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        feed.extend_from_slice(&p2);

        let mut owned_framer = TransportStreamFramer::new();
        let mut view_framer = TransportStreamFramer::new();
        let mut owned_packets = Vec::new();
        let mut seen_views = Vec::new();

        for chunk in feed.chunks(113) {
            owned_packets.extend(owned_framer.append(chunk).unwrap());
            view_framer
                .append_views(chunk, |view| {
                    seen_views.push((
                        view.transport_error_indicator,
                        view.payload_unit_start_indicator,
                        view.packet_identifier,
                        view.scrambling_control,
                        view.continuity_counter,
                        view.has_payload,
                        view.payload.to_vec(),
                    ));
                })
                .unwrap();
        }

        let expected: Vec<_> = owned_packets
            .iter()
            .map(|p| {
                (
                    p.transport_error_indicator,
                    p.payload_unit_start_indicator,
                    p.packet_identifier,
                    p.scrambling_control,
                    p.continuity_counter,
                    p.has_payload,
                    p.payload.clone(),
                )
            })
            .collect();
        assert_eq!(seen_views.len(), 3);
        assert_eq!(seen_views, expected);
    }

    #[test]
    fn framer_append_views_rejects_oversized_input() {
        let mut framer = TransportStreamFramer::new();
        let oversized = vec![0u8; TransportStreamFramer::MAXIMUM_INPUT_BYTE_COUNT + 1];
        let mut count = 0usize;

        let error = framer.append_views(&oversized, |_| count += 1).unwrap_err();
        assert_eq!(count, 0);
        assert_eq!(
            error,
            TransportStreamFramerError::InputTooLarge {
                maximum: TransportStreamFramer::MAXIMUM_INPUT_BYTE_COUNT,
                actual: TransportStreamFramer::MAXIMUM_INPUT_BYTE_COUNT + 1,
            }
        );
    }
}
