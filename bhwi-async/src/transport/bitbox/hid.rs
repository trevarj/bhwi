use crate::{
    ErrorKind, Transport,
    transport::{Channel, io_error_kind},
};
use async_trait::async_trait;

pub use bhwi::bitbox::{
    BITBOX02_HID_USAGE_PAGE, BITBOX02_PID, BITBOX02_PRODUCT_STRINGS, BITBOX02_VID,
};
use bhwi::device::DeviceId;
use bitbox_api::{
    communication::{
        FIRMWARE_CMD, HWW_REQ_RETRY, HwwStatus, encode_hww_request, parse_hww_response,
    },
    u2fframing::{MAX_LEN, U2fHid},
};

/// BitBox02 USB matching information and the default simulator endpoint.
pub const BITBOX02_DEVICE_ID: DeviceId = DeviceId::new(BITBOX02_VID)
    .with_pid(BITBOX02_PID)
    .with_emulator_path("tcp:127.0.0.1:15423");

const HID_PACKET_LEN: usize = 64;

/// A BitBox02 HID framing or channel failure.
#[derive(Debug, thiserror::Error)]
pub enum BitBoxHIDError {
    /// A short transfer or unexpected firmware response.
    #[error("communication error: {0}")]
    Comm(
        /// The communication failure description.
        &'static str,
    ),
    /// The device rejected the request.
    #[error("device NACK")]
    Nack,
    /// The device reported that it is busy.
    #[error("device busy")]
    Busy,
    /// U2F message encoding or decoding failed.
    #[error("U2F framing error")]
    U2f,
    /// A channel write failed.
    #[error("HID write error: {0}")]
    Write(
        /// The channel write error.
        std::io::Error,
    ),
    /// A channel read failed, including a short report.
    #[error("HID read error: {0}")]
    Read(
        /// The channel read error.
        std::io::Error,
    ),
}

/// BitBox02 firmware exchanges over 64-byte U2F-style HID reports.
///
/// Polls firmware `NOTREADY` replies until a final response, with no adapter
/// timeout. Channel timeouts are caller-provided.
pub struct BitBoxTransportHID<C> {
    channel: C,
    u2f: U2fHid,
}

impl<C> BitBoxTransportHID<C> {
    /// Creates a firmware framing adapter without contacting the device.
    pub fn new(channel: C) -> Self {
        Self {
            channel,
            u2f: U2fHid::new(FIRMWARE_CMD),
        }
    }
}

impl<C: Channel> BitBoxTransportHID<C> {
    async fn write_frame(&self, msg: &[u8]) -> Result<(), BitBoxHIDError> {
        let mut buf = vec![0u8; MAX_LEN];
        let size = self
            .u2f
            .encode(msg, &mut buf)
            .map_err(|_| BitBoxHIDError::U2f)?;
        for chunk in buf[..size].chunks(HID_PACKET_LEN) {
            let sent = self
                .channel
                .send(chunk)
                .await
                .map_err(BitBoxHIDError::Write)?;
            if sent < chunk.len() {
                return Err(BitBoxHIDError::Comm("short write"));
            }
        }
        Ok(())
    }

    async fn read_report(&mut self, buf: &mut [u8]) -> Result<(), BitBoxHIDError> {
        let read = self
            .channel
            .receive(buf)
            .await
            .map_err(BitBoxHIDError::Read)?;
        if read != HID_PACKET_LEN {
            return Err(BitBoxHIDError::Read(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short read",
            )));
        }
        Ok(())
    }

    async fn read_frame(&mut self) -> Result<Vec<u8>, BitBoxHIDError> {
        let mut buf = vec![0u8; HID_PACKET_LEN];
        self.read_report(&mut buf).await?;
        loop {
            if let Some(payload) = self.u2f.decode(&buf).map_err(|_| BitBoxHIDError::U2f)? {
                return Ok(payload);
            }
            let len = buf.len();
            buf.resize(len + HID_PACKET_LEN, 0);
            self.read_report(&mut buf[len..]).await?;
        }
    }

    async fn query_raw(&mut self, msg: &[u8]) -> Result<Vec<u8>, BitBoxHIDError> {
        self.write_frame(msg).await?;
        self.read_frame().await
    }
}

#[async_trait(?Send)]
impl<C: Channel> Transport for BitBoxTransportHID<C> {
    type Error = BitBoxHIDError;

    async fn exchange(&mut self, request: &[u8], _encrypted: bool) -> Result<Vec<u8>, Self::Error> {
        let mut response = {
            let mut framed = vec![0; request.len().saturating_add(1).min(MAX_LEN)];
            let len = encode_hww_request(request, &mut framed).map_err(|_| BitBoxHIDError::U2f)?;
            self.query_raw(&framed[..len]).await?
        };
        loop {
            match parse_hww_response(&response)
                .map_err(|_| BitBoxHIDError::Comm("unexpected HWW response"))?
            {
                HwwStatus::Ack(_) => {
                    response.remove(0);
                    return Ok(response);
                }
                HwwStatus::Busy => return Err(BitBoxHIDError::Busy),
                HwwStatus::Nack => return Err(BitBoxHIDError::Nack),
                HwwStatus::NotReady => {
                    response = self.query_raw(&[HWW_REQ_RETRY]).await?;
                }
            }
        }
    }

    fn is_post_write_disconnect(&self, error: &Self::Error) -> bool {
        matches!(error, BitBoxHIDError::Read(_))
    }

    fn error_kind(&self, error: &Self::Error) -> ErrorKind {
        match error {
            BitBoxHIDError::Write(error) | BitBoxHIDError::Read(error) => io_error_kind(error),
            BitBoxHIDError::Comm(_)
            | BitBoxHIDError::Nack
            | BitBoxHIDError::Busy
            | BitBoxHIDError::U2f => ErrorKind::Transport,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use std::{cell::RefCell, collections::VecDeque, io};

    #[derive(Default)]
    struct ScriptedChannel {
        reads: VecDeque<Vec<u8>>,
        writes: RefCell<Vec<Vec<u8>>>,
    }

    #[async_trait(?Send)]
    impl Channel for ScriptedChannel {
        async fn send(&self, data: &[u8]) -> Result<usize, io::Error> {
            self.writes.borrow_mut().push(data.to_vec());
            Ok(data.len())
        }

        async fn receive(&mut self, data: &mut [u8]) -> Result<usize, io::Error> {
            let report = self.reads.pop_front().expect("unexpected HID read");
            data[..report.len()].copy_from_slice(&report);
            Ok(report.len())
        }
    }

    fn transport(
        reports: impl IntoIterator<Item = Vec<u8>>,
    ) -> BitBoxTransportHID<ScriptedChannel> {
        BitBoxTransportHID::new(ScriptedChannel {
            reads: reports.into_iter().collect(),
            ..Default::default()
        })
    }

    fn report(payload: &[u8]) -> Vec<u8> {
        let mut report = vec![0; HID_PACKET_LEN];
        report[..7].copy_from_slice(&[0xff, 0, 0xff, 0, 0xc1, 0, payload.len() as u8]);
        report[7..7 + payload.len()].copy_from_slice(payload);
        report
    }

    #[test]
    fn notready_polls_then_returns_ack_payload() {
        let mut hid = transport([report(&[1]), report(&[0, 0xab, 0xcd])]);
        assert_eq!(
            block_on(hid.exchange(&[0x42], false)).unwrap(),
            [0xab, 0xcd]
        );
        assert_eq!(
            hid.channel.writes.into_inner(),
            [report(&[0, 0x42]), report(&[1])]
        );
    }

    #[test]
    fn busy_nack_and_invalid_status_do_not_poll() {
        for response in [&[2][..], &[3], &[4], &[]] {
            let mut hid = transport([report(response)]);
            let error = block_on(hid.exchange(&[], false)).unwrap_err();
            match response {
                [2] => assert!(matches!(error, BitBoxHIDError::Busy)),
                [3] => assert!(matches!(error, BitBoxHIDError::Nack)),
                _ => assert!(matches!(
                    error,
                    BitBoxHIDError::Comm("unexpected HWW response")
                )),
            }
            assert_eq!(hid.channel.writes.into_inner(), [report(&[0])]);
        }
    }

    #[test]
    fn short_reports_are_read_errors_but_invalid_continuations_are_framing_errors() {
        let mut first = report(&[0; 57]);
        first[6] = 58;
        let mut short = transport([first.clone(), vec![0; 63]]);
        let error = block_on(short.exchange(&[], false)).unwrap_err();
        assert!(matches!(
            &error,
            BitBoxHIDError::Read(error) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(short.is_post_write_disconnect(&error));

        let mut bad_cid = vec![0; HID_PACKET_LEN];
        let mut bad_sequence = bad_cid.clone();
        bad_cid[..4].copy_from_slice(&[0xff, 0, 0xff, 1]);
        bad_sequence[..4].copy_from_slice(&first[..4]);
        bad_sequence[4] = 1;
        for continuation in [bad_cid, bad_sequence] {
            let mut hid = transport([first.clone(), continuation]);
            let error = block_on(hid.exchange(&[], false)).unwrap_err();
            assert!(matches!(error, BitBoxHIDError::U2f));
            assert!(!hid.is_post_write_disconnect(&error));
            assert_eq!(hid.error_kind(&error), ErrorKind::Transport);
        }
    }

    #[test]
    fn only_read_errors_are_post_write_disconnects() {
        let transport = BitBoxTransportHID::new(ScriptedChannel::default());
        assert!(
            transport.is_post_write_disconnect(&BitBoxHIDError::Read(std::io::Error::from(
                std::io::ErrorKind::TimedOut
            )))
        );
        assert!(
            !transport.is_post_write_disconnect(&BitBoxHIDError::Write(std::io::Error::from(
                std::io::ErrorKind::BrokenPipe
            )))
        );
        assert!(!transport.is_post_write_disconnect(&BitBoxHIDError::Nack));
    }
}
