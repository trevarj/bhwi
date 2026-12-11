use crate::{
    ErrorKind, Transport,
    transport::{Channel, io_error_kind},
};
use async_trait::async_trait;
use trezor_client::protocol::v1::{
    CodecError, FRAME_HEADER_LEN, REPORT_LEN as REPORT_SIZE, decode_into, encode_frame,
};

/// A Trezor-compatible report-framing or channel failure.
#[derive(Debug, thiserror::Error)]
pub enum TrezorTransportError {
    /// Invalid framing or an incomplete report transfer.
    #[error("communication error: {0}")]
    Comm(
        /// The framing failure description.
        &'static str,
    ),

    /// A channel I/O failure.
    #[error("IO error: {0}")]
    Io(
        /// The channel error.
        #[from]
        std::io::Error,
    ),
}

/// Trezor and KeepKey version-1 frames over 64-byte reports.
///
/// Sends logical frames as V1 reports. Responses retain the message header,
/// omit report padding, and reject declared payloads above 64 KiB. Channel
/// implementations supply timeouts; this adapter adds none.
///
/// Requests must contain a complete logical frame; bytes after its declared
/// payload are ignored.
pub struct TrezorTransport<C> {
    channel: C,
}

impl<C> TrezorTransport<C> {
    /// Creates a framing adapter without contacting the device.
    pub fn new(channel: C) -> Self {
        Self { channel }
    }
}

fn framing_error(error: CodecError) -> TrezorTransportError {
    let reason = match error {
        CodecError::InvalidFrameLength { .. } => "incomplete trezor frame",
        CodecError::InvalidHeader => "missing trezor frame magic",
        CodecError::ShortReport(_) => "could not read whole report",
        CodecError::PayloadTooLarge { .. } => "declared frame length too large",
        CodecError::OutOfMemory { .. } => "could not allocate trezor frame buffer",
    };
    TrezorTransportError::Comm(reason)
}

#[async_trait(?Send)]
impl<C: Channel> Transport for TrezorTransport<C> {
    type Error = TrezorTransportError;

    async fn exchange(&mut self, request: &[u8], _encrypted: bool) -> Result<Vec<u8>, Self::Error> {
        if request.len() < FRAME_HEADER_LEN {
            return Err(TrezorTransportError::Comm("incomplete trezor frame"));
        }
        let reports = match encode_frame(request) {
            Err(CodecError::InvalidFrameLength { len, expected }) if expected < len => {
                encode_frame(&request[..expected])
            }
            result => result,
        };
        for report in reports.map_err(framing_error)? {
            let size = self.channel.send(&report).await?;
            if size < report.len() {
                return Err(TrezorTransportError::Comm("could not send whole report"));
            }
        }

        let mut frame = Vec::new();
        let mut report = [0; REPORT_SIZE];
        loop {
            let read = self.channel.receive(&mut report).await?;
            if read != REPORT_SIZE {
                return Err(TrezorTransportError::Comm("could not read whole report"));
            }
            let complete = decode_into(&report, &mut frame).map_err(|error| match error {
                CodecError::InvalidHeader if report[0] != b'?' => {
                    TrezorTransportError::Comm("unexpected report prefix")
                }
                other => framing_error(other),
            })?;
            if complete {
                return Ok(frame);
            }
        }
    }

    fn error_kind(&self, error: &Self::Error) -> ErrorKind {
        match error {
            TrezorTransportError::Io(error) => io_error_kind(error),
            TrezorTransportError::Comm(_) => ErrorKind::Transport,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use std::{cell::RefCell, collections::VecDeque, io};
    use trezor_client::protocol::v1::MAX_PAYLOAD_LEN;

    // Independent wire fixtures keep this test meaningful if the vendor's framing changes.
    fn v1_frame(message_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = b"##".to_vec();
        frame.extend_from_slice(&message_type.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn reports_of(frame: &[u8]) -> VecDeque<[u8; REPORT_SIZE]> {
        frame
            .chunks(REPORT_SIZE - 1)
            .map(|chunk| {
                let mut report = [0; REPORT_SIZE];
                report[0] = 0x3f;
                report[1..1 + chunk.len()].copy_from_slice(chunk);
                report
            })
            .collect()
    }

    #[derive(Default)]
    struct MockChannel {
        sent: RefCell<VecDeque<[u8; REPORT_SIZE]>>,
        send_result: RefCell<Option<io::Result<usize>>>,
        to_receive: VecDeque<io::Result<Vec<u8>>>,
    }

    impl MockChannel {
        fn new(reports: VecDeque<[u8; REPORT_SIZE]>) -> Self {
            Self {
                to_receive: reports
                    .into_iter()
                    .map(|report| Ok(report.to_vec()))
                    .collect(),
                ..Self::default()
            }
        }
    }

    #[async_trait(?Send)]
    impl Channel for MockChannel {
        async fn send(&self, data: &[u8]) -> io::Result<usize> {
            self.sent.borrow_mut().push_back(data.try_into().unwrap());
            self.send_result
                .borrow_mut()
                .take()
                .unwrap_or(Ok(data.len()))
        }

        async fn receive(&mut self, data: &mut [u8]) -> io::Result<usize> {
            let report = self.to_receive.pop_front().expect("no report queued")?;
            data[..report.len()].copy_from_slice(&report);
            Ok(report.len())
        }
    }

    #[test]
    fn report_boundaries_and_raw_ids_round_trip() {
        for len in [0, 55, 56, 63, 64, 200, MAX_PAYLOAD_LEN] {
            let reply = v1_frame(80, &vec![0xab; len]);
            let request = v1_frame(81, &vec![0xcd; len]);
            let mut transport = TrezorTransport::new(MockChannel::new(reports_of(&reply)));
            let out = block_on(transport.exchange(&request, false)).unwrap();
            assert_eq!(out, reply, "payload length {len}");
            assert_eq!(
                transport.channel.sent.into_inner(),
                reports_of(&request),
                "payload length {len}",
            );
        }
    }

    #[test]
    fn only_the_declared_payload_is_transferred() {
        let request = v1_frame(29, b"");
        let mut padded_request = request.clone();
        padded_request.extend_from_slice(&[0xfe; REPORT_SIZE]);
        let reply = v1_frame(30, b"abc");
        let mut reports = reports_of(&reply);
        reports[0][1 + reply.len()..].fill(0xff);
        let mut transport = TrezorTransport::new(MockChannel::new(reports));
        let out = block_on(transport.exchange(&padded_request, false)).unwrap();
        assert_eq!(out, reply);
        assert_eq!(transport.channel.sent.into_inner(), reports_of(&request));
    }

    #[test]
    fn malformed_request_is_not_sent() {
        let mut transport = TrezorTransport::new(MockChannel::default());
        let request = v1_frame(29, b"x");
        let out = block_on(transport.exchange(&request[..FRAME_HEADER_LEN], false));
        assert!(matches!(
            out,
            Err(TrezorTransportError::Comm("incomplete trezor frame"))
        ));
        assert!(transport.channel.sent.borrow().is_empty());
    }

    fn assert_comm_error(channel: MockChannel, reason: &'static str) {
        let mut transport = TrezorTransport::new(channel);
        let error = block_on(transport.exchange(&v1_frame(29, b""), false)).unwrap_err();
        assert!(matches!(&error, TrezorTransportError::Comm(actual) if *actual == reason));
        assert_eq!(transport.error_kind(&error), ErrorKind::Transport);
    }

    #[test]
    fn malformed_reports_are_communication_errors() {
        let reply = v1_frame(30, b"x");
        for (index, reason) in [
            (0, "unexpected report prefix"),
            (1, "missing trezor frame magic"),
        ] {
            let mut reports = reports_of(&reply);
            reports[0][index] = 0;
            assert_comm_error(MockChannel::new(reports), reason);
        }

        let mut oversized = v1_frame(30, b"");
        oversized[4..8].copy_from_slice(&((MAX_PAYLOAD_LEN + 1) as u32).to_be_bytes());
        assert_comm_error(
            MockChannel::new(reports_of(&oversized)),
            "declared frame length too large",
        );
    }

    #[test]
    fn invalid_transfer_sizes_are_communication_errors() {
        let short_send = MockChannel {
            send_result: RefCell::new(Some(Ok(REPORT_SIZE - 1))),
            ..MockChannel::default()
        };
        assert_comm_error(short_send, "could not send whole report");

        for len in [0, 56] {
            let mut channel = MockChannel::new(reports_of(&v1_frame(30, &vec![0xab; len])));
            channel
                .to_receive
                .back_mut()
                .unwrap()
                .as_mut()
                .unwrap()
                .truncate(REPORT_SIZE - 1);
            assert_comm_error(channel, "could not read whole report");
        }
    }

    #[test]
    fn io_failures_keep_channel_context_and_kind() {
        let send = MockChannel {
            send_result: RefCell::new(Some(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "device went away",
            )))),
            ..MockChannel::default()
        };
        let receive = MockChannel {
            to_receive: VecDeque::from([Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "channel deadline expired",
            ))]),
            ..MockChannel::default()
        };
        for (channel, kind, message, classified) in [
            (
                send,
                io::ErrorKind::BrokenPipe,
                "device went away",
                ErrorKind::Disconnected,
            ),
            (
                receive,
                io::ErrorKind::TimedOut,
                "channel deadline expired",
                ErrorKind::Transport,
            ),
        ] {
            let mut transport = TrezorTransport::new(channel);
            let error = block_on(transport.exchange(&v1_frame(29, b""), false)).unwrap_err();
            assert!(
                matches!(&error, TrezorTransportError::Io(source) if source.kind() == kind && source.to_string() == message)
            );
            assert_eq!(transport.error_kind(&error), classified);
        }
    }
}
