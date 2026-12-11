use std::{future::Future, io, time::Duration};

use async_trait::async_trait;
use bhwi::{
    common::{self, HostRequest, HostResponse},
    keepkey::proto::DebugLinkState,
};
use bhwi_async::{HWIDeviceError, HostInteraction};
use prost::Message;
use tokio::net::UdpSocket;
use trezor_client::protocol::v1::{CodecError, Decoder, REPORT_LEN as REPORT_SIZE, encode};

pub const DEFAULT_MAIN_ADDR: &str = bhwi::keepkey::DEFAULT_KEEPKEY_EMULATOR;
pub const DEFAULT_DEBUGLINK_ADDR: &str = "127.0.0.1:11045";
pub const SYNTHETIC_MNEMONIC: &str =
    "alcohol woman abuse must during monitor noble actual mixed trade anger aisle";

const DEBUGLINK_DECISION: u16 = 100;
const DEBUGLINK_GET_STATE: u16 = 101;
const DEBUGLINK_STATE: u16 = 102;
const LOCK_DEVICE: u16 = 24;
const SUCCESS: u16 = 2;
const DECISION_INTERVAL: Duration = Duration::from_millis(200);
const DEBUGLINK_IO_TIMEOUT: Duration = Duration::from_secs(5);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DebugButton {
    No = 0,
    Yes = 1,
}

/// Only the debug state needed to answer KeepKey host prompts.
///
/// This deliberately has no `Debug` implementation because autocomplete can
/// contain a mnemonic word, and the full firmware state also carries the PIN.
#[derive(Default)]
pub struct DebugState {
    pub matrix: Option<String>,
    pub recovery_cipher: Option<String>,
    pub recovery_auto_completed_word: Option<String>,
}

pub struct DebugLink {
    socket: UdpSocket,
}

impl DebugLink {
    pub async fn connect(addr: &str) -> io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket
            .connect(addr.strip_prefix("udp:").unwrap_or(addr))
            .await?;
        Ok(Self { socket })
    }

    pub async fn connect_default() -> io::Result<Self> {
        Self::connect(DEFAULT_DEBUGLINK_ADDR).await
    }

    async fn send_frame(&self, message_type: u16, payload: &[u8]) -> io::Result<()> {
        for report in encode(message_type, payload).map_err(codec_error)? {
            if self.socket.send(&report).await? != report.len() {
                return Err(invalid_data("could not send a complete KeepKey report"));
            }
        }
        Ok(())
    }

    async fn receive_frame(&self) -> io::Result<(u16, Vec<u8>)> {
        let mut report = [0u8; REPORT_SIZE + 1];
        let mut decoder = Decoder::new();
        loop {
            let read = self.socket.recv(&mut report).await?;
            if read != REPORT_SIZE {
                return Err(invalid_data("could not read a complete KeepKey report"));
            }
            let message = decoder
                .decode(&report[..REPORT_SIZE])
                .map_err(|error| match error {
                    CodecError::InvalidHeader if report[0] != b'?' => {
                        invalid_data("unexpected KeepKey report prefix")
                    }
                    other => codec_error(other),
                })?;
            if let Some(message) = message {
                return Ok(message);
            }
        }
    }

    async fn exchange_with_timeout(
        &self,
        message_type: u16,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<(u16, Vec<u8>)> {
        tokio::time::timeout(timeout, async {
            self.send_frame(message_type, payload).await?;
            self.receive_frame().await
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for KeepKey debuglink response",
            )
        })?
    }

    async fn exchange(&self, message_type: u16, payload: &[u8]) -> io::Result<(u16, Vec<u8>)> {
        self.exchange_with_timeout(message_type, payload, DEBUGLINK_IO_TIMEOUT)
            .await
    }

    pub async fn decide(&self, button: DebugButton) -> io::Result<()> {
        // DebugLinkDecision.yes_no is protobuf field 1 (varint).
        self.send_frame(DEBUGLINK_DECISION, &[0x08, button as u8])
            .await
    }

    /// Drives every confirmation screen until `future` completes.
    pub async fn drive<F>(&self, button: DebugButton, future: F) -> io::Result<F::Output>
    where
        F: Future,
    {
        self.drive_with_timeout(button, future, OPERATION_TIMEOUT)
            .await
    }

    async fn drive_with_timeout<F>(
        &self,
        button: DebugButton,
        future: F,
        timeout: Duration,
    ) -> io::Result<F::Output>
    where
        F: Future,
    {
        tokio::time::timeout(timeout, async {
            tokio::pin!(future);
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + DECISION_INTERVAL,
                DECISION_INTERVAL,
            );
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    output = &mut future => return Ok(output),
                    _ = interval.tick() => self.decide(button).await?,
                }
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out driving KeepKey operation",
            )
        })?
    }

    pub async fn state(&self) -> io::Result<DebugState> {
        let (message_type, payload) = self.exchange(DEBUGLINK_GET_STATE, &[]).await?;
        if message_type != DEBUGLINK_STATE {
            return Err(invalid_data("unexpected KeepKey debuglink response"));
        }
        let mut state = DebugLinkState::decode(payload.as_slice())
            .map_err(|_| invalid_data("invalid KeepKey debuglink state"))?;
        Ok(DebugState {
            matrix: state.matrix.take(),
            recovery_cipher: state.recovery_cipher.take(),
            recovery_auto_completed_word: state.recovery_auto_completed_word.take(),
        })
    }

    pub async fn pin_positions(&self, pin: &str) -> Result<String, MappingError> {
        let state = self
            .state()
            .await
            .map_err(|_| MappingError::DebugStateUnavailable)?;
        let matrix = state.matrix.ok_or(MappingError::MissingPinMatrix)?;
        encode_pin(pin, &matrix)
    }
}

pub async fn lock_device(addr: &str) -> io::Result<()> {
    let link = DebugLink::connect(addr).await?;
    let (message_type, _) = link.exchange(LOCK_DEVICE, &[]).await?;
    if message_type != SUCCESS {
        return Err(invalid_data("KeepKey did not acknowledge lock"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingError {
    DebugStateUnavailable,
    InvalidPin,
    MissingPinMatrix,
    InvalidPinMatrix,
    MissingMnemonicWord,
    InvalidRecoveryPosition,
    MissingRecoveryCipher,
    InvalidRecoveryCipher,
}

impl std::fmt::Display for MappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DebugStateUnavailable => "KeepKey debuglink state is unavailable",
            Self::InvalidPin => "PIN must contain digits 1 through 9",
            Self::MissingPinMatrix => "KeepKey debuglink state has no PIN matrix",
            Self::InvalidPinMatrix => "KeepKey debuglink PIN matrix is invalid",
            Self::MissingMnemonicWord => "recovery requested a word outside the fixture",
            Self::InvalidRecoveryPosition => "recovery requested a character outside the word",
            Self::MissingRecoveryCipher => "KeepKey debuglink state has no recovery cipher",
            Self::InvalidRecoveryCipher => "KeepKey debuglink recovery cipher is invalid",
        })
    }
}

impl std::error::Error for MappingError {}

pub fn encode_pin(pin: &str, matrix: &str) -> Result<String, MappingError> {
    if pin.is_empty() || !pin.bytes().all(|digit| matches!(digit, b'1'..=b'9')) {
        return Err(MappingError::InvalidPin);
    }
    let bytes = matrix.as_bytes();
    if bytes.len() != 9
        || !(b'1'..=b'9').all(|digit| bytes.iter().filter(|value| **value == digit).count() == 1)
    {
        return Err(MappingError::InvalidPinMatrix);
    }
    pin.bytes()
        .map(|digit| {
            bytes
                .iter()
                .position(|value| *value == digit)
                .map(|position| char::from(b'1' + position as u8))
                .ok_or(MappingError::InvalidPinMatrix)
        })
        .collect()
}

pub fn map_host_response(
    pin: &str,
    mnemonic: &str,
    request: &HostRequest,
    state: &DebugState,
) -> Result<HostResponse, MappingError> {
    match request {
        HostRequest::PinMatrix { .. } => {
            let matrix = state
                .matrix
                .as_deref()
                .ok_or(MappingError::MissingPinMatrix)?;
            Ok(HostResponse::PinPositions(encode_pin(pin, matrix)?))
        }
        HostRequest::RecoveryCharacter {
            word_position,
            character_position,
        } => {
            let mut words = mnemonic.split_whitespace();
            let word = words
                .nth(*word_position as usize)
                .ok_or(MappingError::MissingMnemonicWord)?;
            let is_last_word = words.next().is_none();
            let completed = state.recovery_auto_completed_word.as_deref() == Some(word)
                || *character_position as usize >= word.len();
            if completed {
                return Ok(if is_last_word {
                    HostResponse::RecoveryDone
                } else {
                    HostResponse::RecoveryNextWord
                });
            }
            let plain = *word
                .as_bytes()
                .get(*character_position as usize)
                .ok_or(MappingError::InvalidRecoveryPosition)?;
            if !plain.is_ascii_lowercase() {
                return Err(MappingError::InvalidRecoveryPosition);
            }
            let cipher = state
                .recovery_cipher
                .as_deref()
                .ok_or(MappingError::MissingRecoveryCipher)?
                .as_bytes();
            if cipher.len() != 26
                || !(b'a'..=b'z')
                    .all(|letter| cipher.iter().filter(|value| **value == letter).count() == 1)
            {
                return Err(MappingError::InvalidRecoveryCipher);
            }
            Ok(HostResponse::RecoveryCharacter(
                cipher[(plain - b'a') as usize] as char,
            ))
        }
    }
}

pub fn response_line(response: HostResponse) -> String {
    match response {
        HostResponse::PinPositions(value) => value + "\n",
        HostResponse::RecoveryCharacter(value) => format!("{value}\n"),
        HostResponse::RecoveryDelete => "backspace\n".into(),
        HostResponse::RecoveryNextWord => "space\n".into(),
        HostResponse::RecoveryDone => "done\n".into(),
    }
}

/// Debuglink-backed host responses for direct, CLI, and parity emulator tests.
///
/// It intentionally has no `Debug` implementation because it owns the PIN and
/// mnemonic fixture.
pub struct KeepKeyHostInteraction {
    debug: DebugLink,
    pin: String,
    mnemonic: String,
}

impl KeepKeyHostInteraction {
    pub fn new(debug: DebugLink, pin: impl Into<String>, mnemonic: impl Into<String>) -> Self {
        Self {
            debug,
            pin: pin.into(),
            mnemonic: mnemonic.into(),
        }
    }

    pub async fn connect(
        debug_addr: &str,
        pin: impl Into<String>,
        mnemonic: impl Into<String>,
    ) -> io::Result<Self> {
        Ok(Self::new(
            DebugLink::connect(debug_addr).await?,
            pin,
            mnemonic,
        ))
    }

    pub async fn connect_default(
        pin: impl Into<String>,
        mnemonic: impl Into<String>,
    ) -> io::Result<Self> {
        Self::connect(DEFAULT_DEBUGLINK_ADDR, pin, mnemonic).await
    }

    pub async fn host_response(
        &mut self,
        request: &HostRequest,
    ) -> Result<HostResponse, common::Error> {
        let state = self.debug.state().await.map_err(|_| {
            common::Error::new(
                common::ErrorKind::Protocol,
                "KeepKey debuglink state unavailable",
            )
        })?;
        map_host_response(&self.pin, &self.mnemonic, request, &state)
            .map_err(|error| common::Error::new(common::ErrorKind::InvalidInput, error.to_string()))
    }

    pub async fn response_line(&mut self, request: &HostRequest) -> Result<String, common::Error> {
        self.host_response(request).await.map(response_line)
    }
}

#[async_trait(?Send)]
impl HostInteraction for KeepKeyHostInteraction {
    async fn respond(&mut self, request: &HostRequest) -> Result<HostResponse, HWIDeviceError> {
        self.host_response(request)
            .await
            .map_err(HWIDeviceError::new)
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn codec_error(error: CodecError) -> io::Error {
    match error {
        CodecError::ShortReport(_) => invalid_data("could not read a complete KeepKey report"),
        CodecError::InvalidHeader => invalid_data("missing KeepKey frame magic"),
        CodecError::PayloadTooLarge { .. } => invalid_data("KeepKey frame is too large"),
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bhwi::common::PinMatrixRequestKind;

    fn state(matrix: Option<&str>, cipher: Option<&str>, completed: Option<&str>) -> DebugState {
        DebugState {
            matrix: matrix.map(str::to_owned),
            recovery_cipher: cipher.map(str::to_owned),
            recovery_auto_completed_word: completed.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn silent_debuglink_peer_times_out() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap().to_string();
        let link = DebugLink::connect(&addr).await.unwrap();

        let error = link
            .exchange_with_timeout(DEBUGLINK_GET_STATE, &[], Duration::from_millis(10))
            .await
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            error.to_string(),
            "timed out waiting for KeepKey debuglink response"
        );
    }

    #[tokio::test]
    async fn debug_state_decodes_across_reports() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let link = DebugLink::connect(&peer.local_addr().unwrap().to_string())
            .await
            .unwrap();
        let responder = tokio::spawn(async move {
            let mut query = [0; REPORT_SIZE];
            let (read, client) = peer.recv_from(&mut query).await.unwrap();
            assert_eq!(read, REPORT_SIZE);
            assert_eq!(&query[..9], b"\x3f##\x00\x65\x00\x00\x00\x00");

            let payload = DebugLinkState {
                layout: Some(vec![0xab; 60]),
                matrix: Some("923456781".into()),
                recovery_auto_completed_word: Some("alcohol".into()),
                ..DebugLinkState::default()
            }
            .encode_to_vec();
            for report in encode(102, &payload).unwrap() {
                peer.send_to(&report, client).await.unwrap();
            }
        });

        let state = link.state().await.unwrap();
        responder.await.unwrap();
        assert_eq!(state.matrix.as_deref(), Some("923456781"));
        assert_eq!(state.recovery_cipher, None);
        assert_eq!(
            state.recovery_auto_completed_word.as_deref(),
            Some("alcohol")
        );
    }

    #[tokio::test]
    async fn unfinished_driven_operation_times_out() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap().to_string();
        let link = DebugLink::connect(&addr).await.unwrap();

        let error = link
            .drive_with_timeout(
                DebugButton::Yes,
                std::future::pending::<()>(),
                Duration::from_millis(10),
            )
            .await
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "timed out driving KeepKey operation");
    }

    #[test]
    fn pin_digits_follow_the_real_matrix() {
        assert_eq!(encode_pin("1234", "923456781").unwrap(), "9234");
        assert_eq!(encode_pin("0", "123456789"), Err(MappingError::InvalidPin));
        assert_eq!(
            encode_pin("1", "111111111"),
            Err(MappingError::InvalidPinMatrix)
        );
        assert_eq!(
            map_host_response(
                "1234",
                SYNTHETIC_MNEMONIC,
                &HostRequest::PinMatrix {
                    kind: PinMatrixRequestKind::NewFirst,
                },
                &state(Some("923456781"), None, None),
            )
            .unwrap(),
            HostResponse::PinPositions("9234".into())
        );
    }

    #[test]
    fn recovery_uses_cipher_autocomplete_and_final_done() {
        let cipher: String = ('a'..='z').rev().collect();
        assert_eq!(
            map_host_response(
                "1234",
                SYNTHETIC_MNEMONIC,
                &HostRequest::RecoveryCharacter {
                    word_position: 0,
                    character_position: 0,
                },
                &state(None, Some(&cipher), None),
            )
            .unwrap(),
            HostResponse::RecoveryCharacter('z')
        );
        assert_eq!(
            map_host_response(
                "1234",
                SYNTHETIC_MNEMONIC,
                &HostRequest::RecoveryCharacter {
                    word_position: 0,
                    character_position: 3,
                },
                &state(None, Some(&cipher), Some("alcohol")),
            )
            .unwrap(),
            HostResponse::RecoveryNextWord
        );
        assert_eq!(
            map_host_response(
                "1234",
                SYNTHETIC_MNEMONIC,
                &HostRequest::RecoveryCharacter {
                    word_position: 11,
                    character_position: 3,
                },
                &state(None, Some(&cipher), Some("aisle")),
            )
            .unwrap(),
            HostResponse::RecoveryDone
        );
    }

    #[test]
    fn child_responses_are_newline_delimited_tokens() {
        assert_eq!(
            response_line(HostResponse::PinPositions("42".into())),
            "42\n"
        );
        assert_eq!(response_line(HostResponse::RecoveryCharacter('q')), "q\n");
        assert_eq!(response_line(HostResponse::RecoveryDelete), "backspace\n");
        assert_eq!(response_line(HostResponse::RecoveryNextWord), "space\n");
        assert_eq!(response_line(HostResponse::RecoveryDone), "done\n");
    }
}
