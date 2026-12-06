//! KeepKey-specific protobuf request builders and wire message identifiers.

use prost::Message;
use trezor_client::{protocol, requests};

use crate::keepkey::proto;
use crate::trezor::{TrezorError, TrezorInputScriptType, interpreter::proto_script_type};

/// Wire identifiers used by the KeepKey protocol profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum MessageType {
    /// Session initialization request.
    Initialize = 0,
    /// Successful operation response.
    Success = 2,
    /// Device failure response.
    Failure = 3,
    /// Wallet erasure request.
    WipeDevice = 5,
    /// Extended-public-key request.
    GetPublicKey = 11,
    /// Extended-public-key response.
    PublicKey = 12,
    /// New-wallet initialization request.
    ResetDevice = 14,
    /// Transaction-signing request.
    SignTx = 15,
    /// Device-features response.
    Features = 17,
    /// Device request for scrambled PIN positions.
    PinMatrixRequest = 18,
    /// Host response containing scrambled PIN positions.
    PinMatrixAck = 19,
    /// Cancellation request.
    Cancel = 20,
    /// Device request for transaction data.
    TxRequest = 21,
    /// Host response containing transaction data.
    TxAck = 22,
    /// Device-settings update request.
    ApplySettings = 25,
    /// Device request to acknowledge a confirmation prompt.
    ButtonRequest = 26,
    /// Host acknowledgement of a confirmation prompt.
    ButtonAck = 27,
    /// Address request.
    GetAddress = 29,
    /// Address response.
    Address = 30,
    /// Device request for host entropy.
    EntropyRequest = 35,
    /// Host entropy response.
    EntropyAck = 36,
    /// Message-signing request.
    SignMessage = 38,
    /// Message-signature response.
    MessageSignature = 40,
    /// Device request for host passphrase entry.
    PassphraseRequest = 41,
    /// Host passphrase response.
    PassphraseAck = 42,
    /// Character-cipher mnemonic recovery request.
    RecoveryDevice = 45,
    /// Device-features request.
    GetFeatures = 55,
    /// Device request for a recovery character.
    CharacterRequest = 80,
    /// Host recovery character or editing action.
    CharacterAck = 81,
    /// Debug-link state request.
    DebugLinkGetState = 101,
    /// Debug-link state response.
    DebugLinkState = 102,
}

fn encode<M: Message>(message_type: MessageType, message: &M) -> Result<Vec<u8>, TrezorError> {
    let payload_len = message.encoded_len();
    let header = protocol::frame_header(message_type as u16, payload_len)
        .map_err(|err| TrezorError::Encode(err.to_string()))?;
    let len = header
        .len()
        .checked_add(payload_len)
        .ok_or_else(|| TrezorError::Encode(protocol::CodecError::LengthOverflow.to_string()))?;
    let mut frame = Vec::new();
    frame.try_reserve_exact(len).map_err(|err| {
        TrezorError::Encode(protocol::CodecError::AllocationFailed(err).to_string())
    })?;
    frame.extend_from_slice(&header);
    // prost's raw encoder requires enough spare capacity for the entire message.
    message.encode_raw(&mut frame);
    Ok(frame)
}

/// Decodes a protobuf payload without its frame header.
pub fn decode<M: Message + Default>(payload: &[u8]) -> Result<M, TrezorError> {
    M::decode(payload).map_err(|err| TrezorError::Decode(err.to_string()))
}

/// Encodes 128-bit wallet initialization with PIN protection and an optional label.
pub fn reset_device(
    passphrase_protection: bool,
    label: Option<String>,
) -> Result<Vec<u8>, TrezorError> {
    encode(
        MessageType::ResetDevice,
        &proto::ResetDevice {
            display_random: Some(false),
            strength: Some(128),
            passphrase_protection: Some(passphrase_protection),
            pin_protection: Some(true),
            language: Some("english".into()),
            label,
            no_backup: Some(false),
            auto_lock_delay_ms: None,
            u2f_counter: Some(0),
        },
    )
}

/// Encodes character-cipher recovery with PIN protection and initial U2F counter.
pub fn recovery_device(
    word_count: u32,
    passphrase_protection: bool,
    label: Option<String>,
    u2f_counter: u32,
) -> Result<Vec<u8>, TrezorError> {
    encode(
        MessageType::RecoveryDevice,
        &proto::RecoveryDevice {
            word_count: Some(word_count),
            passphrase_protection: Some(passphrase_protection),
            pin_protection: Some(true),
            language: Some("english".into()),
            label,
            enforce_wordlist: Some(true),
            use_character_cipher: Some(true),
            auto_lock_delay_ms: None,
            u2f_counter: Some(u2f_counter),
            dry_run: None,
        },
    )
}

/// Encodes host passphrase text without normalization or length validation.
pub fn passphrase_ack_from_host(passphrase: &str) -> Result<Vec<u8>, TrezorError> {
    #[derive(Clone, PartialEq, prost::Message)]
    struct PassphraseAck {
        #[prost(string, required, tag = "1")]
        passphrase: String,
    }

    encode(
        MessageType::PassphraseAck,
        &PassphraseAck {
            passphrase: passphrase.to_owned(),
        },
    )
}

/// Encodes an extended-key request using BIP-32 child numbers and the selected coin.
pub fn get_public_key(
    address_n: Vec<u32>,
    show_display: bool,
    coin_name: String,
) -> Result<Vec<u8>, TrezorError> {
    let request = requests::get_public_key(
        address_n,
        coin_name,
        show_display,
        Some(proto_script_type(TrezorInputScriptType::SpendAddress)),
        None,
    );
    protocol::encode_message(&request).map_err(|err| TrezorError::Encode(err.to_string()))
}

/// Encodes legacy single-key message signing with a BIP-32 path and message bytes.
pub fn sign_message(
    address_n: Vec<u32>,
    message: Vec<u8>,
    coin_name: String,
) -> Result<Vec<u8>, TrezorError> {
    #[derive(Clone, PartialEq, prost::Message)]
    struct SignMessage {
        #[prost(uint32, repeated, packed = "false", tag = "1")]
        address_n: Vec<u32>,
        #[prost(bytes = "vec", required, tag = "2")]
        message: Vec<u8>,
        #[prost(string, optional, tag = "3")]
        coin_name: Option<String>,
        #[prost(int32, optional, tag = "4")]
        script_type: Option<i32>,
    }

    encode(
        MessageType::SignMessage,
        &SignMessage {
            address_n,
            message,
            coin_name: Some(coin_name),
            script_type: Some(proto_script_type(TrezorInputScriptType::SpendAddress) as i32),
        },
    )
}

/// Encodes a recovery character, mapping backspace to deletion and newline to completion.
///
/// Other bytes become a one-character string; this builder does not validate
/// lowercase ASCII or the recovery cursor position.
pub fn character_ack(value: u8) -> Result<Vec<u8>, TrezorError> {
    let message = match value {
        0x08 => proto::CharacterAck {
            delete: Some(true),
            ..Default::default()
        },
        b'\n' => proto::CharacterAck {
            done: Some(true),
            ..Default::default()
        },
        character => proto::CharacterAck {
            character: Some(char::from(character).to_string()),
            ..Default::default()
        },
    };
    encode(MessageType::CharacterAck, &message)
}

/// Encodes a debug-link state request for firmware exposing that interface.
pub fn debug_link_get_state() -> Result<Vec<u8>, TrezorError> {
    encode(MessageType::DebugLinkGetState, &proto::DebugLinkGetState {})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(frame: Result<Vec<u8>, TrezorError>, message_type: MessageType) -> Vec<u8> {
        let frame = frame.unwrap();
        let (actual, payload) = protocol::parse_frame(&frame).unwrap();
        assert_eq!(actual, message_type as u16);
        payload.to_vec()
    }

    #[test]
    fn public_key_request_is_the_exact_keepkey_profile() {
        assert_eq!(
            payload(
                get_public_key(vec![1], false, "Bitcoin".into()),
                MessageType::GetPublicKey,
            ),
            [
                0x08, 0x01, 0x18, 0x00, 0x22, 0x07, b'B', b'i', b't', b'c', b'o', b'i', b'n', 0x28,
                0x00,
            ]
        );
    }

    #[test]
    fn sign_message_keeps_the_unpacked_path_and_omits_trezor_field_five() {
        assert_eq!(
            payload(
                sign_message(vec![1, 2], vec![b'x'], "Bitcoin".into()),
                MessageType::SignMessage,
            ),
            [
                0x08, 0x01, 0x08, 0x02, 0x12, 0x01, b'x', 0x1a, 0x07, b'B', b'i', b't', b'c', b'o',
                b'i', b'n', 0x20, 0x00,
            ]
        );
    }

    #[test]
    fn host_passphrase_ack_has_only_the_required_field() {
        assert_eq!(
            payload(passphrase_ack_from_host("x"), MessageType::PassphraseAck),
            [0x0a, 0x01, b'x']
        );
        assert_eq!(
            payload(passphrase_ack_from_host(""), MessageType::PassphraseAck),
            [0x0a, 0x00]
        );
    }

    #[test]
    fn reset_request_has_keepkey_tags_and_omits_auto_lock() {
        assert_eq!(
            payload(
                reset_device(true, Some("k".into())),
                MessageType::ResetDevice,
            ),
            [
                0x08, 0x00, 0x10, 0x80, 0x01, 0x18, 0x01, 0x20, 0x01, 0x2a, 0x07, b'e', b'n', b'g',
                b'l', b'i', b's', b'h', 0x32, 0x01, b'k', 0x38, 0x00, 0x48, 0x00,
            ]
        );
    }

    #[test]
    fn recovery_request_enables_character_cipher_and_omits_auto_lock() {
        assert_eq!(
            payload(
                recovery_device(12, true, Some("k".into()), 1),
                MessageType::RecoveryDevice,
            ),
            [
                0x08, 0x0c, 0x10, 0x01, 0x18, 0x01, 0x22, 0x07, b'e', b'n', b'g', b'l', b'i', b's',
                b'h', 0x2a, 0x01, b'k', 0x30, 0x01, 0x38, 0x01, 0x48, 0x01,
            ]
        );
    }

    #[test]
    fn recovery_actions_use_character_delete_space_and_done_fields() {
        assert_eq!(
            payload(character_ack(b'a'), MessageType::CharacterAck),
            [0x0a, 0x01, b'a']
        );
        assert_eq!(
            payload(character_ack(0x08), MessageType::CharacterAck),
            [0x10, 0x01]
        );
        assert_eq!(
            payload(character_ack(b' '), MessageType::CharacterAck),
            [0x0a, 0x01, b' ']
        );
        assert_eq!(
            payload(character_ack(b'\n'), MessageType::CharacterAck),
            [0x18, 0x01]
        );
    }
}
