//! Trezor command interpretation and passphrase session options.

use core::marker::PhantomData;

use bitcoin::address::AddressType;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::{Network, NetworkKind, Transaction};

use crate::Interpreter;
use crate::common::{HostRequest, PinMatrixRequestKind};
use crate::miniscript::descriptor::{DescriptorPublicKey, SinglePubKey, Wildcard};
use crate::passphrase::HostPassphrase;
use crate::trezor::{TrezorError, TrezorInputScriptType};
use protobuf::{CodedInputStream, CodedOutputStream, Message, MessageField};
use trezor_client::protos::{self, InputScriptType, MessageType, OutputScriptType};
use trezor_client::{TrezorMessage, protocol::v1, requests, responses, utils};
use zeroize::Zeroize;

/// A Trezor command using the session's selected network.
pub enum TrezorCommand {
    /// Initializes a session, optionally replacing its selected network.
    Initialize(
        /// Replacement session network, or `None` to retain the current network.
        Option<Network>,
    ),
    /// Requests device features without starting a new session.
    GetFeatures,
    /// Requests the active wallet's master fingerprint.
    GetMasterFingerprint,
    /// Requests an extended public key.
    GetXpub {
        /// BIP-32 child numbers with the hardened bit encoded.
        address_n: Vec<u32>,
        /// Whether to ask for confirmation on the device.
        display: bool,
    },
    /// Requests an address for a path and script type.
    GetAddress {
        /// BIP-32 child numbers with the hardened bit encoded.
        address_n: Vec<u32>,
        /// Whether to display the address on the device.
        display: bool,
        /// Script type selected for the address.
        script_type: TrezorInputScriptType,
    },
    /// Displays a concrete multisig address.
    GetMultisigAddress(
        /// Concrete multisig display settings.
        TrezorMultisigAddress,
    ),
    /// Signs a message using the device's legacy single-key signing format.
    SignMessage {
        /// Signing path as BIP-32 child numbers.
        address_n: Vec<u32>,
        /// Message bytes to sign.
        message: Vec<u8>,
    },
    /// Signs supported PSBT inputs and returns the updated PSBT.
    SignTx(
        /// PSBT to sign.
        Box<Psbt>,
    ),
    /// Erases wallet material from the device.
    Wipe,
    /// Toggles passphrase protection based on current device features.
    TogglePassphrase,
    /// Initializes an unseeded device using caller-provided entropy.
    Setup {
        /// User-visible device label, if supplied.
        label: Option<String>,
        /// Caller-generated entropy mixed with device entropy.
        host_entropy: [u8; 32],
    },
    /// Starts mnemonic recovery on an unseeded device.
    Restore {
        /// User-visible device label, if supplied.
        label: Option<String>,
        /// Number of mnemonic words.
        word_count: u32,
        /// Initial U2F counter.
        u2f_counter: u32,
    },
    /// Starts a PIN prompt and leaves the device awaiting scrambled positions.
    PromptPin,
    /// Supplies scrambled keypad positions for a pending PIN request.
    SendPin(
        /// Scrambled keypad positions, not literal PIN digits.
        crate::trezor::HostPin,
    ),
}

pub(crate) enum EngineCommand {
    Initialize(Option<Network>),
    GetFeatures,
    GetMasterFingerprint,
    GetXpub {
        address_n: Vec<u32>,
        display: bool,
    },
    GetAddress {
        address_n: Vec<u32>,
        display: bool,
        script_type: TrezorInputScriptType,
    },
    GetMultisigAddress(TrezorMultisigAddress),
    SignMessage {
        address_n: Vec<u32>,
        message: Vec<u8>,
    },
    SignTx(Box<Psbt>),
    Wipe,
    TogglePassphrase,
    Setup {
        label: Option<String>,
        host_entropy: [u8; 32],
    },
    Restore {
        label: Option<String>,
        word_count: u32,
        u2f_counter: u32,
    },
    PromptPin,
    SendPin(crate::trezor::HostPin),
}

impl From<TrezorCommand> for EngineCommand {
    fn from(command: TrezorCommand) -> Self {
        match command {
            TrezorCommand::Initialize(network) => Self::Initialize(network),
            TrezorCommand::GetFeatures => Self::GetFeatures,
            TrezorCommand::GetMasterFingerprint => Self::GetMasterFingerprint,
            TrezorCommand::GetXpub { address_n, display } => Self::GetXpub { address_n, display },
            TrezorCommand::GetAddress {
                address_n,
                display,
                script_type,
            } => Self::GetAddress {
                address_n,
                display,
                script_type,
            },
            TrezorCommand::GetMultisigAddress(address) => Self::GetMultisigAddress(address),
            TrezorCommand::SignMessage { address_n, message } => {
                Self::SignMessage { address_n, message }
            }
            TrezorCommand::SignTx(psbt) => Self::SignTx(psbt),
            TrezorCommand::Wipe => Self::Wipe,
            TrezorCommand::TogglePassphrase => Self::TogglePassphrase,
            TrezorCommand::Setup {
                label,
                host_entropy,
            } => Self::Setup {
                label,
                host_entropy,
            },
            TrezorCommand::Restore {
                label,
                word_count,
                u2f_counter,
            } => Self::Restore {
                label,
                word_count,
                u2f_counter,
            },
            TrezorCommand::PromptPin => Self::PromptPin,
            TrezorCommand::SendPin(pin) => Self::SendPin(pin),
        }
    }
}

/// m/44'/1'/0', the key asked for to raise the keypad. The reply is never read.
const PIN_PROMPT_PATH: [u32; 3] = [0x8000_002c, 0x8000_0001, 0x8000_0000];

/// Concrete multisig keys and display settings shared by Trezor and KeepKey.
pub struct TrezorMultisigAddress {
    /// Number of required signatures.
    pub threshold: u8,
    /// Legacy, wrapped SegWit, or native SegWit script type.
    pub address_type: TrezorMultisigAddressType,
    /// Whether to sort derived public keys before constructing the script.
    pub sorted: bool,
    /// Concrete descriptor keys with no wildcard or unresolved multipath.
    pub keys: Vec<DescriptorPublicKey>,
}

/// Supported Trezor and KeepKey multisig address formats.
#[derive(Clone, Copy, Debug)]
pub enum TrezorMultisigAddressType {
    /// Legacy P2SH.
    Legacy,
    /// Wrapped SegWit P2SH-P2WSH.
    ShWit,
    /// Native SegWit P2WSH.
    Wit,
}

/// A Trezor or KeepKey command result.
pub enum TrezorResponse {
    /// The outcome of a device action or PIN prompt.
    ///
    /// For [`TrezorCommand::PromptPin`] and KeepKey passphrase toggling, `true`
    /// can mean that PIN entry was requested, not that the underlying action completed.
    DeviceAction(
        /// Whether the request was accepted or completed.
        bool,
    ),
    /// PSBT containing returned signatures.
    SignedPsbt(
        /// Updated PSBT.
        Box<Psbt>,
    ),
    /// Device information and session network.
    Info(
        /// Device features and session network.
        TrezorDeviceInfo,
    ),
    /// Master fingerprint of the active wallet.
    MasterFingerprint(
        /// Active wallet master fingerprint.
        Fingerprint,
    ),
    /// Extended public key of the requested path.
    Xpub(
        /// Requested extended public key.
        Xpub,
    ),
    /// Encoded Bitcoin address.
    Address(
        /// Encoded address text.
        String,
    ),
    /// Message-signature header byte and ECDSA signature.
    Signature(
        /// Device-returned compact signature header.
        u8,
        /// Message signature.
        bitcoin::secp256k1::ecdsa::Signature,
    ),
}

/// Device features and the network selected for the host session.
pub struct TrezorDeviceInfo {
    /// Firmware version string.
    pub version: String,
    /// The network the session was opened for; Features does not report one.
    pub network: Network,
    /// Model or firmware variant, if reported.
    pub model: Option<String>,
    /// Whether a wallet is initialized, or `None` when unreported.
    pub initialized: Option<bool>,
    /// User-visible device label, if reported.
    pub label: Option<String>,
    /// Whether device features advertise on-device passphrase entry.
    pub on_device_passphrase_entry: bool,
    /// Whether PIN protection is enabled and the device is not unlocked.
    pub needs_pin_sent: bool,
    /// Whether passphrase protection is enabled according to device features.
    pub passphrase_protection: bool,
}

enum PublicKeyKind {
    Fingerprint,
    Xpub,
}

enum State {
    New,
    AwaitFeatures,
    AwaitPublicKey(PublicKeyKind),
    AwaitAddress,
    AwaitMultisigAddress(Box<MultisigCtx>),
    AwaitMessageSignature,
    AwaitSuccess,
    AwaitToggleSuccess,
    AwaitRecovery,
    AwaitHostPin(Box<State>),
    AwaitRecoveryCharacter(Box<State>),
    AwaitPassphraseCancel,
    AwaitLockedCancel,
    AwaitPassphraseSetting,
    AwaitPinPromptFeatures,
    AwaitPinMatrix,
    AwaitPinResult,
    AwaitPinFailureFeatures(Box<TrezorError>),
    AwaitSetupFeatures(Box<SetupCtx>),
    AwaitRestoreFeatures(Box<RestoreCtx>),
    AwaitEntropyRequest([u8; 32]),
    AwaitSignKey(Box<Psbt>),
    AwaitTxRequest(Box<SignCtx>),
    Finished(TrezorResponse),
}

pub(crate) struct SetupCtx {
    pub(crate) label: Option<String>,
    pub(crate) passphrase_protection: bool,
    pub(crate) host_entropy: [u8; 32],
}

pub(crate) struct RestoreCtx {
    pub(crate) label: Option<String>,
    pub(crate) passphrase_protection: bool,
    pub(crate) word_count: u32,
    pub(crate) u2f_counter: u32,
}

struct MultisigCtx {
    multisig: protos::MultisigRedeemScriptType,
    script_type: InputScriptType,
    paths: Vec<Vec<u32>>,
    next: usize,
}

struct SignCtx {
    psbt: Box<Psbt>,
    tx: Transaction,
    coin: String,
    master_fp: Fingerprint,
    signatures: Vec<(u32, Vec<u8>)>,
    passes: usize,
    ignored: std::collections::BTreeSet<usize>,
    external_inputs: bool,
}

const MAX_SIGN_PASSES: usize = 15;

pub(crate) enum EngineTransmit {
    Device(Vec<u8>),
    Host(HostRequest),
}

pub(crate) struct DeviceFeatures {
    pub(crate) major_version: u32,
    pub(crate) minor_version: u32,
    pub(crate) patch_version: u32,
    pub(crate) pin_protection: bool,
    pub(crate) passphrase_protection: bool,
    pub(crate) label: Option<String>,
    pub(crate) initialized: Option<bool>,
    pub(crate) unlocked: bool,
    pub(crate) model: Option<String>,
    pub(crate) on_device_passphrase_entry: bool,
}

pub(crate) trait Profile {
    const HOST_MANAGEMENT: bool;
    const CHARACTER_CIPHER: bool;
    const TOGGLE_PENDING_PIN: bool;
    const EXTERNAL_INPUTS: bool;
    const DEFAULT_ON_DEVICE_PASSPHRASE: bool;

    const MAX_PASSPHRASE_BYTES: usize;
    /// Failure codes a multisig `GetAddress` answers when the path's key is not a cosigner.
    const KEY_MISMATCH_FAILURES: &'static [i32];

    fn coin_name(network: Network) -> String;
    fn decode_features(payload: &[u8]) -> Result<DeviceFeatures, TrezorError>;
    fn get_public_key(
        address_n: Vec<u32>,
        show_display: bool,
        script_type: InputScriptType,
        coin_name: String,
    ) -> Result<Vec<u8>, TrezorError>;
    fn sign_message(
        address_n: Vec<u32>,
        message: Vec<u8>,
        coin_name: String,
    ) -> Result<Vec<u8>, TrezorError>;
    fn passphrase_ack(on_device: bool, passphrase: &str) -> Result<Vec<u8>, TrezorError>;

    fn passphrase_too_long(passphrase: &HostPassphrase) -> bool {
        passphrase.byte_len() > Self::MAX_PASSPHRASE_BYTES
    }
    fn reset_device(features: &DeviceFeatures, context: SetupCtx) -> Result<Vec<u8>, TrezorError>;
    fn recovery_device(
        features: &DeviceFeatures,
        context: RestoreCtx,
    ) -> Result<Vec<u8>, TrezorError>;
    fn locked_message() -> &'static str;
    fn pin_failure_needs_features(_failure: &protos::Failure) -> bool {
        true
    }

    fn validate_command(_command: &EngineCommand) -> Result<(), TrezorError> {
        Ok(())
    }

    fn validate_psbt(_psbt: &Psbt, _master_fp: Fingerprint) -> Result<(), TrezorError> {
        Ok(())
    }

    fn decode_character_request(_payload: &[u8]) -> Result<HostRequest, TrezorError> {
        Err(TrezorError::Unsupported(
            "character-cipher recovery is not supported",
        ))
    }

    fn character_ack(_value: u8) -> Result<Vec<u8>, TrezorError> {
        Err(TrezorError::Unsupported(
            "character-cipher recovery is not supported",
        ))
    }
}

struct TrezorProfile;

impl Profile for TrezorProfile {
    const HOST_MANAGEMENT: bool = false;
    const CHARACTER_CIPHER: bool = false;
    const TOGGLE_PENDING_PIN: bool = false;
    const EXTERNAL_INPUTS: bool = false;
    const DEFAULT_ON_DEVICE_PASSPHRASE: bool = true;
    // legacy/firmware/protect.h MAX_PASSPHRASE_LEN, and core checks
    // len(passphrase.encode()) against the same 50.
    const MAX_PASSPHRASE_BYTES: usize = 50;
    const KEY_MISMATCH_FAILURES: &'static [i32] =
        &[protos::failure::FailureType::Failure_DataError as i32];

    fn coin_name(network: Network) -> String {
        coin_name(network)
    }

    fn decode_features(payload: &[u8]) -> Result<DeviceFeatures, TrezorError> {
        let features: protos::Features = decode(payload)?;
        Ok(trezor_device_features(features))
    }

    fn get_public_key(
        address_n: Vec<u32>,
        show_display: bool,
        script_type: InputScriptType,
        coin_name: String,
    ) -> Result<Vec<u8>, TrezorError> {
        encode(&protos::GetPublicKey {
            address_n,
            coin_name: Some(coin_name),
            show_display: Some(show_display),
            script_type: Some(script_type.into()),
            ignore_xpub_magic: Some(true),
            ..Default::default()
        })
    }

    fn sign_message(
        address_n: Vec<u32>,
        message: Vec<u8>,
        coin_name: String,
    ) -> Result<Vec<u8>, TrezorError> {
        encode(&protos::SignMessage {
            address_n,
            message: Some(message),
            coin_name: Some(coin_name),
            script_type: Some(InputScriptType::SPENDADDRESS.into()),
            no_script_type: Some(false),
            ..Default::default()
        })
    }

    fn passphrase_ack(on_device: bool, passphrase: &str) -> Result<Vec<u8>, TrezorError> {
        encode(&protos::PassphraseAck {
            passphrase: (!on_device).then(|| passphrase.to_owned()),
            on_device: Some(on_device),
            ..Default::default()
        })
    }

    fn reset_device(features: &DeviceFeatures, context: SetupCtx) -> Result<Vec<u8>, TrezorError> {
        if features.model.as_deref().unwrap_or("1") == "1" {
            return Err(TrezorError::Unsupported(
                "Trezor One setup needs host PIN entry, which is not supported in this build",
            ));
        }
        let mut request = requests::reset_device(
            128,
            context.passphrase_protection,
            true,
            String::new(),
            false,
            false,
        );
        request.label = context.label;
        request.set_u2f_counter(0);
        request.set_backup_type(protos::BackupType::Bip39);
        encode(&request)
    }

    fn recovery_device(
        features: &DeviceFeatures,
        context: RestoreCtx,
    ) -> Result<Vec<u8>, TrezorError> {
        if features.model.as_deref().unwrap_or("1") == "1" {
            return Err(TrezorError::Unsupported(
                "Trezor One restore needs host word entry, which is not supported in this build",
            ));
        }
        encode(&protos::RecoveryDevice {
            word_count: Some(context.word_count),
            passphrase_protection: Some(context.passphrase_protection),
            pin_protection: Some(true),
            label: context.label,
            enforce_wordlist: Some(true),
            u2f_counter: Some(context.u2f_counter),
            ..Default::default()
        })
    }

    fn locked_message() -> &'static str {
        TrezorError::LOCKED
    }
}

pub(crate) struct Engine<P> {
    state: State,
    network: Network,
    passphrase: Option<crate::passphrase::HostPassphrase>,
    on_device_passphrase: bool,
    _profile: PhantomData<P>,
}

impl<P: Profile> Default for Engine<P> {
    fn default() -> Self {
        Self {
            state: State::New,
            network: Network::Bitcoin,
            passphrase: None,
            on_device_passphrase: P::DEFAULT_ON_DEVICE_PASSPHRASE,
            _profile: PhantomData,
        }
    }
}

impl<P: Profile> Engine<P> {
    pub(crate) fn with_network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    pub(crate) fn with_passphrase(
        mut self,
        passphrase: Option<crate::passphrase::HostPassphrase>,
    ) -> Self {
        self.passphrase = passphrase;
        self
    }

    pub(crate) fn with_on_device_passphrase(mut self, on_device: bool) -> Self {
        self.on_device_passphrase = on_device;
        self
    }

    fn wants_passphrase_protection(&self) -> bool {
        self.passphrase
            .as_ref()
            .is_some_and(|passphrase| !passphrase.as_str().is_empty())
    }

    pub(crate) fn start(&mut self, command: EngineCommand) -> Result<EngineTransmit, TrezorError> {
        P::validate_command(&command)?;
        let coin = P::coin_name(self.network);
        let bytes = match command {
            EngineCommand::Initialize(network) => {
                if let Some(network) = network {
                    self.network = network;
                }
                self.state = State::AwaitFeatures;
                encode(&protos::Initialize::new())
            }
            EngineCommand::GetFeatures => {
                self.state = State::AwaitFeatures;
                encode(&protos::GetFeatures::new())
            }
            EngineCommand::GetMasterFingerprint => {
                self.state = State::AwaitPublicKey(PublicKeyKind::Fingerprint);
                P::get_public_key(Vec::new(), false, InputScriptType::SPENDADDRESS, coin)
            }
            EngineCommand::GetXpub { address_n, display } => {
                self.state = State::AwaitPublicKey(PublicKeyKind::Xpub);
                P::get_public_key(address_n, display, InputScriptType::SPENDWITNESS, coin)
            }
            EngineCommand::GetAddress {
                address_n,
                display,
                script_type,
            } => {
                self.state = State::AwaitAddress;
                encode(&get_address(
                    address_n,
                    coin,
                    display,
                    proto_script_type(script_type),
                    None,
                ))
            }
            EngineCommand::GetMultisigAddress(address) => {
                let script_type = multisig_script_type(address.address_type);
                let (multisig, paths) = multisig_script(&address)?;
                let bytes = encode(&get_address(
                    paths[0].clone(),
                    coin,
                    true,
                    script_type,
                    Some(multisig.clone()),
                ))?;
                self.state = State::AwaitMultisigAddress(Box::new(MultisigCtx {
                    multisig,
                    script_type,
                    paths,
                    next: 1,
                }));
                Ok(bytes)
            }
            EngineCommand::SignMessage { address_n, message } => {
                self.state = State::AwaitMessageSignature;
                P::sign_message(address_n, message, coin)
            }
            EngineCommand::Wipe => {
                self.state = State::AwaitSuccess;
                encode(&protos::WipeDevice::new())
            }
            EngineCommand::TogglePassphrase => {
                self.state = State::AwaitPassphraseSetting;
                encode(&protos::GetFeatures::new())
            }
            EngineCommand::PromptPin => {
                self.state = State::AwaitPinPromptFeatures;
                encode(&protos::Initialize::new())
            }
            EngineCommand::SendPin(pin) => {
                self.on_device_passphrase = false;
                self.state = State::AwaitPinResult;
                encode(&requests::pin_matrix_ack(pin.as_str().to_owned()))
            }
            EngineCommand::Setup {
                label,
                host_entropy,
            } => {
                self.state = State::AwaitSetupFeatures(Box::new(SetupCtx {
                    label,
                    passphrase_protection: self.wants_passphrase_protection(),
                    host_entropy,
                }));
                encode(&protos::GetFeatures::new())
            }
            EngineCommand::Restore {
                label,
                word_count,
                u2f_counter,
            } => {
                self.state = State::AwaitRestoreFeatures(Box::new(RestoreCtx {
                    label,
                    passphrase_protection: self.wants_passphrase_protection(),
                    word_count,
                    u2f_counter,
                }));
                encode(&protos::GetFeatures::new())
            }
            EngineCommand::SignTx(psbt) => {
                self.state = State::AwaitSignKey(psbt);
                P::get_public_key(Vec::new(), false, InputScriptType::SPENDADDRESS, coin)
            }
        }?;
        Ok(EngineTransmit::Device(bytes))
    }

    pub(crate) fn exchange(
        &mut self,
        data: Vec<u8>,
    ) -> Result<Option<EngineTransmit>, TrezorError> {
        if matches!(
            self.state,
            State::AwaitHostPin(_) | State::AwaitRecoveryCharacter(_)
        ) {
            return self.consume_host_response(data);
        }

        let (msg_type, payload) = parse_frame(&data).map_err(|_| TrezorError::MalformedFrame)?;

        if matches!(self.state, State::New | State::Finished(_)) {
            return Err(TrezorError::UnexpectedMessage(
                msg_type,
                "no command in progress",
            ));
        }
        if matches!(self.state, State::AwaitPassphraseCancel) {
            return Err(TrezorError::PassphraseTooLong);
        }
        if matches!(self.state, State::AwaitLockedCancel) {
            return Err(TrezorError::Locked(P::locked_message()));
        }
        if msg_type == MessageType::MessageType_ButtonRequest as u16 {
            return Ok(Some(EngineTransmit::Device(encode(
                &protos::ButtonAck::new(),
            )?)));
        }
        if msg_type == MessageType::MessageType_PassphraseRequest as u16 {
            let on_device = self.on_device_passphrase && P::DEFAULT_ON_DEVICE_PASSPHRASE;
            if !on_device && self.passphrase.as_ref().is_some_and(P::passphrase_too_long) {
                self.state = State::AwaitPassphraseCancel;
                return Ok(Some(EngineTransmit::Device(
                    encode(&protos::Cancel::new())?,
                )));
            }
            let passphrase = self
                .passphrase
                .as_ref()
                .map_or("", crate::passphrase::HostPassphrase::as_str);
            return Ok(Some(EngineTransmit::Device(P::passphrase_ack(
                on_device, passphrase,
            )?)));
        }
        if msg_type == MessageType::MessageType_Failure as u16
            && !matches!(self.state, State::AwaitPinResult)
        {
            let failure: protos::Failure = decode(payload)?;
            let error = failure_error(failure);
            let key_mismatch = matches!(
                &error,
                TrezorError::Failure(Some(code), _) if P::KEY_MISMATCH_FAILURES.contains(code)
            );
            if !key_mismatch {
                return Err(error);
            }
            if let State::AwaitMultisigAddress(ctx) = &mut self.state
                && ctx.next < ctx.paths.len()
            {
                let bytes = encode(&get_address(
                    ctx.paths[ctx.next].clone(),
                    P::coin_name(self.network),
                    true,
                    ctx.script_type,
                    Some(ctx.multisig.clone()),
                ))?;
                ctx.next += 1;
                return Ok(Some(EngineTransmit::Device(bytes)));
            }
            return Err(error);
        }
        if msg_type == MessageType::MessageType_PinMatrixRequest as u16 {
            let request: protos::PinMatrixRequest = decode(payload)?;
            let kind = pin_request_kind(request.type_.map(|kind| kind.value()));
            if matches!(self.state, State::AwaitPinMatrix) {
                // promptpin deliberately leaves the device waiting for sendpin.
            } else if P::TOGGLE_PENDING_PIN
                && matches!(self.state, State::AwaitToggleSuccess)
                && kind == PinMatrixRequestKind::Current
            {
                self.state = State::Finished(TrezorResponse::DeviceAction(true));
                return Ok(None);
            } else if P::HOST_MANAGEMENT
                && matches!(
                    self.state,
                    State::AwaitEntropyRequest(_) | State::AwaitRecovery
                )
            {
                let resume = core::mem::replace(&mut self.state, State::New);
                self.state = State::AwaitHostPin(Box::new(resume));
                return Ok(Some(EngineTransmit::Host(HostRequest::PinMatrix { kind })));
            } else {
                self.state = State::AwaitLockedCancel;
                return Ok(Some(EngineTransmit::Device(
                    encode(&protos::Cancel::new())?,
                )));
            }
        }
        if P::CHARACTER_CIPHER && msg_type == 80 && matches!(self.state, State::AwaitRecovery) {
            let request = P::decode_character_request(payload)?;
            let resume = core::mem::replace(&mut self.state, State::New);
            self.state = State::AwaitRecoveryCharacter(Box::new(resume));
            return Ok(Some(EngineTransmit::Host(request)));
        }

        let response = match &self.state {
            State::AwaitFeatures => {
                let features = expect_features::<P>(msg_type, payload, "reading features")?;
                TrezorResponse::Info(device_info(features, self.network))
            }
            State::AwaitPublicKey(kind) => {
                let pubkey: protos::PublicKey = expect(
                    msg_type,
                    MessageType::MessageType_PublicKey,
                    payload,
                    "reading public key",
                )?;
                match kind {
                    PublicKeyKind::Fingerprint => {
                        let fingerprint = match pubkey.root_fingerprint {
                            Some(fingerprint) => Fingerprint::from(fingerprint.to_be_bytes()),
                            None => parse_xpub(&pubkey)?.fingerprint(),
                        };
                        TrezorResponse::MasterFingerprint(fingerprint)
                    }
                    PublicKeyKind::Xpub => {
                        let xpub = parse_xpub(&pubkey)?;
                        if xpub.network != NetworkKind::from(self.network) {
                            return Err(TrezorError::NetworkMismatch);
                        }
                        TrezorResponse::Xpub(xpub)
                    }
                }
            }
            State::AwaitAddress | State::AwaitMultisigAddress(_) => {
                let address: protos::Address = expect(
                    msg_type,
                    MessageType::MessageType_Address,
                    payload,
                    "reading address",
                )?;
                TrezorResponse::Address(address.address.unwrap_or_default())
            }
            State::AwaitMessageSignature => {
                let signed: protos::MessageSignature = expect(
                    msg_type,
                    MessageType::MessageType_MessageSignature,
                    payload,
                    "reading message signature",
                )?;
                let (header, compact) = signed
                    .signature()
                    .split_first()
                    .ok_or(TrezorError::InvalidInput("empty message signature".into()))?;
                let signature = bitcoin::secp256k1::ecdsa::Signature::from_compact(compact)
                    .map_err(|e| TrezorError::InvalidInput(e.to_string()))?;
                TrezorResponse::Signature(*header, signature)
            }
            State::AwaitSetupFeatures(_) => {
                let State::AwaitSetupFeatures(context) =
                    core::mem::replace(&mut self.state, State::New)
                else {
                    unreachable!("state checked above")
                };
                let features =
                    expect_features::<P>(msg_type, payload, "reading features before setup")?;
                if features.initialized.unwrap_or(false) {
                    return Err(TrezorError::AlreadyInitialized);
                }
                let entropy = context.host_entropy;
                let bytes = P::reset_device(&features, *context)?;
                self.state = State::AwaitEntropyRequest(entropy);
                return Ok(Some(EngineTransmit::Device(bytes)));
            }
            State::AwaitRestoreFeatures(_) => {
                let State::AwaitRestoreFeatures(context) =
                    core::mem::replace(&mut self.state, State::New)
                else {
                    unreachable!("state checked above")
                };
                let features =
                    expect_features::<P>(msg_type, payload, "reading features before restore")?;
                if features.initialized.unwrap_or(false) {
                    return Err(TrezorError::AlreadyInitialized);
                }
                let bytes = P::recovery_device(&features, *context)?;
                self.state = if P::CHARACTER_CIPHER {
                    State::AwaitRecovery
                } else {
                    State::AwaitSuccess
                };
                return Ok(Some(EngineTransmit::Device(bytes)));
            }
            State::AwaitEntropyRequest(host_entropy) => {
                let entropy = *host_entropy;
                let _: protos::EntropyRequest = expect(
                    msg_type,
                    MessageType::MessageType_EntropyRequest,
                    payload,
                    "reading entropy request",
                )?;
                self.state = State::AwaitSuccess;
                let ack = requests::entropy_ack(entropy.to_vec())
                    .map_err(|err| TrezorError::Encode(err.to_string()))?;
                return Ok(Some(EngineTransmit::Device(encode(&ack)?)));
            }
            State::AwaitPassphraseSetting => {
                let features =
                    expect_features::<P>(msg_type, payload, "reading passphrase setting")?;
                self.state = State::AwaitToggleSuccess;
                return Ok(Some(EngineTransmit::Device(encode(
                    &requests::apply_settings(
                        None,
                        Some(!features.passphrase_protection),
                        None,
                        None,
                    ),
                )?)));
            }
            State::AwaitPinPromptFeatures => {
                let features =
                    expect_features::<P>(msg_type, payload, "reading features before PIN entry")?;
                check_device_pin_needed(&features)?;
                self.state = State::AwaitPinMatrix;
                return Ok(Some(EngineTransmit::Device(P::get_public_key(
                    PIN_PROMPT_PATH.to_vec(),
                    false,
                    InputScriptType::SPENDADDRESS,
                    P::coin_name(self.network),
                )?)));
            }
            State::AwaitPinMatrix => TrezorResponse::DeviceAction(true),
            State::AwaitPinResult => {
                if msg_type == MessageType::MessageType_Failure as u16 {
                    let failure: protos::Failure = decode(payload)?;
                    let needs_features = P::pin_failure_needs_features(&failure);
                    let error = failure_error(failure);
                    if needs_features && !matches!(error, TrezorError::ActionCancelled(..)) {
                        self.state = State::AwaitPinFailureFeatures(Box::new(error));
                        return Ok(Some(EngineTransmit::Device(encode(
                            &protos::GetFeatures::new(),
                        )?)));
                    }
                    return Err(error);
                } else {
                    TrezorResponse::DeviceAction(true)
                }
            }
            State::AwaitPinFailureFeatures(_) => {
                let State::AwaitPinFailureFeatures(rejected) =
                    core::mem::replace(&mut self.state, State::New)
                else {
                    unreachable!("state checked above")
                };
                let features = expect_features::<P>(
                    msg_type,
                    payload,
                    "reading features after a rejected PIN",
                )?;
                check_device_pin_needed(&features)?;
                return Err(*rejected);
            }
            State::AwaitSuccess | State::AwaitToggleSuccess | State::AwaitRecovery => {
                let _: protos::Success = expect(
                    msg_type,
                    MessageType::MessageType_Success,
                    payload,
                    "reading device action result",
                )?;
                TrezorResponse::DeviceAction(true)
            }
            State::AwaitSignKey(_) => {
                let State::AwaitSignKey(psbt) = core::mem::replace(&mut self.state, State::New)
                else {
                    unreachable!("state checked above")
                };
                let pubkey: protos::PublicKey = expect(
                    msg_type,
                    MessageType::MessageType_PublicKey,
                    payload,
                    "reading master public key",
                )?;
                let master_fp = match pubkey.root_fingerprint {
                    Some(fingerprint) => Fingerprint::from(fingerprint.to_be_bytes()),
                    None => parse_xpub(&pubkey)?.fingerprint(),
                };
                P::validate_psbt(&psbt, master_fp)?;
                let tx = psbt.unsigned_tx.clone();
                let coin = P::coin_name(self.network);
                let bytes = encode(&sign_tx(&tx, &coin))?;
                self.state = State::AwaitTxRequest(Box::new(SignCtx {
                    psbt,
                    tx,
                    coin,
                    master_fp,
                    signatures: Vec::new(),
                    passes: 1,
                    ignored: std::collections::BTreeSet::new(),
                    external_inputs: P::EXTERNAL_INPUTS,
                }));
                return Ok(Some(EngineTransmit::Device(bytes)));
            }
            State::AwaitTxRequest(_) => {
                let State::AwaitTxRequest(mut context) =
                    core::mem::replace(&mut self.state, State::New)
                else {
                    unreachable!("state checked above")
                };
                let request: protos::TxRequest = expect(
                    msg_type,
                    MessageType::MessageType_TxRequest,
                    payload,
                    "signing transaction",
                )?;
                match drive_sign(&mut context, request)? {
                    SignStep::Continue(bytes) => {
                        self.state = State::AwaitTxRequest(context);
                        return Ok(Some(EngineTransmit::Device(bytes)));
                    }
                    SignStep::Done(psbt) => TrezorResponse::SignedPsbt(psbt),
                }
            }
            State::AwaitPassphraseCancel => return Err(TrezorError::PassphraseTooLong),
            State::AwaitLockedCancel => return Err(TrezorError::Locked(P::locked_message())),
            State::AwaitHostPin(_) | State::AwaitRecoveryCharacter(_) => {
                unreachable!("host response states are handled before framing")
            }
            State::New | State::Finished(_) => {
                return Err(TrezorError::UnexpectedMessage(
                    msg_type,
                    "no command in progress",
                ));
            }
        };
        self.state = State::Finished(response);
        Ok(None)
    }

    fn consume_host_response(
        &mut self,
        mut data: Vec<u8>,
    ) -> Result<Option<EngineTransmit>, TrezorError> {
        let state = core::mem::replace(&mut self.state, State::New);
        let result = match state {
            State::AwaitHostPin(resume) => {
                self.state = *resume;
                match core::str::from_utf8(&data) {
                    Ok(positions)
                        if !positions.is_empty()
                            && positions.bytes().all(|byte| byte.is_ascii_digit()) =>
                    {
                        encode(&requests::pin_matrix_ack(positions.to_owned()))
                            .map(|bytes| Some(EngineTransmit::Device(bytes)))
                    }
                    _ => Err(TrezorError::InvalidInput(
                        "PIN positions must contain ASCII digits".into(),
                    )),
                }
            }
            State::AwaitRecoveryCharacter(resume) => {
                self.state = *resume;
                if data.len() != 1 || !matches!(data[0], b'a'..=b'z' | 0x08 | b' ' | b'\n') {
                    Err(TrezorError::InvalidInput(
                        "invalid recovery cipher response".into(),
                    ))
                } else {
                    P::character_ack(data[0]).map(|bytes| Some(EngineTransmit::Device(bytes)))
                }
            }
            _ => unreachable!("host response state checked before calling"),
        };
        data.zeroize();
        result
    }

    pub(crate) fn end(self) -> Result<TrezorResponse, TrezorError> {
        match self.state {
            State::Finished(response) => Ok(response),
            _ => Err(TrezorError::InvalidInput(
                "interpreter did not reach a response".into(),
            )),
        }
    }
}

/// A sans-I/O Trezor interpreter, defaulting to mainnet and on-device passphrase entry.
pub struct TrezorInterpreter<C, T, R, E> {
    engine: Engine<TrezorProfile>,
    _marker: PhantomData<(C, T, R, E)>,
}

impl<C, T, R, E> Default for TrezorInterpreter<C, T, R, E> {
    fn default() -> Self {
        Self {
            engine: Engine::default(),
            _marker: PhantomData,
        }
    }
}

impl<C, T, R, E> TrezorInterpreter<C, T, R, E> {
    /// Selects the session network used for coin selection and returned information.
    ///
    /// Bitcoin uses `Bitcoin`, regtest uses `Regtest`, and other networks use `Testnet`.
    pub fn with_network(mut self, network: Network) -> Self {
        self.engine = self.engine.with_network(network);
        self
    }

    /// Sets the normalized host passphrase, or clears it with `None`.
    ///
    /// Host entry must be selected separately. When firmware requests host entry,
    /// passphrases longer than 50 normalized UTF-8 bytes cancel the operation.
    pub fn with_passphrase(
        mut self,
        passphrase: Option<crate::passphrase::HostPassphrase>,
    ) -> Self {
        self.engine = self.engine.with_passphrase(passphrase);
        self
    }

    /// Selects on-device passphrase entry when true, or host entry when false.
    ///
    /// On-device entry is the default.
    pub fn with_on_device_passphrase(mut self, on_device: bool) -> Self {
        self.engine = self.engine.with_on_device_passphrase(on_device);
        self
    }

    #[cfg(test)]
    fn wants_passphrase_protection(&self) -> bool {
        self.engine.wants_passphrase_protection()
    }
}

impl<C, T, R, E> Interpreter for TrezorInterpreter<C, T, R, E>
where
    C: TryInto<TrezorCommand, Error = TrezorError>,
    T: From<Vec<u8>>,
    R: From<TrezorResponse>,
    E: From<TrezorError>,
{
    type Command = C;
    type Transmit = T;
    type Response = R;
    type Error = E;

    fn start(&mut self, command: C) -> Result<T, E> {
        let command = command.try_into().map_err(E::from)?;
        match self.engine.start(command.into()).map_err(E::from)? {
            EngineTransmit::Device(bytes) => Ok(T::from(bytes)),
            EngineTransmit::Host(_) => Err(E::from(TrezorError::InvalidInput(
                "Trezor profile requested host interaction".into(),
            ))),
        }
    }

    fn exchange(&mut self, data: Vec<u8>) -> Result<Option<T>, E> {
        match self.engine.exchange(data).map_err(E::from)? {
            Some(EngineTransmit::Device(bytes)) => Ok(Some(T::from(bytes))),
            Some(EngineTransmit::Host(_)) => Err(E::from(TrezorError::InvalidInput(
                "Trezor profile requested host interaction".into(),
            ))),
            None => Ok(None),
        }
    }

    fn end(self) -> Result<R, E> {
        self.engine.end().map(R::from).map_err(E::from)
    }
}

fn check_device_pin_needed(features: &DeviceFeatures) -> Result<(), TrezorError> {
    if !features.pin_protection {
        return Err(TrezorError::AlreadyUnlocked(TrezorError::NO_PIN_NEEDED));
    }
    if features.unlocked {
        return Err(TrezorError::AlreadyUnlocked(TrezorError::PIN_ALREADY_SENT));
    }
    Ok(())
}

pub(crate) fn frame_buffer(message_type: u16, payload_len: usize) -> Result<Vec<u8>, TrezorError> {
    let length_error =
        || TrezorError::Encode("Trezor message length does not fit the wire format".into());
    let header = v1::frame_header(message_type, payload_len).map_err(|_| length_error())?;
    let capacity = header
        .len()
        .checked_add(payload_len)
        .filter(|&len| len <= isize::MAX as usize)
        .ok_or_else(length_error)?;
    let mut frame = Vec::new();
    frame.try_reserve_exact(capacity).map_err(|err| {
        TrezorError::Encode(format!("could not allocate Trezor frame buffer: {err}"))
    })?;
    frame.extend_from_slice(&header);
    Ok(frame)
}

pub(crate) fn encode<M: TrezorMessage>(message: &M) -> Result<Vec<u8>, TrezorError> {
    let encode_error = |err: protobuf::Error| TrezorError::Encode(err.to_string());
    message.check_initialized().map_err(encode_error)?;
    let payload_len = usize::try_from(message.compute_size()).map_err(|_| {
        TrezorError::Encode("Trezor message length does not fit the wire format".into())
    })?;
    let mut frame = frame_buffer(M::MESSAGE_TYPE as u16, payload_len)?;
    {
        let mut output = CodedOutputStream::vec(&mut frame);
        message
            .write_to_with_cached_sizes(&mut output)
            .and_then(|()| output.flush())
            .map_err(encode_error)?;
    }
    Ok(frame)
}

fn parse_frame(frame: &[u8]) -> Result<(u16, &[u8]), v1::CodecError> {
    match v1::parse_frame(frame) {
        Err(v1::CodecError::InvalidFrameLength { len, expected }) if len > expected => {
            v1::parse_frame(&frame[..expected])
        }
        result => result,
    }
}

fn get_address(
    address_n: Vec<u32>,
    coin_name: String,
    display: bool,
    script_type: InputScriptType,
    multisig: Option<protos::MultisigRedeemScriptType>,
) -> protos::GetAddress {
    protos::GetAddress {
        address_n,
        coin_name: Some(coin_name),
        show_display: Some(display),
        script_type: Some(script_type.into()),
        multisig: MessageField::from_option(multisig),
        ..Default::default()
    }
}

fn sign_tx(tx: &Transaction, coin: &str) -> protos::SignTx {
    let mut request = requests::sign_tx(tx, network_of(coin));
    request.set_serialize(false);
    request
}

fn decode<M: Message>(payload: &[u8]) -> Result<M, TrezorError> {
    // The existing interpreter accepts omitted response fields and applies its own defaults.
    let mut message = M::new();
    let mut input = CodedInputStream::from_bytes(payload);
    message
        .merge_from(&mut input)
        .and_then(|()| input.check_eof())
        .map_err(|err| TrezorError::Decode(err.to_string()))?;
    Ok(message)
}

fn expect<M: Message>(
    msg_type: u16,
    want: MessageType,
    payload: &[u8],
    context: &'static str,
) -> Result<M, TrezorError> {
    if msg_type != want as u16 {
        return Err(TrezorError::UnexpectedMessage(msg_type, context));
    }
    decode(payload)
}

fn expect_features<P: Profile>(
    msg_type: u16,
    payload: &[u8],
    context: &'static str,
) -> Result<DeviceFeatures, TrezorError> {
    if msg_type != MessageType::MessageType_Features as u16 {
        return Err(TrezorError::UnexpectedMessage(msg_type, context));
    }
    P::decode_features(payload)
}

fn pin_request_kind(value: Option<i32>) -> PinMatrixRequestKind {
    use protos::pin_matrix_request::PinMatrixRequestType;
    match value {
        Some(value) if value == PinMatrixRequestType::PinMatrixRequestType_Current as i32 => {
            PinMatrixRequestKind::Current
        }
        Some(value) if value == PinMatrixRequestType::PinMatrixRequestType_NewFirst as i32 => {
            PinMatrixRequestKind::NewFirst
        }
        Some(value) if value == PinMatrixRequestType::PinMatrixRequestType_NewSecond as i32 => {
            PinMatrixRequestKind::NewSecond
        }
        Some(value) => PinMatrixRequestKind::Unknown(value),
        None => PinMatrixRequestKind::Current,
    }
}

fn failure_error(failure: protos::Failure) -> TrezorError {
    let cancelled = protos::failure::FailureType::Failure_ActionCancelled as i32;
    let pin_cancelled = protos::failure::FailureType::Failure_PinCancelled as i32;
    match failure.code.map(|code| code.value()) {
        Some(code) if code == cancelled || code == pin_cancelled => TrezorError::ActionCancelled(
            code,
            failure.message.filter(|message| !message.is_empty()),
        ),
        code => {
            let message = failure.message.unwrap_or_default();
            TrezorError::Failure(
                code,
                if message.is_empty() {
                    "device reported a failure".into()
                } else {
                    message
                },
            )
        }
    }
}

fn trezor_device_features(features: protos::Features) -> DeviceFeatures {
    let on_device_passphrase_entry = on_device_passphrase_entry(&features);
    DeviceFeatures {
        major_version: features.major_version(),
        minor_version: features.minor_version(),
        patch_version: features.patch_version(),
        pin_protection: features.pin_protection.unwrap_or(false),
        passphrase_protection: features.passphrase_protection.unwrap_or(false),
        label: features.label,
        initialized: features.initialized,
        unlocked: features.unlocked.unwrap_or(false),
        model: features.model,
        on_device_passphrase_entry,
    }
}

fn device_info(features: DeviceFeatures, network: Network) -> TrezorDeviceInfo {
    TrezorDeviceInfo {
        version: format!(
            "{}.{}.{}",
            features.major_version, features.minor_version, features.patch_version
        ),
        network,
        model: features.model,
        initialized: features.initialized,
        label: features.label,
        on_device_passphrase_entry: features.on_device_passphrase_entry,
        needs_pin_sent: features.pin_protection && !features.unlocked,
        passphrase_protection: features.passphrase_protection,
    }
}

#[cfg(test)]
fn features_info(features: protos::Features, network: Network) -> TrezorDeviceInfo {
    device_info(trezor_device_features(features), network)
}

fn on_device_passphrase_entry(features: &protos::Features) -> bool {
    features
        .capabilities
        .contains(&protos::features::Capability::Capability_PassphraseEntry.into())
}

type TxType = protos::tx_ack::TransactionType;
type AckInput = protos::tx_ack::transaction_type::TxInputType;
type AckOutput = protos::tx_ack::transaction_type::TxOutputType;

fn prev_hash_bytes(txid: bitcoin::Txid) -> [u8; 32] {
    let mut bytes = txid.to_byte_array();
    bytes.reverse();
    bytes
}

fn prev_tx<'a>(ctx: &'a SignCtx, hash: &[u8]) -> Result<&'a Transaction, TrezorError> {
    let missing = || {
        TrezorError::InvalidInput(
            "psbt is missing the previous transaction the device asked for".into(),
        )
    };
    let mut bytes: [u8; 32] = hash.try_into().map_err(|_| missing())?;
    bytes.reverse();
    let txid = bitcoin::Txid::from_byte_array(bytes);
    ctx.psbt
        .inputs
        .iter()
        .filter_map(|input| input.non_witness_utxo.as_ref())
        .find(|tx| tx.compute_txid() == txid)
        .ok_or_else(missing)
}

fn placeholder_hd_node(public_key: Vec<u8>) -> protos::HDNodeType {
    protos::HDNodeType {
        depth: Some(0),
        fingerprint: Some(0),
        child_num: Some(0),
        chain_code: Some(vec![0; 32]),
        public_key: Some(public_key),
        ..Default::default()
    }
}

type Bip32Derivations =
    std::collections::BTreeMap<bitcoin::secp256k1::PublicKey, (Fingerprint, DerivationPath)>;

fn parse_multisig(
    script: &bitcoin::Script,
    derivations: &Bip32Derivations,
    xpubs: &std::collections::BTreeMap<Xpub, (Fingerprint, DerivationPath)>,
) -> Option<protos::MultisigRedeemScriptType> {
    let mut instructions = script.instructions();
    let threshold = match instructions.next()?.ok()? {
        bitcoin::script::Instruction::Op(op) => op.to_u8().checked_sub(0x50)?,
        _ => return None,
    };
    if !(1..=15).contains(&threshold) {
        return None;
    }

    let mut keys = Vec::new();
    let mut trailer = None;
    for instruction in instructions.by_ref() {
        match instruction.ok()? {
            bitcoin::script::Instruction::PushBytes(bytes) if bytes.len() == 33 => {
                keys.push(bytes.as_bytes().to_vec());
            }
            bitcoin::script::Instruction::Op(op) => {
                trailer = Some(op);
                break;
            }
            _ => return None,
        }
    }
    let count = trailer?.to_u8().checked_sub(0x50)?;
    if usize::from(count) != keys.len() || keys.is_empty() || usize::from(threshold) > keys.len() {
        return None;
    }
    if instructions.next()?.ok()?
        != bitcoin::script::Instruction::Op(bitcoin::opcodes::all::OP_CHECKMULTISIG)
    {
        return None;
    }
    if instructions.next().is_some() {
        return None;
    }

    let pubkeys = keys
        .into_iter()
        .map(|key| {
            let (node, address_n) = multisig_node_from_xpubs(&key, derivations, xpubs)
                .unwrap_or_else(|| (placeholder_hd_node(key), Vec::new()));
            protos::multisig_redeem_script_type::HDNodePathType {
                node: MessageField::some(node),
                address_n,
                ..Default::default()
            }
        })
        .collect::<Vec<_>>();

    Some(protos::MultisigRedeemScriptType {
        signatures: vec![Vec::new(); pubkeys.len()],
        m: Some(u32::from(threshold)),
        pubkeys,
        ..Default::default()
    })
}

fn multisig_node_from_xpubs(
    key: &[u8],
    derivations: &Bip32Derivations,
    xpubs: &std::collections::BTreeMap<Xpub, (Fingerprint, DerivationPath)>,
) -> Option<(protos::HDNodeType, Vec<u32>)> {
    let pubkey = bitcoin::secp256k1::PublicKey::from_slice(key).ok()?;
    let (fingerprint, path) = derivations.get(&pubkey)?;
    let path = path.to_u32_vec();
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    xpubs.iter().find_map(|(xpub, (origin_fp, origin_path))| {
        let origin = origin_path.to_u32_vec();
        if origin_fp != fingerprint || !path.starts_with(&origin) {
            return None;
        }
        let remainder = DerivationPath::from(
            path[origin.len()..]
                .iter()
                .copied()
                .map(ChildNumber::from)
                .collect::<Vec<_>>(),
        );
        if xpub.derive_pub(&secp, &remainder).ok()?.public_key != pubkey {
            return None;
        }
        Some((
            protos::HDNodeType {
                depth: Some(u32::from(xpub.depth)),
                fingerprint: Some(u32::from_be_bytes(xpub.parent_fingerprint.to_bytes())),
                child_num: Some(u32::from(xpub.child_number)),
                chain_code: Some(xpub.chain_code.to_bytes().to_vec()),
                public_key: Some(xpub.public_key.serialize().to_vec()),
                ..Default::default()
            },
            path[origin.len()..].to_vec(),
        ))
    })
}

fn multisig_script_type(address_type: TrezorMultisigAddressType) -> InputScriptType {
    match address_type {
        TrezorMultisigAddressType::Legacy => InputScriptType::SPENDMULTISIG,
        TrezorMultisigAddressType::ShWit => InputScriptType::SPENDP2SHWITNESS,
        TrezorMultisigAddressType::Wit => InputScriptType::SPENDWITNESS,
    }
}

struct MultisigKey {
    pubkey: Vec<u8>,
    path: Vec<u32>,
    node: protos::multisig_redeem_script_type::HDNodePathType,
}

fn origin_path(origin: Option<&(Fingerprint, DerivationPath)>) -> Vec<u32> {
    origin.map_or_else(Vec::new, |(_, path)| path.to_u32_vec())
}

fn multisig_script(
    address: &TrezorMultisigAddress,
) -> Result<(protos::MultisigRedeemScriptType, Vec<Vec<u32>>), TrezorError> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let mut keys = address
        .keys
        .iter()
        .map(|key| multisig_key(&secp, key))
        .collect::<Result<Vec<_>, _>>()?;
    let threshold = usize::from(address.threshold);
    if keys.is_empty() || threshold == 0 || threshold > keys.len() {
        return Err(TrezorError::InvalidInput(format!(
            "multisig address display needs a threshold of 1 to {}, got {}",
            keys.len(),
            address.threshold
        )));
    }
    let paths = keys.iter().map(|key| key.path.clone()).collect();
    if address.sorted {
        keys.sort_by(|left, right| left.pubkey.cmp(&right.pubkey));
    }
    Ok((
        protos::MultisigRedeemScriptType {
            signatures: vec![Vec::new(); keys.len()],
            m: Some(u32::from(address.threshold)),
            pubkeys: keys.into_iter().map(|key| key.node).collect(),
            ..Default::default()
        },
        paths,
    ))
}

fn multisig_key(
    secp: &bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::VerifyOnly>,
    key: &DescriptorPublicKey,
) -> Result<MultisigKey, TrezorError> {
    match key {
        DescriptorPublicKey::XPub(key) => {
            if key.wildcard != Wildcard::None {
                return Err(TrezorError::InvalidInput(
                    "multisig address display requires concrete key derivation paths".into(),
                ));
            }
            let derived = key
                .xkey
                .derive_pub(secp, &key.derivation_path)
                .map_err(|e| TrezorError::InvalidInput(e.to_string()))?;
            let mut path = origin_path(key.origin.as_ref());
            path.extend(key.derivation_path.to_u32_vec());
            Ok(MultisigKey {
                pubkey: derived.public_key.serialize().to_vec(),
                path,
                node: protos::multisig_redeem_script_type::HDNodePathType {
                    node: MessageField::some(protos::HDNodeType {
                        depth: Some(u32::from(key.xkey.depth)),
                        fingerprint: Some(u32::from_be_bytes(
                            key.xkey.parent_fingerprint.to_bytes(),
                        )),
                        child_num: Some(u32::from(key.xkey.child_number)),
                        chain_code: Some(key.xkey.chain_code.to_bytes().to_vec()),
                        public_key: Some(key.xkey.public_key.serialize().to_vec()),
                        ..Default::default()
                    }),
                    address_n: key.derivation_path.to_u32_vec(),
                    ..Default::default()
                },
            })
        }
        DescriptorPublicKey::Single(key) => {
            let SinglePubKey::FullKey(pubkey) = key.key else {
                return Err(TrezorError::InvalidInput(
                    "multisig address display does not support x-only public keys".into(),
                ));
            };
            let pubkey = pubkey.to_bytes();
            Ok(MultisigKey {
                pubkey: pubkey.clone(),
                path: origin_path(key.origin.as_ref()),
                node: protos::multisig_redeem_script_type::HDNodePathType {
                    node: MessageField::some(placeholder_hd_node(pubkey)),
                    ..Default::default()
                },
            })
        }
        DescriptorPublicKey::MultiXPub(_) => Err(TrezorError::InvalidInput(
            "multisig address display does not support multipath keys".into(),
        )),
    }
}

fn our_derivation(
    derivations: &std::collections::BTreeMap<
        bitcoin::secp256k1::PublicKey,
        (Fingerprint, DerivationPath),
    >,
    master_fp: Fingerprint,
) -> Option<(bitcoin::secp256k1::PublicKey, DerivationPath)> {
    derivations
        .iter()
        .find(|(_, (fingerprint, _))| *fingerprint == master_fp)
        .map(|(key, (_, path))| (*key, path.clone()))
}

fn unsigned_derivation(
    input: &bitcoin::psbt::Input,
    master_fp: Fingerprint,
) -> Option<(bitcoin::secp256k1::PublicKey, DerivationPath)> {
    input
        .bip32_derivation
        .iter()
        .filter(|(_, (fingerprint, _))| *fingerprint == master_fp)
        .find(|(key, _)| {
            !input
                .partial_sigs
                .contains_key(&bitcoin::PublicKey::new(**key))
        })
        .map(|(key, (_, path))| (*key, path.clone()))
}

fn taproot_derivation(
    input: &bitcoin::psbt::Input,
    master_fp: Fingerprint,
) -> Option<DerivationPath> {
    let internal_key = input.tap_internal_key?;
    input
        .tap_key_origins
        .iter()
        .find(|(key, (_, (fingerprint, _)))| **key == internal_key && *fingerprint == master_fp)
        .map(|(_, (_, (_, path)))| path.clone())
}

fn spend_script_type(
    input: &bitcoin::psbt::Input,
    script_pubkey: &bitcoin::Script,
    xpubs: &std::collections::BTreeMap<Xpub, (Fingerprint, DerivationPath)>,
) -> Result<InputScriptType, TrezorError> {
    let p2sh = script_pubkey.is_p2sh();
    let script = if p2sh {
        let redeem_script = input
            .redeem_script
            .clone()
            .ok_or(TrezorError::InvalidInput(
                "p2sh input has no redeem script".into(),
            ))?;
        if redeem_script.to_p2sh().as_script() != script_pubkey {
            return Err(TrezorError::InvalidInput(
                "p2sh input redeem script does not hash to the prevout script pubkey".into(),
            ));
        }
        redeem_script
    } else {
        script_pubkey.to_owned()
    };
    if script.is_p2wsh() {
        let witness_script = input
            .witness_script
            .clone()
            .ok_or(TrezorError::InvalidInput(
                "p2wsh input has no witness script".into(),
            ))?;
        if witness_script.to_p2wsh() != script {
            return Err(TrezorError::InvalidInput(
                "p2wsh input witness script does not hash to the prevout witness program".into(),
            ));
        }
        if parse_multisig(&witness_script, &input.bip32_derivation, xpubs).is_none() {
            return Err(TrezorError::Unsupported(
                "only multisig witness scripts are supported",
            ));
        }
        return Ok(if p2sh {
            InputScriptType::SPENDP2SHWITNESS
        } else {
            InputScriptType::SPENDWITNESS
        });
    }
    if parse_multisig(&script, &input.bip32_derivation, xpubs).is_some() {
        if !p2sh {
            return Err(TrezorError::Unsupported(
                "bare multisig inputs cannot be signed",
            ));
        }
        return Ok(InputScriptType::SPENDMULTISIG);
    }
    if input.witness_script.is_some() {
        return Err(TrezorError::Unsupported(
            "script path signing is not yet supported",
        ));
    }
    match script.witness_version() {
        Some(bitcoin::WitnessVersion::V0) if script.is_p2wpkh() => Ok(if p2sh {
            InputScriptType::SPENDP2SHWITNESS
        } else {
            InputScriptType::SPENDWITNESS
        }),
        Some(bitcoin::WitnessVersion::V1) if script.is_p2tr() => Ok(InputScriptType::SPENDTAPROOT),
        Some(_) => Err(TrezorError::Unsupported(
            "only p2wpkh and p2tr witness inputs are supported",
        )),
        None if script.is_p2pkh() => Ok(InputScriptType::SPENDADDRESS),
        None => Err(TrezorError::Unsupported(
            "only p2pkh, p2wpkh and p2tr inputs are supported",
        )),
    }
}

fn our_input(ctx: &SignCtx, index: usize) -> Result<(TxType, bool), TrezorError> {
    let txin = ctx
        .tx
        .input
        .get(index)
        .ok_or(TrezorError::InvalidInput("input out of range".into()))?;
    let psbt_input = ctx
        .psbt
        .inputs
        .get(index)
        .ok_or(TrezorError::InvalidInput("psbt input out of range".into()))?;
    let utxo = psbt_input
        .witness_utxo
        .as_ref()
        .or_else(|| {
            psbt_input
                .non_witness_utxo
                .as_ref()
                .and_then(|tx| tx.output.get(txin.previous_output.vout as usize))
        })
        .ok_or(TrezorError::InvalidInput(
            "psbt input has no utxo to sign".into(),
        ))?;
    let belongs_to_device = taproot_derivation(psbt_input, ctx.master_fp).is_some()
        || our_derivation(&psbt_input.bip32_derivation, ctx.master_fp).is_some();
    if ctx.external_inputs && !belongs_to_device {
        let coin_type = if ctx.coin == "Bitcoin" { 0 } else { 1 };
        return Ok((
            TxType {
                inputs: vec![AckInput {
                    address_n: vec![0x8000_0054, 0x8000_0000 | coin_type, 0x8000_0000, 0, 0],
                    prev_hash: Some(prev_hash_bytes(txin.previous_output.txid).to_vec()),
                    prev_index: Some(txin.previous_output.vout),
                    sequence: Some(txin.sequence.to_consensus_u32()),
                    script_type: Some(InputScriptType::SPENDWITNESS.into()),
                    amount: Some(utxo.value.to_sat()),
                    ..Default::default()
                }],
                ..Default::default()
            },
            true,
        ));
    }
    let script_type = spend_script_type(psbt_input, &utxo.script_pubkey, &ctx.psbt.xpub)?;
    let multisig = match script_type {
        InputScriptType::SPENDMULTISIG => psbt_input.redeem_script.as_ref().and_then(|script| {
            parse_multisig(script, &psbt_input.bip32_derivation, &ctx.psbt.xpub)
        }),
        InputScriptType::SPENDWITNESS | InputScriptType::SPENDP2SHWITNESS => {
            psbt_input.witness_script.as_ref().and_then(|script| {
                parse_multisig(script, &psbt_input.bip32_derivation, &ctx.psbt.xpub)
            })
        }
        _ => None,
    };
    let mut ignore = false;
    let path = match script_type {
        InputScriptType::SPENDTAPROOT => {
            ignore = psbt_input.tap_key_sig.is_some();
            taproot_derivation(psbt_input, ctx.master_fp)
        }
        _ => match unsigned_derivation(psbt_input, ctx.master_fp) {
            Some((_, path)) => Some(path),
            None => {
                ignore = true;
                our_derivation(&psbt_input.bip32_derivation, ctx.master_fp).map(|(_, path)| path)
            }
        },
    }
    .ok_or(TrezorError::InvalidInput(
        "psbt input has no unsigned key derivation for this device".into(),
    ))?;
    let acked = TxType {
        inputs: vec![AckInput {
            address_n: address_n(&path),
            prev_hash: Some(prev_hash_bytes(txin.previous_output.txid).to_vec()),
            prev_index: Some(txin.previous_output.vout),
            sequence: Some(txin.sequence.to_consensus_u32()),
            script_type: Some(script_type.into()),
            amount: Some(utxo.value.to_sat()),
            multisig: MessageField::from_option(multisig),
            ..Default::default()
        }],
        ..Default::default()
    };
    Ok((acked, ignore))
}

fn our_output(ctx: &SignCtx, index: usize) -> Result<TxType, TrezorError> {
    let txout = ctx
        .tx
        .output
        .get(index)
        .ok_or(TrezorError::InvalidInput("output out of range".into()))?;
    let psbt_output = ctx
        .psbt
        .outputs
        .get(index)
        .ok_or(TrezorError::InvalidInput("psbt output out of range".into()))?;
    let network = network_of(&ctx.coin);
    let mut ack = AckOutput {
        amount: Some(txout.value.to_sat()),
        ..Default::default()
    };
    if txout.script_pubkey.is_op_return() {
        ack.script_type = Some(OutputScriptType::PAYTOOPRETURN.into());
        ack.op_return_data = Some(op_return_data(&txout.script_pubkey)?);
        return Ok(TxType {
            outputs: vec![ack],
            ..Default::default()
        });
    }
    let address = bitcoin::Address::from_script(&txout.script_pubkey, network)
        .map_err(|e| TrezorError::InvalidInput(e.to_string()))?;
    ack.script_type = Some(OutputScriptType::PAYTOADDRESS.into());
    ack.address = Some(address.to_string());
    if let Some(path) = change_derivation(psbt_output, &txout.script_pubkey, ctx.master_fp) {
        ack.script_type = Some(change_script_type(&txout.script_pubkey).into());
        ack.address_n = address_n(&path);
        ack.address = None;

        let p2sh = txout.script_pubkey.is_p2sh();
        let redeem = psbt_output.redeem_script.as_ref();
        if let Some(redeem) = redeem {
            if !p2sh {
                return Err(TrezorError::InvalidInput(
                    "change output has a redeem script but is not p2sh".into(),
                ));
            }
            if redeem.to_p2sh() != txout.script_pubkey {
                return Err(TrezorError::InvalidInput(
                    "change output redeem script does not hash to its script pubkey".into(),
                ));
            }
        }

        let nested = redeem.is_some_and(|redeem| redeem.is_p2wsh());
        let witness = txout.script_pubkey.is_p2wsh() || nested;
        if let Some(witness_script) = psbt_output.witness_script.as_ref() {
            if !witness {
                return Err(TrezorError::InvalidInput(
                    "change output has a witness script but is not p2wsh".into(),
                ));
            }
            let program = if nested {
                redeem.expect("nested implies a redeem script")
            } else {
                &txout.script_pubkey
            };
            if witness_script.to_p2wsh() != *program {
                return Err(TrezorError::InvalidInput(
                    "change output witness script does not hash to its witness program".into(),
                ));
            }
        }

        let script = if witness {
            psbt_output.witness_script.as_ref()
        } else {
            redeem
        };
        match script.and_then(|script| {
            parse_multisig(script, &psbt_output.bip32_derivation, &ctx.psbt.xpub)
        }) {
            Some(multisig) => {
                ack.multisig = MessageField::some(multisig);
                if !witness {
                    ack.script_type = Some(OutputScriptType::PAYTOMULTISIG.into());
                }
            }
            None if witness => {
                return Err(TrezorError::InvalidInput(
                    "p2wsh change output has no multisig witness script".into(),
                ));
            }
            None if p2sh && !redeem.is_some_and(|redeem| redeem.is_p2wpkh()) => {
                return Err(TrezorError::InvalidInput(
                    "p2sh change output is neither multisig nor p2sh-wrapped segwit".into(),
                ));
            }
            None => {}
        }
    }
    Ok(TxType {
        outputs: vec![ack],
        ..Default::default()
    })
}

fn op_return_data(script_pubkey: &bitcoin::Script) -> Result<Vec<u8>, TrezorError> {
    script_pubkey
        .instructions()
        .flatten()
        .find_map(|instruction| {
            instruction
                .push_bytes()
                .map(|bytes| bytes.as_bytes().to_vec())
        })
        .ok_or(TrezorError::InvalidInput(
            "op_return output has no data to sign".into(),
        ))
}

fn change_derivation(
    output: &bitcoin::psbt::Output,
    script_pubkey: &bitcoin::Script,
    master_fp: Fingerprint,
) -> Option<DerivationPath> {
    if script_pubkey.is_p2tr() {
        let internal_key = output.tap_internal_key?;
        return output
            .tap_key_origins
            .iter()
            .find(|(key, (_, (fingerprint, _)))| **key == internal_key && *fingerprint == master_fp)
            .map(|(_, (_, (_, path)))| path.clone());
    }
    our_derivation(&output.bip32_derivation, master_fp).map(|(_, path)| path)
}

fn change_script_type(script_pubkey: &bitcoin::Script) -> OutputScriptType {
    if script_pubkey.is_p2tr() {
        OutputScriptType::PAYTOTAPROOT
    } else if script_pubkey.is_p2wpkh() || script_pubkey.is_p2wsh() {
        OutputScriptType::PAYTOWITNESS
    } else if script_pubkey.is_p2sh() {
        OutputScriptType::PAYTOP2SHWITNESS
    } else {
        OutputScriptType::PAYTOADDRESS
    }
}

fn network_of(coin: &str) -> Network {
    match coin {
        "Bitcoin" => Network::Bitcoin,
        "Regtest" => Network::Regtest,
        _ => Network::Testnet,
    }
}

fn finish_sign(ctx: &mut SignCtx) -> Result<Box<Psbt>, TrezorError> {
    let master_fp = ctx.master_fp;
    let ignored = core::mem::take(&mut ctx.ignored);
    for (index, signature) in core::mem::take(&mut ctx.signatures) {
        if ignored.contains(&(index as usize)) {
            continue;
        }
        let input = ctx
            .psbt
            .inputs
            .get_mut(index as usize)
            .ok_or(TrezorError::InvalidInput(
                "signature for unknown input".into(),
            ))?;
        if input.tap_internal_key.is_some() && input.tap_key_sig.is_none() {
            let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&signature)
                .map_err(|e| TrezorError::InvalidInput(e.to_string()))?;
            input.tap_key_sig = Some(bitcoin::taproot::Signature {
                signature: sig,
                sighash_type: bitcoin::sighash::TapSighashType::Default,
            });
            continue;
        }
        let (public_key, _) = unsigned_derivation(input, master_fp).ok_or(
            TrezorError::InvalidInput("signed input has no key derivation for this device".into()),
        )?;
        let sig = bitcoin::secp256k1::ecdsa::Signature::from_der(&signature)
            .map_err(|e| TrezorError::InvalidInput(e.to_string()))?;
        input.partial_sigs.insert(
            bitcoin::PublicKey::new(public_key),
            bitcoin::ecdsa::Signature {
                signature: sig,
                sighash_type: bitcoin::sighash::EcdsaSighashType::All,
            },
        );
    }
    Ok(ctx.psbt.clone())
}

enum SignStep {
    Continue(Vec<u8>),
    Done(Box<Psbt>),
}

fn has_unsigned_key(ctx: &SignCtx) -> bool {
    ctx.psbt.inputs.iter().any(|input| {
        input.tap_internal_key.is_none() && unsigned_derivation(input, ctx.master_fp).is_some()
    })
}

fn drive_sign(ctx: &mut SignCtx, request: protos::TxRequest) -> Result<SignStep, TrezorError> {
    use protos::tx_request::RequestType;

    if let Some(serialized) = request.serialized.into_option()
        && let (Some(index), Some(signature)) = (serialized.signature_index, serialized.signature)
    {
        ctx.signatures.push((index, signature));
    }

    let details = request.details.as_ref().unwrap_or_default();
    let request_type = request
        .request_type
        .and_then(|ty| ty.enum_value().ok())
        .ok_or(TrezorError::Unsupported("unknown transaction request"))?;

    let tx = match &details.tx_hash {
        Some(hash) => Some(prev_tx(ctx, hash)?),
        None => None,
    };
    let index = details.request_index.unwrap_or(0) as usize;

    let ack = match (request_type, tx) {
        (RequestType::TXFINISHED, _) => {
            let psbt = finish_sign(ctx)?;
            if has_unsigned_key(ctx) {
                ctx.passes += 1;
                if ctx.passes > MAX_SIGN_PASSES {
                    return Err(TrezorError::InvalidInput(
                        "multisig signing did not converge".into(),
                    ));
                }
                return Ok(SignStep::Continue(encode(&sign_tx(&ctx.tx, &ctx.coin))?));
            }
            return Ok(SignStep::Done(psbt));
        }
        (RequestType::TXMETA, prev) => requests::tx_ack_meta(prev.unwrap_or(&ctx.tx)),
        (RequestType::TXINPUT, Some(prev)) => {
            let Some(input) = prev.input.get(index) else {
                return Err(TrezorError::InvalidInput(
                    "previous input out of range".into(),
                ));
            };
            requests::tx_ack_prev_input(input)
        }
        (RequestType::TXINPUT, None) => {
            let (acked, ignore) = our_input(ctx, index)?;
            if ignore {
                ctx.ignored.insert(index);
            }
            protos::TxAck {
                tx: MessageField::some(acked),
                ..Default::default()
            }
        }
        (RequestType::TXOUTPUT, Some(prev)) => {
            let Some(output) = prev.output.get(index) else {
                return Err(TrezorError::InvalidInput(
                    "previous output out of range".into(),
                ));
            };
            requests::tx_ack_prev_output(output)
        }
        (RequestType::TXOUTPUT, None) => protos::TxAck {
            tx: MessageField::some(our_output(ctx, index)?),
            ..Default::default()
        },
        (ty, _) => {
            return Err(TrezorError::Unsupported(match ty {
                RequestType::TXEXTRADATA => "extra data is not supported",
                RequestType::TXPAYMENTREQ => "payment requests are not supported",
                _ => "origin transactions are not supported",
            }));
        }
    };
    Ok(SignStep::Continue(encode(&ack)?))
}

pub(crate) fn address_n(path: &DerivationPath) -> Vec<u32> {
    utils::convert_path(path)
}

fn parse_xpub(response: &protos::PublicKey) -> Result<Xpub, TrezorError> {
    responses::public_key(response).map_err(|err| TrezorError::InvalidInput(err.to_string()))
}

pub(crate) fn proto_script_type(value: TrezorInputScriptType) -> InputScriptType {
    match value {
        TrezorInputScriptType::SpendAddress => InputScriptType::SPENDADDRESS,
        TrezorInputScriptType::SpendMultisig => InputScriptType::SPENDMULTISIG,
        TrezorInputScriptType::External => InputScriptType::EXTERNAL,
        TrezorInputScriptType::SpendWitness => InputScriptType::SPENDWITNESS,
        TrezorInputScriptType::SpendP2shWitness => InputScriptType::SPENDP2SHWITNESS,
        TrezorInputScriptType::SpendTaproot => InputScriptType::SPENDTAPROOT,
    }
}

pub(crate) fn script_type(
    format: Option<AddressType>,
    path: &DerivationPath,
) -> TrezorInputScriptType {
    match format {
        Some(AddressType::P2pkh) => TrezorInputScriptType::SpendAddress,
        Some(AddressType::P2sh) => TrezorInputScriptType::SpendP2shWitness,
        Some(AddressType::P2wpkh) => TrezorInputScriptType::SpendWitness,
        Some(AddressType::P2tr) => TrezorInputScriptType::SpendTaproot,
        _ => script_type_from_purpose(path),
    }
}

fn script_type_from_purpose(path: &DerivationPath) -> TrezorInputScriptType {
    match path
        .into_iter()
        .next()
        .map(|child| u32::from(*child) & 0x7fff_ffff)
    {
        Some(44) => TrezorInputScriptType::SpendAddress,
        Some(49) => TrezorInputScriptType::SpendP2shWitness,
        Some(86) => TrezorInputScriptType::SpendTaproot,
        _ => TrezorInputScriptType::SpendWitness,
    }
}

fn coin_name(network: Network) -> String {
    match network {
        Network::Bitcoin => "Bitcoin",
        Network::Regtest => "Regtest",
        _ => "Testnet",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common;
    use crate::common::{
        Command, DeviceCode, DisplayAddress, Error, ErrorKind, Response, Transmit,
    };
    use core::str::FromStr;
    use protobuf::EnumOrUnknown;

    const XPUB: &str = "xpub6CLSXAha9gjRDyBn9wvyegsMdWKwengbdwY838GnzdyUxXfL9w7YKhczFkTuW4VaApKBw7UYVzbddataVrzYNjK8LWcyBy7MSHfwi15HnZS";

    type Interp = TrezorInterpreter<Command, Transmit, Response, Error>;

    fn decode_transmit<M: Message>(transmit: Transmit) -> (u16, M) {
        let (msg_type, payload) = v1::parse_frame(&transmit.payload).unwrap();
        (msg_type, M::parse_from_bytes(payload).unwrap())
    }

    fn framed<M: TrezorMessage>(msg: &M) -> Vec<u8> {
        encode(msg).unwrap()
    }

    fn frame(message_type: MessageType, payload: &[u8]) -> Vec<u8> {
        let mut frame = frame_buffer(message_type as u16, payload.len()).unwrap();
        frame.extend_from_slice(payload);
        frame
    }

    fn test_features() -> protos::Features {
        protos::Features {
            major_version: Some(0),
            minor_version: Some(0),
            patch_version: Some(0),
            ..Default::default()
        }
    }

    fn public_key(xpub: &str, root_fingerprint: Option<u32>) -> protos::PublicKey {
        protos::PublicKey {
            node: MessageField::some(placeholder_hd_node(vec![0; 33])),
            xpub: Some(xpub.to_owned()),
            root_fingerprint,
            ..Default::default()
        }
    }

    fn test_key(index: u32) -> bitcoin::secp256k1::PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        Xpub::from_str(XPUB)
            .unwrap()
            .derive_pub(
                &secp,
                &[bitcoin::bip32::ChildNumber::from_normal_idx(index).unwrap()],
            )
            .unwrap()
            .public_key
    }

    fn ours() -> Fingerprint {
        Fingerprint::from([1u8, 2, 3, 4])
    }

    fn theirs() -> Fingerprint {
        Fingerprint::from([9u8, 9, 9, 9])
    }

    fn p2pkh_script(key: bitcoin::secp256k1::PublicKey) -> bitcoin::ScriptBuf {
        bitcoin::ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(key).pubkey_hash())
    }

    #[test]
    fn spend_script_type_follows_script_pubkey_not_purpose() {
        let key = test_key(0);
        let input = bitcoin::psbt::Input {
            bip32_derivation: [(key, (ours(), "m/84'/1'/0'/0/0".parse().unwrap()))].into(),
            ..Default::default()
        };
        assert_eq!(
            spend_script_type(&input, &p2pkh_script(key), &Default::default()).unwrap(),
            InputScriptType::SPENDADDRESS
        );
    }

    fn multisig_script_of(
        threshold: i64,
        keys: &[bitcoin::secp256k1::PublicKey],
    ) -> bitcoin::ScriptBuf {
        let mut builder = bitcoin::script::Builder::new().push_int(threshold);
        for key in keys {
            builder = builder.push_key(&bitcoin::PublicKey::new(*key));
        }
        builder
            .push_int(keys.len() as i64)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
            .into_script()
    }

    #[test]
    fn parse_multisig_reads_threshold_and_keys_in_script_order() {
        let keys = [test_key(0), test_key(1), test_key(2)];
        let script = multisig_script_of(2, &keys);
        let parsed = parse_multisig(&script, &Default::default(), &Default::default())
            .expect("multisig script");

        assert_eq!(parsed.m, Some(2));
        assert_eq!(parsed.signatures.len(), 3);
        assert!(parsed.signatures.iter().all(|sig| sig.is_empty()));
        assert_eq!(
            parsed
                .pubkeys
                .iter()
                .map(|entry| entry.node.public_key())
                .collect::<Vec<_>>(),
            keys.iter().map(|key| key.serialize()).collect::<Vec<_>>()
        );
        assert!(
            parsed
                .pubkeys
                .iter()
                .all(|entry| entry.address_n.is_empty())
        );
    }

    #[test]
    fn parse_multisig_rejects_non_multisig_scripts() {
        let key = test_key(0);
        assert!(
            parse_multisig(&p2pkh_script(key), &Default::default(), &Default::default()).is_none()
        );
        assert!(
            parse_multisig(
                &bitcoin::ScriptBuf::new(),
                &Default::default(),
                &Default::default()
            )
            .is_none()
        );
    }

    #[test]
    fn parse_multisig_upgrades_nodes_from_global_xpubs() {
        let xpub = Xpub::from_str(XPUB_OURS).unwrap();
        let derived = xpub
            .derive_pub(
                &bitcoin::secp256k1::Secp256k1::verification_only(),
                &"0/7".parse::<DerivationPath>().unwrap(),
            )
            .unwrap();
        let script = multisig_script_of(1, &[derived.public_key]);
        let full_path: DerivationPath = "m/84'/1'/0'/0/7".parse().unwrap();
        let input = bitcoin::psbt::Input {
            bip32_derivation: [(derived.public_key, (ours(), full_path))].into(),
            ..Default::default()
        };
        let xpubs = [(xpub, (ours(), "m/84'/1'/0'".parse().unwrap()))].into();

        let parsed =
            parse_multisig(&script, &input.bip32_derivation, &xpubs).expect("multisig script");
        let entry = &parsed.pubkeys[0];
        assert_eq!(entry.address_n, vec![0, 7]);
        assert_eq!(entry.node.chain_code(), xpub.chain_code.to_bytes());
        assert_eq!(entry.node.depth(), 3);
    }

    fn sign_ctx_with(signed: &[bitcoin::secp256k1::PublicKey]) -> SignCtx {
        let ours_a = test_key(0);
        let ours_b = test_key(1);
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
        psbt.inputs[0].bip32_derivation = [
            (ours_a, (ours(), "m/48'/1'/0'/2'/0/0".parse().unwrap())),
            (ours_b, (ours(), "m/48'/1'/1'/2'/0/0".parse().unwrap())),
        ]
        .into();
        for key in signed {
            psbt.inputs[0].partial_sigs.insert(
                bitcoin::PublicKey::new(*key),
                bitcoin::ecdsa::Signature {
                    signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[0x01; 64])
                        .unwrap(),
                    sighash_type: bitcoin::sighash::EcdsaSighashType::All,
                },
            );
        }
        SignCtx {
            psbt: Box::new(psbt),
            tx,
            coin: "Testnet".to_string(),
            master_fp: ours(),
            signatures: Vec::new(),
            passes: 1,
            ignored: std::collections::BTreeSet::new(),
            external_inputs: false,
        }
    }

    fn tx_finished() -> protos::TxRequest {
        protos::TxRequest {
            request_type: Some(protos::tx_request::RequestType::TXFINISHED.into()),
            ..Default::default()
        }
    }

    #[test]
    fn signing_starts_another_pass_while_one_of_our_keys_is_unsigned() {
        let mut ctx = sign_ctx_with(&[test_key(0)]);
        let step = drive_sign(&mut ctx, tx_finished()).expect("drive sign");
        assert!(matches!(step, SignStep::Continue(_)));
        assert_eq!(ctx.passes, 2);
    }

    #[test]
    fn signing_finishes_once_every_key_of_ours_is_signed() {
        let mut ctx = sign_ctx_with(&[test_key(0), test_key(1)]);
        let step = drive_sign(&mut ctx, tx_finished()).expect("drive sign");
        assert!(matches!(step, SignStep::Done(_)));
        assert_eq!(ctx.passes, 1);
    }

    #[test]
    fn unsupported_transaction_request_branches_are_explicit() {
        use protos::tx_request::RequestType;

        for (request_type, expected) in [
            (RequestType::TXEXTRADATA, "extra data is not supported"),
            (
                RequestType::TXPAYMENTREQ,
                "payment requests are not supported",
            ),
            (
                RequestType::TXORIGINPUT,
                "origin transactions are not supported",
            ),
            (
                RequestType::TXORIGOUTPUT,
                "origin transactions are not supported",
            ),
        ] {
            let mut ctx = sign_ctx_with(&[test_key(0), test_key(1)]);
            let Err(error) = drive_sign(
                &mut ctx,
                protos::TxRequest {
                    request_type: Some(request_type.into()),
                    ..Default::default()
                },
            ) else {
                panic!("unsupported request was accepted")
            };
            assert!(matches!(error, TrezorError::Unsupported(message) if message == expected));
        }
    }

    #[test]
    fn previous_requests_find_full_transaction_on_later_input() {
        use protos::tx_request::{RequestType, TxRequestDetailsType};

        let mut ctx = sign_ctx_with(&[]);
        let prev = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::from_consensus(123),
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 3),
                script_sig: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
                sequence: bitcoin::Sequence(42),
                ..Default::default()
            }],
            output: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(50_000),
                    script_pubkey: p2pkh_script(test_key(0)),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(60_000),
                    script_pubkey: p2pkh_script(test_key(1)),
                },
            ],
        };
        let txid = prev.compute_txid();
        let hash = prev_hash_bytes(txid);
        ctx.tx.input[0].previous_output = bitcoin::OutPoint::new(txid, 0);
        ctx.tx.input.push(bitcoin::TxIn {
            previous_output: bitcoin::OutPoint::new(txid, 1),
            ..Default::default()
        });
        ctx.psbt.unsigned_tx = ctx.tx.clone();
        ctx.psbt.inputs[0].witness_utxo = Some(prev.output[0].clone());
        ctx.psbt.inputs.push(bitcoin::psbt::Input::default());

        let request = |request_type, request_index| protos::TxRequest {
            request_type: Some(request_type),
            details: MessageField::some(TxRequestDetailsType {
                tx_hash: Some(hash.to_vec()),
                request_index,
                ..Default::default()
            }),
            ..Default::default()
        };
        let missing = drive_sign(&mut ctx, request(RequestType::TXOUTPUT.into(), None));
        assert!(matches!(
            missing,
            Err(TrezorError::InvalidInput(message)) if message ==
                "psbt is missing the previous transaction the device asked for"
        ));

        ctx.psbt.inputs[1].non_witness_utxo = Some(prev);
        let mut ack = |request_type| {
            let SignStep::Continue(bytes) =
                drive_sign(&mut ctx, request(request_type, None)).unwrap()
            else {
                panic!("expected a transaction ACK");
            };
            let (msg_type, payload) = v1::parse_frame(&bytes).unwrap();
            assert_eq!(msg_type, MessageType::MessageType_TxAck as u16);
            protos::TxAck::parse_from_bytes(payload)
                .unwrap()
                .tx
                .unwrap()
        };
        let meta = ack(RequestType::TXMETA.into());
        assert_eq!(meta.version, Some(1));
        assert_eq!(meta.lock_time, Some(123));
        assert_eq!(meta.inputs_cnt, Some(1));
        assert_eq!(meta.outputs_cnt, Some(2));
        let input = ack(RequestType::TXINPUT.into());
        assert_eq!(input.inputs.len(), 1);
        assert_eq!(input.inputs[0].prev_hash(), &[1; 32]);
        assert_eq!(input.inputs[0].prev_index, Some(3));
        assert_eq!(input.inputs[0].script_sig(), &[0x51]);
        assert_eq!(input.inputs[0].sequence, Some(42));
        let output = ack(RequestType::TXOUTPUT.into());
        assert_eq!(output.bin_outputs.len(), 1);
        assert_eq!(output.bin_outputs[0].amount, Some(50_000));
        assert_eq!(
            output.bin_outputs[0].script_pubkey(),
            p2pkh_script(test_key(0)).as_bytes()
        );

        for (request_type, expected) in [
            (RequestType::TXINPUT, "previous input out of range"),
            (RequestType::TXOUTPUT, "previous output out of range"),
        ] {
            assert!(matches!(
                drive_sign(&mut ctx, request(request_type.into(), Some(5))),
                Err(TrezorError::InvalidInput(message)) if message == expected
            ));
        }
    }

    #[test]
    fn transaction_request_requires_known_type_and_accepts_absent_metadata_details() {
        use protos::tx_request::{RequestType, TxRequestDetailsType};

        let mut ctx = sign_ctx_with(&[]);
        for request_type in [None, Some(EnumOrUnknown::from_i32(77))] {
            let frame = framed(&protos::TxRequest {
                request_type,
                ..Default::default()
            });
            let (_, payload) = v1::parse_frame(&frame).unwrap();
            assert!(matches!(
                drive_sign(&mut ctx, decode(payload).unwrap()),
                Err(TrezorError::Unsupported("unknown transaction request"))
            ));
        }
        let request = protos::TxRequest {
            request_type: Some(RequestType::TXMETA.into()),
            ..Default::default()
        };
        let SignStep::Continue(bytes) = drive_sign(&mut ctx, request.clone()).unwrap() else {
            panic!("expected current transaction metadata");
        };
        let (msg_type, payload) = v1::parse_frame(&bytes).unwrap();
        assert_eq!(msg_type, MessageType::MessageType_TxAck as u16);
        let meta = protos::TxAck::parse_from_bytes(payload)
            .unwrap()
            .tx
            .unwrap();
        assert_eq!(meta.version, Some(2));
        assert_eq!(meta.inputs_cnt, Some(1));
        assert_eq!(meta.outputs_cnt, Some(0));

        let bad_hash = protos::TxRequest {
            details: MessageField::some(TxRequestDetailsType {
                tx_hash: Some(vec![1]),
                ..Default::default()
            }),
            ..request
        };
        assert!(matches!(
            drive_sign(&mut ctx, bad_hash),
            Err(TrezorError::InvalidInput(message)) if message ==
                "psbt is missing the previous transaction the device asked for"
        ));
    }

    #[test]
    fn signing_ignores_foreign_keys_when_deciding_to_repeat() {
        let mut ctx = sign_ctx_with(&[test_key(0)]);
        ctx.psbt.inputs[0].bip32_derivation.insert(
            test_key(2),
            (theirs(), "m/48'/1'/2'/2'/0/0".parse().unwrap()),
        );
        ctx.psbt.inputs[0]
            .partial_sigs
            .remove(&bitcoin::PublicKey::new(test_key(1)));
        ctx.psbt.inputs[0].partial_sigs.insert(
            bitcoin::PublicKey::new(test_key(1)),
            bitcoin::ecdsa::Signature {
                signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[0x01; 64]).unwrap(),
                sighash_type: bitcoin::sighash::EcdsaSighashType::All,
            },
        );
        let step = drive_sign(&mut ctx, tx_finished()).expect("drive sign");
        assert!(matches!(step, SignStep::Done(_)));
    }

    #[test]
    fn spend_script_type_rejects_non_multisig_witness_script() {
        let key = test_key(0);
        let input = bitcoin::psbt::Input {
            witness_script: Some(bitcoin::ScriptBuf::new()),
            ..Default::default()
        };
        assert!(matches!(
            spend_script_type(&input, &p2pkh_script(key), &Default::default()),
            Err(TrezorError::Unsupported(_))
        ));
    }

    #[test]
    fn unsigned_derivation_skips_foreign_fingerprint() {
        let mine = test_key(0);
        let other = test_key(1);
        let input = bitcoin::psbt::Input {
            bip32_derivation: [
                (other, (theirs(), "m/48'/1'/0'/2'/0/0".parse().unwrap())),
                (mine, (ours(), "m/84'/1'/0'/0/7".parse().unwrap())),
            ]
            .into(),
            ..Default::default()
        };
        let (key, path) = unsigned_derivation(&input, ours()).unwrap();
        assert_eq!(key, mine);
        assert_eq!(path, "m/84'/1'/0'/0/7".parse::<DerivationPath>().unwrap());
    }

    #[test]
    fn unsigned_derivation_skips_already_signed_key() {
        let key = test_key(0);
        let mut input = bitcoin::psbt::Input {
            bip32_derivation: [(key, (ours(), "m/84'/1'/0'/0/0".parse().unwrap()))].into(),
            ..Default::default()
        };
        assert!(unsigned_derivation(&input, ours()).is_some());
        input.partial_sigs.insert(
            bitcoin::PublicKey::new(key),
            bitcoin::ecdsa::Signature {
                signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[1u8; 64]).unwrap(),
                sighash_type: bitcoin::sighash::EcdsaSighashType::All,
            },
        );
        assert!(unsigned_derivation(&input, ours()).is_none());
    }

    #[test]
    fn taproot_derivation_requires_internal_key() {
        let key = test_key(0);
        let x_only = bitcoin::key::XOnlyPublicKey::from(key);
        let origins = [(
            x_only,
            (vec![], (ours(), "m/86'/1'/0'/0/0".parse().unwrap())),
        )];
        let without_internal_key = bitcoin::psbt::Input {
            tap_key_origins: origins.clone().into(),
            ..Default::default()
        };
        assert!(taproot_derivation(&without_internal_key, ours()).is_none());

        let with_internal_key = bitcoin::psbt::Input {
            tap_internal_key: Some(x_only),
            tap_key_origins: origins.into(),
            ..Default::default()
        };
        assert!(taproot_derivation(&with_internal_key, ours()).is_some());
    }

    #[test]
    fn change_derivation_ignores_foreign_fingerprint() {
        let key = test_key(0);
        let script = p2pkh_script(key);
        let output = bitcoin::psbt::Output {
            bip32_derivation: [(key, (theirs(), "m/84'/1'/0'/1/0".parse().unwrap()))].into(),
            ..Default::default()
        };
        assert!(change_derivation(&output, &script, ours()).is_none());
    }

    #[test]
    fn op_return_data_extracts_payload() {
        let payload: &bitcoin::script::PushBytes = b"bhwi".as_slice().try_into().unwrap();
        let script = bitcoin::ScriptBuf::new_op_return(payload);
        assert_eq!(op_return_data(&script).unwrap(), b"bhwi".to_vec());
    }

    #[test]
    fn passphrase_entry_capability_comes_from_features_not_the_model() {
        let one = protos::Features {
            model: Some("1".into()),
            capabilities: vec![protos::features::Capability::Capability_PassphraseEntry.into()],
            ..test_features()
        };
        assert!(features_info(one, Network::Testnet).on_device_passphrase_entry);

        let model_t = protos::Features {
            model: Some("T".into()),
            capabilities: Vec::new(),
            ..test_features()
        };
        assert!(!features_info(model_t, Network::Testnet).on_device_passphrase_entry);
    }

    #[test]
    fn get_xpub_encodes_hardened_path() {
        let mut interp = Interp::default();
        let transmit = interp
            .start(Command::GetXpub {
                path: "m/84'/0'/0'".parse().unwrap(),
                display: false,
            })
            .unwrap();
        let (_, payload) = v1::parse_frame(&transmit.payload).unwrap();
        assert!(payload.starts_with(&[
            0x08, 0xd4, 0x80, 0x80, 0x80, 0x08, // 84'
            0x08, 0x80, 0x80, 0x80, 0x80, 0x08, // 0'
            0x08, 0x80, 0x80, 0x80, 0x80, 0x08, // 0'
        ]));
        let (msg_type, msg): (u16, protos::GetPublicKey) = decode_transmit(transmit);
        assert_eq!(msg_type, MessageType::MessageType_GetPublicKey as u16);
        assert_eq!(msg.address_n, vec![0x8000_0054, 0x8000_0000, 0x8000_0000]);
        assert_eq!(msg.script_type, Some(InputScriptType::SPENDWITNESS.into()));
        assert_eq!(msg.coin_name.as_deref(), Some("Bitcoin"));
        assert_eq!(msg.ignore_xpub_magic, Some(true));
        assert_eq!(msg.show_display, Some(false));
    }

    #[test]
    fn get_xpub_parses_public_key() {
        let mut interp = Interp::default();
        interp
            .start(Command::GetXpub {
                path: "m/84'/0'/0'".parse().unwrap(),
                display: false,
            })
            .unwrap();
        let reply = framed(&public_key(XPUB, None));
        assert!(interp.exchange(reply).unwrap().is_none());
        match interp.end().unwrap() {
            Response::Xpub(xpub) => assert_eq!(xpub.to_string(), XPUB),
            _ => panic!("expected xpub response"),
        }
    }

    #[test]
    fn get_master_fingerprint_reads_root_fingerprint() {
        let mut interp = Interp::default();
        let transmit = interp.start(Command::GetMasterFingerprint).unwrap();
        let (msg_type, msg): (u16, protos::GetPublicKey) = decode_transmit(transmit);
        assert_eq!(msg_type, MessageType::MessageType_GetPublicKey as u16);
        assert!(msg.address_n.is_empty());

        let reply = framed(&public_key(XPUB, Some(0x1a2b_3c4d)));
        assert!(interp.exchange(reply).unwrap().is_none());
        match interp.end().unwrap() {
            Response::MasterFingerprint(fingerprint) => {
                assert_eq!(fingerprint, Fingerprint::from([0x1a, 0x2b, 0x3c, 0x4d]))
            }
            _ => panic!("expected master fingerprint response"),
        }
    }

    #[test]
    fn get_master_fingerprint_falls_back_to_xpub() {
        let mut interp = Interp::default();
        interp.start(Command::GetMasterFingerprint).unwrap();
        let reply = framed(&public_key(XPUB, None));
        assert!(interp.exchange(reply).unwrap().is_none());
        let expected = Xpub::from_str(XPUB).unwrap().fingerprint();
        match interp.end().unwrap() {
            Response::MasterFingerprint(fingerprint) => assert_eq!(fingerprint, expected),
            _ => panic!("expected master fingerprint response"),
        }
    }

    #[test]
    fn sign_message_encodes_the_request_then_splits_the_signature() {
        let mut interp = Interp::default().with_network(Network::Signet);
        let transmit = interp
            .start(Command::SignMessage {
                message: "cafe\u{301}".as_bytes().to_vec(),
                path: "m/44'/1'/0'/0/0".parse().unwrap(),
            })
            .unwrap();
        let (msg_type, msg): (u16, protos::SignMessage) = decode_transmit(transmit);
        assert_eq!(msg_type, MessageType::MessageType_SignMessage as u16);
        assert_eq!(msg.message.as_deref(), Some("cafe\u{301}".as_bytes()));
        assert_eq!(msg.no_script_type, Some(false));
        assert_eq!(msg.coin_name.as_deref(), Some("Testnet"));
        assert_eq!(msg.script_type, Some(InputScriptType::SPENDADDRESS.into()));
        assert_eq!(
            msg.address_n,
            vec![0x8000_002c, 0x8000_0001, 0x8000_0000, 0, 0]
        );

        let mut signature = vec![0x1f];
        signature.extend_from_slice(&[1u8; 64]);
        let signed = framed(&protos::MessageSignature {
            address: Some("mtestaddress".into()),
            signature: Some(signature),
            ..Default::default()
        });
        assert!(interp.exchange(signed).unwrap().is_none());
        match interp.end().unwrap() {
            Response::Signature(header, signature) => {
                assert_eq!(header, 0x1f);
                assert_eq!(signature.serialize_compact(), [1u8; 64]);
            }
            _ => panic!("expected signature response"),
        }
    }

    #[test]
    fn display_address_by_path_confirms_then_returns() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        let transmit = interp
            .start(Command::DisplayAddress(
                DisplayAddress::ByPath {
                    path: "m/86'/1'/0'/0/0".parse().unwrap(),
                    display: true,
                    address_format: Some(AddressType::P2tr),
                },
                None,
            ))
            .unwrap();
        let (msg_type, msg): (u16, protos::GetAddress) = decode_transmit(transmit);
        assert_eq!(msg_type, MessageType::MessageType_GetAddress as u16);
        assert_eq!(msg.script_type, Some(InputScriptType::SPENDTAPROOT.into()));
        assert_eq!(msg.show_display, Some(true));
        assert_eq!(msg.coin_name.as_deref(), Some("Testnet"));

        let button = framed(&protos::ButtonRequest::default());
        let ack = interp.exchange(button).unwrap().expect("button ack");
        let (ack_type, _): (u16, protos::ButtonAck) = decode_transmit(ack);
        assert_eq!(ack_type, MessageType::MessageType_ButtonAck as u16);

        let address = framed(&protos::Address {
            address: Some("tb1pexampleaddress".into()),
            ..Default::default()
        });
        assert!(interp.exchange(address).unwrap().is_none());
        match interp.end().unwrap() {
            Response::Address(address) => assert_eq!(address, "tb1pexampleaddress"),
            _ => panic!("expected address response"),
        }
    }

    const COSIGNER_A: &str = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    const COSIGNER_B: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const OUR_COSIGNER: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    fn multisig_keys() -> Vec<DescriptorPublicKey> {
        [
            format!("[11111111/48h/1h/0h/2h/0/0]{COSIGNER_A}"),
            format!("[22222222/48h/1h/0h/2h/0/1]{COSIGNER_B}"),
            format!("[33333333/48h/1h/0h/2h/0/2]{OUR_COSIGNER}"),
        ]
        .iter()
        .map(|key| key.parse().unwrap())
        .collect()
    }

    fn multisig_address(sorted: bool) -> DisplayAddress {
        DisplayAddress::ByMultisig(common::MultisigDisplayAddress {
            threshold: 2,
            address_type: common::MultisigAddressType::Wit,
            sorted,
            keys: multisig_keys(),
        })
    }

    fn start_multisig(interp: &mut Interp, address: DisplayAddress) -> protos::GetAddress {
        let transmit = interp
            .start(Command::DisplayAddress(address, None))
            .unwrap();
        let (msg_type, msg): (u16, protos::GetAddress) = decode_transmit(transmit);
        assert_eq!(msg_type, MessageType::MessageType_GetAddress as u16);
        msg
    }

    fn refuse_path(interp: &mut Interp) -> Option<protos::GetAddress> {
        let failure = protos::Failure {
            code: Some(protos::failure::FailureType::Failure_DataError.into()),
            message: Some("Can't encode address".to_string()),
            ..Default::default()
        };
        interp
            .exchange(framed(&failure))
            .expect("probe the next path")
            .map(|transmit| decode_transmit::<protos::GetAddress>(transmit).1)
    }

    fn path_of(key: &DescriptorPublicKey) -> Vec<u32> {
        let DescriptorPublicKey::Single(key) = key else {
            panic!("multisig test keys are bare public keys")
        };
        key.origin.as_ref().expect("test key origin").1.to_u32_vec()
    }

    fn cosigner_pubkeys(msg: &protos::GetAddress) -> Vec<String> {
        use bitcoin::hex::DisplayHex;

        msg.multisig
            .as_ref()
            .expect("multisig script")
            .pubkeys
            .iter()
            .map(|key| key.node.public_key().to_lower_hex_string())
            .collect()
    }

    #[test]
    fn display_address_by_multisig_sends_the_cosigner_set() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        let msg = start_multisig(&mut interp, multisig_address(false));

        let multisig = msg.multisig.as_ref().expect("multisig script");
        assert_eq!(multisig.m, Some(2));
        assert_eq!(multisig.signatures.len(), 3);
        assert!(multisig.signatures.iter().all(|sig| sig.is_empty()));
        assert_eq!(msg.script_type, Some(InputScriptType::SPENDWITNESS.into()));
        assert_eq!(msg.show_display, Some(true));
        assert_eq!(msg.coin_name.as_deref(), Some("Testnet"));
        assert_eq!(
            msg.address_n,
            vec![0x8000_0030, 0x8000_0001, 0x8000_0000, 0x8000_0002, 0, 0]
        );
        assert_eq!(
            cosigner_pubkeys(&msg),
            vec![COSIGNER_A, COSIGNER_B, OUR_COSIGNER]
        );

        let address = framed(&protos::Address {
            address: Some("tb1qmultisig".into()),
            ..Default::default()
        });
        assert!(interp.exchange(address).unwrap().is_none());
        match interp.end().unwrap() {
            Response::Address(address) => assert_eq!(address, "tb1qmultisig"),
            _ => panic!("expected address response"),
        }
    }

    #[test]
    fn display_address_by_multisig_sorts_keys_for_sortedmulti() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        let msg = start_multisig(&mut interp, multisig_address(true));

        assert_eq!(
            cosigner_pubkeys(&msg),
            vec![COSIGNER_B, OUR_COSIGNER, COSIGNER_A]
        );
        assert_eq!(
            msg.address_n,
            vec![0x8000_0030, 0x8000_0001, 0x8000_0000, 0x8000_0002, 0, 0]
        );
    }

    const UNCOMPRESSED_COSIGNER: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    #[test]
    fn display_address_by_multisig_keeps_the_descriptor_key_encoding() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        let address = DisplayAddress::ByMultisig(common::MultisigDisplayAddress {
            threshold: 2,
            address_type: common::MultisigAddressType::Legacy,
            sorted: false,
            keys: [
                format!("[11111111/45h/0/0]{UNCOMPRESSED_COSIGNER}"),
                format!("[33333333/45h/0/0]{OUR_COSIGNER}"),
            ]
            .iter()
            .map(|key| key.parse().unwrap())
            .collect(),
        });
        let msg = start_multisig(&mut interp, address);

        assert_eq!(
            cosigner_pubkeys(&msg),
            vec![UNCOMPRESSED_COSIGNER, OUR_COSIGNER]
        );
        assert_eq!(msg.script_type, Some(InputScriptType::SPENDMULTISIG.into()));
    }

    const XPUB_COSIGNER: &str = "tpubDCHRnuvE95JrpEVTUmr36sK3K9ADf3s3aztpXzL8coBeCTE8cHV8PjxS6SjWJM3GfPn798gyEa3dRPgjoUDSuNfuC9xz4PHznwKEk2XL7X1";
    const XPUB_OURS: &str = "tpubDCZB6sR48s4T5Cr8qHUYSZEFCQMMHRg8AoVKVmvcAP5bRw7ArDKeoNwKAJujV3xCPkBvXH5ejSgbgyN6kREmF7sMd41NdbuHa8n1DZNxSMg";

    #[test]
    fn display_address_by_multisig_builds_hd_nodes_from_extended_keys() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        let address = DisplayAddress::ByMultisig(common::MultisigDisplayAddress {
            threshold: 2,
            address_type: common::MultisigAddressType::Wit,
            sorted: false,
            keys: [
                format!("[f5acc2fd/49h/1h/0h]{XPUB_COSIGNER}/0/7"),
                format!("[00000000/84h/1h/0h]{XPUB_OURS}/0/7"),
            ]
            .iter()
            .map(|key| key.parse().unwrap())
            .collect(),
        });
        let msg = start_multisig(&mut interp, address);

        let xpub = Xpub::from_str(XPUB_COSIGNER).unwrap();
        let entry = &msg.multisig.as_ref().expect("multisig script").pubkeys[0];
        assert_eq!(entry.node.depth(), 3);
        assert_eq!(entry.node.child_num(), 0x8000_0000);
        assert_eq!(
            entry.node.fingerprint(),
            u32::from_be_bytes(xpub.parent_fingerprint.to_bytes())
        );
        assert_ne!(
            entry.node.fingerprint(),
            u32::from_be_bytes(xpub.fingerprint().to_bytes())
        );
        assert_eq!(entry.node.chain_code(), xpub.chain_code.to_bytes());
        assert_eq!(entry.node.public_key(), xpub.public_key.serialize());
        assert_eq!(entry.address_n, vec![0, 7]);
        assert_eq!(
            msg.address_n,
            vec![0x8000_0031, 0x8000_0001, 0x8000_0000, 0, 7]
        );
    }

    #[test]
    fn display_address_by_multisig_probes_each_cosigner_path() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        let first = start_multisig(&mut interp, multisig_address(false));
        assert_eq!(first.address_n, path_of(&multisig_keys()[0]));

        let second = refuse_path(&mut interp).expect("second candidate");
        assert_eq!(second.address_n, path_of(&multisig_keys()[1]));
        assert_eq!(second.multisig, first.multisig);

        let third = refuse_path(&mut interp).expect("third candidate");
        assert_eq!(third.address_n, path_of(&multisig_keys()[2]));

        let address = framed(&protos::Address {
            address: Some("tb1qmultisig".into()),
            ..Default::default()
        });
        assert!(interp.exchange(address).unwrap().is_none());
        match interp.end().unwrap() {
            Response::Address(address) => assert_eq!(address, "tb1qmultisig"),
            _ => panic!("expected address response"),
        }
    }

    #[test]
    fn multisig_probe_propagates_failures_that_are_not_key_mismatches() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        start_multisig(&mut interp, multisig_address(false));
        assert!(refuse_path(&mut interp).is_some());

        let failure = protos::Failure {
            code: Some(protos::failure::FailureType::Failure_PinExpected.into()),
            message: Some("PIN expected".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            interp.exchange(framed(&failure)),
            Err(e) if e.kind() == ErrorKind::Locked
                && e.device_code() == Some(DeviceCode::Trezor(5))
        ));
    }

    #[test]
    fn display_address_by_multisig_reports_when_no_path_matches() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        start_multisig(&mut interp, multisig_address(false));
        assert!(refuse_path(&mut interp).is_some());
        assert!(refuse_path(&mut interp).is_some());

        let failure = protos::Failure {
            code: Some(protos::failure::FailureType::Failure_DataError.into()),
            message: Some("Can't encode address".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            interp.exchange(framed(&failure)),
            Err(e) if e.device_code() == Some(DeviceCode::Trezor(3))
                && e.message() == "Can't encode address"
        ));
    }

    #[test]
    fn device_failure_preserves_raw_unknown_code() {
        let mut interp = Interp::default();
        interp.start(Command::GetMasterFingerprint).unwrap();
        let frame = framed(&protos::Failure {
            code: Some(EnumOrUnknown::from_i32(1234)),
            message: Some("boom".into()),
            ..Default::default()
        });
        assert!(matches!(
            interp.exchange(frame),
            Err(e) if e.device_code() == Some(DeviceCode::Trezor(1234)) && e.message() == "boom"
        ));
    }

    fn locked_features() -> protos::Features {
        protos::Features {
            pin_protection: Some(true),
            unlocked: Some(false),
            ..test_features()
        }
    }

    fn send_pin_command(positions: &str) -> Command {
        Command::SendPin(Some(common::DeviceContext::TrezorManagement(
            crate::trezor::ManagementContext::Pin(
                crate::trezor::HostPin::new(positions.to_owned()).unwrap(),
            ),
        )))
    }

    #[test]
    fn prompt_pin_opens_a_session_then_raises_the_keypad() {
        let mut interp = Interp::default();
        let transmit = interp.start(Command::PromptPin).unwrap();
        let (msg_type, _) = decode_transmit::<protos::Initialize>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_Initialize as u16);

        let transmit = interp
            .exchange(framed(&locked_features()))
            .unwrap()
            .unwrap();
        let (msg_type, request) = decode_transmit::<protos::GetPublicKey>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_GetPublicKey as u16);
        assert_eq!(
            request.address_n,
            vec![0x8000_002c, 0x8000_0001, 0x8000_0000]
        );
        assert_eq!(request.show_display, Some(false));

        assert!(
            interp
                .exchange(framed(&protos::PinMatrixRequest::default()))
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            interp.end().unwrap(),
            Response::DeviceAction(true)
        ));
    }

    #[test]
    fn prompt_pin_refuses_a_device_that_has_no_pin() {
        let mut interp = Interp::default();
        interp.start(Command::PromptPin).unwrap();
        let features = protos::Features {
            pin_protection: Some(false),
            ..test_features()
        };
        assert!(matches!(
            interp.exchange(framed(&features)),
            Err(e) if e.kind() == ErrorKind::AlreadyUnlocked
                && e.message() == TrezorError::NO_PIN_NEEDED
        ));
    }

    #[test]
    fn prompt_pin_refuses_a_device_already_unlocked() {
        let mut interp = Interp::default();
        interp.start(Command::PromptPin).unwrap();
        let features = protos::Features {
            pin_protection: Some(true),
            unlocked: Some(true),
            ..test_features()
        };
        assert!(matches!(
            interp.exchange(framed(&features)),
            Err(e) if e.kind() == ErrorKind::AlreadyUnlocked
                && e.message() == TrezorError::PIN_ALREADY_SENT
        ));
    }

    #[test]
    fn send_pin_encodes_positions_and_reports_success() {
        let mut interp = Interp::default();
        let transmit = interp.start(send_pin_command("796")).unwrap();
        let (msg_type, ack) = decode_transmit::<protos::PinMatrixAck>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_PinMatrixAck as u16);
        assert_eq!(ack.pin.as_deref(), Some("796"));

        let frame = framed(&public_key(XPUB, Some(0x0102_0304)));
        assert!(interp.exchange(frame).unwrap().is_none());
        assert!(matches!(
            interp.end().unwrap(),
            Response::DeviceAction(true)
        ));
    }

    #[test]
    fn send_pin_distinguishes_cancellation_from_rejection() {
        for code in [
            protos::failure::FailureType::Failure_ActionCancelled,
            protos::failure::FailureType::Failure_PinCancelled,
        ] {
            let mut interp = Interp::default();
            interp.start(send_pin_command("1234")).unwrap();
            let failure = protos::Failure {
                code: Some(code.into()),
                message: None,
                ..Default::default()
            };
            assert!(matches!(
                interp.exchange(framed(&failure)),
                Err(e) if e.kind() == ErrorKind::UserCancelled
                    && e.device_code() == Some(DeviceCode::Trezor(code as i32))
            ));
        }

        let mut interp = Interp::default();
        interp.start(send_pin_command("1234")).unwrap();
        let failure = protos::Failure {
            code: Some(protos::failure::FailureType::Failure_PinInvalid.into()),
            message: None,
            ..Default::default()
        };
        let transmit = interp.exchange(framed(&failure)).unwrap().unwrap();
        let (msg_type, _) = decode_transmit::<protos::GetFeatures>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_GetFeatures as u16);

        assert!(matches!(
            interp.exchange(framed(&locked_features())),
            Err(e) if e.kind() == ErrorKind::WrongPin
                && e.device_code() == Some(DeviceCode::Trezor(7))
        ));
    }

    #[test]
    fn send_pin_failure_on_an_unlocked_device_reports_already_unlocked() {
        let mut interp = Interp::default();
        interp.start(send_pin_command("1234")).unwrap();
        interp
            .exchange(framed(&protos::Failure::default()))
            .unwrap();

        let features = protos::Features {
            pin_protection: Some(true),
            unlocked: Some(true),
            ..test_features()
        };
        assert!(matches!(
            interp.exchange(framed(&features)),
            Err(e) if e.kind() == ErrorKind::AlreadyUnlocked
                && e.message() == TrezorError::PIN_ALREADY_SENT
        ));
    }

    #[test]
    fn send_pin_answers_a_passphrase_request_then_succeeds() {
        let mut interp = Interp::default().with_on_device_passphrase(false);
        interp.start(send_pin_command("1234")).unwrap();

        let transmit = interp
            .exchange(framed(&protos::PassphraseRequest::default()))
            .unwrap()
            .unwrap();
        let (msg_type, ack) = decode_transmit::<protos::PassphraseAck>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_PassphraseAck as u16);
        assert_eq!(ack.on_device, Some(false));
        assert_eq!(ack.passphrase.as_deref(), Some(""));

        let frame = framed(&public_key(XPUB, Some(0x0102_0304)));
        assert!(interp.exchange(frame).unwrap().is_none());
        assert!(matches!(
            interp.end().unwrap(),
            Response::DeviceAction(true)
        ));
    }

    #[test]
    fn a_keypad_request_outside_prompt_pin_cancels_then_points_at_the_pin_commands() {
        let mut interp = Interp::default();
        interp.start(Command::GetMasterFingerprint).unwrap();
        let frame = framed(&protos::PinMatrixRequest::default());
        let transmit = interp.exchange(frame).unwrap().expect("cancel");
        let (msg_type, _) = decode_transmit::<protos::Cancel>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_Cancel as u16);

        let failure = framed(&protos::Failure {
            code: Some(protos::failure::FailureType::Failure_ActionCancelled.into()),
            message: None,
            ..Default::default()
        });
        let Err(e) = interp.exchange(failure) else {
            panic!("expected a locked-device error");
        };
        assert_eq!(e.kind(), ErrorKind::Locked);
        assert_eq!(
            e.message(),
            "Trezor is locked. Unlock by using 'promptpin' and then 'sendpin'."
        );
    }

    #[test]
    fn host_pin_takes_digits_only() {
        use crate::trezor::HostPin;
        assert_eq!(HostPin::new("1234".to_owned()).unwrap().as_str(), "1234");
        assert!(matches!(
            HostPin::new(String::new()),
            Err(TrezorError::NonNumericPin)
        ));
        assert!(matches!(
            HostPin::new("12a4".to_owned()),
            Err(TrezorError::NonNumericPin)
        ));
        // Unicode digits are still digits, but the device only reads ASCII positions.
        assert!(matches!(
            HostPin::new("１２３".to_owned()),
            Err(TrezorError::NonNumericPin)
        ));
    }

    #[test]
    fn host_pin_debug_does_not_leak_the_positions() {
        let pin = crate::trezor::HostPin::new("8675309".to_owned()).unwrap();
        let rendered = format!("{pin:?}");
        assert_eq!(rendered, "HostPin(<redacted>)");
        assert!(!rendered.contains("8675309"));
    }

    #[test]
    fn features_report_whether_a_pin_is_still_needed() {
        assert!(features_info(locked_features(), Network::Testnet).needs_pin_sent);
        let unlocked = protos::Features {
            pin_protection: Some(true),
            unlocked: Some(true),
            ..test_features()
        };
        assert!(!features_info(unlocked, Network::Testnet).needs_pin_sent);
        let no_pin = protos::Features {
            pin_protection: Some(false),
            ..test_features()
        };
        assert!(!features_info(no_pin, Network::Testnet).needs_pin_sent);
    }

    #[test]
    fn send_pin_without_context_is_rejected() {
        assert!(matches!(
            TrezorCommand::try_from(Command::SendPin(None)),
            Err(TrezorError::MissingContext(_))
        ));
    }

    #[test]
    fn wipe_encodes_wipe_device_and_reports_success() {
        let mut interp = Interp::default();
        let transmit = interp.start(Command::Wipe).unwrap();
        let (msg_type, _) = decode_transmit::<protos::WipeDevice>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_WipeDevice as u16);

        let frame = framed(&protos::Success::default());
        assert!(interp.exchange(frame).unwrap().is_none());
        assert!(matches!(
            interp.end().unwrap(),
            Response::DeviceAction(true)
        ));
    }

    fn toggle_passphrase_from(enabled: bool) -> bool {
        let mut interp = Interp::default();
        interp.start(Command::TogglePassphrase).unwrap();
        let features = protos::Features {
            passphrase_protection: Some(enabled),
            ..test_features()
        };
        let transmit = interp.exchange(framed(&features)).unwrap().unwrap();
        let (msg_type, applied) = decode_transmit::<protos::ApplySettings>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_ApplySettings as u16);
        applied.use_passphrase.unwrap()
    }

    #[test]
    fn toggle_passphrase_inverts_the_current_setting() {
        assert!(toggle_passphrase_from(false));
        assert!(!toggle_passphrase_from(true));
    }

    #[test]
    fn unsupported_commands_rejected_at_boundary() {
        let mut interp = Interp::default();
        let display = Command::DisplayAddress(
            DisplayAddress::ByDescriptor {
                index: 0,
                change: false,
                display: true,
                descriptor_name: "x".to_string(),
            },
            None,
        );
        assert!(matches!(
            interp.start(display),
            Err(e) if e.kind() == ErrorKind::UnsupportedDisplayAddress
        ));
    }

    #[test]
    fn unexpected_message_type_errors() {
        let mut interp = Interp::default();
        interp.start(Command::GetMasterFingerprint).unwrap();
        let wrong = framed(&protos::Address {
            address: Some("x".into()),
            ..Default::default()
        });
        assert!(matches!(
            interp.exchange(wrong),
            Err(e) if e.kind() == ErrorKind::UnexpectedResponse
        ));
    }

    #[test]
    fn malformed_frame_errors() {
        let mut interp = Interp::default();
        interp.start(Command::GetMasterFingerprint).unwrap();
        assert!(matches!(
            interp.exchange(vec![0, 1, 2]),
            Err(e) if e.kind() == ErrorKind::Serialization
        ));
        let mut reply = framed(&public_key(XPUB, None));
        assert!(matches!(
            interp.exchange(reply[..reply.len() - 1].to_vec()),
            Err(e) if e.kind() == ErrorKind::Serialization
        ));
        reply.push(0xff);
        assert!(interp.exchange(reply).unwrap().is_none());
    }

    #[test]
    fn malformed_payload_maps_to_decode_error() {
        let mut interp = Interp::default();
        interp.start(Command::GetVersion).unwrap();
        let payload = &[0x10, 0x80];
        assert!(matches!(
            decode::<protos::Features>(payload),
            Err(TrezorError::Decode(message)) if !message.is_empty()
        ));
        let frame = frame(MessageType::MessageType_Features, payload);
        assert!(matches!(
            interp.exchange(frame),
            Err(error) if error.kind() == ErrorKind::Serialization
                && !error.message().is_empty()
        ));
    }

    #[test]
    fn uninitialized_message_maps_to_encode_error() {
        let error = encode(&protos::PinMatrixAck::new()).unwrap_err();
        assert!(matches!(error, TrezorError::Encode(_)));
        assert!(error.to_string().starts_with("protobuf encode error:"));
        let error = Error::from(error);
        assert_eq!(error.kind(), ErrorKind::Serialization);
        assert!(!error.message().is_empty());
    }

    #[test]
    fn message_without_command_in_progress_errors() {
        let mut interp = Interp::default();
        let frame = framed(&test_features());
        assert!(matches!(
            interp.exchange(frame),
            Err(e) if e.kind() == ErrorKind::UnexpectedResponse
        ));
    }

    #[test]
    fn network_mismatch_rejected() {
        let mut interp = Interp::default().with_network(Network::Testnet);
        interp
            .start(Command::GetXpub {
                path: "m/84'/1'/0'".parse().unwrap(),
                display: false,
            })
            .unwrap();
        let reply = framed(&public_key(XPUB, None));
        assert!(matches!(
            interp.exchange(reply),
            Err(e) if e.kind() == ErrorKind::WrongNetwork
                && e.message() == "device returned a key for the wrong network"
        ));
    }

    #[test]
    fn passphrase_request_is_auto_acked() {
        let mut interp = Interp::default();
        interp.start(Command::GetMasterFingerprint).unwrap();
        let req = framed(&protos::PassphraseRequest::default());
        let ack = interp.exchange(req).unwrap().expect("passphrase ack");
        let (ack_type, msg): (u16, protos::PassphraseAck) = decode_transmit(ack);
        assert_eq!(ack_type, MessageType::MessageType_PassphraseAck as u16);
        assert_eq!(msg.on_device, Some(true));
    }

    fn passphrase_ack(interp: &mut Interp) -> Result<Option<Transmit>, Error> {
        interp.start(Command::GetMasterFingerprint).unwrap();
        interp.exchange(framed(&protos::PassphraseRequest::default()))
    }

    #[test]
    fn passphrase_from_host_is_sent_when_the_device_cannot_prompt() {
        let mut interp = Interp::default()
            .with_on_device_passphrase(false)
            .with_passphrase(Some(crate::passphrase::HostPassphrase::new(
                "secret".into(),
            )));
        let ack = passphrase_ack(&mut interp)
            .unwrap()
            .expect("passphrase ack");
        let (_, msg): (u16, protos::PassphraseAck) = decode_transmit(ack);
        assert_eq!(msg.on_device, Some(false));
        assert_eq!(msg.passphrase.as_deref(), Some("secret"));
    }

    #[test]
    fn passphrase_from_host_is_ignored_when_the_device_can_prompt() {
        let mut interp = Interp::default().with_passphrase(Some(
            crate::passphrase::HostPassphrase::new("secret".into()),
        ));
        let ack = passphrase_ack(&mut interp)
            .unwrap()
            .expect("passphrase ack");
        let (_, msg): (u16, protos::PassphraseAck) = decode_transmit(ack);
        assert_eq!(msg.on_device, Some(true));
        assert_eq!(msg.passphrase, None);
    }

    #[test]
    fn missing_passphrase_defaults_to_empty_like_python_hwi() {
        let mut interp = Interp::default().with_on_device_passphrase(false);
        let ack = passphrase_ack(&mut interp)
            .unwrap()
            .expect("passphrase ack");
        let (_, msg): (u16, protos::PassphraseAck) = decode_transmit(ack);
        assert_eq!(msg.on_device, Some(false));
        assert_eq!(msg.passphrase.as_deref(), Some(""));
    }

    #[test]
    fn the_passphrase_limit_counts_bytes_not_characters() {
        let ascii = crate::passphrase::HostPassphrase::new("x".repeat(50));
        assert!(!TrezorProfile::passphrase_too_long(&ascii));
        assert_eq!(ascii.byte_len(), 50);

        let accented = crate::passphrase::HostPassphrase::new("é".repeat(25));
        assert_eq!(accented.as_str().chars().count(), 50);
        assert_eq!(accented.byte_len(), 75);
        assert!(TrezorProfile::passphrase_too_long(&accented));

        assert!(TrezorProfile::passphrase_too_long(
            &crate::passphrase::HostPassphrase::new("x".repeat(51))
        ));
    }

    #[test]
    fn host_passphrase_is_normalized_to_nfkd() {
        let composed = crate::passphrase::HostPassphrase::new("caf\u{e9}".into());
        assert_eq!(composed.as_str(), "cafe\u{301}");

        let mut interp = Interp::default()
            .with_on_device_passphrase(false)
            .with_passphrase(Some(crate::passphrase::HostPassphrase::new(
                "caf\u{e9}".into(),
            )));
        let ack = passphrase_ack(&mut interp)
            .unwrap()
            .expect("passphrase ack");
        let (_, msg): (u16, protos::PassphraseAck) = decode_transmit(ack);
        assert_eq!(msg.passphrase.as_deref(), Some("cafe\u{301}"));
    }

    #[test]
    fn overlong_passphrase_cancels_then_errors() {
        let mut interp = Interp::default()
            .with_on_device_passphrase(false)
            .with_passphrase(Some(crate::passphrase::HostPassphrase::new("a".repeat(51))));
        let transmit = passphrase_ack(&mut interp).unwrap().expect("cancel");
        let (msg_type, _) = decode_transmit::<protos::Cancel>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_Cancel as u16);

        let failure = framed(&protos::Failure {
            code: Some(protos::failure::FailureType::Failure_ActionCancelled.into()),
            message: None,
            ..Default::default()
        });
        assert!(matches!(
            interp.exchange(failure),
            Err(e) if e.kind() == ErrorKind::InvalidInput
        ));

        let mut ok = Interp::default()
            .with_on_device_passphrase(false)
            .with_passphrase(Some(crate::passphrase::HostPassphrase::new("a".repeat(50))));
        assert!(passphrase_ack(&mut ok).unwrap().is_some());
    }

    #[test]
    fn setup_enables_passphrase_protection_from_the_global_passphrase() {
        assert!(
            !Interp::default()
                .with_passphrase(Some(crate::passphrase::HostPassphrase::new(String::new())))
                .wants_passphrase_protection()
        );
        assert!(!Interp::default().wants_passphrase_protection());
        assert!(
            Interp::default()
                .with_passphrase(Some(crate::passphrase::HostPassphrase::new(
                    "secret".into()
                )))
                .wants_passphrase_protection()
        );
    }

    #[test]
    fn setup_preserves_reset_field_presence_and_host_entropy() {
        let mut interp = Interp::default().with_passphrase(Some(HostPassphrase::new("abc".into())));
        interp
            .start(Command::Setup(
                common::SetupOptions::default(),
                Some(common::DeviceContext::TrezorManagement(
                    crate::trezor::ManagementContext::Setup {
                        host_entropy: [42; 32],
                    },
                )),
            ))
            .unwrap();
        // Features.initialized=false and model=T, without the nominally required version fields.
        let features = frame(
            MessageType::MessageType_Features,
            &[0x60, 0x00, 0xaa, 0x01, 0x01, b'T'],
        );
        let transmit = interp.exchange(features).unwrap().unwrap();
        let (id, reset) = decode_transmit::<protos::ResetDevice>(transmit);
        assert_eq!(id, MessageType::MessageType_ResetDevice as u16);
        assert_eq!(reset.strength, Some(128));
        assert_eq!(reset.passphrase_protection, Some(true));
        assert_eq!(reset.pin_protection, Some(true));
        assert_eq!(reset.label, None);
        assert_eq!(reset.u2f_counter, Some(0));
        assert_eq!(reset.skip_backup, Some(false));
        assert_eq!(reset.no_backup, Some(false));
        assert_eq!(reset.backup_type, Some(protos::BackupType::Bip39.into()));

        let transmit = interp
            .exchange(framed(&protos::EntropyRequest::new()))
            .unwrap()
            .unwrap();
        let (id, ack) = decode_transmit::<protos::EntropyAck>(transmit);
        assert_eq!(id, MessageType::MessageType_EntropyAck as u16);
        assert_eq!(ack.entropy(), &[42; 32]);
    }

    #[test]
    fn host_passphrase_is_redacted_when_formatted() {
        let passphrase = crate::passphrase::HostPassphrase::new("secret".into());
        assert!(!format!("{passphrase:?}").contains("secret"));
    }

    #[test]
    fn restore_without_a_device_context_is_rejected() {
        let mut interp = Interp::default();
        assert!(matches!(
            interp.start(Command::Restore(
                crate::common::RestoreOptions::default(),
                None
            )),
            Err(e) if e.kind() == ErrorKind::MissingContext
        ));
    }

    #[test]
    fn restore_encodes_the_host_supplied_u2f_counter() {
        let mut interp = Interp::default();
        interp
            .start(Command::Restore(
                crate::common::RestoreOptions::default(),
                Some(common::DeviceContext::TrezorManagement(
                    crate::trezor::ManagementContext::Restore {
                        u2f_counter: 1_763_000_000,
                    },
                )),
            ))
            .unwrap();
        let features = protos::Features {
            initialized: Some(false),
            model: Some("T".into()),
            ..test_features()
        };
        let transmit = interp
            .exchange(framed(&features))
            .unwrap()
            .expect("recovery device");
        let (msg_type, recovery) = decode_transmit::<protos::RecoveryDevice>(transmit);
        assert_eq!(msg_type, MessageType::MessageType_RecoveryDevice as u16);
        assert_eq!(recovery.u2f_counter, Some(1_763_000_000));
        assert_eq!(recovery.word_count, Some(24));
        assert_eq!(recovery.pin_protection, Some(true));
        assert_eq!(recovery.passphrase_protection, Some(false));
        assert_eq!(recovery.enforce_wordlist, Some(true));
        assert!(recovery.type_.is_none());
        assert!(recovery.input_method.is_none());
        assert!(recovery.language.is_none());
    }
}
