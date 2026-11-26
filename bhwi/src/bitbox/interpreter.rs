//! Sans-I/O BitBox02 commands and encrypted request state machines.

use std::marker::PhantomData;

use bitbox_api::{antiklepto, api, btc, pb};
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::psbt::Psbt;
use semver::Version;

use crate::Interpreter;

use super::error::{BitBoxDeviceError, BitBoxError, from_vendor};
use super::noise::{HandshakeState, NoiseState};
use super::policy;
use super::{
    OP_HER_COMEZ_TEH_HANDSHAEK, OP_I_CAN_HAS_HANDSHAEK, OP_I_CAN_HAS_PAIRIN_VERIFICASHUN,
    OP_NOISE_MSG, OP_UNLOCK, RESPONSE_SUCCESS, ScriptConfigWithKeypath, SetupMode, SingleSigType,
};

/// BitBox02 commands using the interpreter's selected network.
#[derive(Clone, Debug)]
pub enum BitBoxCommand {
    /// Unlocks the device and establishes or reuses its paired Noise session.
    UnlockAndPair,
    /// Requests firmware and initialization information.
    GetVersion,
    /// Requests the active wallet's master fingerprint.
    GetMasterFingerprint,
    /// Requests an extended public key.
    GetXpub {
        /// Key derivation path.
        keypath: DerivationPath,
        /// Whether to ask for confirmation on the device.
        display: bool,
    },
    /// Requests an address for the selected single-key script type.
    ShowSimpleAddress {
        /// Address derivation path.
        keypath: DerivationPath,
        /// Native SegWit, wrapped SegWit, or Taproot script type.
        simple_type: SingleSigType,
        /// Whether to display the address on the device.
        display: bool,
    },
    /// Requests an address derived from a registered miniscript policy.
    ShowPolicyAddress {
        /// Full address derivation path.
        keypath: DerivationPath,
        /// Registered wallet policy to use.
        policy: policy::Policy,
        /// Whether to display the address on the device.
        display: bool,
    },
    /// Checks whether a wallet policy is registered.
    IsScriptConfigRegistered {
        /// Wallet policy to check.
        policy: policy::Policy,
    },
    /// Registers a wallet policy with user confirmation.
    RegisterScriptConfig {
        /// Wallet policy to register.
        policy: policy::Policy,
        /// User-visible policy name.
        name: String,
    },
    /// Signs supported PSBT inputs and returns the updated PSBT.
    SignPsbt {
        /// PSBT to sign.
        psbt: Box<Psbt>,
        /// Optional pre-computed script config with keypath. If `None`, the interpreter
        /// infers per-input from the PSBT's redeem/witness scripts (single-sig only).
        force_script_config: Option<ScriptConfigWithKeypath>,
        /// Optional registered wallet policy to sign under. Resolved into a forced script
        /// config once the device fingerprint is known (needed for multisig/miniscript).
        policy: Option<policy::Policy>,
    },
    /// Signs a message with a single-key script configuration.
    SignMessage {
        /// Signing key derivation path.
        keypath: DerivationPath,
        /// Single-key script type for message signing.
        simple_type: SingleSigType,
        /// Message bytes to sign.
        message: Vec<u8>,
    },
    /// Requests a policy address at a receive or change index. Native sorted multisig
    /// resolves ownership against the device's full account xpub before using its origin.
    ShowDescriptorAddress {
        /// Registered wallet policy containing the device key origin.
        policy: policy::Policy,
        /// Whether to use the change branch rather than the receive branch.
        change: bool,
        /// Address index within the branch.
        index: u32,
        /// Whether to display the address on the device.
        display: bool,
    },
    /// Initializes an unseeded BitBox02.
    Setup {
        /// User-visible device name.
        label: String,
        /// Creation or mnemonic-restore mode.
        mode: SetupMode,
        /// Backup timestamp as Unix seconds.
        timestamp: u32,
        /// Local timezone offset from UTC, in seconds.
        timezone_offset: i32,
    },
    /// Erases wallet material from the device.
    Wipe,
    /// Restores wallet material using the device's on-screen mnemonic flow.
    Restore {
        /// User-visible device name.
        label: String,
        /// Restore timestamp as Unix seconds.
        timestamp: u32,
        /// Local timezone offset from UTC, in seconds.
        timezone_offset: i32,
    },
    /// Toggles the device's mnemonic-passphrase setting.
    TogglePassphrase,
    /// Starts mnemonic restore, using the simulator's fixed mnemonic in simulation.
    RestoreFromMnemonic {
        /// Restore timestamp as Unix seconds.
        timestamp: u32,
        /// Local timezone offset from UTC, in seconds.
        timezone_offset: i32,
    },
    /// Starts the BitBox02 mnemonic backup display flow.
    Backup,
}

/// A completed BitBox02 command result.
#[derive(Debug)]
pub enum BitBoxResponse {
    /// Completion without a returned value.
    TaskDone,
    /// Whether a management action succeeded.
    DeviceAction(
        /// Whether the action succeeded.
        bool,
    ),
    /// Firmware and initialization information.
    Info(
        /// Reported device information.
        BitBoxDeviceInfo,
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
    /// Whether the queried policy is registered.
    IsRegistered(
        /// Whether the policy is registered.
        bool,
    ),
    /// Successful policy registration without an authentication token.
    Registered,
    /// PSBT containing returned signatures.
    SignedPsbt(
        /// Updated PSBT.
        Box<Psbt>,
    ),
    /// Message-signature header byte and ECDSA signature.
    Signature(
        /// Synthesized `31 + recovery_id` header, not normalized to the requested script type.
        u8,
        /// Message signature.
        bitcoin::secp256k1::ecdsa::Signature,
    ),
    /// Completion of the device's backup flow, not a downloaded backup file.
    Backup,
}

/// Firmware and initialization information reported by a BitBox02.
#[derive(Clone, Debug)]
pub struct BitBoxDeviceInfo {
    /// Firmware version string.
    pub version: String,
    /// Device name reported by firmware.
    pub name: String,
    /// Whether a wallet has been initialized.
    pub initialized: bool,
}

/// An encoded transmission to the BitBox02.
pub struct BitBoxTransmit {
    /// Device payload including opcode framing and any Noise encryption.
    pub payload: Vec<u8>,
    /// Whether the payload is already encrypted; callers must not encrypt it again.
    pub encrypted: bool,
}

/// Internal state machine.
enum State {
    New,
    // Unlock/pair flow.
    WaitUnlockAck,
    WaitHandshakeInit,
    WaitHandshake1(HandshakeState),
    WaitHandshake2(HandshakeState),
    WaitPairingConfirm(HandshakeState, Option<String>),
    // Standard encrypted query flow.
    WaitEncryptedResponse(EncryptedContext),
    SignPsbtWaitInfo(SignInit),
    SignPsbtWaitFingerprint(SignInit, Version),
    SignPsbtWaitNext(Box<SignCtx>),
    SignMessageWaitInfo {
        config: ScriptConfigWithKeypath,
        message: Vec<u8>,
    },
    SignMessageWaitCommitment {
        host_nonce: [u8; 32],
    },
    SignMessageWaitSig {
        host_nonce: [u8; 32],
        signer_commitment: Vec<u8>,
    },
    // Descriptor address: first fetch our fingerprint to resolve the account keypath.
    ShowAddrWaitFingerprint(ShowAddrInit),
    NativePolicyWaitFingerprint(NativePolicyInit),
    NativePolicyWaitXpub(NativePolicyResolution),
    // Stateful setup flow.
    SetupWaitInfo(SetupInit),
    SetupWaitName(SetupInit),
    SetupWaitPassword {
        timestamp: u32,
        timezone_offset: i32,
    },
    SetupWaitBackup,
    SetupWaitRestore,
    WipeWaitInfo,
    WipeWaitReset,
    RestoreWaitInfo(RestoreInit),
    RestoreWaitName(RestoreInit),
    RestoreWaitMnemonic,
    TogglePassphraseWaitInfo,
    TogglePassphraseWaitSet,
    Finished(BitBoxResponse),
}

struct SetupInit {
    label: String,
    mode: SetupMode,
    timestamp: u32,
    timezone_offset: i32,
}

struct RestoreInit {
    label: String,
    timestamp: u32,
    timezone_offset: i32,
}

struct SignInit {
    psbt: Box<Psbt>,
    force_script_config: Option<ScriptConfigWithKeypath>,
    policy: Option<policy::Policy>,
}

struct ShowAddrInit {
    policy: policy::Policy,
    change: bool,
    index: u32,
    display: bool,
}
struct NativePolicyInit {
    policy: policy::Policy,
    action: NativePolicyAction,
}

enum NativePolicyAction {
    Register {
        name: String,
    },
    IsRegistered,
    Address {
        keypath: DerivationPath,
        display: bool,
    },
    DescriptorAddress {
        change: bool,
        index: u32,
        display: bool,
    },
    Sign {
        psbt: Box<Psbt>,
        firmware: Version,
    },
}

struct NativePolicyResolution {
    init: NativePolicyInit,
    resolver: policy::AccountResolver,
}

/// Context threaded through every round of the `btc_sign` loop.
struct SignCtx {
    psbt: Box<Psbt>,
    transaction: btc::Transaction,
    our_keys: Vec<btc::OurKey>,
    output_script_config_indices: Vec<Option<u32>>,
    sigs: Vec<Vec<u8>>,
    is_inputs_pass2: bool,
    phase: SignPhase,
}

impl SignCtx {
    fn prev_tx(&self, index: u32) -> Result<&btc::PrevTx, BitBoxError> {
        self.transaction
            .inputs
            .get(index as usize)
            .ok_or(BitBoxError::UnexpectedResponse)?
            .get_prev_tx()
            .map_err(from_vendor)
    }
}

/// What the previous round of the sign loop just did — determines how the next response
/// bytes are interpreted before dispatching on `BtcSignNextResponse.type`.
#[allow(clippy::enum_variant_names)]
enum SignPhase {
    /// Waiting for an ordinary next-response; no signature expected in it.
    ExpectNext,
    /// Sent a pass-2 `BtcSignInput` for a schnorr input; the next response carries the
    /// signature directly.
    ExpectNextWithSig,
    /// Sent a pass-2 `BtcSignInput(commitment)` for a non-schnorr input; expecting a
    /// `HostNonce` response with the anti-klepto signer commitment.
    ExpectHostNonce { host_nonce: [u8; 32] },
    /// Sent an `AntikleptoSignature` request; the next response carries a verifiable
    /// signature that must be anti-klepto-checked before use.
    ExpectAntikleptoSig {
        host_nonce: [u8; 32],
        signer_commitment: Vec<u8>,
    },
}

enum SignStep {
    Continue { ctx: Box<SignCtx>, bytes: Vec<u8> },
    Done { psbt: Box<Psbt> },
}

/// What the interpreter expects back from the device after an encrypted query, so it can
/// convert the decoded protobuf into a `BitBoxResponse`.
enum EncryptedContext {
    Version,
    MasterFingerprint,
    Xpub,
    Address,
    IsRegistered,
    RegisterScriptConfig,
    RestoreFromMnemonic,
    Backup,
}

/// A sans-I/O BitBox02 interpreter borrowing persistent Noise session state.
///
/// Commands other than unlock and pairing require an established Noise session.
pub struct BitBoxInterpreter<'a, C, T, R, E> {
    state: State,
    noise: &'a mut NoiseState,
    network: bitcoin::Network,
    _marker: PhantomData<(C, T, R, E)>,
}

impl<'a, C, T, R, E> BitBoxInterpreter<'a, C, T, R, E> {
    /// Creates an interpreter using the Bitcoin mainnet network.
    pub fn new(noise: &'a mut NoiseState) -> Self {
        Self {
            state: State::New,
            noise,
            network: bitcoin::Network::Bitcoin,
            _marker: PhantomData,
        }
    }

    /// Selects the network for coin selection and xpub encoding.
    ///
    /// Mainnet uses Bitcoin and xpub; every other network uses testnet and tpub.
    pub fn with_network(mut self, network: bitcoin::Network) -> Self {
        self.network = network;
        self
    }
}

fn framed(op: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(op);
    out.extend_from_slice(payload);
    out
}

fn expect_success(response: &[u8]) -> Result<&[u8], BitBoxError> {
    if response.is_empty() || response[0] != RESPONSE_SUCCESS {
        return Err(BitBoxError::UnexpectedResponse);
    }
    Ok(&response[1..])
}

fn encrypted_transmit(bytes: Vec<u8>) -> BitBoxTransmit {
    BitBoxTransmit {
        payload: bytes,
        encrypted: true,
    }
}

fn plain_transmit(bytes: Vec<u8>) -> BitBoxTransmit {
    BitBoxTransmit {
        payload: bytes,
        encrypted: false,
    }
}

fn coin(network: bitcoin::Network) -> pb::BtcCoin {
    match network {
        bitcoin::Network::Bitcoin => pb::BtcCoin::Btc,
        _ => pb::BtcCoin::Tbtc,
    }
}

fn xpub_type(network: bitcoin::Network) -> pb::btc_pub_request::XPubType {
    match network {
        bitcoin::Network::Bitcoin => pb::btc_pub_request::XPubType::Xpub,
        _ => pb::btc_pub_request::XPubType::Tpub,
    }
}

fn signing_firmware(
    response: pb::response::Response,
    requirement: &'static str,
) -> Result<Version, BitBoxError> {
    let info = api::parse_device_info(response).map_err(from_vendor)?;
    let version = Version::parse(info.version.strip_prefix('v').unwrap_or(&info.version))
        .map_err(|_| BitBoxError::UnexpectedResponse)?;
    btc::validate_version(&version, requirement).map_err(from_vendor)?;
    Ok(version)
}

fn gen_host_nonce() -> Result<[u8; 32], BitBoxError> {
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce)
        .map_err(|_| BitBoxError::AntiKlepto("failed generating antiklepto host nonce".into()))?;
    Ok(nonce)
}

/// Build the full address keypath for a policy address: our account origin path (identified
/// by the device fingerprint) followed by `change`/`index`.
fn descriptor_keypath(
    policy: &policy::Policy,
    our_fingerprint: Fingerprint,
    change: bool,
    index: u32,
) -> Result<DerivationPath, BitBoxError> {
    let our_key = policy
        .pubkeys
        .iter()
        .find(|k| k.master_fingerprint == Some(our_fingerprint))
        .ok_or(BitBoxError::InvalidInput(
            "device key not found in descriptor policy",
        ))?;
    let account = our_key.path.as_ref().ok_or(BitBoxError::InvalidInput(
        "device key has no origin path in descriptor policy",
    ))?;
    let full = account.extend([
        ChildNumber::from_normal_idx(u32::from(change))
            .map_err(|_| BitBoxError::InvalidInput("invalid change value"))?,
        ChildNumber::from_normal_idx(index)
            .map_err(|_| BitBoxError::InvalidInput("invalid address index"))?,
    ]);
    Ok(full)
}

/// Build the forced script config a policy PSBT signs under: the registered policy's script
/// config plus the account-level keypath of the device's own key (identified by fingerprint).
fn policy_script_config(
    policy: policy::Policy,
    fingerprint: Fingerprint,
) -> Result<pb::BtcScriptConfigWithKeypath, BitBoxError> {
    let our_key = policy
        .pubkeys
        .iter()
        .find(|k| k.master_fingerprint == Some(fingerprint))
        .ok_or(BitBoxError::InvalidInput(
            "device key not found in descriptor policy",
        ))?;
    let account = our_key.path.clone().ok_or(BitBoxError::InvalidInput(
        "device key has no origin path in descriptor policy",
    ))?;
    Ok(pb::BtcScriptConfigWithKeypath {
        script_config: Some(policy.into_script_config(None)?),
        keypath: account.to_u32_vec(),
    })
}

impl<C, T, R, E> BitBoxInterpreter<'_, C, T, R, E> {
    fn start_native_policy(&mut self, init: NativePolicyInit) -> Result<Vec<u8>, BitBoxError> {
        let bytes = self.build_encrypted(api::root_fingerprint_request())?;
        self.state = State::NativePolicyWaitFingerprint(init);
        Ok(bytes)
    }

    fn native_xpub_request(
        &mut self,
        pending: &NativePolicyResolution,
    ) -> Result<Vec<u8>, BitBoxError> {
        let key = pending.resolver.current_key(&pending.init.policy);
        let path = key
            .path
            .as_ref()
            .ok_or(BitBoxError::InvalidInput("missing multisig origin"))?;
        self.build_encrypted(btc::xpub_request(
            coin(self.network),
            &path.into(),
            xpub_type(self.network),
            false,
        ))
    }

    fn resolve_native_policy(
        &mut self,
        init: NativePolicyInit,
        fingerprint: Fingerprint,
    ) -> Result<Vec<u8>, BitBoxError> {
        let resolver = policy::AccountResolver::new(&init.policy, fingerprint, self.network)?;
        let pending = NativePolicyResolution { init, resolver };
        let bytes = self.native_xpub_request(&pending)?;
        self.state = State::NativePolicyWaitXpub(pending);
        Ok(bytes)
    }

    fn start_psbt_sign(
        &mut self,
        firmware: &Version,
        psbt: Box<Psbt>,
        fingerprint: &[u8],
        config: Option<pb::BtcScriptConfigWithKeypath>,
        account: Option<&policy::OwnedAccount>,
    ) -> Result<Vec<u8>, BitBoxError> {
        let lowered = match account {
            Some(account) => {
                let (inputs, outputs) = policy::resolve_account_keys(&psbt, account)?;
                btc::Transaction::from_psbt_with_keys(firmware, &psbt, config, inputs, outputs)
            }
            None => btc::Transaction::from_psbt(firmware, fingerprint, &psbt, config),
        }
        .map_err(from_vendor)?;
        btc::validate_signing(
            firmware,
            &lowered.transaction,
            &lowered.output_script_configs,
            &lowered.output_script_config_indices,
        )
        .map_err(from_vendor)?;
        let bytes = self.build_encrypted(btc::sign_init_request(
            coin(self.network),
            &lowered.transaction,
            &lowered.output_script_configs,
            pb::btc_sign_init_request::FormatUnit::Default,
        ))?;
        self.state = State::SignPsbtWaitNext(Box::new(SignCtx {
            psbt,
            transaction: lowered.transaction,
            our_keys: lowered.our_keys,
            output_script_config_indices: lowered.output_script_config_indices,
            sigs: Vec::new(),
            is_inputs_pass2: false,
            phase: SignPhase::ExpectNext,
        }));
        Ok(bytes)
    }

    fn complete_native_policy(
        &mut self,
        action: NativePolicyAction,
        config: pb::BtcScriptConfig,
        account: policy::OwnedAccount,
    ) -> Result<Vec<u8>, BitBoxError> {
        let coin = coin(self.network);
        match action {
            NativePolicyAction::Register { name } => self.start_encrypted_query(
                btc::register_script_config_request(
                    coin,
                    config,
                    Some(&(&account.path).into()),
                    pb::btc_register_script_config_request::XPubType::AutoXpubTpub,
                    Some(&name),
                ),
                EncryptedContext::RegisterScriptConfig,
            ),
            NativePolicyAction::IsRegistered => self.start_encrypted_query(
                btc::is_script_config_registered_request(
                    coin,
                    config,
                    Some(&(&account.path).into()),
                ),
                EncryptedContext::IsRegistered,
            ),
            NativePolicyAction::DescriptorAddress {
                change,
                index,
                display,
            } => {
                let keypath = account.address_path(change, index)?;
                self.complete_native_policy(
                    NativePolicyAction::Address { keypath, display },
                    config,
                    account,
                )
            }
            NativePolicyAction::Address { keypath, display } => {
                account.validate_address_path(&keypath)?;
                self.start_encrypted_query(
                    btc::address_request(coin, &(&keypath).into(), config, display),
                    EncryptedContext::Address,
                )
            }
            NativePolicyAction::Sign { psbt, firmware } => {
                let forced = pb::BtcScriptConfigWithKeypath {
                    script_config: Some(config),
                    keypath: account.path.to_u32_vec(),
                };
                self.start_psbt_sign(
                    &firmware,
                    psbt,
                    account.fingerprint.as_bytes(),
                    Some(forced),
                    Some(&account),
                )
            }
        }
    }

    fn drive_sign(
        &mut self,
        mut ctx: Box<SignCtx>,
        data: Vec<u8>,
    ) -> Result<SignStep, BitBoxError> {
        let response = self.decode_encrypted_response(data)?;

        // Resolve any prior phase (signature extraction / anti-klepto handshake).
        let next_response = match std::mem::replace(&mut ctx.phase, SignPhase::ExpectNext) {
            SignPhase::ExpectNext => btc::parse_sign_next(response).map_err(from_vendor)?,
            SignPhase::ExpectNextWithSig => {
                let mut next = btc::parse_sign_next(response).map_err(from_vendor)?;
                if !next.has_signature {
                    return Err(BitBoxError::BtcSign("missing schnorr signature".into()));
                }
                ctx.sigs.push(std::mem::take(&mut next.signature));
                next
            }
            SignPhase::ExpectHostNonce { host_nonce } => {
                let next = btc::parse_sign_next(response).map_err(from_vendor)?;
                let ty = pb::btc_sign_next_response::Type::try_from(next.r#type)
                    .map_err(|_| BitBoxError::UnexpectedResponse)?;
                if ty != pb::btc_sign_next_response::Type::HostNonce {
                    return Err(BitBoxError::UnexpectedResponse);
                }
                let signer_commitment = next
                    .anti_klepto_signer_commitment
                    .ok_or(BitBoxError::UnexpectedResponse)?
                    .commitment;
                let bytes = self.build_encrypted(btc::antiklepto_signature_request(&host_nonce))?;
                ctx.phase = SignPhase::ExpectAntikleptoSig {
                    host_nonce,
                    signer_commitment,
                };
                return Ok(SignStep::Continue { ctx, bytes });
            }
            SignPhase::ExpectAntikleptoSig {
                host_nonce,
                signer_commitment,
            } => {
                let mut next = btc::parse_sign_next(response).map_err(from_vendor)?;
                if !next.has_signature {
                    return Err(BitBoxError::BtcSign("missing anti-klepto signature".into()));
                }
                antiklepto::verify_ecdsa(&host_nonce, &signer_commitment, &next.signature)
                    .map_err(|e| BitBoxError::AntiKlepto(e.to_string()))?;
                ctx.sigs.push(std::mem::take(&mut next.signature));
                next
            }
        };

        let ty = pb::btc_sign_next_response::Type::try_from(next_response.r#type)
            .map_err(|_| BitBoxError::UnexpectedResponse)?;
        match ty {
            pb::btc_sign_next_response::Type::Input => {
                let input_index = next_response.index as usize;
                if input_index >= ctx.transaction.inputs.len() {
                    return Err(BitBoxError::UnexpectedResponse);
                }
                let input = &ctx.transaction.inputs[input_index];
                let script_config_index = input.script_config_index as usize;
                let input_is_schnorr =
                    btc::is_schnorr(&ctx.transaction.script_configs[script_config_index]);
                let perform_antiklepto = ctx.is_inputs_pass2 && !input_is_schnorr;
                let host_nonce = if perform_antiklepto {
                    Some(gen_host_nonce()?)
                } else {
                    None
                };
                let request = btc::sign_input_request(
                    input,
                    host_nonce
                        .as_ref()
                        .map(|nonce| antiklepto::host_commit(nonce)),
                );
                let bytes = self.build_encrypted(request)?;

                if let Some(nonce) = host_nonce {
                    ctx.phase = SignPhase::ExpectHostNonce { host_nonce: nonce };
                } else if ctx.is_inputs_pass2 {
                    ctx.phase = SignPhase::ExpectNextWithSig;
                } else {
                    ctx.phase = SignPhase::ExpectNext;
                }

                // After the last input of pass 1, the next input round is pass 2.
                if !ctx.is_inputs_pass2 && input_index == ctx.transaction.inputs.len() - 1 {
                    ctx.is_inputs_pass2 = true;
                }

                Ok(SignStep::Continue { ctx, bytes })
            }
            pb::btc_sign_next_response::Type::PrevtxInit => {
                let prevtx = ctx.prev_tx(next_response.index)?;
                let request = btc::prevtx_init_request(prevtx);
                let bytes = self.build_encrypted(request)?;
                Ok(SignStep::Continue { ctx, bytes })
            }
            pb::btc_sign_next_response::Type::PrevtxInput => {
                let prevtx = ctx.prev_tx(next_response.index)?;
                let prev_input = prevtx
                    .inputs
                    .get(next_response.prev_index as usize)
                    .ok_or(BitBoxError::UnexpectedResponse)?;
                let request = btc::prevtx_input_request(prev_input);
                let bytes = self.build_encrypted(request)?;
                Ok(SignStep::Continue { ctx, bytes })
            }
            pb::btc_sign_next_response::Type::PrevtxOutput => {
                let prevtx = ctx.prev_tx(next_response.index)?;
                let prev_output = prevtx
                    .outputs
                    .get(next_response.prev_index as usize)
                    .ok_or(BitBoxError::UnexpectedResponse)?;
                let request = btc::prevtx_output_request(prev_output);
                let bytes = self.build_encrypted(request)?;
                Ok(SignStep::Continue { ctx, bytes })
            }
            pb::btc_sign_next_response::Type::Output => {
                let index = next_response.index as usize;
                let output = ctx
                    .transaction
                    .outputs
                    .get(index)
                    .ok_or(BitBoxError::UnexpectedResponse)?;
                let config_index = ctx
                    .output_script_config_indices
                    .get(index)
                    .copied()
                    .flatten();
                let request = btc::sign_output_request(output, config_index);
                let bytes = self.build_encrypted(request)?;
                Ok(SignStep::Continue { ctx, bytes })
            }
            pb::btc_sign_next_response::Type::Done => {
                let SignCtx {
                    mut psbt,
                    sigs,
                    our_keys,
                    ..
                } = *ctx;
                btc::apply_signatures(&mut psbt, &sigs, &our_keys).map_err(from_vendor)?;
                Ok(SignStep::Done { psbt })
            }
            pb::btc_sign_next_response::Type::HostNonce
            | pb::btc_sign_next_response::Type::PaymentRequest => {
                Err(BitBoxError::UnexpectedResponse)
            }
        }
    }

    fn build_encrypted(&mut self, request: pb::request::Request) -> Result<Vec<u8>, BitBoxError> {
        let encoded = api::encode_request(request);
        let encrypted = self.noise.encrypt(&encoded)?;
        Ok(framed(OP_NOISE_MSG, &encrypted))
    }

    fn start_encrypted_query(
        &mut self,
        request: pb::request::Request,
        ctx: EncryptedContext,
    ) -> Result<Vec<u8>, BitBoxError> {
        let bytes = self.build_encrypted(request)?;
        self.state = State::WaitEncryptedResponse(ctx);
        Ok(bytes)
    }

    fn decode_encrypted_response(
        &mut self,
        data: Vec<u8>,
    ) -> Result<pb::response::Response, BitBoxError> {
        match self.decode_encrypted_body(data)? {
            pb::response::Response::Error(pb::Error { code, message }) => {
                Err(BitBoxError::from_reply(code, message))
            }
            response => Ok(response),
        }
    }

    fn decode_encrypted_body(
        &mut self,
        data: Vec<u8>,
    ) -> Result<pb::response::Response, BitBoxError> {
        let body = expect_success(&data)?;
        let decrypted = self.noise.decrypt(body)?;
        let response = api::decode_response(&decrypted)
            .map_err(|e| BitBoxError::ProtobufDecode(e.to_string()))?;
        api::response_body(response).map_err(from_vendor)
    }

    fn decode_device_action_response(&mut self, data: Vec<u8>) -> Result<bool, BitBoxError> {
        match self.decode_encrypted_body(data)? {
            pb::response::Response::Success(_) => Ok(true),
            pb::response::Response::Error(pb::Error { code, message }) => {
                if BitBoxDeviceError::from_code(code) == BitBoxDeviceError::Generic {
                    Ok(false)
                } else {
                    Err(BitBoxError::from_reply(code, message))
                }
            }
            _ => Err(BitBoxError::UnexpectedResponse),
        }
    }

    fn start_setup_initialization(&mut self, setup: SetupInit) -> Result<Vec<u8>, BitBoxError> {
        let SetupInit {
            mode,
            timestamp,
            timezone_offset,
            ..
        } = setup;
        let request = match mode {
            SetupMode::NewWallet { entropy } => {
                self.state = State::SetupWaitPassword {
                    timestamp,
                    timezone_offset,
                };
                api::set_password_request(entropy.as_bytes())
            }
            SetupMode::RestoreFromMnemonic => {
                self.state = State::SetupWaitRestore;
                api::restore_from_mnemonic_request(timestamp, timezone_offset)
            }
        };
        self.build_encrypted(request)
    }

    fn handle_encrypted_response(
        &mut self,
        ctx: EncryptedContext,
        data: Vec<u8>,
    ) -> Result<BitBoxResponse, BitBoxError> {
        let response = self.decode_encrypted_response(data)?;
        use pb::response::Response as R;
        match (ctx, response) {
            (EncryptedContext::Version, R::DeviceInfo(info)) => {
                Ok(BitBoxResponse::Info(BitBoxDeviceInfo {
                    version: info.version,
                    name: info.name,
                    initialized: info.initialized,
                }))
            }
            (EncryptedContext::MasterFingerprint, R::Fingerprint(f)) => {
                if f.fingerprint.len() != 4 {
                    return Err(BitBoxError::InvalidSignature);
                }
                let mut fp = [0u8; 4];
                fp.copy_from_slice(&f.fingerprint);
                Ok(BitBoxResponse::MasterFingerprint(Fingerprint::from(&fp)))
            }
            (EncryptedContext::Xpub, R::Pub(p)) => {
                use std::str::FromStr;
                let xpub = Xpub::from_str(&p.r#pub)
                    .map_err(|e| BitBoxError::BtcSign(format!("bad xpub: {e}")))?;
                Ok(BitBoxResponse::Xpub(xpub))
            }
            (EncryptedContext::Address, R::Pub(p)) => Ok(BitBoxResponse::Address(p.r#pub)),
            (EncryptedContext::IsRegistered, response) => {
                let registered = btc::parse_is_registered(response).map_err(from_vendor)?;
                Ok(BitBoxResponse::IsRegistered(registered))
            }
            (EncryptedContext::RegisterScriptConfig, response) => {
                btc::parse_registered(response).map_err(from_vendor)?;
                Ok(BitBoxResponse::Registered)
            }
            (EncryptedContext::RestoreFromMnemonic, R::Success(_)) => Ok(BitBoxResponse::TaskDone),
            (EncryptedContext::Backup, R::Success(_)) => Ok(BitBoxResponse::Backup),
            _ => Err(BitBoxError::UnexpectedResponse),
        }
    }
}

impl<C, T, R, E> Interpreter for BitBoxInterpreter<'_, C, T, R, E>
where
    C: TryInto<BitBoxCommand, Error = BitBoxError>,
    T: From<BitBoxTransmit>,
    R: From<BitBoxResponse>,
    E: From<BitBoxError>,
{
    type Command = C;
    type Transmit = T;
    type Response = R;
    type Error = E;

    fn start(&mut self, command: Self::Command) -> Result<Self::Transmit, Self::Error> {
        let command: BitBoxCommand = command.try_into()?;
        match command {
            BitBoxCommand::UnlockAndPair => {
                self.state = State::WaitUnlockAck;
                Ok(plain_transmit(vec![OP_UNLOCK]).into())
            }
            BitBoxCommand::GetVersion => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self
                    .start_encrypted_query(api::device_info_request(), EncryptedContext::Version)?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::GetMasterFingerprint => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self.start_encrypted_query(
                    api::root_fingerprint_request(),
                    EncryptedContext::MasterFingerprint,
                )?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::GetXpub { keypath, display } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let coin = coin(self.network);
                let xpub_type = xpub_type(self.network);
                let bytes = self.start_encrypted_query(
                    btc::xpub_request(coin, &(&keypath).into(), xpub_type, display),
                    EncryptedContext::Xpub,
                )?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::ShowSimpleAddress {
                keypath,
                simple_type,
                display,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let coin = coin(self.network);
                let script_config = btc::make_script_config_simple(simple_type.wire());
                let bytes = self.start_encrypted_query(
                    btc::address_request(coin, &(&keypath).into(), script_config, display),
                    EncryptedContext::Address,
                )?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::ShowPolicyAddress {
                keypath,
                policy,
                display,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                if policy.is_native_multisig() {
                    let bytes = self.start_native_policy(NativePolicyInit {
                        policy,
                        action: NativePolicyAction::Address { keypath, display },
                    })?;
                    return Ok(encrypted_transmit(bytes).into());
                }
                let coin = coin(self.network);
                let script_config = policy.into_script_config(None)?;
                let bytes = self.start_encrypted_query(
                    btc::address_request(coin, &(&keypath).into(), script_config, display),
                    EncryptedContext::Address,
                )?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::IsScriptConfigRegistered { policy } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                if policy.is_native_multisig() {
                    let bytes = self.start_native_policy(NativePolicyInit {
                        policy,
                        action: NativePolicyAction::IsRegistered,
                    })?;
                    return Ok(encrypted_transmit(bytes).into());
                }
                let coin = coin(self.network);
                let script_config = policy.into_script_config(None)?;
                let bytes = self.start_encrypted_query(
                    btc::is_script_config_registered_request(coin, script_config, None),
                    EncryptedContext::IsRegistered,
                )?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::RegisterScriptConfig { policy, name } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                if policy.is_native_multisig() {
                    let bytes = self.start_native_policy(NativePolicyInit {
                        policy,
                        action: NativePolicyAction::Register { name },
                    })?;
                    return Ok(encrypted_transmit(bytes).into());
                }
                let coin = coin(self.network);
                let script_config = policy.into_script_config(None)?;
                let bytes = self.start_encrypted_query(
                    btc::register_script_config_request(
                        coin,
                        script_config,
                        None,
                        pb::btc_register_script_config_request::XPubType::AutoXpubTpub,
                        Some(&name),
                    ),
                    EncryptedContext::RegisterScriptConfig,
                )?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::SignPsbt {
                psbt,
                force_script_config,
                policy,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                if force_script_config.is_some()
                    && policy
                        .as_ref()
                        .is_some_and(policy::Policy::is_native_multisig)
                {
                    return Err(BitBoxError::InvalidInput(
                        "native multisig policy cannot override its script config",
                    )
                    .into());
                }
                let bytes = self.build_encrypted(api::device_info_request())?;
                self.state = State::SignPsbtWaitInfo(SignInit {
                    psbt,
                    force_script_config,
                    policy,
                });
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::SignMessage {
                keypath,
                simple_type,
                message,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self.build_encrypted(api::device_info_request())?;
                self.state = State::SignMessageWaitInfo {
                    config: ScriptConfigWithKeypath {
                        script_config: super::ScriptConfig::Simple(simple_type),
                        keypath,
                    },
                    message,
                };
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::ShowDescriptorAddress {
                policy,
                change,
                index,
                display,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                // The address keypath depends on which policy key is ours, so fetch our
                // fingerprint first; the address request follows once it resolves.
                let bytes = self.build_encrypted(api::root_fingerprint_request())?;
                self.state = State::ShowAddrWaitFingerprint(ShowAddrInit {
                    policy,
                    change,
                    index,
                    display,
                });
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::Setup {
                label,
                mode,
                timestamp,
                timezone_offset,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self.build_encrypted(api::device_info_request())?;
                self.state = State::SetupWaitInfo(SetupInit {
                    label,
                    mode,
                    timestamp,
                    timezone_offset,
                });
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::Wipe => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self.build_encrypted(api::device_info_request())?;
                self.state = State::WipeWaitInfo;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::Restore {
                label,
                timestamp,
                timezone_offset,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self.build_encrypted(api::device_info_request())?;
                self.state = State::RestoreWaitInfo(RestoreInit {
                    label,
                    timestamp,
                    timezone_offset,
                });
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::TogglePassphrase => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self.build_encrypted(api::device_info_request())?;
                self.state = State::TogglePassphraseWaitInfo;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::RestoreFromMnemonic {
                timestamp,
                timezone_offset,
            } => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let request = api::restore_from_mnemonic_request(timestamp, timezone_offset);
                let bytes =
                    self.start_encrypted_query(request, EncryptedContext::RestoreFromMnemonic)?;
                Ok(encrypted_transmit(bytes).into())
            }
            BitBoxCommand::Backup => {
                if !self.noise.is_paired() {
                    return Err(BitBoxError::Noise("not paired").into());
                }
                let bytes = self.start_encrypted_query(
                    api::show_mnemonic_request(),
                    EncryptedContext::Backup,
                )?;
                Ok(encrypted_transmit(bytes).into())
            }
        }
    }

    fn exchange(&mut self, data: Vec<u8>) -> Result<Option<Self::Transmit>, Self::Error> {
        let state = std::mem::replace(&mut self.state, State::New);
        match state {
            State::New | State::Finished(_) => Ok(None),
            State::WaitUnlockAck => {
                // Response may be empty (no data) or contain acknowledgement bytes; either
                // way the next step is to initiate the noise handshake.
                let _ = data;
                self.state = State::WaitHandshakeInit;
                Ok(Some(plain_transmit(vec![OP_I_CAN_HAS_HANDSHAEK]).into()))
            }
            State::WaitHandshakeInit => {
                if data.as_slice() != [RESPONSE_SUCCESS] {
                    return Err(BitBoxError::Noise("handshake init rejected").into());
                }
                let (host, msg1) = self.noise.start_handshake()?;
                self.state = State::WaitHandshake1(host);
                Ok(Some(
                    plain_transmit(framed(OP_HER_COMEZ_TEH_HANDSHAEK, &msg1)).into(),
                ))
            }
            State::WaitHandshake1(mut host) => {
                let bb02_msg_1 = expect_success(&data)?.to_vec();
                let host_msg_2 = NoiseState::handshake_read_write(&mut host, &bb02_msg_1)?;
                self.state = State::WaitHandshake2(host);
                Ok(Some(
                    plain_transmit(framed(OP_HER_COMEZ_TEH_HANDSHAEK, &host_msg_2)).into(),
                ))
            }
            State::WaitHandshake2(mut host) => {
                let bb02_msg_2 = expect_success(&data)?.to_vec();
                let (device_wants_verify, remote_static) =
                    NoiseState::handshake_finalize(&mut host, &bb02_msg_2)?;
                let already_paired = self
                    .noise
                    .data()
                    .contains_device_static_pubkey(&remote_static);
                if !already_paired || device_wants_verify {
                    let hash: [u8; 32] = host
                        .get_hash()
                        .try_into()
                        .map_err(|_| BitBoxError::Noise("bad handshake hash"))?;
                    let pairing_code = NoiseState::pairing_code_from_hash(&hash);
                    // Fire the hook synchronously so the caller (CLI/UI) can display the
                    // code before we block on the device's verification response.
                    self.noise.on_pairing_code(&pairing_code);
                    self.state = State::WaitPairingConfirm(host, Some(pairing_code));
                    Ok(Some(
                        plain_transmit(vec![OP_I_CAN_HAS_PAIRIN_VERIFICASHUN]).into(),
                    ))
                } else {
                    self.noise.finalize(host, None)?;
                    self.state = State::Finished(BitBoxResponse::TaskDone);
                    Ok(None)
                }
            }
            State::WaitPairingConfirm(host, pairing_code) => {
                if data.as_slice() != [RESPONSE_SUCCESS] {
                    return Err(BitBoxError::NoisePairingRejected.into());
                }
                let remote_static = host
                    .get_rs()
                    .ok_or(BitBoxError::Noise("no remote static key"))?
                    .to_vec();
                self.noise.confirm_pairing(&remote_static)?;
                self.noise.finalize(host, pairing_code)?;
                self.state = State::Finished(BitBoxResponse::TaskDone);
                Ok(None)
            }
            State::WaitEncryptedResponse(ctx) => {
                let result = self.handle_encrypted_response(ctx, data)?;
                self.state = State::Finished(result);
                Ok(None)
            }
            State::SignPsbtWaitInfo(init) => {
                let firmware = signing_firmware(self.decode_encrypted_response(data)?, ">=9.15.0")?;
                let bytes = self.build_encrypted(api::root_fingerprint_request())?;
                self.state = State::SignPsbtWaitFingerprint(init, firmware);
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::SignPsbtWaitFingerprint(init, firmware) => {
                let fingerprint =
                    api::parse_root_fingerprint(self.decode_encrypted_response(data)?)
                        .map_err(from_vendor)?;
                let SignInit {
                    psbt,
                    force_script_config,
                    policy,
                } = init;
                let policy = match policy {
                    Some(policy) if policy.is_native_multisig() => {
                        let bytes = self.resolve_native_policy(
                            NativePolicyInit {
                                policy,
                                action: NativePolicyAction::Sign { psbt, firmware },
                            },
                            fingerprint,
                        )?;
                        return Ok(Some(encrypted_transmit(bytes).into()));
                    }
                    policy => policy,
                };
                let force_script_config = match (force_script_config, policy) {
                    (Some(config), _) => Some(config.into_wire()),
                    (None, Some(policy)) => Some(policy_script_config(policy, fingerprint)?),
                    (None, None) => None,
                };
                let bytes = self.start_psbt_sign(
                    &firmware,
                    psbt,
                    fingerprint.as_bytes(),
                    force_script_config,
                    None,
                )?;
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::SignPsbtWaitNext(ctx) => match self.drive_sign(ctx, data)? {
                SignStep::Continue { ctx, bytes } => {
                    self.state = State::SignPsbtWaitNext(ctx);
                    Ok(Some(encrypted_transmit(bytes).into()))
                }
                SignStep::Done { psbt } => {
                    self.state = State::Finished(BitBoxResponse::SignedPsbt(psbt));
                    Ok(None)
                }
            },
            State::SignMessageWaitInfo { config, message } => {
                signing_firmware(self.decode_encrypted_response(data)?, ">=9.5.0")?;
                let host_nonce = gen_host_nonce()?;
                let request = btc::sign_message_request(
                    coin(self.network),
                    config.into_wire(),
                    &message,
                    antiklepto::host_commit(&host_nonce),
                );
                let bytes = self.build_encrypted(request)?;
                self.state = State::SignMessageWaitCommitment { host_nonce };
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::SignMessageWaitCommitment { host_nonce } => {
                let response = self.decode_encrypted_response(data)?;
                let signer_commitment =
                    btc::parse_signer_commitment(response).map_err(from_vendor)?;
                let request = btc::antiklepto_signature_request(&host_nonce);
                let bytes = self.build_encrypted(request)?;
                self.state = State::SignMessageWaitSig {
                    host_nonce,
                    signer_commitment,
                };
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::SignMessageWaitSig {
                host_nonce,
                signer_commitment,
            } => {
                let response = self.decode_encrypted_response(data)?;
                let signature = match btc::btc_response(response).map_err(from_vendor)? {
                    pb::btc_response::Response::SignMessage(response) => response.signature,
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                antiklepto::verify_recoverable_ecdsa(&host_nonce, &signer_commitment, &signature)
                    .map_err(|e| match e {
                    antiklepto::Error::InvalidSignature(_) => BitBoxError::InvalidSignature,
                    _ => BitBoxError::AntiKlepto(e.to_string()),
                })?;
                let sig = bitcoin::secp256k1::ecdsa::Signature::from_compact(&signature[..64])
                    .map_err(|_| BitBoxError::InvalidSignature)?;
                let header = 31 + signature[64];
                self.state = State::Finished(BitBoxResponse::Signature(header, sig));
                Ok(None)
            }
            State::NativePolicyWaitFingerprint(init) => {
                let fingerprint = match self.decode_encrypted_response(data)? {
                    pb::response::Response::Fingerprint(f) => {
                        let bytes: [u8; 4] = f
                            .fingerprint
                            .as_slice()
                            .try_into()
                            .map_err(|_| BitBoxError::UnexpectedResponse)?;
                        Fingerprint::from(bytes)
                    }
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                let bytes = self.resolve_native_policy(init, fingerprint)?;
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::NativePolicyWaitXpub(mut pending) => {
                let xpub: Xpub = match self.decode_encrypted_response(data)? {
                    pb::response::Response::Pub(p) => p
                        .r#pub
                        .parse()
                        .map_err(|_| BitBoxError::UnexpectedResponse)?,
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                let bytes = if pending.resolver.accept_xpub(&pending.init.policy, xpub)? {
                    let (config, account) = pending.resolver.finish(pending.init.policy)?;
                    self.complete_native_policy(pending.init.action, config, account)?
                } else {
                    let bytes = self.native_xpub_request(&pending)?;
                    self.state = State::NativePolicyWaitXpub(pending);
                    bytes
                };
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::ShowAddrWaitFingerprint(init) => {
                let fingerprint = match self.decode_encrypted_response(data)? {
                    pb::response::Response::Fingerprint(f) => f.fingerprint,
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                if fingerprint.len() != 4 {
                    return Err(BitBoxError::InvalidSignature.into());
                }
                let mut fp = [0u8; 4];
                fp.copy_from_slice(&fingerprint);
                let ShowAddrInit {
                    policy,
                    change,
                    index,
                    display,
                } = init;
                if policy.is_native_multisig() {
                    let bytes = self.resolve_native_policy(
                        NativePolicyInit {
                            policy,
                            action: NativePolicyAction::DescriptorAddress {
                                change,
                                index,
                                display,
                            },
                        },
                        Fingerprint::from(fp),
                    )?;
                    return Ok(Some(encrypted_transmit(bytes).into()));
                }
                let keypath = descriptor_keypath(&policy, Fingerprint::from(&fp), change, index)?;
                let coin = coin(self.network);
                let script_config = policy.into_script_config(None)?;
                let bytes = self.build_encrypted(btc::address_request(
                    coin,
                    &(&keypath).into(),
                    script_config,
                    display,
                ))?;
                self.state = State::WaitEncryptedResponse(EncryptedContext::Address);
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::SetupWaitInfo(mut setup) => {
                let response = self.decode_encrypted_response(data)?;
                let info = match response {
                    pb::response::Response::DeviceInfo(info) => info,
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                if info.initialized {
                    return Err(BitBoxError::AlreadyInitialized.into());
                }
                if setup.label.is_empty() {
                    let bytes = self.start_setup_initialization(setup)?;
                    Ok(Some(encrypted_transmit(bytes).into()))
                } else {
                    let name = std::mem::take(&mut setup.label);
                    let bytes = self.build_encrypted(api::set_device_name_request(name))?;
                    self.state = State::SetupWaitName(setup);
                    Ok(Some(encrypted_transmit(bytes).into()))
                }
            }
            State::SetupWaitName(setup) => {
                match self.decode_encrypted_response(data)? {
                    pb::response::Response::Success(_) => {}
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                }
                let bytes = self.start_setup_initialization(setup)?;
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::SetupWaitPassword {
                timestamp,
                timezone_offset,
            } => {
                if !self.decode_device_action_response(data)? {
                    self.state = State::Finished(BitBoxResponse::DeviceAction(false));
                    return Ok(None);
                }
                let bytes =
                    self.build_encrypted(api::create_backup_request(timestamp, timezone_offset))?;
                self.state = State::SetupWaitBackup;
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::SetupWaitBackup => {
                let success = self.decode_device_action_response(data)?;
                self.state = State::Finished(BitBoxResponse::DeviceAction(success));
                Ok(None)
            }
            State::SetupWaitRestore => {
                match self.decode_encrypted_response(data)? {
                    pb::response::Response::Success(_) => {}
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                }
                self.state = State::Finished(BitBoxResponse::DeviceAction(true));
                Ok(None)
            }
            State::WipeWaitInfo => {
                let response = self.decode_encrypted_response(data)?;
                let info = match response {
                    pb::response::Response::DeviceInfo(info) => info,
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                if !info.initialized {
                    return Err(BitBoxError::NotInitialized.into());
                }
                let bytes = self.build_encrypted(api::reset_request())?;
                self.state = State::WipeWaitReset;
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::WipeWaitReset => {
                let success = self.decode_device_action_response(data)?;
                self.state = State::Finished(BitBoxResponse::DeviceAction(success));
                Ok(None)
            }
            State::RestoreWaitInfo(mut restore) => {
                let response = self.decode_encrypted_response(data)?;
                let info = match response {
                    pb::response::Response::DeviceInfo(info) => info,
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                if info.initialized {
                    return Err(BitBoxError::AlreadyInitialized.into());
                }
                if restore.label.is_empty() {
                    let bytes = self.build_encrypted(api::restore_from_mnemonic_request(
                        restore.timestamp,
                        restore.timezone_offset,
                    ))?;
                    self.state = State::RestoreWaitMnemonic;
                    Ok(Some(encrypted_transmit(bytes).into()))
                } else {
                    let name = std::mem::take(&mut restore.label);
                    let bytes = self.build_encrypted(api::set_device_name_request(name))?;
                    self.state = State::RestoreWaitName(restore);
                    Ok(Some(encrypted_transmit(bytes).into()))
                }
            }
            State::RestoreWaitName(restore) => {
                match self.decode_encrypted_response(data)? {
                    pb::response::Response::Success(_) => {}
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                }
                let bytes = self.build_encrypted(api::restore_from_mnemonic_request(
                    restore.timestamp,
                    restore.timezone_offset,
                ))?;
                self.state = State::RestoreWaitMnemonic;
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::RestoreWaitMnemonic => {
                match self.decode_encrypted_response(data)? {
                    pb::response::Response::Success(_) => {}
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                }
                self.state = State::Finished(BitBoxResponse::DeviceAction(true));
                Ok(None)
            }
            State::TogglePassphraseWaitInfo => {
                let response = self.decode_encrypted_response(data)?;
                let info = match response {
                    pb::response::Response::DeviceInfo(info) => info,
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                };
                if !info.initialized {
                    return Err(BitBoxError::NotInitialized.into());
                }
                let bytes = self.build_encrypted(api::set_mnemonic_passphrase_enabled_request(
                    !info.mnemonic_passphrase_enabled,
                ))?;
                self.state = State::TogglePassphraseWaitSet;
                Ok(Some(encrypted_transmit(bytes).into()))
            }
            State::TogglePassphraseWaitSet => {
                match self.decode_encrypted_response(data)? {
                    pb::response::Response::Success(_) => {}
                    _ => return Err(BitBoxError::UnexpectedResponse.into()),
                }
                self.state = State::Finished(BitBoxResponse::DeviceAction(true));
                Ok(None)
            }
        }
    }

    fn end(self) -> Result<Self::Response, Self::Error> {
        match self.state {
            State::Finished(response) => Ok(response.into()),
            _ => Err(BitBoxError::UnexpectedResponse.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::bip32::DerivationPath;
    use miniscript::descriptor::WalletPolicy;
    use std::str::FromStr;

    fn policy_from(descriptor: &str) -> policy::Policy {
        policy::Policy::from_wallet_policy(&WalletPolicy::from_str(descriptor).unwrap()).unwrap()
    }

    #[test]
    fn descriptor_keypath_appends_change_and_index() {
        let policy = policy_from(
            "wsh(or_d(pk([f5acc2fd/48'/1'/0'/2']tpubDCbK3Ysvk8HjcF6mPyrgMu3KgLiaaP19RjKpNezd8GrbAbNg6v5BtWLaCt8FNm6QkLseopKLf5MNYQFtochDTKHdfgG6iqJ8cqnLNAwtXuP/<0;1>/*),and_v(v:pkh([00000000/48'/1'/0'/2']tpubDDtb2WPYwEWw2WWDV7reLV348iJHw2HmhzvPysKKrJw3hYmvrd4jasyoioVPdKGQqjyaBMEvTn1HvHWDSVqQ6amyyxRZ5YjpPBBGjJ8yu8S/<0;1>/*),older(100))))",
        );
        let our_fp = Fingerprint::from_str("f5acc2fd").unwrap();
        let keypath = descriptor_keypath(&policy, our_fp, true, 7).unwrap();
        // m/48'/1'/0'/2' + change(1) + index(7)
        assert_eq!(
            keypath,
            DerivationPath::from_str("m/48'/1'/0'/2'/1/7").unwrap()
        );
    }

    #[test]
    fn descriptor_keypath_requires_our_key() {
        let policy = policy_from(
            "wsh(pk([f5acc2fd/48'/1'/0'/2']tpubDCbK3Ysvk8HjcF6mPyrgMu3KgLiaaP19RjKpNezd8GrbAbNg6v5BtWLaCt8FNm6QkLseopKLf5MNYQFtochDTKHdfgG6iqJ8cqnLNAwtXuP/<0;1>/*))",
        );
        let unknown = Fingerprint::from_str("deadbeef").unwrap();
        assert!(descriptor_keypath(&policy, unknown, false, 0).is_err());
    }

    // A Liana-style decaying policy: device key spends immediately, recovery key after a
    // relative timelock. Signing must force this registered policy's script config.
    const DECAYING_POLICY: &str = "wsh(or_d(pk([f5acc2fd/48'/1'/0'/2']tpubDCbK3Ysvk8HjcF6mPyrgMu3KgLiaaP19RjKpNezd8GrbAbNg6v5BtWLaCt8FNm6QkLseopKLf5MNYQFtochDTKHdfgG6iqJ8cqnLNAwtXuP/<0;1>/*),and_v(v:pkh([00000000/48'/1'/0'/2']tpubDDtb2WPYwEWw2WWDV7reLV348iJHw2HmhzvPysKKrJw3hYmvrd4jasyoioVPdKGQqjyaBMEvTn1HvHWDSVqQ6amyyxRZ5YjpPBBGjJ8yu8S/<0;1>/*),older(100))))";

    #[test]
    fn policy_script_config_uses_account_keypath() {
        let policy = policy_from(DECAYING_POLICY);
        let fingerprint = Fingerprint::from_str("f5acc2fd").unwrap();
        let config = policy_script_config(policy, fingerprint).unwrap();
        assert_eq!(
            config.keypath,
            DerivationPath::from_str("m/48'/1'/0'/2'")
                .unwrap()
                .to_u32_vec()
        );
        assert!(matches!(
            config.script_config,
            Some(pb::BtcScriptConfig {
                config: Some(pb::btc_script_config::Config::Policy(_))
            })
        ));
    }

    #[test]
    fn policy_script_config_requires_our_key() {
        let policy = policy_from(DECAYING_POLICY);
        let unknown = Fingerprint::from_str("deadbeef").unwrap();
        assert!(policy_script_config(policy, unknown).is_err());
    }
}
