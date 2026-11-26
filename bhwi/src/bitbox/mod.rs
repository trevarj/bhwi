//! BitBox02 commands, encrypted sessions, and Bitcoin protocol helpers.
//!
//! Common descriptor display requires BitBox policy context; single-key PSBT
//! signing may infer its configuration without that context. Setup requires
//! caller-supplied management inputs and rejects a nonempty backup passphrase.

use bitbox_api::{btc, pb};
use bitcoin::bip32::{DerivationPath, Xpub};

pub mod error;
pub mod interpreter;
pub mod noise;
pub mod policy;

pub use interpreter::{
    BitBoxCommand, BitBoxDeviceInfo, BitBoxInterpreter, BitBoxResponse, BitBoxTransmit,
};

/// Single-key script types supported by BitBox02.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SingleSigType {
    /// Wrapped SegWit.
    P2wpkhP2sh,
    /// Native SegWit.
    P2wpkh,
    /// Taproot.
    P2tr,
}

impl SingleSigType {
    fn wire(self) -> pb::btc_script_config::SimpleType {
        use pb::btc_script_config::SimpleType;
        match self {
            Self::P2wpkhP2sh => SimpleType::P2wpkhP2sh,
            Self::P2wpkh => SimpleType::P2wpkh,
            Self::P2tr => SimpleType::P2tr,
        }
    }
}

/// Native multisig script wrappers supported by BitBox02.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MultisigScriptType {
    /// Native SegWit multisig.
    P2wsh,
    /// Wrapped SegWit multisig.
    P2wshP2sh,
}

impl MultisigScriptType {
    fn wire(self) -> pb::btc_script_config::multisig::ScriptType {
        use pb::btc_script_config::multisig::ScriptType;
        match self {
            Self::P2wsh => ScriptType::P2wsh,
            Self::P2wshP2sh => ScriptType::P2wshP2sh,
        }
    }
}

/// Script configuration to use when signing.
#[derive(Clone, Debug)]
pub enum ScriptConfig {
    /// Single-key script.
    Simple(SingleSigType),
    /// Native multisig configuration.
    Multisig {
        /// Number of required signatures.
        threshold: u32,
        /// Account keys in policy order.
        xpubs: Vec<Xpub>,
        /// The device's account key index in `xpubs`.
        our_xpub_index: u32,
        /// Script wrapper.
        script_type: MultisigScriptType,
    },
    /// BIP-388 policy.
    Policy {
        /// Policy template.
        template: String,
        /// Account keys and their origins.
        keys: Vec<policy::KeyInfo>,
    },
}

/// Script configuration and its account derivation path.
#[derive(Clone, Debug)]
pub struct ScriptConfigWithKeypath {
    /// Script configuration.
    pub script_config: ScriptConfig,
    /// Account path.
    pub keypath: DerivationPath,
}

impl ScriptConfigWithKeypath {
    fn into_wire(self) -> pb::BtcScriptConfigWithKeypath {
        let config = match self.script_config {
            ScriptConfig::Simple(kind) => btc::make_script_config_simple(kind.wire()),
            ScriptConfig::Multisig {
                threshold,
                xpubs,
                our_xpub_index,
                script_type,
            } => btc::make_script_config_multisig(
                threshold,
                &xpubs,
                our_xpub_index,
                script_type.wire(),
            ),
            ScriptConfig::Policy { template, keys } => {
                let keys = keys
                    .into_iter()
                    .map(|key| btc::KeyOriginInfo {
                        root_fingerprint: key.master_fingerprint,
                        keypath: key.path.as_ref().map(Into::into),
                        xpub: key.xpub,
                    })
                    .collect::<Vec<_>>();
                btc::make_script_config_policy(&template, &keys)
            }
        };
        pb::BtcScriptConfigWithKeypath {
            script_config: Some(config),
            keypath: self.keypath.to_u32_vec(),
        }
    }
}

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Host entropy used when initializing a new BitBox02 wallet.
///
/// The custom `Debug` implementation prevents seed material from being exposed by callers
/// logging a command or device context.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SetupEntropy([u8; 32]);

impl SetupEntropy {
    /// Creates entropy from 32 caller-supplied bytes.
    pub fn new(entropy: [u8; 32]) -> Self {
        Self(entropy)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SetupEntropy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SetupEntropy([REDACTED])")
    }
}

/// Device-specific setup behavior selected by the transport-facing caller.
#[derive(Clone, Debug)]
pub enum SetupMode {
    /// Initialize a physical device with fresh host entropy, then create its backup.
    NewWallet {
        /// Caller-generated entropy for the new wallet.
        entropy: SetupEntropy,
    },
    /// Run the device's mnemonic restore flow. The simulator uses its fixed test mnemonic.
    RestoreFromMnemonic,
}

/// External data needed by BitBox02 management commands while keeping the interpreter sans-I/O.
#[derive(Clone, Debug)]
pub enum ManagementContext {
    /// Inputs for wallet initialization and its initial SD-card backup.
    Setup {
        /// Whether to create or restore a wallet.
        mode: SetupMode,
        /// Backup timestamp as Unix seconds.
        timestamp: u32,
        /// Local timezone offset from UTC, in seconds.
        timezone_offset: i32,
    },
    /// Inputs for the on-device mnemonic restore flow.
    Restore {
        /// Restore timestamp as Unix seconds.
        timestamp: u32,
        /// Local timezone offset from UTC, in seconds.
        timezone_offset: i32,
    },
}

/// USB vendor identifier of the BitBox02.
pub const BITBOX02_VID: u16 = 0x03eb;
/// USB product identifier of the BitBox02.
pub const BITBOX02_PID: u16 = 0x2403;

/// HID usage page of the BitBox02 firmware (HWW) interface. The device also exposes a
/// FIDO/U2F interface (usage page 0xf1d0) that does not understand the firmware command,
/// so enumeration must select this usage page.
pub const BITBOX02_HID_USAGE_PAGE: u16 = 0xffff;

/// HID product strings for genuine BitBox02 firmware (used to exclude the bootloader).
pub const BITBOX02_PRODUCT_STRINGS: &[&str] = &[
    "BitBox02",
    "BitBox02BTC",
    "BitBox02 Nova Multi",
    "BitBox02 Nova BTC-only",
];

/// Opcode requesting device unlock.
pub const OP_UNLOCK: u8 = b'u';
/// Opcode requesting permission to begin a Noise handshake.
pub const OP_I_CAN_HAS_HANDSHAEK: u8 = b'h';
/// Opcode carrying a Noise handshake message.
pub const OP_HER_COMEZ_TEH_HANDSHAEK: u8 = b'H';
/// Opcode requesting pairing-code confirmation on the device.
pub const OP_I_CAN_HAS_PAIRIN_VERIFICASHUN: u8 = b'v';
/// Opcode carrying an encrypted Noise message.
pub const OP_NOISE_MSG: u8 = b'n';
/// Status byte indicating a successful operation.
pub const RESPONSE_SUCCESS: u8 = 0x00;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_entropy_debug_is_redacted() {
        let entropy = SetupEntropy::new([42; 32]);
        let debug = format!("{entropy:?}");
        assert_eq!(debug, "SetupEntropy([REDACTED])");
        assert!(!debug.contains("42"));
    }
}
