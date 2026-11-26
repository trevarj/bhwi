use std::{cell::RefCell, io, slice};

use async_trait::async_trait;
use bhwi::Interpreter;
use bhwi::bitbox::noise::{CipherState, HandshakeState, NoiseState};
use bhwi::common::{
    BitBoxInterpreter, Command, DeviceCode, ErrorKind, Recipient, Response, Transmit,
};
use bhwi_async::{
    Transport,
    transport::{Channel, bitbox::hid::BitBoxTransportHID},
};
use bitbox_api::{noise, u2fframing::U2fHid};
use bitcoin::{
    Amount, Network, ScriptBuf, Transaction, TxIn, TxOut, absolute, bip32::Fingerprint, psbt::Psbt,
    transaction,
};
use noise_protocol::{U8Array, patterns::noise_xx};
use noise_rust_crypto::sensitive::Sensitive;

struct FixtureChannel<'a> {
    sent: &'a RefCell<Vec<[u8; 64]>>,
    replies: slice::Iter<'a, [u8; 64]>,
}

#[async_trait(?Send)]
impl Channel for FixtureChannel<'_> {
    async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.sent.borrow_mut().push(data.try_into().unwrap());
        Ok(data.len())
    }

    async fn receive(&mut self, data: &mut [u8]) -> io::Result<usize> {
        data.copy_from_slice(self.replies.next().expect("unexpected HID read"));
        Ok(data.len())
    }
}

async fn exchange_hid(
    tx: Transmit,
    request: &[u8],
    reply: &[u8],
    (device_recv, device_send): &mut (CipherState, CipherState),
) -> Vec<u8> {
    assert!(matches!(tx.recipient, Recipient::Device));
    assert!(tx.encrypted);

    let codec = U2fHid::new(0xc1);
    let mut reports = [0; 4 * 64];
    let offset = codec.encode(&[1], &mut reports).unwrap(); // HWW NOTREADY.
    let mut response = vec![0, 0]; // HWW ACK, Noise success.
    response.extend(device_send.encrypt_vec(reply));
    let len = offset + codec.encode(&response, &mut reports[offset..]).unwrap();
    let (reports, []) = reports[..len].as_chunks::<64>() else {
        panic!("incomplete HID report in fixture");
    };
    let sent = RefCell::new(Vec::new());
    let mut transport = BitBoxTransportHID::new(FixtureChannel {
        sent: &sent,
        replies: reports.iter(),
    });
    let result = transport.exchange(&tx.payload, tx.encrypted).await.unwrap();

    let sent = sent.into_inner();
    let [new, retry] = sent.as_slice() else {
        panic!("expected one report each for NEW and RETRY");
    };
    assert_eq!(codec.decode(retry).unwrap().unwrap(), [1]);
    let payload = codec.decode(new).unwrap().unwrap();
    let ([0, b'n'], ciphertext) = payload.split_at(2) else {
        panic!("expected HWW NEW and Noise message");
    };
    assert_eq!(device_recv.decrypt_vec(ciphertext).unwrap(), request);
    result
}

#[tokio::test]
async fn vendor_compat() {
    let mut host: HandshakeState = noise::new_handshake(
        Sensitive::from_slice(&[1; 32]),
        Sensitive::from_slice(&[2; 32]),
    )
    .unwrap();
    let mut device = HandshakeState::new(
        noise_xx(),
        false,
        b"Noise_XX_25519_ChaChaPoly_SHA256",
        Some(Sensitive::from_slice(&[3; 32])),
        Some(Sensitive::from_slice(&[4; 32])),
        None,
        None,
    );
    let first = host.write_message_vec(b"").unwrap();
    device.read_message_vec(&first).unwrap();
    let second = device.write_message_vec(b"").unwrap();
    let third = NoiseState::handshake_read_write(&mut host, &second).unwrap();
    device.read_message_vec(&third).unwrap();
    noise::handshake_finalize(&host, &[0]).unwrap();
    let mut device_ciphers = device.get_ciphers();
    let mut session = NoiseState::new(None);
    session.finalize(host, None).unwrap();

    let mut interpreter = BitBoxInterpreter::new(&mut session).with_network(Network::Testnet);
    let tx = interpreter.start(Command::GetMasterFingerprint).unwrap();
    // Request.fingerprint (24); Response.fingerprint (12) with four bytes.
    let response = exchange_hid(
        tx,
        &[0xc2, 0x01, 0x00],
        &[0x62, 0x06, 0x0a, 0x04, 1, 2, 3, 4],
        &mut device_ciphers,
    )
    .await;
    assert!(interpreter.exchange(response).unwrap().is_none());
    let Response::MasterFingerprint(actual) = interpreter.end().unwrap() else {
        panic!("expected a master fingerprint response");
    };
    assert_eq!(actual, Fingerprint::from([1, 2, 3, 4]));

    let mut interpreter = BitBoxInterpreter::new(&mut session).with_network(Network::Testnet);
    let tx = interpreter
        .start(Command::GetXpub {
            path: "m/84'/1'/0'".parse().unwrap(),
            display: true,
        })
        .unwrap();
    const XPUB: &str = "tpubDCbK3Ysvk8HjcF6mPyrgMu3KgLiaaP19RjKpNezd8GrbAbNg6v5BtWLaCt8FNm6QkLseopKLf5MNYQFtochDTKHdfgG6iqJ8cqnLNAwtXuP";
    // Response.pub (5) wraps a key long enough to require continuation reports.
    let mut reply = vec![0x2a, (XPUB.len() + 2) as u8, 0x0a, XPUB.len() as u8];
    reply.extend_from_slice(XPUB.as_bytes());
    let response = exchange_hid(
        tx,
        &[
            0x42, 0x17, // Request.btc_pub (8).
            0x08, 0x01, // Testnet coin.
            0x12, 0x0f, // Packed keypath.
            0xd4, 0x80, 0x80, 0x80, 0x08, // 84'.
            0x81, 0x80, 0x80, 0x80, 0x08, // 1'.
            0x80, 0x80, 0x80, 0x80, 0x08, // 0'.
            0x18, 0x00, // Explicit Tpub oneof.
            0x28, 0x01, // Display on device.
        ],
        &reply,
        &mut device_ciphers,
    )
    .await;
    assert!(interpreter.exchange(response).unwrap().is_none());
    let Response::Xpub(actual) = interpreter.end().unwrap() else {
        panic!("expected an xpub response");
    };
    assert_eq!(actual.to_string(), XPUB);

    let mut interpreter = BitBoxInterpreter::new(&mut session).with_network(Network::Testnet);
    let tx = interpreter
        .start(Command::SignMessage {
            message: b"fixture".to_vec(),
            path: "m/84'/1'/0'/0/0".parse().unwrap(),
        })
        .unwrap();
    // Signing must first ask for DeviceInfo and stop if the firmware is too old.
    let response = exchange_hid(
        tx,
        b"\x22\x00",
        b"\x22\x08\x1a\x06v9.4.0",
        &mut device_ciphers,
    )
    .await;
    let Err(error) = interpreter.exchange(response) else {
        panic!("firmware 9.4.0 must not proceed to message signing");
    };
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert!(interpreter.end().is_err());

    let sign_tx = || {
        let mut psbt = Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![],
        })
        .unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        });
        Command::SignTx(psbt, None)
    };
    for (reply, kind) in [
        (
            b"\x22\x09\x1a\x07v9.14.0".as_slice(),
            ErrorKind::Unsupported,
        ),
        (b"\x22\x00".as_slice(), ErrorKind::UnexpectedResponse),
        (
            b"\x22\x05\x1a\x03bad".as_slice(),
            ErrorKind::UnexpectedResponse,
        ),
        (b"".as_slice(), ErrorKind::UnexpectedResponse),
        (
            b"\x12\x0a\x08\x7f\x12\x06denied".as_slice(),
            ErrorKind::Other,
        ),
    ] {
        let mut interpreter = BitBoxInterpreter::new(&mut session).with_network(Network::Testnet);
        let tx = interpreter.start(sign_tx()).unwrap();
        let response = exchange_hid(tx, b"\x22\x00", reply, &mut device_ciphers).await;
        let Err(error) = interpreter.exchange(response) else {
            panic!("must not continue without a supported DeviceInfo reply");
        };
        assert_eq!(error.kind(), kind);
        if kind == ErrorKind::Other {
            assert_eq!(error.device_code(), Some(DeviceCode::BitBox(127)));
            assert_eq!(error.message(), "denied");
        }
        assert!(interpreter.end().is_err());
    }

    let mut interpreter = BitBoxInterpreter::new(&mut session).with_network(Network::Testnet);
    let tx = interpreter.start(sign_tx()).unwrap();
    let response = exchange_hid(
        tx,
        b"\x22\x00",
        b"\x22\x09\x1a\x07v9.15.0",
        &mut device_ciphers,
    )
    .await;
    let tx = interpreter.exchange(response).unwrap().unwrap();
    let response = exchange_hid(
        tx,
        &[0xc2, 0x01, 0x00],
        &[0x62, 0x06, 0x0a, 0x04, 1, 2, 3, 4],
        &mut device_ciphers,
    )
    .await;
    let Err(error) = interpreter.exchange(response) else {
        panic!("must not sign a PSBT without a matching key origin");
    };
    assert_eq!(error.kind(), ErrorKind::Protocol);
}
