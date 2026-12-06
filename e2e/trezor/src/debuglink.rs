use std::io;
use std::net::UdpSocket as StdUdpSocket;
use std::time::Duration;

use tokio::net::UdpSocket;
use trezor_client::protocol::encode_v1;

pub const DEFAULT_DEBUGLINK_ADDR: &str = "127.0.0.1:21325";

const DECISION: u16 = 100;
const REPORT_SIZE: usize = 64;

// DebugLinkDecision.button, protobuf field 1, varint.
const BUTTON_TAG: u8 = 0x08;

// DebugLinkDecision.input, protobuf field 3, length-delimited.
const INPUT_TAG: u8 = 0x1a;
const MAX_SINGLE_BYTE_LEN: usize = 0x7f;

#[derive(Clone, Copy)]
pub enum DebugButton {
    No = 0,
    Yes = 1,
}

pub fn button_reports(button: DebugButton) -> Vec<[u8; REPORT_SIZE]> {
    decision_reports(&[BUTTON_TAG, button as u8]).collect()
}

pub fn input_reports(text: &str) -> Vec<[u8; REPORT_SIZE]> {
    decision_reports(input_payload(text, &mut [0; 2 + MAX_SINGLE_BYTE_LEN])).collect()
}

fn input_payload<'a>(text: &str, buffer: &'a mut [u8; 2 + MAX_SINGLE_BYTE_LEN]) -> &'a [u8] {
    assert!(
        text.len() <= MAX_SINGLE_BYTE_LEN,
        "debuglink input must fit a single-byte protobuf length"
    );
    buffer[0] = INPUT_TAG;
    buffer[1] = text.len() as u8;
    let payload = &mut buffer[..2 + text.len()];
    payload[2..].copy_from_slice(text.as_bytes());
    payload
}

fn send_sync(socket: &StdUdpSocket, payload: &[u8]) -> io::Result<()> {
    for report in decision_reports(payload) {
        socket.send(&report)?;
    }
    Ok(())
}

pub fn drive_model_t_recovery(pin: &str, mnemonic: &str) -> io::Result<()> {
    let screen = Duration::from_millis(1200);
    let key = Duration::from_millis(350);
    let socket = StdUdpSocket::bind("127.0.0.1:0")?;
    socket.connect(DEFAULT_DEBUGLINK_ADDR)?;
    let yes = [BUTTON_TAG, DebugButton::Yes as u8];
    let mut buffer = [0; 2 + MAX_SINGLE_BYTE_LEN];

    std::thread::sleep(screen);
    send_sync(&socket, &yes)?;
    std::thread::sleep(screen);
    send_sync(&socket, input_payload(pin, &mut buffer))?;
    std::thread::sleep(screen);
    send_sync(&socket, input_payload(pin, &mut buffer))?;
    std::thread::sleep(screen);
    send_sync(&socket, input_payload("12", &mut buffer))?;
    std::thread::sleep(screen);
    send_sync(&socket, &yes)?;
    std::thread::sleep(screen);
    for word in mnemonic.split_whitespace() {
        send_sync(&socket, input_payload(word, &mut buffer))?;
        std::thread::sleep(key);
    }
    std::thread::sleep(screen);
    send_sync(&socket, &yes)
}

fn decision_reports(payload: &[u8]) -> impl Iterator<Item = [u8; REPORT_SIZE]> + '_ {
    encode_v1(DECISION, payload).expect("debuglink decision payload fits the wire format")
}

pub struct DebugLink {
    socket: UdpSocket,
}

impl DebugLink {
    pub async fn new(addr: &str) -> io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket
            .connect(addr.strip_prefix("udp:").unwrap_or(addr))
            .await?;
        Ok(Self { socket })
    }

    async fn send(&self, payload: &[u8]) -> io::Result<()> {
        for report in decision_reports(payload) {
            self.socket.send(&report).await?;
        }
        Ok(())
    }

    async fn decide(&self, button: DebugButton) -> io::Result<()> {
        self.send(&[BUTTON_TAG, button as u8]).await
    }

    pub async fn input(&self, text: &str) -> io::Result<()> {
        self.send(input_payload(text, &mut [0; 2 + MAX_SINGLE_BYTE_LEN]))
            .await
    }

    pub async fn confirm(&self) -> io::Result<()> {
        self.decide(DebugButton::Yes).await
    }

    pub async fn confirm_until_done(&self, every: Duration) {
        loop {
            tokio::time::sleep(every).await;
            let _ = self.decide(DebugButton::Yes).await;
        }
    }

    pub async fn decline_until_done(&self, every: Duration) {
        loop {
            tokio::time::sleep(every).await;
            let _ = self.decide(DebugButton::No).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_reports_keep_wire_tags_and_count_utf8_bytes() {
        let yes = button_reports(DebugButton::Yes);
        assert_eq!(yes.len(), 1);
        assert_eq!(&yes[0][..11], b"\x3f##\x00\x64\x00\x00\x00\x02\x08\x01");
        assert!(yes[0][11..].iter().all(|&byte| byte == 0));

        let input = "λ".repeat(27);
        let reports = input_reports(&input);
        assert_eq!(reports.len(), 2);
        assert_eq!(&reports[0][..11], b"\x3f##\x00\x64\x00\x00\x00\x38\x1a\x36");
        assert_eq!(&reports[0][11..], &input.as_bytes()[..53]);
        assert_eq!(&reports[1][..2], &[0x3f, input.as_bytes()[53]]);
        assert!(reports[1][2..].iter().all(|&byte| byte == 0));
    }
}
