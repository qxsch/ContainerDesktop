mod tcp;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeMap, io};
pub use tcp::{Forward, Packet, MAX_CONNECTIONS};

pub const ABI: &str = "cdsbx-v2";
pub const MAX_FRAME: usize = 256 * 1024;
pub const CHUNK: usize = 16 * 1024;
pub const WINDOW: usize = 4;
pub const MAX_EXECS: usize = 16;

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Setup {
    pub mounts: Vec<(String, String, bool)>,
    pub proxy: Option<u16>,
    pub persistent: bool,
    pub format: bool,
    pub import: bool,
    pub git_clone: bool,
    pub docker: bool,
    #[serde(default)]
    pub nic: bool,
    #[serde(default)]
    pub dns: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub policy_dns: bool,
    #[serde(default)]
    pub transparent: bool,
    #[serde(default)]
    pub trust_pem: String,
    #[serde(default)]
    pub builder: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Message {
    Hello(String),
    Ready(Option<[u8; 16]>),
    Capture,
    #[serde(alias = "AdvancedSetup")]
    Setup(Setup),
    Exec(u64, Exec),
    Port(u64, Packet),
    Seal,
    #[serde(skip)]
    ImageChunk(Vec<u8>),
    Sealed(String),
    Freeze(bool),
    Stop,
    Ok,
    Error(String),
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Exec {
    Start {
        argv: Vec<String>,
        terminal: Option<(u16, u16)>,
    },
    Input(Vec<u8>),
    Resize(u16, u16),
    Cancel,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Ack,
    Exit(i32),
    Error(String),
}

impl Message {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        // Older v2 agents ignore unknown Setup fields. Require them to reject the
        // entire message instead of acknowledging settings they cannot honor.
        if let Self::Setup(cfg) = self {
            if cfg.policy_dns || cfg.transparent || !cfg.trust_pem.is_empty() {
                #[derive(Serialize)]
                enum Wire<'a> {
                    AdvancedSetup(&'a Setup),
                }
                return encode(&Wire::AdvancedSetup(cfg));
            }
        }
        // A leading NUL cannot start JSON. Keep bulk image transfers binary and frame-bounded.
        if let Self::ImageChunk(bytes) = self {
            let mut body = Vec::with_capacity(bytes.len() + 1);
            body.push(0);
            body.extend_from_slice(bytes);
            return frame(body);
        }
        encode(self)
    }
}

pub fn encode(msg: &impl Serialize) -> io::Result<Vec<u8>> {
    frame(serde_json::to_vec(msg)?)
}

fn frame(body: Vec<u8>) -> io::Result<Vec<u8>> {
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "message too large",
        ));
    }
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend(body);
    Ok(frame)
}

#[derive(Default)]
pub struct Decoder(Vec<u8>);

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.0.len() + bytes.len() > 2 * MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "input buffer full",
            ));
        }
        self.0.extend(bytes);
        Ok(())
    }

    pub fn take(&mut self) -> io::Result<Option<Message>> {
        let Some(body) = self.frame()? else {
            return Ok(None);
        };
        Ok(Some(if let Some(bytes) = body.strip_prefix(&[0]) {
            Message::ImageChunk(bytes.to_vec())
        } else {
            serde_json::from_slice(&body)?
        }))
    }

    pub fn take_as<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        let Some(body) = self.frame()? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&body)?))
    }

    fn frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(header) = self.0.get(..4) else {
            return Ok(None);
        };
        let size = u32::from_le_bytes(header.try_into().unwrap()) as usize;
        if size > MAX_FRAME || size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid frame length",
            ));
        }
        if self.0.len() < 4 + size {
            return Ok(None);
        }
        let body = self.0[4..4 + size].to_vec();
        self.0.drain(..4 + size);
        Ok(Some(body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advanced_setup_requires_an_aware_guest_without_changing_plain_setup() {
        #[derive(Deserialize)]
        enum Legacy {
            Setup(serde::de::IgnoredAny),
        }
        let plain = Message::Setup(Setup::default()).encode().unwrap();
        assert!(serde_json::from_slice::<Legacy>(&plain[4..]).is_ok());
        for config in [
            Setup {
                policy_dns: true,
                ..Setup::default()
            },
            Setup {
                transparent: true,
                ..Setup::default()
            },
            Setup {
                trust_pem: "certificate".into(),
                ..Setup::default()
            },
        ] {
            let encoded = Message::Setup(config).encode().unwrap();
            assert!(serde_json::from_slice::<Legacy>(&encoded[4..]).is_err());
            let mut decoder = Decoder::default();
            decoder.push(&encoded).unwrap();
            assert!(matches!(decoder.take().unwrap(), Some(Message::Setup(_))));
        }
    }

    #[test]
    fn binary_image_chunks_share_frame_boundaries_with_json() {
        let data = vec![0, 255, b'{', b'\n', 0];
        let chunk = Message::ImageChunk(data.clone()).encode().unwrap();
        let mut decoder = Decoder::default();
        decoder.push(&chunk[..5]).unwrap();
        assert!(decoder.take().unwrap().is_none());
        decoder.push(&chunk[5..]).unwrap();
        decoder
            .push(&Message::Sealed("end".into()).encode().unwrap())
            .unwrap();
        assert!(matches!(decoder.take().unwrap(), Some(Message::ImageChunk(b)) if b == data));
        assert!(matches!(decoder.take().unwrap(), Some(Message::Sealed(s)) if s == "end"));
        assert!(Message::ImageChunk(vec![0; MAX_FRAME]).encode().is_err());
    }

    #[test]
    fn fragmented_and_concatenated_binary_output() {
        let mut d = Decoder::default();
        let buf = Message::Exec(7, Exec::Stdout(vec![0, 255]))
            .encode()
            .unwrap();
        d.push(&buf[..3]).unwrap();
        assert!(d.take().unwrap().is_none());
        d.push(&buf[3..]).unwrap();
        d.push(&Message::Exec(3, Exec::Exit(17)).encode().unwrap())
            .unwrap();
        assert!(
            matches!(d.take().unwrap(), Some(Message::Exec(7, Exec::Stdout(x))) if x == [0,255])
        );
        assert!(matches!(
            d.take().unwrap(),
            Some(Message::Exec(3, Exec::Exit(17)))
        ));
        d.push(&u32::MAX.to_le_bytes()).unwrap();
        assert!(d.take().is_err());
    }
}
