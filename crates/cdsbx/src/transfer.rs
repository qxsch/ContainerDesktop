use crate::{Host, Streams};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Raw bytes per exec. 24 KiB (32 KiB of base64) is the largest argument verified to pass
/// the supervisor pipe; larger requests were dropped with "The pipe is being closed".
const CHUNK: usize = 24 * 1024;

#[derive(Default)]
struct Capture {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
impl Streams for Capture {
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        let buf = if stderr {
            &mut self.stderr
        } else {
            &mut self.stdout
        };
        ensure!(buf.len() + bytes.len() <= 65536, "unexpected guest output");
        buf.extend_from_slice(bytes);
        Ok(())
    }
}

struct Sink {
    file: File,
    stderr: Vec<u8>,
}
impl Streams for Sink {
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        if stderr {
            if self.stderr.len() < 65536 {
                self.stderr.extend_from_slice(bytes);
            }
        } else {
            self.file.write_all(bytes)?;
        }
        Ok(())
    }
}

fn guest_error(stage: &str, status: i32, stderr: &[u8]) -> anyhow::Error {
    let text = String::from_utf8_lossy(stderr);
    anyhow::anyhow!("{stage} failed with status {status}: {}", text.trim())
}

fn sh(script: &str, args: impl IntoIterator<Item = String>) -> Vec<String> {
    ["/bin/sh", "-c", script, "sh"]
        .into_iter()
        .map(String::from)
        .chain(args)
        .collect()
}

impl Host {
    /// Copy one local file into a running sandbox and return the guest path written.
    /// A guest directory receives the local file name. The file appears atomically.
    pub fn upload(&self, name: &str, local: &Path, guest: &str) -> Result<String> {
        ensure!(!guest.is_empty(), "missing guest path");
        let mut input =
            File::open(local).with_context(|| format!("cannot open {}", local.display()))?;
        ensure!(
            input.metadata()?.is_file(),
            "upload supports regular files only"
        );
        let file_name = local
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid local file name")?
            .to_owned();
        let mut chunk = vec![0; CHUNK];
        let mut size = read_full(&mut input, &mut chunk)?;
        let mut out = Capture::default();
        let status = self.exec(
            name,
            &sh(
                r#"set -e; d=$1; if [ -d "$d" ]; then d=${d%/}/$2; fi; t=$d.cdsbx-part; printf %s "$3" | base64 -d > "$t"; printf %s "$d""#,
                [guest.to_owned(), file_name, STANDARD.encode(&chunk[..size])],
            ),
            &mut out,
        )?;
        if status != 0 {
            return Err(guest_error("upload", status, &out.stderr));
        }
        let target = String::from_utf8(out.stdout).context("invalid guest path")?;
        ensure!(!target.is_empty(), "guest did not report a path");
        let part = format!("{target}.cdsbx-part");
        let result = (|| -> Result<()> {
            while size == CHUNK {
                size = read_full(&mut input, &mut chunk)?;
                if size == 0 {
                    break;
                }
                let mut out = Capture::default();
                let status = self.exec(
                    name,
                    &sh(
                        r#"printf %s "$2" | base64 -d >> "$1""#,
                        [part.clone(), STANDARD.encode(&chunk[..size])],
                    ),
                    &mut out,
                )?;
                if status != 0 {
                    bail!(guest_error("upload", status, &out.stderr));
                }
            }
            let mut out = Capture::default();
            let status = self.exec(
                name,
                &["/bin/mv", "-f", "--", &part, &target].map(String::from),
                &mut out,
            )?;
            if status != 0 {
                bail!(guest_error("upload", status, &out.stderr));
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = self.exec(
                name,
                &["/bin/rm", "-f", "--", &part].map(String::from),
                &mut Capture::default(),
            );
        }
        result.map(|()| target)
    }

    /// Copy one guest file to the host and return the local path written.
    /// A local directory receives the guest file name. The file appears atomically.
    pub fn download(&self, name: &str, guest: &str, local: &Path) -> Result<PathBuf> {
        let base = guest
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .context("guest path must name a file")?;
        let local = std::path::absolute(local)?;
        let target = if local.is_dir() {
            local.join(base)
        } else {
            local
        };
        let parent = target.parent().context("invalid local path")?;
        let tmp = tempfile::NamedTempFile::new_in(parent)?;
        let mut sink = Sink {
            file: tmp.as_file().try_clone()?,
            stderr: Vec::new(),
        };
        let status = self.exec(
            name,
            &["/bin/cat", "--", guest].map(String::from),
            &mut sink,
        )?;
        if status != 0 {
            return Err(guest_error("download", status, &sink.stderr));
        }
        sink.file.flush()?;
        drop(sink);
        tmp.persist(&target)?;
        Ok(target)
    }
}

fn read_full(input: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match input.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}
