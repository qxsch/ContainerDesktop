use crate::{Host, Input, Streams};
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Raw bytes per exec. 24 KiB (32 KiB of base64) is the largest argument verified to pass
/// the supervisor pipe; larger requests were dropped with "The pipe is being closed".
const CHUNK: usize = 24 * 1024;

struct Transfer<'a> {
    host: &'a Host,
    name: &'a str,
    id: Option<&'a str>,
    limit: u64,
    authorized: &'a dyn Fn() -> bool,
}

struct Output<'a> {
    file: Option<&'a mut dyn Write>,
    remaining: u64,
    authorized: &'a dyn Fn() -> bool,
    failure: Option<anyhow::Error>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl<'a> Output<'a> {
    fn new(file: Option<&'a mut dyn Write>, limit: u64, authorized: &'a dyn Fn() -> bool) -> Self {
        Self {
            file,
            remaining: limit,
            authorized,
            failure: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    fn write(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        if stderr {
            let len = bytes.len().min(65536 - self.stderr.len());
            self.stderr.extend_from_slice(&bytes[..len]);
        } else if let Some(file) = &mut self.file {
            self.remaining = self
                .remaining
                .checked_sub(bytes.len() as u64)
                .context("download exceeds the file size limit")?;
            file.write_all(bytes)?;
        } else {
            ensure!(
                self.stdout.len() + bytes.len() <= 65536,
                "unexpected guest output"
            );
            self.stdout.extend_from_slice(bytes);
        }
        Ok(())
    }
}

impl Streams for Output<'_> {
    fn poll(&mut self) -> Result<Option<Input>> {
        if self.failure.is_none() && !(self.authorized)() {
            self.failure = Some(anyhow!("transfer authorization revoked"));
        }
        Ok(self.failure.is_some().then_some(Input::Cancel))
    }

    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        // Keep acknowledging in-flight frames while the exec transport cancels the guest.
        if self.poll()?.is_none() {
            self.failure = self.write(stderr, bytes).err();
        }
        Ok(())
    }
}

fn sh(script: &str, args: impl IntoIterator<Item = String>) -> Vec<String> {
    ["/bin/sh", "-c", script, "sh"]
        .into_iter()
        .map(String::from)
        .chain(args)
        .collect()
}

impl Host {
    /// Upload an already opened local file without resolving any host path.
    #[allow(clippy::too_many_arguments)]
    pub fn upload_checked(
        &self,
        name: &str,
        id: &str,
        source: &mut File,
        filename: &str,
        guest: &str,
        limit: u64,
        authorized: impl Fn() -> bool,
    ) -> Result<String> {
        Transfer {
            host: self,
            name,
            id: Some(id),
            limit,
            authorized: &authorized,
        }
        .upload(source, filename, guest)
    }

    /// Stream to a caller-owned staging file. Only publish it on success.
    pub fn download_checked(
        &self,
        name: &str,
        id: &str,
        guest: &str,
        destination: &mut File,
        limit: u64,
        authorized: impl Fn() -> bool,
    ) -> Result<()> {
        Transfer {
            host: self,
            name,
            id: Some(id),
            limit,
            authorized: &authorized,
        }
        .download(guest, destination)
    }

    /// Copy one local file into a running sandbox and return the guest path written.
    /// A guest directory receives the local file name. The file appears atomically.
    pub fn upload(&self, name: &str, local: &Path, guest: &str) -> Result<String> {
        ensure!(!guest.is_empty(), "missing guest path");
        let mut input =
            File::open(local).with_context(|| format!("cannot open {}", local.display()))?;
        let file_name = local
            .file_name()
            .and_then(|n| n.to_str())
            .context("invalid local file name")?;
        Transfer::cli(self, name).upload(&mut input, file_name, guest)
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
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        Transfer::cli(self, name).download(guest, tmp.as_file_mut())?;
        tmp.persist(&target)?;
        Ok(target)
    }
}

impl<'a> Transfer<'a> {
    fn cli(host: &'a Host, name: &'a str) -> Self {
        Self {
            host,
            name,
            id: None,
            limit: u64::MAX,
            authorized: &|| true,
        }
    }

    fn check(&self) -> Result<()> {
        ensure!((self.authorized)(), "transfer authorization revoked");
        Ok(())
    }

    fn exec<'b>(&'b self, argv: &[String], file: Option<&'b mut dyn Write>) -> Result<Vec<u8>> {
        self.check()?;
        let stage = if file.is_some() { "download" } else { "upload" };
        let mut out = Output::new(file, self.limit, self.authorized);
        let result = self.host.exec_checked(self.name, argv, &mut out, self.id);
        if let Some(error) = out.failure {
            return Err(error);
        }
        self.check()?;
        let status = result?;
        ensure!(
            status == 0,
            "{stage} failed with status {status}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(out.stdout)
    }

    fn upload(&self, source: &mut File, filename: &str, guest: &str) -> Result<String> {
        self.check()?;
        ensure!(
            !guest.is_empty() && !guest.contains('\0'),
            "invalid guest path"
        );
        ensure!(
            !matches!(filename, "" | "." | "..") && !filename.contains(['/', '\0']),
            "invalid local file name"
        );
        let meta = source.metadata()?;
        ensure!(meta.is_file(), "upload supports regular files only");
        ensure!(
            meta.len() <= self.limit,
            "upload exceeds the file size limit"
        );

        let mut remaining = self.limit;
        let mut chunk = vec![0; CHUNK];
        let mut size = read_chunk(source, &mut chunk, &mut remaining)?;
        let staging_name = format!(
            ".cdsbx-part-{:032x}",
            u128::from_le_bytes(crate::machine::random()?)
        );
        let out = self.exec(
            &sh(
                r#"set -eC
d=$1
if [ -d "$d" ]; then d=${d%/}/$2; fi
case "$d" in */*) t=${d%/*}/$4;; *) t=$4;; esac
printf %s "$3" | base64 -d > "$t"
printf '%s\0%s' "$d" "$t""#,
                [
                    guest.to_owned(),
                    filename.to_owned(),
                    STANDARD.encode(&chunk[..size]),
                    staging_name,
                ],
            ),
            None,
        )?;
        let paths = String::from_utf8(out).context("invalid guest path")?;
        let (target, part) = paths
            .split_once('\0')
            .context("guest did not report a path")?;
        ensure!(
            !target.is_empty() && !part.is_empty() && !part.contains('\0'),
            "guest did not report a path"
        );
        let result = (|| -> Result<()> {
            while size == CHUNK {
                self.check()?;
                size = read_chunk(source, &mut chunk, &mut remaining)?;
                if size == 0 {
                    break;
                }
                self.exec(
                    &sh(
                        r#"printf %s "$2" | base64 -d >> "$1""#,
                        [part.to_owned(), STANDARD.encode(&chunk[..size])],
                    ),
                    None,
                )?;
            }
            self.exec(
                &["/bin/mv", "-f", "--", part, target].map(String::from),
                None,
            )?;
            Ok(())
        })();
        if result.is_err() {
            let _ = self.exec(&["/bin/rm", "-f", "--", part].map(String::from), None);
        }
        result.map(|()| target.to_owned())
    }

    fn download(&self, guest: &str, destination: &mut File) -> Result<()> {
        self.check()?;
        ensure!(
            !guest.is_empty() && !guest.contains('\0'),
            "invalid guest path"
        );
        ensure!(
            destination.metadata()?.is_file(),
            "download requires a regular file"
        );
        self.exec(
            &["/bin/cat", "--", guest].map(String::from),
            Some(destination),
        )?;
        destination.flush()?;
        self.check()
    }
}

fn read_chunk(input: &mut impl Read, buf: &mut [u8], remaining: &mut u64) -> Result<usize> {
    // The source can grow after the metadata check. Probe at most one byte past the limit.
    let len = remaining.saturating_add(1).min(buf.len() as u64) as usize;
    let mut filled = 0;
    while filled < len {
        match input.read(&mut buf[filled..len])? {
            0 => break,
            n => filled += n,
        }
    }
    *remaining = remaining
        .checked_sub(filled as u64)
        .context("upload exceeds the file size limit")?;
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn upload_detects_growth_after_a_full_chunk() {
        let mut bytes = &b"abcdmore"[..];
        let mut remaining = 4;
        let mut buf = [0; 4];
        assert_eq!(read_chunk(&mut bytes, &mut buf, &mut remaining).unwrap(), 4);
        assert!(read_chunk(&mut bytes, &mut buf, &mut remaining).is_err());
        assert_eq!(bytes, b"ore");
        assert_eq!(
            read_chunk(&mut &b""[..], &mut buf, &mut remaining).unwrap(),
            0
        );
    }

    #[test]
    fn download_cancels_before_oversize_frame_and_discards_queued_data() {
        let mut file = Vec::new();
        let mut out = Output::new(Some(&mut file), 3, &|| true);
        out.output(true, b"diagnostic").unwrap();
        out.output(false, &[0, 255]).unwrap();
        out.output(false, &[1, 2]).unwrap();
        out.output(false, &[3]).unwrap();
        assert!(matches!(out.poll().unwrap(), Some(Input::Cancel)));
        assert_eq!(file, [0, 255]);
    }

    #[test]
    fn revocation_cancels_even_if_the_guest_is_silent() {
        let active = Cell::new(true);
        let authorized = || active.get();
        let mut file = Vec::new();
        let mut out = Output::new(Some(&mut file), 3, &authorized);
        out.output(false, &[1]).unwrap();
        active.set(false);
        assert!(matches!(out.poll().unwrap(), Some(Input::Cancel)));
        out.output(false, &[2]).unwrap();
        assert_eq!(file, [1]);
    }
}
