//! Archive formats of volume backups and exports: writing a tar stream through compression, encryption and a checksum,
//! reading it back through the same layers, and checking an archive before any byte of it reaches a volume.
//!
//! Encryption is age (the `age` crate): a passphrase for archives somebody types a secret for, or an age public key for
//! archives made unattended. Compression is gzip. Both are recognised by content when reading, never by file name.

use super::jobs::Cancelled;
use super::util::hex;
use age::secrecy::SecretString;
use anyhow::{anyhow, Result};
use bytes::Bytes;
use cd_models::{BackupCompression, EncryptionSpec, Secret};
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

const AGE_MAGIC: &[u8] = b"age-encryption.org/v1";
const CHUNK: usize = 256 * 1024;

/// Part of the error a [`ChanWriter`] gives when the engine stops reading before the archive ended.
pub const ENGINE_STOPPED: &str = "the engine stopped reading the archive";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Tar,
    Gzip,
    Age,
}

pub fn detect(head: &[u8]) -> Option<Format> {
    if head.starts_with(AGE_MAGIC) {
        Some(Format::Age)
    } else if head.starts_with(&[0x1f, 0x8b]) {
        Some(Format::Gzip)
    } else if (head.len() >= 262 && &head[257..262] == b"ustar") || (head.len() >= 512 && head[..512].iter().all(|b| *b == 0)) {
        Some(Format::Tar)
    } else {
        None
    }
}

/// The extension a stored archive carries, derived from how it was written.
pub fn extension(compression: BackupCompression, encrypted: bool) -> &'static str {
    match (compression, encrypted) {
        (BackupCompression::None, false) => "tar",
        (BackupCompression::Gzip, false) => "tar.gz",
        (BackupCompression::None, true) => "tar.age",
        (BackupCompression::Gzip, true) => "tar.gz.age",
    }
}

// ---------------------------------------------------------------- writing

/// Counts and hashes what goes through it.
struct Counting<W> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

type Base = Counting<BufWriter<File>>;

enum Top {
    Plain(Base),
    Age(age::stream::StreamWriter<Base>),
    GzPlain(GzEncoder<Base>),
    GzAge(GzEncoder<age::stream::StreamWriter<Base>>),
}

/// What a finished archive consists of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// SHA-256 of the stored file.
    pub sha256: String,
    /// Size of the stored file.
    pub bytes: u64,
    /// Size of the tar stream that was written.
    pub raw_bytes: u64,
}

/// A file that takes a tar stream, compresses and encrypts it, and remembers its checksum.
pub struct Sink {
    top: Option<Top>,
    raw: u64,
}

pub fn encryptor(spec: &EncryptionSpec, work_factor: Option<u8>) -> Result<Option<age::Encryptor>> {
    Ok(match spec {
        EncryptionSpec::None => None,
        EncryptionSpec::Passphrase { passphrase } => {
            let secret = SecretString::from(passphrase.expose().to_string());
            Some(match work_factor {
                Some(factor) => {
                    let mut recipient = age::scrypt::Recipient::new(secret);
                    recipient.set_work_factor(factor);
                    age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient)).map_err(|e| anyhow!("{e}"))?
                }
                None => age::Encryptor::with_user_passphrase(secret),
            })
        }
        EncryptionSpec::Recipient { recipient } => {
            let key: age::x25519::Recipient = recipient.trim().parse().map_err(|e| anyhow!("The age public key is not valid: {e}"))?;
            Some(age::Encryptor::with_recipients(std::iter::once(&key as &dyn age::Recipient)).map_err(|e| anyhow!("{e}"))?)
        }
    })
}

impl Sink {
    /// Creates `path` (which must not exist; never overwrites) and writes through the layers `compression` and
    /// `encryption` ask for.
    pub fn create(path: &Path, compression: BackupCompression, encryption: &EncryptionSpec) -> Result<Sink> {
        Self::create_with(path, compression, encryptor(encryption, None)?)
    }

    pub fn create_with(path: &Path, compression: BackupCompression, encryptor: Option<age::Encryptor>) -> Result<Sink> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                anyhow!("{} already exists; nothing was overwritten.", path.display())
            } else {
                anyhow!("cannot create {}: {e}", path.display())
            }
        })?;
        let base: Base = Counting { inner: BufWriter::with_capacity(CHUNK, file), hasher: Sha256::new(), bytes: 0 };
        let top = match (compression, encryptor) {
            (BackupCompression::None, None) => Top::Plain(base),
            (BackupCompression::Gzip, None) => Top::GzPlain(GzEncoder::new(base, Compression::new(6))),
            (BackupCompression::None, Some(enc)) => Top::Age(enc.wrap_output(base)?),
            (BackupCompression::Gzip, Some(enc)) => Top::GzAge(GzEncoder::new(enc.wrap_output(base)?, Compression::new(6))),
        };
        Ok(Sink { top: Some(top), raw: 0 })
    }

    /// Writes the closing blocks of every layer and syncs the file.
    pub fn finish(mut self) -> Result<Done> {
        let base = match self.top.take().ok_or_else(|| anyhow!("the archive was already finished"))? {
            Top::Plain(base) => base,
            Top::Age(w) => w.finish()?,
            Top::GzPlain(g) => g.finish()?,
            Top::GzAge(g) => g.finish()?.finish()?,
        };
        let Counting { inner, hasher, bytes } = base;
        let file = inner.into_inner().map_err(|e| anyhow!("{}", e.error()))?;
        file.sync_all()?;
        Ok(Done { sha256: hex(&hasher.finalize()), bytes, raw_bytes: self.raw })
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = match self.top.as_mut().ok_or_else(|| io::Error::other("the archive was already finished"))? {
            Top::Plain(w) => w.write(buf)?,
            Top::Age(w) => w.write(buf)?,
            Top::GzPlain(w) => w.write(buf)?,
            Top::GzAge(w) => w.write(buf)?,
        };
        self.raw += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.top.as_mut() {
            Some(Top::Plain(w)) => w.flush(),
            Some(Top::Age(w)) => w.flush(),
            Some(Top::GzPlain(w)) => w.flush(),
            Some(Top::GzAge(w)) => w.flush(),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------- reading

/// What a user has to supply to open an archive.
#[derive(Debug, PartialEq, Eq)]
pub enum Needs {
    Passphrase,
    Key,
}

pub fn unlock_required(needs: Needs) -> anyhow::Error {
    match needs {
        Needs::Passphrase => anyhow!("This archive is encrypted with a passphrase. Enter the passphrase to open it."),
        Needs::Key => anyhow!("This archive is encrypted to an age key. Enter the secret key (AGE-SECRET-KEY-1…) to open it."),
    }
}

/// Finds the secret key in what the user pasted: the key itself or a whole age identity file.
fn identity_from(text: &str) -> Result<age::x25519::Identity> {
    let line = text.lines().map(str::trim).find(|l| l.starts_with("AGE-SECRET-KEY-")).ok_or_else(|| anyhow!("That is not an age secret key; it starts with AGE-SECRET-KEY-1."))?;
    line.parse::<age::x25519::Identity>().map_err(|_| anyhow!("That age secret key is not valid."))
}

fn decrypt_error(error: age::DecryptError, scrypt: bool) -> anyhow::Error {
    match error {
        age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => {
            anyhow!("{}", if scrypt { "The passphrase does not open this archive." } else { "That secret key does not open this archive." })
        }
        age::DecryptError::ExcessiveWork { .. } => anyhow!("The archive asks for more key-derivation work than is allowed; it may be damaged or hostile."),
        other => anyhow!("The encrypted archive cannot be read: {other}"),
    }
}

/// Which secret an archive needs, without opening it: `None` for archives that are not encrypted. Files that are no
/// volume archive at all are refused here.
pub fn needs_secret(path: &Path) -> Result<Option<Needs>> {
    let mut reader = BufReader::with_capacity(CHUNK, open_regular(path)?);
    let head = reader.fill_buf()?;
    match detect(head) {
        Some(Format::Age) => {}
        Some(_) => return Ok(None),
        None => return Err(anyhow!("This is not a volume archive: it is not a tar file, a gzip file or an age file.")),
    }
    let decryptor = age::Decryptor::new_buffered(reader).map_err(|e| anyhow!("The encrypted archive cannot be read: {e}"))?;
    Ok(Some(if decryptor.is_scrypt() { Needs::Passphrase } else { Needs::Key }))
}

fn open_regular(path: &Path) -> Result<File> {
    let meta = std::fs::metadata(path).map_err(|e| anyhow!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!("{} is not a file.", path.display()));
    }
    File::open(path).map_err(|e| anyhow!("cannot open {}: {e}", path.display()))
}

/// Opens an archive file and peels off encryption and compression; what comes out is a tar stream.
pub fn open(path: &Path, secret: Option<&Secret>) -> Result<Box<dyn Read + Send>> {
    let file = open_regular(path)?;
    layers(Box::new(BufReader::with_capacity(CHUNK, file)), secret, 0)
}

fn layers(mut input: Box<dyn BufRead + Send>, secret: Option<&Secret>, depth: u8) -> Result<Box<dyn Read + Send>> {
    let format = detect(input.fill_buf().map_err(|e| anyhow!("The archive cannot be read: {e}"))?);
    match format {
        Some(Format::Tar) => Ok(Box::new(input)),
        Some(Format::Gzip) if depth < 2 => {
            let decoder = MultiGzDecoder::new(input);
            layers(Box::new(BufReader::with_capacity(CHUNK, decoder)), secret, depth + 1)
        }
        Some(Format::Age) if depth == 0 => {
            let decryptor = age::Decryptor::new_buffered(input).map_err(|e| anyhow!("The encrypted archive cannot be read: {e}"))?;
            let scrypt = decryptor.is_scrypt();
            let secret = secret.filter(|s| !s.is_empty()).ok_or_else(|| unlock_required(if scrypt { Needs::Passphrase } else { Needs::Key }))?;
            let reader = if scrypt {
                let mut identity = age::scrypt::Identity::new(SecretString::from(secret.expose().to_string()));
                identity.set_max_work_factor(22);
                decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity))
            } else {
                let identity = identity_from(secret.expose())?;
                decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity))
            }
            .map_err(|e| decrypt_error(e, scrypt))?;
            layers(Box::new(BufReader::with_capacity(CHUNK, reader)), None, depth + 1)
        }
        Some(_) => Err(anyhow!("The archive is wrapped in too many layers.")),
        None => Err(anyhow!("This is not a volume archive: it is not a tar file, a gzip file or an age file.")),
    }
}

// ---------------------------------------------------------------- checking

/// How much an archive may unpack to. A volume holds what it holds, so the limits only stop absurd or hostile input.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: u64,
    pub entries: u64,
}

pub const LIMITS: Limits = Limits { bytes: 1 << 40, entries: 50_000_000 };

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub entries: u64,
    /// Bytes of file content.
    pub content_bytes: u64,
    /// Bytes of the whole tar stream that were read.
    pub stream_bytes: u64,
    /// Files with a setuid or setgid bit; they are restored as they are, and the user is told.
    pub setuid: u64,
}

/// Passes the bytes through and reports progress; stops when cancelled.
struct Tee<R, W, F> {
    src: R,
    dst: W,
    cancel: std::sync::Arc<AtomicBool>,
    progress: F,
    bytes: u64,
}

impl<R: Read, W: Write, F: FnMut(u64)> Read for Tee<R, W, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, Cancelled));
        }
        let n = self.src.read(buf)?;
        if n > 0 {
            self.dst.write_all(&buf[..n])?;
            self.bytes += n as u64;
            (self.progress)(n as u64);
        }
        Ok(n)
    }
}

fn bad_path(raw: &[u8], what: &str) -> anyhow::Error {
    anyhow!("The archive is refused: “{}” {what}.", String::from_utf8_lossy(raw))
}

/// An entry that names itself twice, differently, could be read one way here and another way by the engine.
fn check_extensions<R: Read>(entry: &mut tar::Entry<'_, R>, path: &[u8], link: Option<&[u8]>) -> Result<()> {
    let Some(extensions) = entry.pax_extensions().map_err(|e| anyhow!("The archive is damaged: {e}"))? else { return Ok(()) };
    for extension in extensions {
        let extension = extension.map_err(|e| anyhow!("The archive is damaged: {e}"))?;
        let key = extension.key_bytes();
        if key.starts_with(b"GNU.sparse.") {
            return Err(bad_path(path, "is a sparse file, which this importer does not support"));
        }
        let value = extension.value_bytes();
        if (key == b"path" && value != path) || (key == b"linkpath" && Some(value) != link) {
            return Err(bad_path(path, "has two different names in its headers"));
        }
    }
    Ok(())
}

/// The components of a path inside the archive: relative, without `..`, `.` and empty parts dropped.
fn components(raw: &[u8]) -> Result<Vec<&[u8]>> {
    if raw.contains(&0) {
        return Err(bad_path(raw, "has a NUL in its name"));
    }
    if raw.first() == Some(&b'/') {
        return Err(bad_path(raw, "is an absolute path"));
    }
    let mut parts = Vec::new();
    for part in raw.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return Err(bad_path(raw, "climbs out of the volume with ..")),
            p => parts.push(p),
        }
    }
    Ok(parts)
}

/// Reads a tar stream entry by entry, refuses anything that could leave the volume, and passes the same bytes on to
/// `dst` so nothing about the archive (long names, extended attributes) is altered. A refused archive returns an error
/// before the end; run it once into [`io::sink`] first so nothing reaches a volume.
///
/// Refused: absolute paths, `..`, entries below a symbolic link the archive itself created, hard links that point out of
/// the archive, device nodes, sparse and unknown entry types, and archives beyond the limits.
pub fn validate_stream<R: Read, W: Write>(
    src: R,
    dst: W,
    limits: &Limits,
    cancel: std::sync::Arc<AtomicBool>,
    progress: impl FnMut(u64),
) -> Result<Report> {
    let mut report = Report::default();
    let mut symlinks: HashSet<Vec<u8>> = HashSet::new();
    let tee = Tee { src, dst, cancel: cancel.clone(), progress, bytes: 0 };
    let mut archive = tar::Archive::new(tee);
    let outcome = (|| -> Result<()> {
        for entry in archive.entries().map_err(|e| anyhow!("The archive is not a readable tar file: {e}"))? {
            let mut entry = entry.map_err(|e| anyhow!("The archive is damaged: {e}"))?;
            let kind = entry.header().entry_type();
            if matches!(kind, tar::EntryType::XGlobalHeader) {
                continue;
            }
            report.entries += 1;
            if report.entries > limits.entries {
                return Err(anyhow!("The archive has more than {} entries.", limits.entries));
            }
            let raw = entry.path_bytes().into_owned();
            let link = entry.link_name_bytes().map(|b| b.into_owned());
            check_extensions(&mut entry, &raw, link.as_deref())?;
            let parts = components(&raw)?;
            for end in 1..parts.len() {
                if symlinks.contains(&parts[..end].join(&b'/')) {
                    return Err(bad_path(&raw, "is stored below a symbolic link"));
                }
            }
            match kind {
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    report.content_bytes += entry.size();
                    if entry.header().mode().is_ok_and(|m| m & 0o6000 != 0) {
                        report.setuid += 1;
                    }
                    if report.content_bytes > limits.bytes {
                        return Err(anyhow!("The archive unpacks to more than {} bytes.", limits.bytes));
                    }
                }
                tar::EntryType::Directory => {}
                tar::EntryType::Fifo => {}
                tar::EntryType::Symlink => {
                    if parts.is_empty() {
                        return Err(bad_path(&raw, "is a link in place of the volume root"));
                    }
                    symlinks.insert(parts.join(&b'/'));
                }
                tar::EntryType::Link => {
                    let target = link.as_deref().ok_or_else(|| bad_path(&raw, "is a hard link without a target"))?;
                    let target_parts = components(target)?;
                    if target_parts.is_empty() {
                        return Err(bad_path(&raw, "is a hard link to the volume root"));
                    }
                    for end in 1..=target_parts.len() {
                        if symlinks.contains(&target_parts[..end].join(&b'/')) {
                            return Err(bad_path(&raw, "is a hard link through a symbolic link"));
                        }
                    }
                }
                tar::EntryType::Char | tar::EntryType::Block => return Err(bad_path(&raw, "is a device node; devices are not restored")),
                tar::EntryType::GNUSparse => return Err(bad_path(&raw, "is a sparse file, which this importer does not support")),
                _ => return Err(bad_path(&raw, "has an unsupported entry type")),
            }
            if parts.is_empty() && kind != tar::EntryType::Directory {
                return Err(bad_path(&raw, "replaces the volume root with something that is not a folder"));
            }
        }
        Ok(())
    })();
    if cancel.load(Ordering::Relaxed) {
        return Err(Cancelled.into());
    }
    outcome?;
    // Read to the end of the underlying stream so a damaged compression or encryption trailer is noticed.
    let mut tee = archive.into_inner();
    io::copy(&mut tee, &mut io::sink()).map_err(|e| {
        if cancel.load(Ordering::Relaxed) {
            anyhow::Error::from(Cancelled)
        } else {
            anyhow!("The archive is damaged: {e}")
        }
    })?;
    report.stream_bytes = tee.bytes;
    Ok(report)
}

// ---------------------------------------------------------------- bridges between threads and the engine stream

/// A blocking writer that hands its data on, in chunks, to an async consumer.
pub struct ChanWriter {
    tx: mpsc::Sender<io::Result<Bytes>>,
    buf: Vec<u8>,
}

impl ChanWriter {
    pub fn new(tx: mpsc::Sender<io::Result<Bytes>>) -> Self {
        ChanWriter { tx, buf: Vec::with_capacity(CHUNK) }
    }

    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK)));
        self.tx.blocking_send(Ok(chunk)).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, ENGINE_STOPPED))
    }

    /// Ends the stream with an error, so the receiver does not take a cut-off archive for a complete one.
    pub fn abort(self, message: String) {
        let _ = self.tx.blocking_send(Err(io::Error::other(message)));
    }
}

impl Write for ChanWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= CHUNK {
            self.send()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.send()
    }
}

/// A blocking reader over chunks an async producer sends.
pub struct ChanReader {
    rx: mpsc::Receiver<std::result::Result<Bytes, String>>,
    current: Bytes,
}

impl ChanReader {
    pub fn new(rx: mpsc::Receiver<std::result::Result<Bytes, String>>) -> Self {
        ChanReader { rx, current: Bytes::new() }
    }
}

impl Read for ChanReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => self.current = chunk,
                Some(Err(message)) => return Err(io::Error::other(message)),
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.current.len());
        buf[..n].copy_from_slice(&self.current[..n]);
        bytes::Buf::advance(&mut self.current, n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cd-archive-{}", super::super::util::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn tar_with(entries: &[(&str, tar::EntryType, &str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, kind, link, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(1_700_000_000);
            // Written byte by byte: the safe API refuses the hostile names these tests need.
            let bytes = name.as_bytes();
            header.as_old_mut().name[..bytes.len()].copy_from_slice(bytes);
            if !link.is_empty() {
                header.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
            }
            header.set_cksum();
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    fn sample() -> Vec<u8> {
        tar_with(&[
            ("./", tar::EntryType::Directory, "", b""),
            ("./etc/app.conf", tar::EntryType::Regular, "", b"key=value\n"),
            ("./etc/current", tar::EntryType::Symlink, "app.conf", b""),
            ("./etc/copy", tar::EntryType::Link, "etc/app.conf", b""),
        ])
    }

    fn check(archive: &[u8]) -> Result<Report> {
        validate_stream(archive, io::sink(), &LIMITS, Arc::new(AtomicBool::new(false)), |_| {})
    }

    #[test]
    fn formats_are_recognised_by_content() {
        assert_eq!(detect(&sample()), Some(Format::Tar));
        assert_eq!(detect(&[0x1f, 0x8b, 8, 0]), Some(Format::Gzip));
        assert_eq!(detect(b"age-encryption.org/v1\n-> scrypt"), Some(Format::Age));
        assert_eq!(detect(b"PK\x03\x04 a zip file"), None);
        assert_eq!(extension(BackupCompression::Gzip, true), "tar.gz.age");
        assert_eq!(extension(BackupCompression::None, false), "tar");
    }

    #[test]
    fn a_normal_archive_passes_through_byte_for_byte() {
        let archive = sample();
        let mut out = Vec::new();
        let report = validate_stream(archive.as_slice(), &mut out, &LIMITS, Arc::new(AtomicBool::new(false)), |_| {}).unwrap();
        assert_eq!(report.entries, 4);
        assert_eq!(report.content_bytes, 10);
        assert_eq!(out, archive, "nothing about the archive may change on the way to the volume");
        assert_eq!(report.stream_bytes, archive.len() as u64);
    }

    #[test]
    fn hostile_archives_are_refused_before_anything_is_written() {
        let cases: [(&str, Vec<u8>); 7] = [
            ("climbs", tar_with(&[("../escape", tar::EntryType::Regular, "", b"x")])),
            ("climbs", tar_with(&[("a/../../escape", tar::EntryType::Regular, "", b"x")])),
            ("absolute", tar_with(&[("/etc/passwd", tar::EntryType::Regular, "", b"x")])),
            ("below a symbolic link", tar_with(&[("evil", tar::EntryType::Symlink, "/etc", b""), ("evil/passwd", tar::EntryType::Regular, "", b"x")])),
            ("climbs", tar_with(&[("hl", tar::EntryType::Link, "../../etc/shadow", b"")])),
            ("device node", tar_with(&[("dev/null", tar::EntryType::Char, "", b"")])),
            ("through a symbolic link", tar_with(&[("s", tar::EntryType::Symlink, "x", b""), ("hl", tar::EntryType::Link, "s/file", b"")])),
        ];
        for (expect, archive) in cases {
            let error = check(&archive).unwrap_err().to_string();
            assert!(error.contains(expect), "{expect}: {error}");
        }
    }

    #[test]
    fn sparse_extensions_and_extended_attributes() {
        let build = |records: &[(&str, &[u8])]| {
            let mut builder = tar::Builder::new(Vec::new());
            builder.append_pax_extensions(records.iter().copied()).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_size(2);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, "file", &b"hi"[..]).unwrap();
            builder.into_inner().unwrap()
        };
        let sparse = build(&[("GNU.sparse.major", b"1")]);
        assert!(check(&sparse).unwrap_err().to_string().contains("sparse"));
        let xattr = build(&[("SCHILY.xattr.user.note", b"kept")]);
        assert_eq!(check(&xattr).unwrap().entries, 1, "extended attributes pass through untouched");
    }

    #[test]
    fn limits_stop_oversized_archives() {
        let big = tar_with(&[("a", tar::EntryType::Regular, "", &[0u8; 2000]), ("b", tar::EntryType::Regular, "", &[0u8; 2000])]);
        let small = Limits { bytes: 3000, entries: 100 };
        let error = validate_stream(big.as_slice(), io::sink(), &small, Arc::new(AtomicBool::new(false)), |_| {}).unwrap_err().to_string();
        assert!(error.contains("unpacks to more than"), "{error}");
        let few = Limits { bytes: 1 << 20, entries: 1 };
        assert!(validate_stream(big.as_slice(), io::sink(), &few, Arc::new(AtomicBool::new(false)), |_| {}).unwrap_err().to_string().contains("more than 1 entries"));
    }

    #[test]
    fn cancelling_stops_the_check() {
        let cancel = Arc::new(AtomicBool::new(true));
        let error = validate_stream(sample().as_slice(), io::sink(), &LIMITS, cancel, |_| {}).unwrap_err();
        assert!(super::super::jobs::is_cancelled(&error));
    }

    #[test]
    fn a_truncated_archive_is_an_error_not_a_short_volume() {
        let archive = sample();
        let cut = &archive[..archive.len() / 2 + 100];
        assert!(check(cut).is_err());
        assert!(check(b"not a tar archive at all").is_err());
    }

    fn write_archive(path: &Path, compression: BackupCompression, enc: Option<age::Encryptor>, data: &[u8]) -> Done {
        let mut sink = Sink::create_with(path, compression, enc).unwrap();
        for part in data.chunks(1000) {
            sink.write_all(part).unwrap();
        }
        sink.finish().unwrap()
    }

    fn read_back(path: &Path, secret: Option<&Secret>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        open(path, secret)?.read_to_end(&mut out).map_err(|e| anyhow!("{e}"))?;
        Ok(out)
    }

    #[test]
    fn archives_round_trip_through_every_layer_and_are_checksummed() {
        let data = sample();
        let pass = || Some(age::Encryptor::with_recipients(std::iter::once(&{
            let mut r = age::scrypt::Recipient::new(SecretString::from("a long passphrase".to_string()));
            r.set_work_factor(10);
            r
        } as &dyn age::Recipient)).unwrap());
        for (compression, encrypted) in [(BackupCompression::None, false), (BackupCompression::Gzip, false), (BackupCompression::None, true), (BackupCompression::Gzip, true)] {
            let path = temp(&format!("a.{}", extension(compression, encrypted)));
            let done = write_archive(&path, compression, if encrypted { pass() } else { None }, &data);
            let stored = std::fs::read(&path).unwrap();
            assert_eq!(done.bytes, stored.len() as u64);
            assert_eq!(done.raw_bytes, data.len() as u64);
            assert_eq!(done.sha256, hex(&Sha256::digest(&stored)));
            assert_eq!(detect(&stored), Some(match (compression, encrypted) { (_, true) => Format::Age, (BackupCompression::Gzip, _) => Format::Gzip, _ => Format::Tar }));
            let secret = Secret::new("a long passphrase");
            assert_eq!(read_back(&path, Some(&secret)).unwrap(), data, "{compression:?} {encrypted}");
            assert_eq!(needs_secret(&path).unwrap().is_some(), encrypted);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }

    #[test]
    fn encrypted_archives_need_the_right_secret_and_say_so() {
        let path = temp("e.tar.age");
        let enc = encryptor(&EncryptionSpec::Passphrase { passphrase: Secret::new("right passphrase") }, Some(10)).unwrap();
        write_archive(&path, BackupCompression::Gzip, enc, &sample());
        assert!(read_back(&path, None).unwrap_err().to_string().contains("Enter the passphrase"));
        assert!(read_back(&path, Some(&Secret::new("wrong passphrase"))).unwrap_err().to_string().contains("does not open"));
        assert_eq!(needs_secret(&path).unwrap(), Some(Needs::Passphrase));
        assert!(read_back(&path, Some(&Secret::new("right passphrase"))).is_ok());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn archives_encrypted_to_a_public_key_open_with_the_secret_key_only() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public().to_string();
        cd_models::check_age_recipient(&recipient).unwrap();
        let path = temp("k.tar.gz.age");
        let enc = encryptor(&EncryptionSpec::Recipient { recipient }, None).unwrap();
        write_archive(&path, BackupCompression::Gzip, enc, &sample());
        use age::secrecy::ExposeSecret;
        let secret = Secret::new(identity.to_string().expose_secret().to_string());
        assert_eq!(needs_secret(&path).unwrap(), Some(Needs::Key));
        assert_eq!(read_back(&path, Some(&secret)).unwrap(), sample());
        let file_form = Secret::new(format!("# created: now\n# public key: x\n{}\n", secret.expose()));
        assert!(read_back(&path, Some(&file_form)).is_ok(), "a whole identity file is accepted");
        assert!(read_back(&path, Some(&Secret::new("hunter2"))).unwrap_err().to_string().contains("not an age secret key"));
        let other = age::x25519::Identity::generate();
        assert!(read_back(&path, Some(&Secret::new(other.to_string().expose_secret().to_string()))).unwrap_err().to_string().contains("does not open"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_tampered_encrypted_archive_does_not_open() {
        let path = temp("t.tar.age");
        let enc = encryptor(&EncryptionSpec::Passphrase { passphrase: Secret::new("right passphrase") }, Some(10)).unwrap();
        write_archive(&path, BackupCompression::None, enc, &sample());
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 20;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        // Tampering is caught while the first chunk is read, which may already happen when the archive is opened.
        match open(&path, Some(&Secret::new("right passphrase"))) {
            Err(error) => assert!(error.to_string().contains("cannot be read"), "{error}"),
            Ok(archive) => assert!(validate_stream(archive, io::sink(), &LIMITS, Arc::new(AtomicBool::new(false)), |_| {}).is_err()),
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn writing_never_overwrites_a_file() {
        let path = temp("x.tar");
        std::fs::write(&path, b"mine").unwrap();
        let error = Sink::create(&path, BackupCompression::None, &EncryptionSpec::None).err().unwrap().to_string();
        assert!(error.contains("already exists"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"mine");
        assert!(open(path.parent().unwrap(), None).err().unwrap().to_string().contains("not a file"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn other_files_are_not_mistaken_for_archives() {
        let path = temp("n.zip");
        std::fs::write(&path, b"PK\x03\x04 plain zip data").unwrap();
        assert!(open(&path, None).err().unwrap().to_string().contains("not a volume archive"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
