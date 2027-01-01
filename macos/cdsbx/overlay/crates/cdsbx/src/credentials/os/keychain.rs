//! The login Keychain, through Apple's `security` tool: the operating system's credential store on macOS.
//!
//! The secret of the credential `NAME` is the generic password with the service `cdsbx:NAME` and the account `cdsbx`,
//! which is what
//!
//! ```sh
//! security add-generic-password -U -s cdsbx:NAME -a cdsbx -w
//! ```
//!
//! makes. An item that `security` created trusts `security`, which Apple signs, so reading one never asks for a password
//! and a rebuilt cdsbx needs no new grant. The Keychain API, called from a binary that Apple did not sign, asks again
//! after every build. A secret goes in through `security -i`, which takes its command from its input, so it is never in
//! an argument list that another process can read. It is read back, to be sure it was kept whole.
use anyhow::{anyhow, bail, ensure, Context, Result};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Apple's tool by its fixed path, so that nothing on the PATH can stand in for it.
const SECURITY: &str = "/usr/bin/security";
/// The account of every item. The service is the target.
const ACCOUNT: &str = "cdsbx";
/// `security` exits with the low byte of the status it got. This is `errSecItemNotFound`, -25300.
const NOT_FOUND: i32 = 44;
/// How long the Keychain may take. It may ask the user to unlock it, or to allow an item.
const LIMIT: Duration = Duration::from_secs(30);
/// The most the tool may print. A secret is far shorter.
const MAX_OUTPUT: usize = 16 * 1024;

struct Answer {
    code: i32,
    out: Zeroizing<Vec<u8>>,
}

/// Runs the tool, with `input` as what it reads, and waits for it, though not for ever.
fn security(args: &[&str], input: Option<&str>) -> Result<Answer> {
    let mut child = Command::new(SECURITY)
        .args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot run /usr/bin/security")?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // A tool that stops reading has said why in its status.
        let _ = stdin.write_all(input.as_bytes());
    }
    let mut stdout = child.stdout.take().context("no output")?;
    let reader = thread::spawn(move || {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_OUTPUT));
        let _ = (&mut stdout).take(MAX_OUTPUT as u64).read_to_end(&mut out);
        out
    });
    let deadline = Instant::now() + LIMIT;
    let mut nap = 1;
    let status = loop {
        match child.try_wait().context("cannot wait for /usr/bin/security")? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("the Keychain did not answer within {} seconds", LIMIT.as_secs());
            }
            None => {
                thread::sleep(Duration::from_millis(nap));
                nap = (nap * 2).min(25);
            }
        }
    };
    let out = reader.join().map_err(|_| anyhow!("cannot read what /usr/bin/security printed"))?;
    ensure!(out.len() < MAX_OUTPUT, "the Keychain item is too large to be a secret");
    Ok(Answer {
        code: status.code().unwrap_or(-1),
        out,
    })
}

/// Whether the tool found what it looked for. Any other status is a failure, which says what it can.
fn found(code: i32) -> Result<bool> {
    match code {
        0 => Ok(true),
        NOT_FOUND => Ok(false),
        36 => bail!("the login Keychain is locked, and cannot ask for its password here (security status 36)"),
        37 => bail!("there is no default Keychain (security status 37)"),
        51 | 128 => bail!("access to the Keychain item was denied; allow `security` to use it (security status {code})"),
        _ => bail!("the login Keychain refused (security status {code})"),
    }
}

/// A target is one plain word, so that it can be neither an option nor a second command.
fn check(target: &str) -> Result<()> {
    ensure!(
        !target.is_empty()
            && target.len() <= 256
            && !target.starts_with('-')
            && target.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.')),
        "invalid credential target"
    );
    Ok(())
}

fn push_hex(out: &mut String, text: &str) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
}

pub(super) fn read(target: &str) -> Result<Option<Zeroizing<String>>> {
    check(target)?;
    let answer = security(&["find-generic-password", "-s", target, "-a", ACCOUNT, "-w"], None)?;
    if !found(answer.code)? {
        return Ok(None);
    }
    let text = answer.out.strip_suffix(b"\n").unwrap_or(&answer.out);
    let text = std::str::from_utf8(text).context("the Keychain item is not text")?;
    Ok(Some(Zeroizing::new(text.to_owned())))
}

/// Looks for the item without asking for its password, so it never prompts.
pub(super) fn exists(target: &str) -> Result<bool> {
    check(target)?;
    found(security(&["find-generic-password", "-s", target, "-a", ACCOUNT], None)?.code)
}

pub(super) fn write(target: &str, secret: &str) -> Result<()> {
    check(target)?;
    ensure!(
        (1..=super::MAX_SECRET).contains(&secret.len()) && secret.bytes().all(|b| (0x20..0x7f).contains(&b)),
        "a secret is 1 to {} printable ASCII characters",
        super::MAX_SECRET
    );
    let existed = exists(target)?;
    let mut command = Zeroizing::new(String::with_capacity(secret.len() * 2 + 128));
    command.push_str("add-generic-password -U -s ");
    command.push_str(target);
    command.push_str(" -a ");
    command.push_str(ACCOUNT);
    command.push_str(" -X ");
    push_hex(&mut command, secret);
    command.push('\n');
    security(&["-i"], Some(&command))?;
    if !read(target)?.is_some_and(|stored| stored.as_str() == secret) {
        // A secret that did not arrive whole must not stay behind as if it were the one that was asked for.
        if !existed {
            let _ = delete(target);
        }
        bail!("the login Keychain did not keep the secret intact");
    }
    Ok(())
}

pub(super) fn delete(target: &str) -> Result<bool> {
    check(target)?;
    found(security(&["delete-generic-password", "-s", target, "-a", ACCOUNT], None)?.code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_is_one_plain_word_and_never_an_option() {
        for good in ["cdsbx:github", "cdsbx:publish:web-1", "cdsbx:a_b.c"] {
            assert!(check(good).is_ok(), "{good}");
        }
        for bad in ["", "-s", "cdsbx: github", "cdsbx:a\nb", "cdsbx:\"x\"", "cdsbx:é", &"a".repeat(257)] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_secret_goes_in_as_hex_and_only_as_printable_text() {
        let mut out = String::new();
        push_hex(&mut out, "ghp_AZ09 ~");
        assert_eq!(out, "6768705F415A3039207E");
        for bad in ["", "é", "two\nlines", "tab\t"] {
            assert!(write("cdsbx:never-written", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_status_is_told_apart() {
        assert!(found(0).unwrap());
        assert!(!found(NOT_FOUND).unwrap());
        for (code, needle) in [(36, "locked"), (37, "default"), (128, "denied"), (1, "refused")] {
            let error = found(code).unwrap_err().to_string();
            assert!(error.contains(needle) && error.contains(&code.to_string()), "{code}: {error}");
        }
    }

    struct Cleanup(String);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = delete(&self.0);
        }
    }

    #[test]
    fn a_secret_round_trips_through_the_login_keychain() {
        let target = format!("cdsbx:test-{}", std::process::id());
        let _cleanup = Cleanup(target.clone());
        // Over SSH, or where there is no login Keychain, there is nothing to try.
        if let Err(error) = exists(&target) {
            eprintln!("no login Keychain here: {error:#}");
            return;
        }
        assert!(read(&target).unwrap().is_none() && !exists(&target).unwrap());
        write(&target, "ghp_abc123").unwrap();
        assert!(exists(&target).unwrap());
        assert_eq!(read(&target).unwrap().as_deref().map(String::as_str), Some("ghp_abc123"));
        write(&target, "a b~ Z").unwrap();
        assert_eq!(read(&target).unwrap().as_deref().map(String::as_str), Some("a b~ Z"));
        assert!(write(&target, &"a".repeat(super::super::MAX_SECRET + 1)).is_err());
        let longest = "k".repeat(super::super::MAX_SECRET);
        write(&target, &longest).unwrap();
        assert_eq!(read(&target).unwrap().unwrap().len(), longest.len());
        assert!(delete(&target).unwrap());
        assert!(!delete(&target).unwrap());
        assert!(read(&target).unwrap().is_none());
    }
}
