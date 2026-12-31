//! Drain both pipes while waiting, including snapshots larger than a pipe.
//! A descendant retaining a descriptor cannot extend the deadline.
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn capture() -> io::Result<(UnixStream, Stdio)> {
    let (reader, writer) = UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    Ok((reader, Stdio::from(OwnedFd::from(writer))))
}

fn drain(stream: &mut UnixStream, data: &mut Vec<u8>) -> io::Result<Option<usize>> {
    let mut buf = [0; 8192];
    match stream.read(&mut buf) {
        Ok(0) => Ok(None),
        Ok(n) => {
            if data.len() + n > 131072 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated command dump",
                ));
            }
            data.extend_from_slice(&buf[..n]);
            Ok(Some(n))
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(Some(0))
        }
        Err(e) => Err(e),
    }
}

/// Stop launching commands after the first timeout in a batch. A wedged ip
/// must not cost a full timeout per route during reconciliation or shutdown.
pub(super) fn ip_batch() -> impl FnMut(&[&str]) -> bool {
    let mut stalled = false;
    move |args| {
        if stalled {
            return false;
        }
        match bounded_output(Command::new("ip").arg("-4").args(args)) {
            Ok(out) if out.status.success() => return true,
            Ok(out) => eprintln!(
                "campus-mwan: ip {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(e) => {
                stalled = e.kind() == io::ErrorKind::TimedOut;
                eprintln!("campus-mwan: cannot run ip {}: {e}", args.join(" "));
            }
        }
        false
    }
}

pub(super) fn bounded_output(cmd: &mut Command) -> io::Result<Output> {
    run(cmd, Duration::from_secs(2))
}

fn run(cmd: &mut Command, timeout: Duration) -> io::Result<Output> {
    until(cmd, Instant::now() + timeout)
}

pub(super) fn until(cmd: &mut Command, deadline: Instant) -> io::Result<Output> {
    let (mut out, stdout) = capture()?;
    let (mut err, stderr) = capture()?;
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()?;
    // Command is reusable and otherwise retains both writer descriptors.
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = (|| loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child command timed out",
            ));
        }
        let status = child.try_wait()?;
        let (a, b) = (drain(&mut out, &mut stdout)?, drain(&mut err, &mut stderr)?);
        if a.unwrap_or_default() + b.unwrap_or_default() > 0 {
            continue;
        }
        if let (Some(status), None, None) = (status, a, b) {
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        std::thread::sleep(
            Duration::from_millis(2).min(deadline.saturating_duration_since(Instant::now())),
        );
    })();
    if result.is_err() {
        // The child may already have exited between try_wait and kill.
        if let Err(e) = child.kill() {
            eprintln!("campus-mwan: child kill: {e}");
        }
        child.wait()?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drains_large_output_and_reaps_a_stalled_child() {
        let out = bounded_output(
            Command::new("sh").args(["-c", "head -c 131072 /dev/zero; echo error >&2"]),
        )
        .unwrap();
        assert_eq!(out.stdout.len(), 131072);
        assert_eq!(out.stderr, b"error\n");
        for cmd in ["head -c 131073 /dev/zero", "head -c 131073 /dev/zero >&2"] {
            assert_eq!(
                bounded_output(Command::new("sh").args(["-c", cmd]))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        let error = run(Command::new("sleep").arg("20"), Duration::from_millis(75)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
