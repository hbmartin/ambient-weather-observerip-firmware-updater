//! Own a test child and drain both pipes until its reaped exit.

use std::io::{self, Read};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How the child ended, judged from its reaped status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Exited,
    Killed,
}

struct Pipe {
    bytes: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<io::Result<()>>>,
}

impl Pipe {
    fn collect(mut stream: impl Read + Send + 'static) -> Self {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&bytes);
        let reader = thread::spawn(move || {
            let mut buf = [0; 8192];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(n) => sink
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        });
        Self {
            bytes,
            reader: Some(reader),
        }
    }

    fn join(&mut self) -> io::Result<()> {
        if let Some(reader) = self.reader.take() {
            reader
                .join()
                .map_err(|_| io::Error::other("child output thread panicked"))??;
        }
        Ok(())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes.lock().unwrap_or_else(PoisonError::into_inner))
            .into_owned()
    }

    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.bytes.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// A single owner of the child and its raw output. Readiness checks use
/// snapshots. Explicit completion checks both reader results.
pub struct Process {
    name: &'static str,
    child: Child,
    status: Option<ExitStatus>,
    stdout: Pipe,
    stderr: Pipe,
}

impl Process {
    pub fn spawn(name: &'static str, command: &mut Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("starting {name} failed with {error}"));
        let stdout = Pipe::collect(child.stdout.take().expect("stdout"));
        let stderr = Pipe::collect(child.stderr.take().expect("stderr"));
        Self {
            name,
            child,
            status: None,
            stdout,
            stderr,
        }
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    pub fn stdout(&self) -> String {
        self.stdout.text()
    }
    pub fn stderr(&self) -> String {
        self.stderr.text()
    }

    pub fn running(&mut self) -> bool {
        if self.status.is_none() {
            self.status = self.child.try_wait().expect("polling child");
        }
        self.status.is_none()
    }

    fn join(&mut self) -> io::Result<()> {
        self.stdout.join().and(self.stderr.join())
    }

    /// Kill only a still-running child. A natural exit racing the signal
    /// counts as a natural exit.
    pub fn finish(mut self) -> io::Result<(Output, Ended)> {
        let status = match self.status {
            Some(status) => Some(status),
            None => self.child.try_wait()?,
        };
        let sent_kill = status.is_none();
        let status = if let Some(status) = status {
            status
        } else {
            self.child.kill()?;
            self.child.wait()?
        };
        self.status = Some(status);
        self.join()?;
        let ended = if sent_kill && status.signal() == Some(9) {
            Ended::Killed
        } else {
            Ended::Exited
        };
        Ok((
            Output {
                status,
                stdout: self.stdout.take(),
                stderr: self.stderr.take(),
            },
            ended,
        ))
    }

    pub fn wait_for(&mut self, what: &str, limit: Duration, done: impl Fn(&str, &str) -> bool) {
        let end = Instant::now() + limit;
        loop {
            if done(&self.stdout(), &self.stderr()) {
                return;
            }
            if !self.running() {
                self.join().expect("reading child output");
                if done(&self.stdout(), &self.stderr()) {
                    return;
                }
                panic!("{} exited without {what} {}", self.name, self.report());
            }
            assert!(
                Instant::now() < end,
                "{} gave no {what} {}",
                self.name,
                self.report()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn wait_for_stderr(&mut self, line: &str, limit: Duration) {
        self.wait_for(line, limit, |_, stderr| stderr.contains(line));
    }

    pub fn exit(&mut self, limit: Duration) -> ExitStatus {
        let end = Instant::now() + limit;
        while self.running() {
            assert!(
                Instant::now() < end,
                "{} did not exit {}",
                self.name,
                self.report()
            );
            thread::sleep(Duration::from_millis(20));
        }
        self.join().expect("reading child output");
        self.status.expect("child exited")
    }

    pub fn report(&self) -> String {
        format!(
            "\n--- {} stdout ---\n{}\n--- {} stderr ---\n{}",
            self.name,
            self.stdout(),
            self.name,
            self.stderr()
        )
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = self.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Process {
        Process::spawn("fixture", Command::new("sh").args(["-c", script]))
    }

    #[test]
    fn both_pipes_are_drained_and_a_partial_line_survives_exit() {
        let mut p = shell(
            "dd if=/dev/zero bs=65536 count=8 2>/dev/null & dd if=/dev/zero bs=65536 count=8 >&2 2>/dev/null; wait; printf '\\377end'",
        );
        assert!(p.exit(Duration::from_secs(20)).success());
        let (output, ended) = p.finish().unwrap();
        assert_eq!(ended, Ended::Exited);
        assert_eq!(output.stderr.len(), 524_288);
        assert_eq!(&output.stdout[524_288..], b"\xffend");
    }

    #[test]
    fn finish_reports_the_reaped_exit_status() {
        let mut child = shell("printf ready; exec sleep 60");
        child.wait_for("partial output", Duration::from_secs(5), |out, _| {
            out == "ready"
        });
        let (output, ended) = child.finish().unwrap();
        assert_eq!(ended, Ended::Killed);
        assert_eq!(output.stdout, b"ready");

        let mut natural = shell("exit 7");
        assert_eq!(natural.exit(Duration::from_secs(5)).code(), Some(7));
        assert_eq!(natural.finish().unwrap().1, Ended::Exited);
    }

    #[test]
    fn timeout_unwinds_and_reaps_the_child() {
        let mut child = shell("exec sleep 60");
        let pid = child.id();
        let timeout = thread::spawn(move || {
            child.exit(Duration::ZERO);
        });
        assert!(timeout.join().is_err());
        let status = Command::new("ps")
            .args(["-p", &pid.to_string()])
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(1));
    }
}
