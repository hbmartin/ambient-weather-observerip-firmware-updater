//! Own a test child and bound the time spent draining its pipes after exit.

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, poll};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// finish() has no caller-supplied deadline. Give both readers one shared
// budget after reaping, even if a descendant inherited a pipe.
const FINISH_DRAIN: Duration = Duration::from_secs(1);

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
    fn collect(
        name: &'static str,
        mut stream: impl Read + AsFd + Send + 'static,
        deadline: Arc<OnceLock<Instant>>,
    ) -> Self {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&bytes);
        let reader = thread::spawn(move || {
            let mut buf = [0; 8192];
            loop {
                // This thread is the only reader. Poll for data or EOF so a
                // silent writer cannot block shutdown. Check the deadline
                // on busy passes as well.
                let mut fds = [PollFd::new(stream.as_fd(), PollFlags::POLLIN)];
                let ready = poll(&mut fds, 10_u16);
                if deadline.get().is_some_and(|end| Instant::now() >= *end) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "incomplete child output: {name} did not close before the deadline"
                        ),
                    ));
                }
                match ready {
                    Ok(0) | Err(Errno::EINTR) => continue,
                    Err(error) => return Err(error.into()),
                    Ok(_) => {}
                }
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
    drain_deadline: Arc<OnceLock<Instant>>,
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
        let drain_deadline = Arc::new(OnceLock::new());
        let stdout = Pipe::collect(
            "stdout",
            child.stdout.take().expect("stdout"),
            Arc::clone(&drain_deadline),
        );
        let stderr = Pipe::collect(
            "stderr",
            child.stderr.take().expect("stderr"),
            Arc::clone(&drain_deadline),
        );
        Self {
            name,
            child,
            status: None,
            drain_deadline,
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

    fn join(&mut self, deadline: Instant) -> io::Result<()> {
        self.drain_deadline.get_or_init(|| deadline);
        self.stdout.join().and(self.stderr.join())
    }

    /// Kill only a still-running child. A natural exit racing the signal
    /// counts as a natural exit.
    ///
    /// # Errors
    /// Returns an error if stopping, reaping or reading the child fails,
    /// including a timeout if either pipe stays open for more than a second.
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
        self.join(Instant::now() + FINISH_DRAIN)?;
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

    /// Wait for the output predicate, including a final check on exit.
    ///
    /// # Panics
    /// If the predicate stays false, output collection fails or the deadline
    /// expires while waiting for the child or its pipes.
    pub fn wait_for(&mut self, what: &str, limit: Duration, done: impl Fn(&str, &str) -> bool) {
        let end = Instant::now() + limit;
        loop {
            if done(&self.stdout(), &self.stderr()) {
                return;
            }
            if !self.running() {
                self.join(end).expect("reading child output");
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
            thread::sleep(
                Duration::from_millis(20).min(end.saturating_duration_since(Instant::now())),
            );
        }
    }

    pub fn wait_for_stderr(&mut self, line: &str, limit: Duration) {
        self.wait_for(line, limit, |_, stderr| stderr.contains(line));
    }

    /// Wait for the child and both output streams within the same limit.
    ///
    /// # Panics
    /// If the child or either reader fails to finish in time, or reading fails.
    pub fn exit(&mut self, limit: Duration) -> ExitStatus {
        let end = Instant::now() + limit;
        while self.running() {
            assert!(
                Instant::now() < end,
                "{} did not exit {}",
                self.name,
                self.report()
            );
            thread::sleep(
                Duration::from_millis(20).min(end.saturating_duration_since(Instant::now())),
            );
        }
        self.join(end).expect("reading child output");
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
        let _ = self.join(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Process {
        Process::spawn("fixture", Command::new("sh").args(["-c", script]))
    }

    #[test]
    #[should_panic(expected = "incomplete child output")]
    fn exit_deadline_includes_a_pipe_inherited_by_a_descendant() {
        let mut child = shell("sleep 2 & exit 0");
        child.exit(Duration::from_millis(200));
    }

    #[test]
    #[should_panic(expected = "incomplete child output")]
    fn readiness_after_exit_does_not_wait_forever_for_stderr() {
        let mut child = shell("sleep 2 >/dev/null & exit 0");
        child.wait_for_stderr("missing", Duration::from_millis(200));
    }

    #[test]
    fn finish_reports_an_inherited_writer_instead_of_returning_partial_output() {
        let mut child = shell("sleep 3 2>/dev/null & exit 0");
        child.status = Some(child.child.wait().unwrap());
        let error = child.finish().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("stdout"), "{error}");
    }

    #[test]
    fn drop_joins_the_reader_even_while_a_writer_stays_open() {
        let mut child = shell("exit 0");
        child.status = Some(child.child.wait().unwrap());
        child.stdout.join().unwrap();
        // Keep the write end ourselves so a failed test can always release it.
        let (read, write) = io::pipe().unwrap();
        child.stdout = Pipe::collect("stdout", read, Arc::clone(&child.drain_deadline));
        let bytes = Arc::downgrade(&child.stdout.bytes);
        let (done, stopped) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            drop(child);
            let _ = done.send(());
        });
        let result = stopped.recv_timeout(Duration::from_secs(1));
        let reader_gone = bytes.upgrade().is_none();
        drop(write);
        worker.join().unwrap();
        result.expect("drop blocked waiting for EOF");
        assert!(reader_gone, "drop left a detached reader");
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
