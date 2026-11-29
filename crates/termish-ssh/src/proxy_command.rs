use std::io;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::error::{Result, SshError};

/// Expands OpenSSH `ProxyCommand` tokens (`%h`, `%p`, `%r`, `%%`).
pub fn expand_proxy_command(template: &str, hostname: &str, port: u16, username: &str) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%'
            && let Some(&next) = chars.peek()
        {
            match next {
                'h' => {
                    chars.next();
                    out.push_str(hostname);
                    continue;
                }
                'p' => {
                    chars.next();
                    out.push_str(&port.to_string());
                    continue;
                }
                'r' => {
                    chars.next();
                    out.push_str(username);
                    continue;
                }
                '%' => {
                    chars.next();
                    out.push('%');
                    continue;
                }
                _ => {}
            }
        }
        out.push(ch);
    }
    out
}

/// Async byte stream backed by a spawned `ProxyCommand` subprocess (e.g. `aws ssm`, `cloudflared`).
pub struct ProxyCommandStream {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl ProxyCommandStream {
    pub fn spawn(command_line: &str) -> Result<Self> {
        let parts = shell_words::split(command_line).map_err(|e| {
            SshError::Transport(format!("failed parsing ProxyCommand '{command_line}': {e}"))
        })?;
        let (program, args) = parts
            .split_first()
            .ok_or_else(|| SshError::Transport("ProxyCommand is empty".into()))?;

        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                SshError::Transport(format!("failed spawning ProxyCommand '{program}': {e}"))
            })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| SshError::Transport("ProxyCommand missing stdin pipe".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SshError::Transport("ProxyCommand missing stdout pipe".into()))?;

        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }
}

impl Drop for ProxyCommandStream {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn expands_openssh_proxy_command_tokens() {
        let expanded = expand_proxy_command(
            "aws ssm start-session --target %h --port %p --user %r --pct %%",
            "i-012345",
            2222,
            "ec2-user",
        );
        assert_eq!(
            expanded,
            "aws ssm start-session --target i-012345 --port 2222 --user ec2-user --pct %"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn proxy_command_stream_pipes_stdin_and_stdout() {
        let mut stream = ProxyCommandStream::spawn("/bin/cat").expect("spawn cat");
        stream.write_all(b"termish-proxy-ok").await.unwrap();
        stream.flush().await.unwrap();

        let mut buf = [0u8; 16];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"termish-proxy-ok");
    }
}
