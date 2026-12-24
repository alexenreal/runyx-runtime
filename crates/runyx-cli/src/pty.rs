//! PTY session for `runyx login` / `runyx run --pty`: opens a pty pair, puts
//! the caller's terminal in raw mode, and relays I/O through a forked proxy
//! while the tracer keeps ownership of the guest lifecycle.

use runyx_sys::*;
use std::ffi::{c_char, c_int, c_void};

pub struct Session {
    pub slave: c_int,
    relay: i32,
    master: c_int,
    saved_termios: Option<Termios>,
}

pub fn open_pty() -> Result<(c_int, c_int), String> {
    let master = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
    if master < 0 {
        return Err(format!("posix_openpt failed: errno {}", errno()));
    }
    if unsafe { grantpt(master) } < 0 || unsafe { unlockpt(master) } < 0 {
        let e = errno();
        unsafe { close(master) };
        return Err(format!("grantpt/unlockpt failed: errno {e}"));
    }
    let mut name = [0 as c_char; 128];
    let rc = unsafe { ptsname_r(master, name.as_mut_ptr(), name.len()) };
    if rc != 0 {
        unsafe { close(master) };
        return Err(format!("ptsname_r failed: errno {rc}"));
    }
    let slave = unsafe { open(name.as_ptr(), O_RDWR | O_NOCTTY) };
    if slave < 0 {
        let e = errno();
        unsafe { close(master) };
        return Err(format!("open pty slave failed: errno {e}"));
    }
    Ok((master, slave))
}

fn get_winsize(fd: c_int) -> Option<Winsize> {
    let mut ws = Winsize::default();
    let rc = unsafe { ioctl(fd, TIOCGWINSZ, &mut ws as *mut Winsize as usize) };
    if rc == 0 {
        Some(ws)
    } else {
        None
    }
}

fn set_winsize(fd: c_int, ws: &Winsize) {
    unsafe {
        ioctl(fd, TIOCSWINSZ, ws as *const Winsize as usize);
    }
}

fn enter_raw(fd: c_int) -> Option<Termios> {
    if !is_tty(fd) {
        return None;
    }
    let mut t = Termios::default();
    if unsafe { tcgetattr(fd, &mut t) } != 0 {
        return None;
    }
    let saved = t;
    t.c_iflag &= !(BRKINT | ICRNL | IXON | ISTRIP | INLCR | IGNCR);
    t.c_oflag &= !OPOST;
    t.c_lflag &= !(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.c_cflag &= !(CSIZE | PARENB);
    t.c_cflag |= CS8;
    t.c_cc[VMIN as usize] = 1;
    t.c_cc[VTIME as usize] = 0;
    unsafe { tcsetattr(fd, TCSANOW, &t) };
    Some(saved)
}

fn restore_termios(fd: c_int, saved: Option<Termios>) {
    if let Some(t) = saved {
        unsafe { tcsetattr(fd, TCSANOW, &t) };
    }
}

fn write_all(fd: c_int, mut buf: &[u8]) {
    while !buf.is_empty() {
        let n = unsafe { write(fd, buf.as_ptr() as *const c_void, buf.len()) };
        if n < 0 {
            if errno() == EINTR {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        buf = &buf[n as usize..];
    }
}

fn relay_loop(master: c_int) {
    let mut stdin_open = true;
    let mut last_ws = get_winsize(0);
    let mut buf = [0u8; 4096];
    loop {
        let mut fds = [
            PollFd {
                fd: if stdin_open { 0 } else { -1 },
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: master,
                events: POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { poll(fds.as_mut_ptr(), 2, 200) };
        if rc < 0 && errno() != EINTR {
            break;
        }

        let mrev = fds[1].revents;
        if mrev & (POLLIN | POLLHUP | POLLERR) != 0 {
            let n = unsafe { read(master, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n > 0 {
                write_all(1, &buf[..n as usize]);
            } else if n < 0 && errno() == EINTR {
                // retry on the next poll round
            } else {
                break;
            }
        }

        let srev = fds[0].revents;
        if stdin_open && srev & (POLLIN | POLLHUP | POLLERR) != 0 {
            let n = unsafe { read(0, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n > 0 {
                write_all(master, &buf[..n as usize]);
            } else {
                stdin_open = false;
            }
        }

        if let Some(ws) = get_winsize(0) {
            let changed = match &last_ws {
                Some(old) => {
                    old.ws_row != ws.ws_row
                        || old.ws_col != ws.ws_col
                        || old.ws_xpixel != ws.ws_xpixel
                        || old.ws_ypixel != ws.ws_ypixel
                }
                None => true,
            };
            if changed {
                set_winsize(master, &ws);
                last_ws = Some(ws);
            }
        }
    }
}

pub fn start(master: c_int, slave: c_int) -> Result<Session, String> {
    if let Some(ws) = get_winsize(0) {
        set_winsize(master, &ws);
    }
    let saved_termios = enter_raw(0);
    let pid = unsafe { fork() };
    if pid < 0 {
        let e = errno();
        restore_termios(0, saved_termios);
        return Err(format!("fork relay failed: errno {e}"));
    }
    if pid == 0 {
        unsafe { close(slave) };
        relay_loop(master);
        unsafe { _exit(0) };
    }
    unsafe { close(master) };
    Ok(Session {
        slave,
        relay: pid,
        master,
        saved_termios,
    })
}

pub fn finish(session: Session) {
    unsafe { close(session.slave) };
    // Give the relay a moment to drain the last output on HUP, then reap it.
    let mut status = 0;
    for _ in 0..50 {
        let r = unsafe { waitpid(session.relay, &mut status, WNOHANG) };
        if r == session.relay || r < 0 {
            restore_termios(0, session.saved_termios);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    unsafe { kill(session.relay, SIGTERM) };
    unsafe { waitpid(session.relay, &mut status, 0) };
    restore_termios(0, session.saved_termios);
    let _ = session.master;
}
