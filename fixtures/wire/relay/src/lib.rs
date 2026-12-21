//! Sends the action log on, over a connection. `relay` depends on `codec`,
//! so `codec` can't see `Conn`'s impl of `std::io::Write`; `send` hands it
//! to `codec::encode_log`, which `relay`'s facts record (`given`), and the
//! action log's group follows it from there.

/// A connection's writer.
pub struct Conn {
    pub sent: Vec<u8>,
}

impl std::io::Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sent.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sends a frame as an entry of the action log.
pub fn send(frame: types::Frame, conn: &mut Conn) -> std::io::Result<()> {
    codec::encode_log(frame, conn)
}

/// A connection's mode. No encoder reaches it: a change to it moves no
/// group (#108).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Plain,
    Framed,
}

/// Whether `a` equals `b`: generic, and called here with a `Mode`, which
/// hands `Mode`'s `PartialEq` impl to generic code of the workspace.
fn same<T: PartialEq>(a: T, b: T) -> bool {
    a == b
}

/// Whether `mode` is plain.
pub fn is_plain(mode: Mode) -> bool {
    same(mode, Mode::Plain)
}
