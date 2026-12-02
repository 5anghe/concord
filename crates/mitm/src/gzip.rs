use std::io::{self, BufRead, Read};

use crate::body::ChunkQueue;

const FHCRC: u8 = 1 << 1;
const FEXTRA: u8 = 1 << 2;
const FNAME: u8 = 1 << 3;
const FCOMMENT: u8 = 1 << 4;
const FRESERVED: u8 = 0xe0;

#[derive(Clone, Copy)]
enum StringField {
    Name,
    Comment,
}

enum State {
    HeaderFixed {
        buf: [u8; 10],
        pos: usize,
        queue: ChunkQueue,
    },
    ExtraLen {
        buf: [u8; 2],
        pos: usize,
        flags: u8,
        hcrc: Option<flate2::Crc>,
        queue: ChunkQueue,
    },
    ExtraSkip {
        rem: usize,
        flags: u8,
        hcrc: Option<flate2::Crc>,
        queue: ChunkQueue,
    },
    SkipString {
        field: StringField,
        flags: u8,
        hcrc: Option<flate2::Crc>,
        queue: ChunkQueue,
    },
    HeaderCrc {
        buf: [u8; 2],
        pos: usize,
        hcrc: flate2::Crc,
        queue: ChunkQueue,
    },
    Payload {
        deflate: flate2::bufread::DeflateDecoder<ChunkQueue>,
        crc: flate2::Crc,
    },
    Trailer {
        buf: [u8; 8],
        pos: usize,
        crc: flate2::Crc,
        queue: ChunkQueue,
    },
    Done(ChunkQueue),
    Transition,
}

/// Zero-allocation RFC 1952 multi-member gzip decoder: skips `FEXTRA`, `FNAME`, and `FCOMMENT`
/// directly in the streaming [`ChunkQueue`] without copying header fields onto the heap.
pub(crate) struct GzipDecoder {
    state: State,
    members: usize,
}

impl GzipDecoder {
    pub(crate) fn new(queue: ChunkQueue) -> Self {
        Self {
            state: State::HeaderFixed {
                buf: [0; 10],
                pos: 0,
                queue,
            },
            members: 0,
        }
    }

    pub(crate) fn queue_mut(&mut self) -> &mut ChunkQueue {
        match &mut self.state {
            State::HeaderFixed { queue, .. }
            | State::ExtraLen { queue, .. }
            | State::ExtraSkip { queue, .. }
            | State::SkipString { queue, .. }
            | State::HeaderCrc { queue, .. }
            | State::Trailer { queue, .. }
            | State::Done(queue) => queue,
            State::Payload { deflate, .. } => deflate.get_mut(),
            State::Transition => unreachable!(),
        }
    }

    #[cfg(test)]
    pub(crate) fn queue_ref(&self) -> &ChunkQueue {
        match &self.state {
            State::HeaderFixed { queue, .. }
            | State::ExtraLen { queue, .. }
            | State::ExtraSkip { queue, .. }
            | State::SkipString { queue, .. }
            | State::HeaderCrc { queue, .. }
            | State::Trailer { queue, .. }
            | State::Done(queue) => queue,
            State::Payload { deflate, .. } => deflate.get_ref(),
            State::Transition => unreachable!(),
        }
    }

    pub(crate) fn read_chunk(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            match std::mem::replace(&mut self.state, State::Transition) {
                State::HeaderFixed { buf, pos, queue } => {
                    if let Some(n) = self.step_header_fixed(buf, pos, queue)? {
                        return Ok(n);
                    }
                }
                State::ExtraLen {
                    buf,
                    pos,
                    flags,
                    hcrc,
                    queue,
                } => self.step_extra_len(buf, pos, flags, hcrc, queue)?,
                State::ExtraSkip {
                    rem,
                    flags,
                    hcrc,
                    queue,
                } => self.step_extra_skip(rem, flags, hcrc, queue)?,
                State::SkipString {
                    field,
                    flags,
                    hcrc,
                    queue,
                } => self.step_skip_string(field, flags, hcrc, queue)?,
                State::HeaderCrc {
                    buf,
                    pos,
                    hcrc,
                    queue,
                } => self.step_header_crc(buf, pos, hcrc, queue)?,
                State::Payload {
                    mut deflate,
                    mut crc,
                } => match deflate.read(out) {
                    Ok(0) => {
                        let queue = deflate.into_inner();
                        self.state = State::Trailer {
                            buf: [0; 8],
                            pos: 0,
                            crc,
                            queue,
                        };
                    }
                    Ok(n) => {
                        crc.update(&out[..n]);
                        self.state = State::Payload { deflate, crc };
                        return Ok(n);
                    }
                    Err(err) => {
                        self.state = State::Payload { deflate, crc };
                        return Err(err);
                    }
                },
                State::Trailer {
                    buf,
                    pos,
                    crc,
                    queue,
                } => self.step_trailer(buf, pos, crc, queue)?,
                State::Done(queue) => {
                    self.state = State::Done(queue);
                    return Ok(0);
                }
                State::Transition => unreachable!(),
            }
        }
    }

    fn step_header_fixed(
        &mut self,
        mut buf: [u8; 10],
        mut pos: usize,
        mut queue: ChunkQueue,
    ) -> io::Result<Option<usize>> {
        match read_exact_partial(&mut queue, &mut buf, &mut pos, self.members > 0) {
            Ok(false) => {
                self.state = State::Done(queue);
                Ok(Some(0))
            }
            Ok(true) => {
                if buf[0] != 0x1f || buf[1] != 0x8b || buf[2] != 8 || (buf[3] & FRESERVED) != 0 {
                    self.state = State::Done(queue);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid gzip header",
                    ));
                }
                let flags = buf[3];
                let hcrc = if flags & FHCRC != 0 {
                    let mut c = flate2::Crc::new();
                    c.update(&buf);
                    Some(c)
                } else {
                    None
                };
                self.state = next_header_state(flags, hcrc, queue, false, false, false);
                Ok(None)
            }
            Err(err) => {
                self.state = State::HeaderFixed { buf, pos, queue };
                Err(err)
            }
        }
    }

    fn step_extra_len(
        &mut self,
        mut buf: [u8; 2],
        mut pos: usize,
        flags: u8,
        mut hcrc: Option<flate2::Crc>,
        mut queue: ChunkQueue,
    ) -> io::Result<()> {
        match read_exact_partial(&mut queue, &mut buf, &mut pos, false) {
            Ok(_) => {
                if let Some(c) = &mut hcrc {
                    c.update(&buf);
                }
                let rem = usize::from(u16::from_le_bytes(buf));
                self.state = if rem > 0 {
                    State::ExtraSkip {
                        rem,
                        flags,
                        hcrc,
                        queue,
                    }
                } else {
                    next_header_state(flags, hcrc, queue, true, false, false)
                };
                Ok(())
            }
            Err(err) => {
                self.state = State::ExtraLen {
                    buf,
                    pos,
                    flags,
                    hcrc,
                    queue,
                };
                Err(err)
            }
        }
    }

    fn step_extra_skip(
        &mut self,
        mut rem: usize,
        flags: u8,
        mut hcrc: Option<flate2::Crc>,
        mut queue: ChunkQueue,
    ) -> io::Result<()> {
        while rem > 0 {
            let src = match queue.fill_buf() {
                Ok(src) => src,
                Err(err) => {
                    self.state = State::ExtraSkip {
                        rem,
                        flags,
                        hcrc,
                        queue,
                    };
                    return Err(err);
                }
            };
            if src.is_empty() {
                self.state = State::Done(queue);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated gzip FEXTRA",
                ));
            }
            let take = rem.min(src.len());
            if let Some(c) = &mut hcrc {
                c.update(&src[..take]);
            }
            queue.consume(take);
            rem -= take;
        }
        self.state = next_header_state(flags, hcrc, queue, true, false, false);
        Ok(())
    }

    fn step_skip_string(
        &mut self,
        field: StringField,
        flags: u8,
        mut hcrc: Option<flate2::Crc>,
        mut queue: ChunkQueue,
    ) -> io::Result<()> {
        loop {
            let src = match queue.fill_buf() {
                Ok(src) => src,
                Err(err) => {
                    self.state = State::SkipString {
                        field,
                        flags,
                        hcrc,
                        queue,
                    };
                    return Err(err);
                }
            };
            if src.is_empty() {
                self.state = State::Done(queue);
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unterminated gzip header string",
                ));
            }
            if let Some(nul) = src.iter().position(|&b| b == 0) {
                if let Some(c) = &mut hcrc {
                    c.update(&src[..=nul]);
                }
                queue.consume(nul + 1);
                let after_comment = matches!(field, StringField::Comment);
                self.state = next_header_state(flags, hcrc, queue, true, true, after_comment);
                return Ok(());
            }
            if let Some(c) = &mut hcrc {
                c.update(src);
            }
            let n = src.len();
            queue.consume(n);
        }
    }

    fn step_header_crc(
        &mut self,
        mut buf: [u8; 2],
        mut pos: usize,
        hcrc: flate2::Crc,
        mut queue: ChunkQueue,
    ) -> io::Result<()> {
        match read_exact_partial(&mut queue, &mut buf, &mut pos, false) {
            Ok(_) => {
                if (hcrc.sum() as u16) != u16::from_le_bytes(buf) {
                    self.state = State::Done(queue);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "corrupt gzip header crc",
                    ));
                }
                self.state = State::Payload {
                    deflate: flate2::bufread::DeflateDecoder::new(queue),
                    crc: flate2::Crc::new(),
                };
                Ok(())
            }
            Err(err) => {
                self.state = State::HeaderCrc {
                    buf,
                    pos,
                    hcrc,
                    queue,
                };
                Err(err)
            }
        }
    }

    fn step_trailer(
        &mut self,
        mut buf: [u8; 8],
        mut pos: usize,
        crc: flate2::Crc,
        mut queue: ChunkQueue,
    ) -> io::Result<()> {
        match read_exact_partial(&mut queue, &mut buf, &mut pos, false) {
            Ok(_) => {
                let expected_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let expected_isize = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if crc.sum() != expected_crc || crc.amount() != expected_isize {
                    self.state = State::Done(queue);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "corrupt gzip trailer",
                    ));
                }
                self.members += 1;
                self.state = State::HeaderFixed {
                    buf: [0; 10],
                    pos: 0,
                    queue,
                };
                Ok(())
            }
            Err(err) => {
                self.state = State::Trailer {
                    buf,
                    pos,
                    crc,
                    queue,
                };
                Err(err)
            }
        }
    }
}

fn next_header_state(
    flags: u8,
    hcrc: Option<flate2::Crc>,
    queue: ChunkQueue,
    after_extra: bool,
    after_name: bool,
    after_comment: bool,
) -> State {
    if !after_extra && flags & FEXTRA != 0 {
        return State::ExtraLen {
            buf: [0; 2],
            pos: 0,
            flags,
            hcrc,
            queue,
        };
    }
    if !after_name && flags & FNAME != 0 {
        return State::SkipString {
            field: StringField::Name,
            flags,
            hcrc,
            queue,
        };
    }
    if !after_comment && flags & FCOMMENT != 0 {
        return State::SkipString {
            field: StringField::Comment,
            flags,
            hcrc,
            queue,
        };
    }
    if let Some(hcrc) = hcrc {
        return State::HeaderCrc {
            buf: [0; 2],
            pos: 0,
            hcrc,
            queue,
        };
    }
    State::Payload {
        deflate: flate2::bufread::DeflateDecoder::new(queue),
        crc: flate2::Crc::new(),
    }
}

fn read_exact_partial(
    queue: &mut ChunkQueue,
    buf: &mut [u8],
    pos: &mut usize,
    allow_clean_eof_at_zero: bool,
) -> io::Result<bool> {
    while *pos < buf.len() {
        let src = queue.fill_buf()?;
        if src.is_empty() {
            if *pos == 0 && allow_clean_eof_at_zero {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated gzip header or trailer",
            ));
        }
        let take = (buf.len() - *pos).min(src.len());
        buf[*pos..*pos + take].copy_from_slice(&src[..take]);
        queue.consume(take);
        *pos += take;
    }
    Ok(true)
}
