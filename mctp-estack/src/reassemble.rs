// SPDX-License-Identifier: MIT OR Apache-2.0
/*
 * Copyright (c) 2024-2025 Code Construct
 */

//! MCTP packet reassembly
#[allow(unused)]
use crate::fmt::{debug, error, info, trace, warn};

use crate::*;

#[derive(Debug)]
enum State {
    New,
    Active {
        typ: MsgType,
        ic: MsgIC,
        next_seq: u8,
    },
    Done {
        typ: MsgType,
        ic: MsgIC,
    },
    /// An error must be returned whenver Bad state is set.
    /// `receive()` will then release the Reassembler.
    Bad,
    /// Reassembler is not used at all.
    Unused,
}

#[derive(Debug)]
pub(crate) struct Reassembler {
    // Destination EID of currently reassembled packets.
    // Either Stack's own_eid, or MCTP_ADDR_NULL.
    pub dest_eid: Eid,

    pub peer: Eid,
    pub tag: Tag,
    pub cookie: Option<AppCookie>,
    state: State,
    // Time of SOM received for Active state, or time of EOM for Done state.
    pub stamp: EventStamp,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new_unused()
    }
}

impl Reassembler {
    pub fn new_unused() -> Self {
        Self {
            state: State::Unused,
            peer: Eid(0),
            tag: Tag::Unowned(TagValue(0)),
            dest_eid: Eid(0),
            stamp: EventStamp::default(),
            cookie: None,
        }
    }

    pub fn new(own_eid: Eid, packet: &[u8], stamp: EventStamp) -> Result<Self> {
        let header = MctpHeader::decode(packet)?;

        if !Self::is_local_dest(own_eid, packet) {
            return Err(Error::InvalidInput);
        }

        if header.src == mctp::MCTP_ADDR_ANY {
            return Err(Error::InvalidInput);
        }

        if !header.som {
            // A reassembler always starts with a SOM
            return Err(Error::InvalidInput);
        }

        Ok(Self {
            dest_eid: header.dest,
            peer: header.src,
            tag: header.tag,

            state: State::New,
            cookie: None,
            stamp,
        })
    }

    pub fn is_local_dest(own_eid: Eid, packet: &[u8]) -> bool {
        let Ok(header) = MctpHeader::decode(packet) else {
            return false;
        };

        // Allow NULL EID for physical addressing
        header.dest == own_eid || header.dest == mctp::MCTP_ADDR_NULL
    }

    /// Receive a packet, returning a message when complete.
    ///
    /// Returns `Ok(Some(_))` when a full message is reassembled.
    /// Returns `Ok(None)` on success when the message is incomplete.
    ///
    /// On failure the Reassembler is released if the message
    /// can't continue.
    pub fn receive<'f, const N: usize>(
        &'f mut self,
        packet: &[u8],
        message: &'f mut Vec<u8, N>,
        stamp: EventStamp,
    ) -> Result<Option<MctpMessage<'f>>> {
        match self.receive_packet(packet, message, stamp) {
            Ok(true) => Ok(Some(self.message(message)?)),
            Ok(false) => Ok(None),
            Err(e) => {
                // New is only left after a failed initial packet.
                if matches!(self.state, State::Bad | State::New) {
                    self.set_unused();
                }
                Err(e)
            }
        }
    }

    /// Returns `Ok(true)` when the message is complete.
    fn receive_packet<const N: usize>(
        &mut self,
        packet: &[u8],
        message: &mut Vec<u8, N>,
        stamp: EventStamp,
    ) -> Result<bool> {
        if !self.matches_packet(packet) {
            // Callers should have already checked matches_packet().
            // This should be a cheap check (or optimised away?) but
            // could become a debug assertion if needed.
            return Err(Error::InvalidInput);
        }

        let header = MctpHeader::decode(packet)?;
        let min = MctpHeader::LEN + header.som as usize;
        if packet.len() < min {
            // TODO counters
            debug!("Short packet");
            return Err(Error::InvalidInput);
        }
        let payload = &packet[min..];

        if header.som {
            let (typ, ic) = mctp::decode_type_ic(packet[MctpHeader::LEN]);
            let next_seq = header.seq;

            self.state = State::Active { next_seq, typ, ic };

            // New SOM packet restarts reassembly
            if !message.is_empty() {
                // TODO counters
                debug!("Duplicate SOM");
            }
            message.clear();
            self.stamp = stamp;
        }

        let State::Active {
            typ,
            ic,
            ref mut next_seq,
        } = self.state
        else {
            // TODO counters
            debug!("Unexpected packet state");
            return Err(Error::InvalidInput);
        };

        if header.seq == *next_seq {
            *next_seq = (*next_seq + 1) & mctp::MCTP_SEQ_MASK;
        } else {
            // Bad sequence halts reassembly
            // TODO counters
            debug!("Bad seq got {} expect {}", header.seq, next_seq);
            self.state = State::Bad;
            message.clear();
            return Err(Error::InvalidInput);
        }

        message.extend_from_slice(payload).map_err(|_| {
            self.state = State::Bad;
            trace!("nospace message too long");
            Error::NoSpace
        })?;

        if header.eom {
            self.state = State::Done { typ, ic };
            self.stamp = stamp;
            trace!("message reassembly complete, len {}", message.len());
            return Ok(true);
        }

        Ok(false)
    }

    /// Must be called in Done state
    pub fn message<'f, const N: usize>(
        &'f mut self,
        message: &'f mut Vec<u8, N>,
    ) -> Result<MctpMessage<'f>> {
        let State::Done { typ, ic } = self.state else {
            return Err(Error::BadArgument);
        };

        Ok(MctpMessage {
            source: self.peer,
            dest: self.dest_eid,
            tag: self.tag,

            typ,
            ic,
            payload: message.as_slice(),
            reassembler: self,
            retain: false,
        })
    }

    pub fn matches_packet(&self, packet: &[u8]) -> bool {
        match self.state {
            State::Done { .. } | State::Unused => return false,
            State::Bad => {
                debug_assert!(false, "Using reassembler after failure");
                return false;
            }
            State::New | State::Active { .. } => (),
        }

        let Ok(header) = MctpHeader::decode(packet) else {
            return false;
        };

        self.peer == header.src
            && self.dest_eid == header.dest
            && self.tag == header.tag
    }

    /// Check timeouts
    ///
    /// Returns `None` if no timeout, `Some(remaining)` otherwise.
    /// `Some(0)` is expired.
    pub fn check_expired(
        &self,
        now: &EventStamp,
        reassemble_timeout: u32,
    ) -> Option<u32> {
        let timeout = match self.state {
            State::Active { .. } => reassemble_timeout,
            State::Done { .. } => {
                // Done reassemblers don't expire, they will be
                // cleared when a MctpMessage is dropped without retain().
                return None;
            }
            State::New | State::Bad => {
                // Bad ones should have been cleaned up, New ones should
                // have moved to Active prior to check_expired().
                debug_assert!(false, "Bad or new reassembler");
                return Some(0);
            }
            State::Unused => return Some(0),
        };
        Some(self.stamp.check_timeout(now, timeout))
    }

    pub(crate) fn set_cookie(&mut self, cookie: Option<AppCookie>) {
        if self.cookie.is_some() {
            trace!("replacing reassember cookie")
        }
        self.cookie = cookie;
    }

    pub(crate) fn is_done(&self) -> bool {
        matches!(self.state, State::Done { .. })
    }

    pub fn set_unused(&mut self) {
        self.state = State::Unused
    }

    pub fn is_unused(&self) -> bool {
        matches!(self.state, State::Unused)
    }
}
