// SPDX-License-Identifier: MIT OR Apache-2.0
/*
 * Copyright (c) 2024 Code Construct
 */

//! A MCTP serial transport binding, DSP0253
//!
//! Supporting both `embedded-io` and `embedded-io-async`.

#[allow(unused)]
use crate::fmt::{debug, error, info, trace, warn};
use mctp::{Error, Result};

use crc::Crc;
use heapless::Vec;

use embedded_io_async::{Read as AsyncRead, Write as AsyncWrite};

use embedded_io::{Read, Write};

const MCTP_SERIAL_REVISION: u8 = 0x01;

// Limited by u8 bytecount field, minus MCTP headers
pub const MTU_MAX: usize = 0xff - 4;

// Received frame after unescaping. Bytes 1-N+1 in Figure 1 (serial protocol
// revision to frame check seq lsb)
const RXBUF_FRAMING: usize = 4;
const MAX_RX: usize = 0xff + RXBUF_FRAMING;

const FRAMING_FLAG: u8 = 0x7e;
const FRAMING_ESCAPE: u8 = 0x7d;
const FLAG_ESCAPED: u8 = 0x5e;
const ESCAPE_ESCAPED: u8 = 0x5d;

// Rx byte position in DSP0253 Table 1
// Indicates the expected position of the next read byte.
#[derive(Debug, PartialEq)]
enum Pos {
    // Searching for Framing Flag
    FrameSearch,
    SerialRevision,
    ByteCount,
    Data,
    // Byte following a 0x7d
    DataEscaped,
    Check,
    FrameEnd,
}

#[derive(Debug)]
pub struct MctpSerialHandler {
    rxpos: Pos,
    rxbuf: Vec<u8, MAX_RX>,
    // Last-seen byte count field
    rxcount: usize,
}

// https://www.rfc-editor.org/rfc/rfc1662
// checksum is complement of the output
const CRC_FCS: Crc<u16> = Crc::<u16>::new(&crc::CRC_16_IBM_SDLC);

impl MctpSerialHandler {
    pub fn new() -> Self {
        Self {
            rxpos: Pos::FrameSearch,
            rxcount: 0,
            rxbuf: Vec::new(),
        }
    }

    /// Read a frame.
    ///
    /// This is async cancel-safe.
    pub async fn recv_async(
        &mut self,
        input: &mut impl AsyncRead,
    ) -> Result<&[u8]> {
        // TODO: This reads one byte a time, might need a buffering wrapper
        // for performance. Will require more thought about cancel-safety

        loop {
            let mut b = 0u8;
            // Read from serial
            match input.read(core::slice::from_mut(&mut b)).await {
                Ok(1) => (),
                Ok(0) => {
                    trace!("Serial EOF");
                    return Err(Error::RxFailure);
                }
                Ok(2..) => unreachable!(),
                Err(_e) => {
                    trace!("Serial read error");
                    // TODO or do we want a RxFailure?
                    return Err(Error::RxFailure);
                }
            }
            if let Some(_p) = self.feed_frame(b) {
                // bleh polonius
                // return Ok(p)
                return Ok(&self.rxbuf[2..][..self.rxcount]);
            }
        }
    }

    /// Read a frame synchronously
    ///
    /// This function blocks until at least one byte is available.
    ///
    /// Reads one byte at a time from the [reader](Read).
    /// If buffering is needed for performance reasons,
    /// this has to be provided by the reader.
    pub fn recv_sync(&mut self, input: &mut impl Read) -> Result<&[u8]> {
        trace!("recv trace");
        loop {
            let mut b = 0u8;
            match input.read(core::slice::from_mut(&mut b)) {
                Ok(1) => (),
                Ok(0) => {
                    trace!("Serial EOF");
                    return Err(Error::RxFailure);
                }
                Ok(2..) => unreachable!(),
                Err(_e) => {
                    trace!("Serial read error");
                    return Err(Error::RxFailure);
                }
            }

            if let Some(_p) = self.feed_frame(b) {
                return Ok(&self.rxbuf[2..][..self.rxcount]);
            }
        }
    }

    /// Feed a byte into the frame parser state machine.
    /// Returns Some(&[u8]) when a complete frame is available, containing the MCTP packet.
    /// Returns None if the frame is incomplete.
    fn feed_frame(&mut self, b: u8) -> Option<&[u8]> {
        trace!("serial read {:02x}", b);

        // State machine from DSP0253 Figure 1
        match self.rxpos {
            Pos::FrameSearch => {
                if b == FRAMING_FLAG {
                    self.rxpos = Pos::SerialRevision
                }
            }
            Pos::SerialRevision => {
                self.rxpos = match b {
                    MCTP_SERIAL_REVISION => Pos::ByteCount,
                    FRAMING_FLAG => Pos::SerialRevision,
                    _ => Pos::FrameSearch,
                };
                self.rxbuf.clear();
                self.rxcount = 0;
                self.rxbuf.push(b).unwrap();
            }
            Pos::ByteCount => {
                if b == 0 {
                    // Empty frames are invalid, and the Data state
                    // requires at least one byte.
                    self.rxpos = Pos::FrameSearch;
                    return None;
                }
                self.rxcount = b as usize;
                self.rxbuf.push(b).unwrap();
                self.rxpos = Pos::Data;
            }
            Pos::Data => {
                match b {
                    // Unexpected framing, restart
                    FRAMING_FLAG => self.rxpos = Pos::SerialRevision,
                    FRAMING_ESCAPE => self.rxpos = Pos::DataEscaped,
                    _ => {
                        self.rxbuf.push(b).unwrap();
                        if self.rxbuf.len() == self.rxcount + 2 {
                            self.rxpos = Pos::Check;
                        }
                    }
                }
            }
            Pos::DataEscaped => {
                match b {
                    FLAG_ESCAPED => {
                        self.rxbuf.push(FRAMING_FLAG).unwrap();
                        self.rxpos = Pos::Data;
                    }
                    ESCAPE_ESCAPED => {
                        self.rxbuf.push(FRAMING_ESCAPE).unwrap();
                        self.rxpos = Pos::Data;
                    }
                    // Unexpected escape, restart
                    _ => self.rxpos = Pos::FrameSearch,
                }
                if self.rxbuf.len() == self.rxcount + 2 {
                    self.rxpos = Pos::Check;
                }
            }
            Pos::Check => {
                self.rxbuf.push(b).unwrap();
                if self.rxbuf.len() == self.rxcount + RXBUF_FRAMING {
                    self.rxpos = Pos::FrameEnd;
                }
            }
            Pos::FrameEnd => {
                if b == FRAMING_FLAG {
                    // Ready for next frame
                    self.rxpos = Pos::FrameSearch;
                    // Compare checksum
                    let (csdata, cs) = self.rxbuf.split_at(self.rxcount + 2);
                    let cs: [u8; 2] = cs.try_into().unwrap();
                    let cs = u16::from_be_bytes(cs);
                    let cs_calc = !CRC_FCS.checksum(csdata);
                    if cs_calc == cs {
                        // Complete frame
                        let packet = &self.rxbuf[2..][..self.rxcount];
                        return Some(packet);
                    }
                    warn!("Bad checksum got {:04x} calc {:04x}", cs, cs_calc);
                } else {
                    // restart
                    self.rxpos = Pos::SerialRevision;
                }
            }
        }
        // Frame is incomplete
        None
    }

    /// Asynchronously send a MCTP packet over serial provided by `output`.
    pub async fn send_async(
        &mut self,
        pkt: &[u8],
        output: &mut impl AsyncWrite,
    ) -> Result<()> {
        Self::frame_to_serial_async(pkt, output)
            .await
            .map_err(|_e| Error::TxFailure)
    }

    /// Synchronously send a MCTP packet over serial provided by `output`.
    pub fn send_sync(
        &mut self,
        pkt: &[u8],
        output: &mut impl Write,
    ) -> Result<()> {
        Self::frame_to_serial_sync(pkt, output).map_err(|_e| Error::TxFailure)
    }

    /// Frame a MCTP packet into a serial frame, writing to `output`.
    async fn frame_to_serial_async<W>(
        p: &[u8],
        output: &mut W,
    ) -> core::result::Result<(), W::Error>
    where
        W: AsyncWrite,
    {
        debug_assert!(p.len() <= u8::MAX.into());
        debug_assert!(p.len() > 4);

        let start = [FRAMING_FLAG, MCTP_SERIAL_REVISION, p.len() as u8];
        let mut cs = CRC_FCS.digest();
        cs.update(&start[1..]);
        cs.update(p);
        let cs = !cs.finalize();

        output.write_all(&start).await?;
        Self::write_escaped_async(p, output).await?;
        output.write_all(&cs.to_be_bytes()).await?;
        output.write_all(&[FRAMING_FLAG]).await?;
        Ok(())
    }

    /// Frame a MCTP packet into a serial frame, writing to `output`.
    fn frame_to_serial_sync<W>(
        p: &[u8],
        output: &mut W,
    ) -> core::result::Result<(), W::Error>
    where
        W: Write,
    {
        debug_assert!(p.len() <= u8::MAX.into());
        debug_assert!(p.len() > 4);

        let start = [FRAMING_FLAG, MCTP_SERIAL_REVISION, p.len() as u8];
        let mut cs = CRC_FCS.digest();
        cs.update(&start[1..]);
        cs.update(p);
        let cs = !cs.finalize();

        output.write_all(&start)?;
        Self::write_escaped_sync(p, output)?;
        output.write_all(&cs.to_be_bytes())?;
        output.write_all(&[FRAMING_FLAG])?;
        Ok(())
    }

    /// Asynchronously write a byte slice to `output`, escaping 0x7e and 0x7d bytes.
    async fn write_escaped_async<W>(
        p: &[u8],
        output: &mut W,
    ) -> core::result::Result<(), W::Error>
    where
        W: AsyncWrite,
    {
        for c in
            p.split_inclusive(|&b| b == FRAMING_FLAG || b == FRAMING_ESCAPE)
        {
            let (last, rest) = c.split_last().unwrap();
            match *last {
                FRAMING_FLAG => {
                    output.write_all(rest).await?;
                    output.write_all(&[FRAMING_ESCAPE, FLAG_ESCAPED]).await?;
                }
                FRAMING_ESCAPE => {
                    output.write_all(rest).await?;
                    output.write_all(&[FRAMING_ESCAPE, ESCAPE_ESCAPED]).await?;
                }
                _ => output.write_all(c).await?,
            }
        }
        Ok(())
    }

    /// Synchronously write a byte slice to `output`, escaping 0x7e and 0x7d bytes.
    fn write_escaped_sync<W>(
        p: &[u8],
        output: &mut W,
    ) -> core::result::Result<(), W::Error>
    where
        W: Write,
    {
        for c in
            p.split_inclusive(|&b| b == FRAMING_FLAG || b == FRAMING_ESCAPE)
        {
            let (last, rest) = c.split_last().unwrap();
            match *last {
                FRAMING_FLAG => {
                    output.write_all(rest)?;
                    output.write_all(&[FRAMING_ESCAPE, FLAG_ESCAPED])?;
                }
                FRAMING_ESCAPE => {
                    output.write_all(rest)?;
                    output.write_all(&[FRAMING_ESCAPE, ESCAPE_ESCAPED])?;
                }
                _ => output.write_all(c)?,
            }
        }
        Ok(())
    }
}

impl Default for MctpSerialHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use crate::serial::*;
    use crate::*;
    use proptest::prelude::*;

    use embedded_io_adapters::futures_03::FromFutures;

    static TEST_DATA_ROUNTRIP: [&[u8]; 1] =
        [&[0x01, 0x5d, 0x0d, 0xf4, 0x01, 0x93, 0x7d, 0xcd, 0x36]];

    fn start_log() {
        let _ = env_logger::Builder::new()
            .filter(None, log::LevelFilter::Debug)
            .is_test(true)
            .try_init();
    }

    async fn do_roundtrip_async(payload: &[u8]) {
        let mut esc = vec![];
        let mut s = FromFutures::new(&mut esc);
        MctpSerialHandler::frame_to_serial_async(payload, &mut s)
            .await
            .unwrap();

        debug!("payload {:02x?}", payload);
        debug!("esc {:02x?}", esc);

        let mut h = MctpSerialHandler::new();
        let mut s = FromFutures::new(esc.as_slice());
        let packet = h.recv_async(&mut s).await.unwrap();
        debug!("packet {:02x?}", packet);
        debug_assert_eq!(payload, packet);
    }

    fn do_roundtrip_sync(payload: &[u8]) {
        start_log();
        let mut esc = vec![];
        MctpSerialHandler::frame_to_serial_sync(payload, &mut esc).unwrap();
        debug!("payload {:02x?}", payload);
        debug!("esc {:02x?}", esc);

        let mut h = MctpSerialHandler::new();
        let mut s = esc.as_slice();
        let packet = h.recv_sync(&mut s).unwrap();
        debug!("packet {:02x?}", packet);
        debug_assert_eq!(payload, packet);
    }

    #[test]
    fn roundtrip_cases_async() {
        // Fixed testcases
        start_log();
        smol::block_on(async {
            for payload in TEST_DATA_ROUNTRIP {
                do_roundtrip_async(payload).await
            }
        })
    }

    #[test]
    fn roundtrip_cases_sync() {
        start_log();
        for payload in TEST_DATA_ROUNTRIP {
            do_roundtrip_sync(payload)
        }
    }

    #[test]
    fn zero_bytecount() {
        start_log();
        let mut h = MctpSerialHandler::new();
        // A frame with a zero byte count followed by more data than
        // fits in the receive buffer.
        let mut input = vec![FRAMING_FLAG, MCTP_SERIAL_REVISION, 0x00];
        input.extend_from_slice(&[0x01; 300]);
        for b in input {
            assert!(h.feed_frame(b).is_none());
        }

        // The handler can still receive a valid frame afterwards
        let mut esc = vec![];
        let payload = TEST_DATA_ROUNTRIP[0];
        MctpSerialHandler::frame_to_serial_sync(payload, &mut esc).unwrap();
        let mut s = esc.as_slice();
        let packet = h.recv_sync(&mut s).unwrap();
        assert_eq!(payload, packet);
    }

    proptest! {
        #[test]
        fn roundtrip_escape_async(payload in proptest::collection::vec(0..255u8, 5..20)) {
            start_log();
            smol::block_on(do_roundtrip_async(&payload))
        }

        #[test]
        fn roundtrip_escape_sync(payload in proptest::collection::vec(0..255u8, 5..20)) {
            start_log();
            do_roundtrip_sync(&payload)
        }
    }
}
