// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing a sparse image (Y4 F6).
//!
//! [`SparseImageTarget`] presents the disk of a `.sparseimage` file and lets
//! a writer change it. The file is never reshaped: only band bytes and
//! 4-byte table entries are written, and no other header byte is touched
//! (the unknown fields at bytes 12 to 63 stay as they are).
//!
//! - A write into a band the table maps goes to its slot in place, like a
//!   write to a disk.
//! - A write into a band the table does not map **allocates** a slot: the
//!   file grows by one band (so the new slot reads as zeros), the data is
//!   written into it, and only then the band's table entry is written. A
//!   cut before the entry leaves the image as it was (the reader ignores
//!   unmapped bytes at the end of the file, up to the span of the first
//!   header, and the next allocation cuts them back); a cut after it leaves the band, whole.
//! - A write of zeros into an unmapped band allocates nothing: it reads as
//!   zeros already.
//! - There is no flush between the band and its entry: a power cut can keep
//!   the entry and lose the band's new bytes, which then read as zeros, and
//!   only bytes written since the last [`flush`](BlockTarget::flush) are in
//!   question. Everything that was flushed stays.
//!
//! # One header only
//!
//! The first header holds 1008 band slots (about 1 GiB at 1 MiB bands).
//! Bigger disks continue with more headers inside the file, a layout no
//! published document describes. An image whose disk needs more than 1008
//! bands is therefore refused for writing, with a message that says so
//! (Julian, 2026-12-12: single header only for now). Reading is as before.
//! The image never changes size: its disk length, band size and header are
//! as `hdiutil` made them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};

use super::{HEADER_LEN, SparseImageSource, TABLE_ENTRIES, TABLE_OFFSET};

/// The most bytes zeroed in one write when a free slot inside the file is
/// reused.
const ZERO_CHUNK: u64 = 1 << 20;
/// The band slots of the first header.
const SLOTS: u32 = 1008;
const _: () = assert!(SLOTS as usize == TABLE_ENTRIES);

fn refuse(reason: &'static str) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

fn overflow() -> Error {
    refuse("a sparse image length overflows")
}

/// Where the band table stands.
struct State {
    /// Disk band (counted from 1) to table slot.
    bands: BTreeMap<u32, u32>,
    /// Which table entries are used.
    used: Vec<bool>,
    /// One past the highest used slot.
    next_slot: u32,
    /// The file's length as this value last set it, or read it.
    file_len: u64,
}

/// A sparse image opened for writing.
///
/// See the [module documentation](self) for the order of writes and what a
/// cut leaves.
pub struct SparseImageTarget {
    file: Arc<dyn BlockTarget>,
    band_bytes: u64,
    len: u64,
    state: Mutex<State>,
}

impl SparseImageTarget {
    /// Says whether the image in `file` can be written, and why not.
    ///
    /// Fails with [`Error::ReadOnly`] when the disk needs more bands than
    /// the first header holds, and with the reader's own errors when the
    /// header is damaged. Reads only.
    pub fn check(file: Arc<dyn BlockSource>) -> Result<()> {
        Self::parse(file).map(|_| ())
    }

    fn parse(file: Arc<dyn BlockSource>) -> Result<SparseImageSource> {
        let source = SparseImageSource::new(file)?;
        let bands = source.len.div_ceil(source.band_bytes);
        if bands > TABLE_ENTRIES as u64 {
            return Err(refuse(
                "this sparse image's disk needs more band slots than its first header holds; \
                 the headers that continue it are not documented, so it is read-only",
            ));
        }
        Ok(source)
    }

    /// Opens the image stored in `file` for writing.
    ///
    /// Writes nothing: a stray band a cut-off save left past the last slot
    /// is cut back by the first allocation.
    pub fn new(file: Arc<dyn BlockTarget>) -> Result<Self> {
        let source: Arc<dyn BlockSource> = file.clone();
        let parsed = Self::parse(source)?;
        let mut bands = BTreeMap::new();
        let mut used = vec![false; TABLE_ENTRIES];
        let mut next_slot = 0u32;
        for m in &parsed.mapped {
            bands.insert(m.band, m.slot);
            if let Some(u) = used.get_mut(m.slot as usize) {
                *u = true;
            }
            next_slot = next_slot.max(m.slot.saturating_add(1));
        }
        let file_len = file.len();
        Ok(Self {
            file,
            band_bytes: parsed.band_bytes,
            len: parsed.len,
            state: Mutex::new(State {
                bands,
                used,
                next_slot,
                file_len,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// File offset of the start of table slot `slot`.
    fn slot_start(&self, slot: u32) -> Result<u64> {
        u64::from(slot)
            .checked_mul(self.band_bytes)
            .and_then(|n| n.checked_add(HEADER_LEN as u64))
            .ok_or_else(overflow)
    }

    /// Makes the file at least `end` bytes long (new bytes read as zeros).
    fn grow_to(&self, st: &mut State, end: u64) -> Result<()> {
        if st.file_len < end {
            self.file.set_len(end)?;
            st.file_len = end;
        }
        Ok(())
    }

    /// Readies a slot for a band that is new: a slot of zeros inside the
    /// file. Returns its number. The table entry is not written.
    fn take_slot(&self, st: &mut State) -> Result<u32> {
        if st.next_slot < SLOTS {
            let slot = st.next_slot;
            let start = self.slot_start(slot)?;
            let end = start.checked_add(self.band_bytes).ok_or_else(overflow)?;
            // A stray band a cut-off save left (the reader ignores it) goes.
            if st.file_len > start {
                self.file.set_len(start)?;
                st.file_len = start;
            }
            self.file.set_len(end)?;
            st.file_len = end;
            return Ok(slot);
        }
        // Every slot after the last used one is taken: reuse a free entry in
        // between. Its bytes are whatever an earlier use left, so zero them.
        let slot = st
            .used
            .iter()
            .position(|u| !*u)
            .and_then(|i| u32::try_from(i).ok())
            .ok_or_else(|| refuse("this sparse image has no free band slot in its first header"))?;
        let start = self.slot_start(slot)?;
        let end = start.checked_add(self.band_bytes).ok_or_else(overflow)?;
        self.grow_to(st, end)?;
        let zeros =
            vec![0u8; usize::try_from(self.band_bytes.min(ZERO_CHUNK)).map_err(|_| overflow())?];
        let mut at = start;
        // Bounded: `at` rises by at least one byte per pass and stops at `end`.
        while at < end {
            let n =
                usize::try_from(end.saturating_sub(at)).map_or(zeros.len(), |n| n.min(zeros.len()));
            let piece = zeros.get(..n).ok_or_else(overflow)?;
            self.file.write_at(at, piece)?;
            at = at.checked_add(n as u64).ok_or_else(overflow)?;
        }
        // The old bytes must be gone from the disk before the entry can point at the slot.
        self.file.flush()?;
        Ok(slot)
    }

    /// Writes `data` at `within` in disk band `band`.
    fn write_band(&self, band: u32, within: u64, data: &[u8]) -> Result<()> {
        let mut st = self.state();
        if let Some(&slot) = st.bands.get(&band) {
            let start = self.slot_start(slot)?;
            let end = start.checked_add(self.band_bytes).ok_or_else(overflow)?;
            self.grow_to(&mut st, end)?;
            return self
                .file
                .write_at(start.checked_add(within).ok_or_else(overflow)?, data);
        }
        if data.iter().all(|b| *b == 0) {
            return Ok(());
        }
        let slot = self.take_slot(&mut st)?;
        let at = self
            .slot_start(slot)?
            .checked_add(within)
            .ok_or_else(overflow)?;
        self.file.write_at(at, data)?;
        let entry = TABLE_OFFSET
            .checked_add(
                usize::try_from(slot)
                    .map_err(|_| overflow())?
                    .checked_mul(4)
                    .ok_or_else(overflow)?,
            )
            .ok_or_else(overflow)?;
        self.file.write_at(entry as u64, &band.to_be_bytes())?;
        st.bands.insert(band, slot);
        if let Some(u) = st.used.get_mut(slot as usize) {
            *u = true;
        }
        st.next_slot = st.next_slot.max(slot.saturating_add(1));
        Ok(())
    }

    /// Walks `len` bytes from `offset` band by band: `each(band, within,
    /// start, n)` gets the disk band (from 1), the offset inside it, the
    /// offset in the caller's buffer and the byte count.
    fn each_band(
        &self,
        offset: u64,
        len: usize,
        each: &mut dyn FnMut(u32, u64, usize, usize) -> Result<()>,
    ) -> Result<()> {
        check_range(offset, len, self.len)?;
        let oob = || Error::OutOfBounds {
            offset,
            len: len as u64,
            size: self.len,
        };
        let mut pos = offset;
        let mut done = 0usize;
        // Each pass takes at least one byte: `within < band_bytes`.
        while done < len {
            let band = pos
                .checked_div(self.band_bytes)
                .and_then(|b| b.checked_add(1))
                .and_then(|b| u32::try_from(b).ok())
                .ok_or_else(oob)?;
            let within = pos.checked_rem(self.band_bytes).ok_or_else(oob)?;
            let room = self.band_bytes.checked_sub(within).ok_or_else(oob)?;
            let left = len.checked_sub(done).ok_or_else(oob)?;
            let n = usize::try_from(room).map_or(left, |room| room.min(left));
            each(band, within, done, n)?;
            pos = pos.checked_add(n as u64).ok_or_else(oob)?;
            done = done.checked_add(n).ok_or_else(oob)?;
        }
        Ok(())
    }
}

impl BlockSource for SparseImageTarget {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let total = buf.len();
        self.each_band(offset, total, &mut |band, within, start, n| {
            let end = start.checked_add(n).ok_or_else(overflow)?;
            let chunk = buf.get_mut(start..end).ok_or_else(overflow)?;
            let slot = self.state().bands.get(&band).copied();
            match slot {
                None => chunk.fill(0),
                Some(slot) => {
                    let at = self
                        .slot_start(slot)?
                        .checked_add(within)
                        .ok_or_else(overflow)?;
                    // A band cut short by the end of the file reads as zeros.
                    let file_len = self.file.len();
                    let avail = usize::try_from(file_len.saturating_sub(at))
                        .map_or(n, |avail| avail.min(n));
                    let (data, zeros) = chunk.split_at_mut_checked(avail).ok_or_else(overflow)?;
                    if !data.is_empty() {
                        self.file.read_at(at, data)?;
                    }
                    zeros.fill(0);
                }
            }
            Ok(())
        })
    }
}

impl BlockTarget for SparseImageTarget {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.each_band(offset, buf.len(), &mut |band, within, start, n| {
            let end = start.checked_add(n).ok_or_else(overflow)?;
            let piece = buf.get(start..end).ok_or_else(overflow)?;
            self.write_band(band, within, piece)
        })
    }

    fn flush(&self) -> Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atlas_fs_core::io::block::{MemSource, MemTarget};
    use atlas_fs_core::testkit::{CutDevice, CutMode, run_crash_cuts};

    /// Sectors per band in the test images: 1024-byte bands.
    const SPB: u32 = 2;
    const BAND: usize = 1024;

    fn pattern(i: usize) -> u8 {
        (i.wrapping_mul(131).wrapping_add(7) >> 1) as u8 | 1
    }

    /// An image of `bands` disk bands whose slots hold the bands in
    /// `stored` (disk band numbers from 1), in order.
    fn build(bands: u32, stored: &[u32]) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_LEN];
        out[..4].copy_from_slice(b"sprs");
        out[4..8].copy_from_slice(&3u32.to_be_bytes());
        out[8..12].copy_from_slice(&SPB.to_be_bytes());
        out[12..16].copy_from_slice(&1u32.to_be_bytes());
        out[16..20].copy_from_slice(&(bands * SPB).to_be_bytes());
        out[32..36].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        for (i, band) in stored.iter().enumerate() {
            let at = TABLE_OFFSET + i * 4;
            out[at..at + 4].copy_from_slice(&band.to_be_bytes());
            out.extend((0..BAND).map(|o| pattern(*band as usize * 1000 + o)));
        }
        out
    }

    fn model(bands: u32, stored: &[u32]) -> Vec<u8> {
        let mut disk = vec![0u8; bands as usize * BAND];
        for band in stored.iter().filter(|b| **b != 0) {
            let start = (*band as usize - 1) * BAND;
            for o in 0..BAND {
                disk[start + o] = pattern(*band as usize * 1000 + o);
            }
        }
        disk
    }

    fn open(bytes: Vec<u8>) -> (Arc<MemTarget>, SparseImageTarget) {
        let mem = Arc::new(MemTarget::new(bytes));
        let target = SparseImageTarget::new(mem.clone()).unwrap();
        (mem, target)
    }

    fn all(target: &dyn BlockSource) -> Vec<u8> {
        let mut buf = vec![0u8; target.len() as usize];
        target.read_at(0, &mut buf).unwrap();
        buf
    }

    /// The disk the reader makes of the file.
    fn reader_view(bytes: &[u8]) -> Result<Vec<u8>> {
        let src = SparseImageSource::new(Arc::new(MemSource::new(bytes.to_vec())))?;
        Ok(all(&src))
    }

    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed >> 33
    }

    #[test]
    fn writes_land_in_place_and_new_bands_are_allocated() {
        let (mem, t) = open(build(8, &[3, 1]));
        let mut want = model(8, &[3, 1]);
        assert_eq!(all(&t), want);
        // In place in band 3 (slot 0), across 1 and 2 (1 mapped, 2 not), and
        // inside band 7 (new).
        for (at, len) in [(2 * BAND + 5, 40), (BAND - 10, 30), (6 * BAND + 100, 300)] {
            let data: Vec<u8> = (0..len).map(|i| 0xA0 ^ i as u8 | 0x10).collect();
            t.write_at(at as u64, &data).unwrap();
            want[at..at + len].copy_from_slice(&data);
            assert_eq!(all(&t), want);
        }
        t.flush().unwrap();
        // The reader reads the same disk from the bytes on disk.
        let bytes = mem.snapshot();
        assert_eq!(reader_view(&bytes).unwrap(), want);
        // Three bands were allocated at the end, the header kept bytes 12..64.
        assert_eq!(bytes.len(), HEADER_LEN + 4 * BAND);
        assert_eq!(&bytes[32..36], &0x1234_5678u32.to_be_bytes());
        assert_eq!(&bytes[12..16], &1u32.to_be_bytes());
    }

    #[test]
    fn zeros_into_an_unmapped_band_allocate_nothing() {
        let (mem, t) = open(build(8, &[1]));
        let before = mem.snapshot();
        t.write_at(3 * BAND as u64 + 10, &[0u8; 500]).unwrap();
        assert_eq!(mem.snapshot(), before);
        // Zeros over a mapped band are written.
        t.write_at(10, &[0u8; 20]).unwrap();
        assert_ne!(mem.snapshot(), before);
        assert!(all(&t)[10..30].iter().all(|b| *b == 0));
    }

    #[test]
    fn random_writes_match_a_model() {
        let (mem, t) = open(build(16, &[5, 2, 16]));
        let mut want = model(16, &[5, 2, 16]);
        let mut seed = 99u64;
        for round in 0..400 {
            let at = lcg(&mut seed) as usize % (want.len() - 1);
            let len = 1 + lcg(&mut seed) as usize % 3000.min(want.len() - at);
            let zero = round % 7 == 0;
            let data: Vec<u8> = (0..len)
                .map(|_| if zero { 0 } else { lcg(&mut seed) as u8 })
                .collect();
            t.write_at(at as u64, &data).unwrap();
            want[at..at + len].copy_from_slice(&data);
        }
        assert_eq!(all(&t), want);
        assert_eq!(reader_view(&mem.snapshot()).unwrap(), want);
        // The table never names a band twice (the reader would refuse).
        assert!(mem.snapshot().len() <= HEADER_LEN + 16 * BAND);
    }

    #[test]
    fn a_free_entry_between_used_ones_is_zeroed_when_the_table_is_full() {
        // 1008 bands of 1024 bytes; slot 500 is free and holds garbage.
        let stored: Vec<u32> = (1..=1008u32)
            .map(|b| if b == 501 { 0 } else { b })
            .collect();
        let mut bytes = build(1008, &stored);
        let garbage = HEADER_LEN + 500 * BAND;
        bytes[garbage..garbage + BAND].fill(0xEE);
        let (mem, t) = open(bytes);
        assert_eq!(all(&t), model(1008, &stored));
        t.write_at(500 * BAND as u64 + 10, b"hello").unwrap();
        let mut want = model(1008, &stored);
        want[500 * BAND + 10..500 * BAND + 15].copy_from_slice(b"hello");
        assert_eq!(all(&t), want);
        let after = mem.snapshot();
        assert_eq!(reader_view(&after).unwrap(), want);
        assert_eq!(after.len(), HEADER_LEN + 1008 * BAND);
    }

    #[test]
    fn what_is_refused_says_why_and_writes_nothing() {
        // A disk of more than 1008 bands.
        let big = build(1009, &[1]);
        let mem = Arc::new(MemTarget::new(big.clone()));
        let err = SparseImageTarget::new(mem.clone()).err().unwrap();
        assert!(matches!(err, Error::ReadOnly { .. }), "{err}");
        assert!(err.to_string().contains("first header"), "{err}");
        assert!(SparseImageTarget::check(Arc::new(MemSource::new(big.clone()))).is_err());
        // The reader still reads it.
        assert!(reader_view(&big).is_ok());
        assert_eq!(mem.snapshot(), big);
        // Not a sparse image, version 2, a hostile table.
        for edit in [0usize, 4, 8, 16, 64] {
            let mut bad = build(4, &[1, 2]);
            bad[edit..edit + 4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
            let mem = Arc::new(MemTarget::new(bad.clone()));
            assert!(SparseImageTarget::new(mem.clone()).is_err(), "{edit}");
            assert_eq!(mem.snapshot(), bad);
        }
        // Bytes that reach the span of the second header.
        let mut reach = build(4, &[1]);
        reach.resize(HEADER_LEN + 1008 * BAND + 1, 0);
        let mem = Arc::new(MemTarget::new(reach.clone()));
        assert!(SparseImageTarget::new(mem.clone()).is_err());
        assert_eq!(mem.snapshot(), reach);
        // Out of range writes fail and change nothing.
        let (mem, t) = open(build(4, &[1]));
        let before = mem.snapshot();
        assert!(t.write_at(4 * BAND as u64 - 2, &[1, 2, 3]).is_err());
        assert!(t.write_at(u64::MAX - 1, &[1, 2, 3]).is_err());
        assert_eq!(mem.snapshot(), before);
    }

    #[test]
    fn a_stray_band_from_a_cut_off_save_is_ignored_and_cut_back() {
        let mut bytes = build(8, &[2]);
        // Power cut with the file's growth on disk and the table entries lost: it ends
        // several bands past the last entry.
        bytes.extend(std::iter::repeat_n(0x77u8, 3 * BAND + 100));
        assert_eq!(reader_view(&bytes).unwrap(), model(8, &[2]));
        let (mem, t) = open(bytes);
        let mut want = model(8, &[2]);
        let data = [0x55u8; 100];
        t.write_at(4 * BAND as u64 + 7, &data).unwrap();
        want[4 * BAND + 7..4 * BAND + 107].copy_from_slice(&data);
        assert_eq!(all(&t), want);
        let after = mem.snapshot();
        // The stray band's 0x77 bytes are not in the new band.
        assert_eq!(reader_view(&after).unwrap(), want);
        assert_eq!(after.len(), HEADER_LEN + 2 * BAND);
    }

    #[test]
    fn hostile_headers_never_panic() {
        let base = build(6, &[3, 1, 6]);
        let mut seed = 7u64;
        for _ in 0..600 {
            let mut bytes = base.clone();
            for _ in 0..1 + lcg(&mut seed) % 4 {
                let i = lcg(&mut seed) as usize % HEADER_LEN.min(bytes.len());
                bytes[i] = lcg(&mut seed) as u8;
            }
            if lcg(&mut seed).is_multiple_of(3) {
                bytes.truncate(lcg(&mut seed) as usize % (bytes.len() + 1));
            }
            let mem = Arc::new(MemTarget::new(bytes));
            if let Ok(t) = SparseImageTarget::new(mem) {
                let len = t.len();
                let _ = t.write_at(lcg(&mut seed) % (len + 1), &[1, 2, 3, 4]);
                let mut buf = [0u8; 64];
                let _ = t.read_at(lcg(&mut seed) % (len + 1), &mut buf);
            }
        }
    }

    /// Every cut of a write that allocates, fills a band, and rewrites a
    /// mapped one leaves a disk that is the old one or the new one for each
    /// write (here: each whole write is one `write_at`, so before or after).
    #[test]
    fn a_cut_anywhere_leaves_the_old_disk_or_the_new_one() {
        let steps: Vec<(usize, Vec<u8>)> = vec![
            (4 * BAND + 17, vec![0x31; 200]),     // new band
            (BAND - 50, vec![0x32; 100]),         // across a mapped and a new band
            (5, vec![0x33; 9]),                   // in place
            (7 * BAND + 1, vec![0x34; BAND - 1]), // new, the last band
        ];
        let start = model(8, &[1]);
        for mode in [CutMode::Fail, CutMode::DropSilently, CutMode::TearSector] {
            let mut states = vec![start.clone()];
            for (at, data) in &steps {
                let mut next = states.last().unwrap().clone();
                next[*at..*at + data.len()].copy_from_slice(data);
                states.push(next);
            }
            let mut run = |target: Arc<dyn BlockTarget>| -> Result<()> {
                let t = SparseImageTarget::new(target)?;
                for (at, data) in &steps {
                    t.write_at(*at as u64, data)?;
                    t.flush()?;
                }
                Ok(())
            };
            let cuts = run_crash_cuts(
                mode,
                &mut || build(8, &[1]),
                &mut run,
                &mut |_after, image| {
                    // The image must open, and read as one of the states,
                    // or, for the one write cut in the middle (a write that
                    // spans bands), the old state with a prefix of it.
                    let disk = reader_view(image).map_err(|e| e.to_string())?;
                    // Judge by the last step that fully shows.
                    let ok = states.contains(&disk)
                        || steps.iter().enumerate().any(|(i, (at, data))| {
                            // A write of several bands is several writes.
                            let mut part = states[i].clone();
                            let mut matched = false;
                            for cut in 0..=data.len() {
                                part[*at..*at + cut].copy_from_slice(&data[..cut]);
                                if part == disk {
                                    matched = true;
                                    break;
                                }
                            }
                            matched
                        });
                    if ok {
                        Ok(())
                    } else {
                        Err("the disk is neither an old state nor a new one".into())
                    }
                },
            )
            .unwrap();
            assert!(cuts.is_clean(), "{mode:?}: {cuts}");
            assert!(cuts.writes >= 8, "{}", cuts.writes);
        }
        let _ = CutDevice::counting;
    }
}

#[cfg(test)]
#[allow(clippy::print_stderr)]
mod outside {
    //! The images of an outside tool, written and handed back to it.

    use super::*;
    use atlas_fs_core::io::file::FileTarget;

    /// `Y4_F6_SPARSE_IN` is an image made by `fstool`, `Y4_F6_SPARSE_OUT` the
    /// path of the copy to write; the disk it should now show is written
    /// beside it as `<out>.expect.raw`.
    #[test]
    #[ignore = "needs an image made by fstool"]
    fn outside_image() {
        let from = std::env::var("Y4_F6_SPARSE_IN").unwrap();
        let out = std::path::PathBuf::from(std::env::var("Y4_F6_SPARSE_OUT").unwrap());
        std::fs::copy(from, &out).unwrap();
        let t = SparseImageTarget::new(Arc::new(FileTarget::open(&out).unwrap())).unwrap();
        let len = t.len();
        let mut want = vec![0u8; usize::try_from(len).unwrap()];
        t.read_at(0, &mut want).unwrap();
        let mut seed = 0x9E37_79B9u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for round in 0..5 {
            for _ in 0..60 {
                let at = u64::from(next()) % (len - 9000);
                let n = 1 + (next() % 8000) as usize;
                let zero = next() % 9 == 0;
                let data: Vec<u8> = (0..n)
                    .map(|_| if zero { 0 } else { (next() >> 7) as u8 })
                    .collect();
                t.write_at(at, &data).unwrap();
                want[usize::try_from(at).unwrap()..][..n].copy_from_slice(&data);
            }
            if round == 2 {
                let data = vec![0xABu8; 3 << 20];
                t.write_at(1 << 20, &data).unwrap();
                want[1 << 20..][..data.len()].copy_from_slice(&data);
            }
            t.flush().unwrap();
        }
        drop(t);
        let mut raw = out.clone().into_os_string();
        raw.push(".expect.raw");
        std::fs::write(raw, &want).unwrap();
        eprintln!(
            "{} bytes, file now {}",
            len,
            std::fs::metadata(&out).unwrap().len()
        );
    }
}
