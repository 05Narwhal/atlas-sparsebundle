// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing a sparse bundle (Y4 F6).
//!
//! [`SparseBundleTarget`] presents the disk of a `.sparsebundle` folder and
//! lets a writer change it. Only band files are touched:
//!
//! - A write into a band that has a file goes into that file in place. A
//!   file shorter than the band is first made as long as the band (the new
//!   bytes are zeros, which is how the reader already reads them).
//! - A write into a band with no file creates `bands/<hex>`, makes it as
//!   long as the band, then writes. A cut after the create leaves a band of
//!   zeros, which reads as the missing band did.
//! - A write of zeros into a band with no file creates nothing.
//!
//! `Info.plist`, `Info.bckup`, `token` and the folder itself are never
//! written: the image does not change size, so they have nothing to say.
//! An encrypted bundle (a `token` with content) is refused, as for reading.
//! Band files stay open (at most [`BAND_CACHE`]) with a share mode that lets
//! others read and not write, on Windows.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use atlas_fs_core::error::{Error, IoContext, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};
use atlas_fs_core::io::file::FileTarget;

use super::{BAND_CACHE, SparseBundleSource};

fn overflow() -> Error {
    Error::ReadOnly {
        reason: "a sparse bundle length overflows".into(),
    }
}

/// What the writer did to the band files, in order (tests only: the cut tests replay prefixes of it).
#[cfg(test)]
#[derive(Clone, Debug)]
pub(super) enum FileOp {
    /// A new band file made as long as the band.
    Create { index: u64, len: u64 },
    /// A band file made longer.
    SetLen { index: u64, len: u64 },
    /// Bytes written into a band file.
    Write {
        index: u64,
        within: u64,
        bytes: Vec<u8>,
    },
    /// The band file's data made durable.
    Sync { index: u64 },
}

/// A sparse bundle opened for writing.
pub struct SparseBundleTarget {
    bands_dir: PathBuf,
    band_size: u64,
    len: u64,
    /// Open band files, most recently used last.
    cache: Mutex<Vec<(u64, Arc<FileTarget>)>>,
    /// Bands written since their file was last synced. A band leaves the cache only
    /// after its file is synced, so lush reaches every band written.
    dirty: Mutex<BTreeSet<u64>>,
    /// Files synced, for the tests.
    #[cfg(test)]
    syncs: std::sync::atomic::AtomicUsize,
    /// The file operations so far, for the cut tests.
    #[cfg(test)]
    pub(super) log: Mutex<Vec<FileOp>>,
}

impl SparseBundleTarget {
    /// Says whether the bundle at `bundle` can be written, and why not
    /// (the reader's errors: encrypted, another version, a damaged list).
    /// Reads only.
    pub fn check(bundle: &Path) -> Result<()> {
        SparseBundleSource::new(bundle).map(|_| ())
    }

    /// Opens the bundle folder `bundle` for writing. Writes nothing.
    pub fn new(bundle: &Path) -> Result<Self> {
        let source = SparseBundleSource::new(bundle)?;
        Ok(Self {
            bands_dir: source.bands_dir,
            band_size: source.band_size,
            len: source.len,
            cache: Mutex::new(Vec::new()),
            dirty: Mutex::new(BTreeSet::new()),
            #[cfg(test)]
            syncs: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            log: Mutex::new(Vec::new()),
        })
    }

    fn cache(&self) -> MutexGuard<'_, Vec<(u64, Arc<FileTarget>)>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, index: u64) -> PathBuf {
        self.bands_dir.join(format!("{index:x}"))
    }

    fn dirty(&self) -> MutexGuard<'_, BTreeSet<u64>> {
        self.dirty.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes the data of band index's file durable.
    fn sync(&self, index: u64, file: &FileTarget) -> Result<()> {
        #[cfg(test)]
        self.syncs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        file.flush()?;
        #[cfg(test)]
        self.record(FileOp::Sync { index });
        let _ = index;
        Ok(())
    }

    #[cfg(test)]
    fn record(&self, op: FileOp) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(op);
    }

    fn remember(&self, index: u64, file: &Arc<FileTarget>) -> Result<()> {
        let evicted = {
            let mut cache = self.cache();
            if cache.iter().any(|(i, _)| *i == index) {
                return Ok(());
            }
            let evicted = if cache.len() >= BAND_CACHE {
                Some(cache.remove(0))
            } else {
                None
            };
            cache.push((index, file.clone()));
            evicted
        };
        // A band written and then forgotten would be missed by `flush`: sync it now.
        if let Some((old, file)) = evicted
            && self.dirty().remove(&old)
        {
            self.sync(old, &file)?;
        }
        Ok(())
    }

    /// The open file of band `index`: `None` when there is none and
    /// `create` is false. With `create` a missing file is made, as long as
    /// the band.
    fn band(&self, index: u64, create: bool) -> Result<Option<Arc<FileTarget>>> {
        {
            let mut cache = self.cache();
            if let Some(at) = cache.iter().position(|(i, _)| *i == index) {
                let entry = cache.remove(at);
                let file = entry.1.clone();
                cache.push(entry);
                return Ok(Some(file));
            }
        }
        let path = self.path(index);
        let file = match FileTarget::open(&path) {
            Ok(file) => file,
            Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                let context = |op| IoContext::Path {
                    op,
                    path: path.clone(),
                };
                let made = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| Error::io(context("creating"), e))?;
                made.set_len(self.band_size)
                    .map_err(|e| Error::io(context("resizing"), e))?;
                drop(made);
                #[cfg(test)]
                self.record(FileOp::Create {
                    index,
                    len: self.band_size,
                });
                FileTarget::open(&path)?
            }
            Err(e) => return Err(e),
        };
        let file = Arc::new(file);
        self.remember(index, &file)?;
        Ok(Some(file))
    }

    /// Walks `len` bytes from `offset` band by band: `each(band index,
    /// offset inside the band, offset in the caller's buffer, byte count)`.
    fn each_band(
        &self,
        offset: u64,
        len: usize,
        each: &mut dyn FnMut(u64, u64, usize, usize) -> Result<()>,
    ) -> Result<()> {
        check_range(offset, len, self.len)?;
        let oob = || Error::OutOfBounds {
            offset,
            len: len as u64,
            size: self.len,
        };
        let mut pos = offset;
        let mut done = 0usize;
        // Each pass takes at least one byte: `within < band_size`.
        while done < len {
            let index = pos.checked_div(self.band_size).ok_or_else(oob)?;
            let within = pos.checked_rem(self.band_size).ok_or_else(oob)?;
            let room = self.band_size.checked_sub(within).ok_or_else(oob)?;
            let left = len.checked_sub(done).ok_or_else(oob)?;
            let n = usize::try_from(room).map_or(left, |room| room.min(left));
            each(index, within, done, n)?;
            pos = pos.checked_add(n as u64).ok_or_else(oob)?;
            done = done.checked_add(n).ok_or_else(oob)?;
        }
        Ok(())
    }
}

impl BlockSource for SparseBundleTarget {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let total = buf.len();
        self.each_band(offset, total, &mut |index, within, start, n| {
            let end = start.checked_add(n).ok_or_else(overflow)?;
            let chunk = buf.get_mut(start..end).ok_or_else(overflow)?;
            match self.band(index, false)? {
                None => chunk.fill(0),
                Some(file) => {
                    // A band file shorter than the band reads zeros after its end.
                    let avail = usize::try_from(file.len().saturating_sub(within))
                        .map_or(n, |avail| avail.min(n));
                    let (data, zeros) = chunk.split_at_mut_checked(avail).ok_or_else(overflow)?;
                    if !data.is_empty() {
                        file.read_at(within, data)?;
                    }
                    zeros.fill(0);
                }
            }
            Ok(())
        })
    }
}

impl BlockTarget for SparseBundleTarget {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.each_band(offset, buf.len(), &mut |index, within, start, n| {
            let end = start.checked_add(n).ok_or_else(overflow)?;
            let piece = buf.get(start..end).ok_or_else(overflow)?;
            let zeros = piece.iter().all(|b| *b == 0);
            let Some(file) = self.band(index, !zeros)? else {
                // No file and nothing to write: the band reads as zeros.
                return Ok(());
            };
            let needed = within.checked_add(n as u64).ok_or_else(overflow)?;
            if file.len() < needed {
                file.set_len(self.band_size.max(needed))?;
                #[cfg(test)]
                self.record(FileOp::SetLen {
                    index,
                    len: self.band_size.max(needed),
                });
            }
            file.write_at(within, piece)?;
            #[cfg(test)]
            self.record(FileOp::Write {
                index,
                within,
                bytes: piece.to_vec(),
            });
            self.dirty().insert(index);
            Ok(())
        })
    }

    fn flush(&self) -> Result<()> {
        let dirty = std::mem::take(&mut *self.dirty());
        let files: Vec<(u64, Arc<FileTarget>)> = self
            .cache()
            .iter()
            .filter(|(i, _)| dirty.contains(i))
            .cloned()
            .collect();
        for (index, file) in files {
            if let Err(e) = self.sync(index, &file) {
                self.dirty().insert(index);
                return Err(e);
            }
        }
        // Creating a file changes its folder, not the file.
        sync_dir(&self.bands_dir)
    }
}

/// Makes the new directory entries of `dir` durable where the host lets a
/// folder be flushed (Unix); elsewhere the file flushes stand.
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let handle = std::fs::File::open(dir).map_err(|e| {
            Error::io(
                IoContext::Path {
                    op: "opening",
                    path: dir.to_path_buf(),
                },
                e,
            )
        })?;
        handle.sync_all().map_err(|e| {
            Error::io(
                IoContext::Path {
                    op: "flushing",
                    path: dir.to_path_buf(),
                },
                e,
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::sparsebundle::tests::plist_xml;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    const BAND: usize = 4096;

    struct Temp(PathBuf);

    impl Temp {
        /// A bundle of `bands` bands of 4096 bytes.
        fn bundle(bands: usize) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "disk-atlas-sparsebundle-write-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(path.join("bands")).unwrap();
            let info = plist_xml(&[
                (
                    "diskimage-bundle-type",
                    "<string>com.apple.diskimage.sparsebundle</string>",
                ),
                ("bundle-backingstore-version", "<integer>1</integer>"),
                ("band-size", &format!("<integer>{BAND}</integer>")),
                ("size", &format!("<integer>{}</integer>", bands * BAND)),
            ]);
            fs::write(path.join("Info.plist"), &info).unwrap();
            fs::write(path.join("Info.bckup"), &info).unwrap();
            fs::write(path.join("token"), b"").unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed >> 33
    }

    fn all(target: &dyn BlockSource) -> Vec<u8> {
        let mut buf = vec![0u8; target.len() as usize];
        target.read_at(0, &mut buf).unwrap();
        buf
    }

    fn reader_view(path: &Path) -> Vec<u8> {
        all(&SparseBundleSource::new(path).unwrap())
    }

    /// Every file of the bundle folder except `bands`, by name and bytes.
    fn others(path: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = fs::read_dir(path)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name() != "bands")
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn writes_create_and_change_band_files_and_nothing_else() {
        let temp = Temp::bundle(20);
        fs::write(temp.0.join("bands/2"), vec![0x42u8; BAND]).unwrap();
        // A short band file, as an interrupted copy leaves.
        fs::write(temp.0.join("bands/a"), vec![0x43u8; 100]).unwrap();
        let before = others(&temp.0);
        let t = SparseBundleTarget::new(&temp.0).unwrap();
        let mut want = reader_view(&temp.0);
        let mut seed = 5u64;
        for round in 0..300 {
            let at = lcg(&mut seed) as usize % (want.len() - 1);
            let len = 1 + lcg(&mut seed) as usize % 9000.min(want.len() - at);
            let zero = round % 6 == 0;
            let data: Vec<u8> = (0..len)
                .map(|_| if zero { 0 } else { lcg(&mut seed) as u8 })
                .collect();
            t.write_at(at as u64, &data).unwrap();
            want[at..at + len].copy_from_slice(&data);
        }
        t.flush().unwrap();
        assert_eq!(all(&t), want);
        assert_eq!(reader_view(&temp.0), want);
        assert_eq!(others(&temp.0), before);
        // A band file is a band long (or what it was, when longer).
        for entry in fs::read_dir(temp.0.join("bands")).unwrap() {
            assert!(entry.unwrap().metadata().unwrap().len() >= BAND as u64);
        }
    }

    #[test]
    fn zeros_into_a_band_with_no_file_create_nothing() {
        let temp = Temp::bundle(8);
        let t = SparseBundleTarget::new(&temp.0).unwrap();
        t.write_at(3 * BAND as u64 + 5, &[0u8; 2000]).unwrap();
        assert_eq!(fs::read_dir(temp.0.join("bands")).unwrap().count(), 0);
        t.write_at(3 * BAND as u64 + 5, &[1u8; 20]).unwrap();
        assert!(temp.0.join("bands/3").exists());
    }

    #[test]
    fn flush_reaches_a_band_that_fell_out_of_the_cache() {
        let temp = Temp::bundle(200);
        let t = SparseBundleTarget::new(&temp.0).unwrap();
        // 150 bands written: far more than the cache holds, no flush yet.
        for band in 0..150u64 {
            t.write_at(band * BAND as u64 + 1, &[1u8; 8]).unwrap();
        }
        let evicted = t.syncs.load(std::sync::atomic::Ordering::SeqCst);
        assert!(evicted >= 150 - BAND_CACHE, "{evicted}");
        t.flush().unwrap();
        // Every band written was synced once: on eviction or by the flush.
        assert_eq!(t.syncs.load(std::sync::atomic::Ordering::SeqCst), 150);
        assert!(t.dirty().is_empty());
        // Nothing is synced twice, and a flush with nothing to do syncs nothing.
        t.flush().unwrap();
        assert_eq!(t.syncs.load(std::sync::atomic::Ordering::SeqCst), 150);
    }

    #[test]
    fn bands_are_named_in_hex() {
        let temp = Temp::bundle(40);
        let t = SparseBundleTarget::new(&temp.0).unwrap();
        t.write_at(31 * BAND as u64, &[9u8; 4]).unwrap();
        t.write_at(16 * BAND as u64, &[9u8; 4]).unwrap();
        assert!(temp.0.join("bands/1f").exists());
        assert!(temp.0.join("bands/10").exists());
    }

    #[test]
    fn a_band_a_cut_left_empty_or_short_reads_as_it_did() {
        let temp = Temp::bundle(6);
        let t = SparseBundleTarget::new(&temp.0).unwrap();
        t.write_at(BAND as u64 + 3, &[7u8; 50]).unwrap();
        let good = reader_view(&temp.0);
        // After the create, before the length and the data.
        fs::write(temp.0.join("bands/4"), b"").unwrap();
        assert_eq!(reader_view(&temp.0), good);
        // After the length, before the data.
        fs::write(temp.0.join("bands/5"), vec![0u8; BAND]).unwrap();
        assert_eq!(reader_view(&temp.0), good);
        // A write into those bands works on what the cut left.
        drop(t);
        let t = SparseBundleTarget::new(&temp.0).unwrap();
        t.write_at(4 * BAND as u64, &[5u8; 10]).unwrap();
        t.write_at(3 * BAND as u64 + 4090, &[6u8; 6]).unwrap();
        let want = all(&t);
        assert_eq!(&want[4 * BAND..4 * BAND + 10], &[5u8; 10]);
        assert_eq!(reader_view(&temp.0), want);
    }

    #[test]
    fn what_is_refused_says_why_and_writes_nothing() {
        let temp = Temp::bundle(4);
        // Encrypted.
        fs::write(temp.0.join("token"), b"\x01").unwrap();
        let before = others(&temp.0);
        assert!(SparseBundleTarget::new(&temp.0).is_err());
        assert!(SparseBundleTarget::check(&temp.0).is_err());
        assert_eq!(others(&temp.0), before);
        fs::write(temp.0.join("token"), b"").unwrap();
        // No bundle, a file.
        assert!(SparseBundleTarget::new(&temp.0.join("nothing")).is_err());
        assert!(SparseBundleTarget::new(&temp.0.join("Info.plist")).is_err());
        // Out of range writes change nothing.
        let t = SparseBundleTarget::new(&temp.0).unwrap();
        assert!(t.write_at(4 * BAND as u64 - 1, &[1, 2]).is_err());
        assert!(t.write_at(u64::MAX - 1, &[1, 2]).is_err());
        assert_eq!(fs::read_dir(temp.0.join("bands")).unwrap().count(), 0);
        // A band file that is a folder fails the read and the write.
        fs::create_dir(temp.0.join("bands/1")).unwrap();
        let mut buf = [0u8; 4];
        assert!(t.read_at(BAND as u64, &mut buf).is_err());
        assert!(t.write_at(BAND as u64, &[1u8; 4]).is_err());
    }

    // ----- Crash cuts (Y4 Z, the release bar) ---------------------------------------------------
    //
    // The medium is a folder of files, so a power cut is a prefix of the file operations the writer
    // made (`FileOp`), with the three behaviours of `atlas_fs_core::testkit::CutMode` and one more
    // the file system really has: operations that were never synced may reach the disk in any
    // subset. The judge reads each state through a fresh `SparseBundleSource`: the bundle opens,
    // keeps its size, and every byte is one the disk held before or one a write of the session
    // put there. The state after every operation is exactly the model, and a band file whose
    // create was lost reads as zeros.

    use std::path::Path;

    use super::FileOp;
    use crate::sparsebundle::SparseBundleSource;

    fn copy_folder(from: &Path, to: &Path) {
        fs::create_dir_all(to.join("bands")).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_folder(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// Does `op` to the folder `dir`; a write to a band file that does not exist is lost (the file's
    /// create did not reach the disk). `torn`: only the first sector of a write lands.
    fn apply(dir: &Path, op: &FileOp, torn: bool) {
        use std::io::{Seek, SeekFrom, Write};
        let band = |index: u64| dir.join("bands").join(format!("{index:x}"));
        match op {
            FileOp::Create { index, len } => {
                if let Ok(file) = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(band(*index))
                {
                    file.set_len(*len).unwrap();
                }
            }
            FileOp::SetLen { index, len } => {
                if let Ok(file) = OpenOptions::new().write(true).open(band(*index)) {
                    file.set_len(*len).unwrap();
                }
            }
            FileOp::Write {
                index,
                within,
                bytes,
            } => {
                if let Ok(mut file) = OpenOptions::new().write(true).open(band(*index)) {
                    let n = if torn {
                        bytes.len().min(512)
                    } else {
                        bytes.len()
                    };
                    file.seek(SeekFrom::Start(*within)).unwrap();
                    file.write_all(&bytes[..n]).unwrap();
                }
            }
            FileOp::Sync { .. } => {}
        }
    }

    fn band_of(op: &FileOp) -> u64 {
        match op {
            FileOp::Create { index, .. }
            | FileOp::SetLen { index, .. }
            | FileOp::Write { index, .. }
            | FileOp::Sync { index } => *index,
        }
    }

    /// The bundle at `dir` read from the first byte to the last; the state is bad when it does not
    /// open, changed size, or holds a byte that neither the old disk nor a write of the session put there.
    fn judge(dir: &Path, old: &[u8], writes: &[(u64, Vec<u8>)]) -> std::result::Result<(), String> {
        let source = SparseBundleSource::new(dir).map_err(|e| format!("does not open: {e}"))?;
        if source.len() != old.len() as u64 {
            return Err(format!("size {} became {}", old.len(), source.len()));
        }
        let mut got = vec![0u8; old.len()];
        source
            .read_at(0, &mut got)
            .map_err(|e| format!("read: {e}"))?;
        for (p, &byte) in got.iter().enumerate() {
            if byte == old[p] {
                continue;
            }
            let from_a_write = writes.iter().any(|(at, data)| {
                let at = *at as usize;
                p >= at && p < at + data.len() && data[p - at] == byte
            });
            if !from_a_write {
                return Err(format!(
                    "byte {p} is {byte:#x}: neither old ({:#x}) nor written",
                    old[p]
                ));
            }
        }
        Ok(())
    }

    /// The judge can fail: a stray byte, a band file cut short of the band (reads as zeros, so only
    /// when the old bytes were not), and a missing `Info.plist` are all found.
    #[test]
    fn the_cut_judge_finds_a_byte_nobody_wrote_and_a_bundle_that_does_not_open() {
        let live = Temp::bundle(4);
        let target = SparseBundleTarget::new(&live.0).unwrap();
        target.write_at(0, &[0x11; 600]).unwrap();
        target.flush().unwrap();
        drop(target);
        let old = all(&SparseBundleSource::new(&live.0).unwrap());
        assert!(judge(&live.0, &old, &[]).is_ok());
        let band = live.0.join("bands").join("0");
        let mut bytes = fs::read(&band).unwrap();
        bytes[10] = 0x99;
        fs::write(&band, &bytes).unwrap();
        let err = judge(&live.0, &old, &[(0, vec![0x11; 600])]).unwrap_err();
        assert!(err.contains("neither old"), "{err}");
        fs::remove_file(live.0.join("Info.plist")).unwrap();
        fs::remove_file(live.0.join("Info.bckup")).unwrap();
        assert!(
            judge(&live.0, &old, &[])
                .unwrap_err()
                .contains("does not open")
        );
    }

    #[test]
    #[allow(clippy::print_stderr)]
    fn a_cut_between_any_two_file_operations_leaves_old_or_written_bytes() {
        let live = Temp::bundle(8);
        // A disk with some bands written and some missing.
        let mut seed = 5u64;
        let target = SparseBundleTarget::new(&live.0).unwrap();
        for (band, fill) in [(0u64, 0x11u8), (2, 0x22), (3, 0x33), (6, 0x66)] {
            let n = 1 + (lcg(&mut seed) as usize % (BAND - 1));
            target.write_at(band * BAND as u64, &vec![fill; n]).unwrap();
        }
        target.flush().unwrap();
        drop(target);
        let old = all(&SparseBundleSource::new(&live.0).unwrap());
        let start = Temp::bundle(8);
        fs::remove_dir_all(&start.0).unwrap();
        copy_folder(&live.0, &start.0);

        // The session: in place in an existing band, into a missing band, over two bands, zeros
        // into a missing band, a long write across four bands, and a flush.
        let session: Vec<(u64, Vec<u8>)> = vec![
            (100, vec![0xA1; 700]),
            (BAND as u64 + 50, vec![0xB2; 300]),
            (2 * BAND as u64 + 3000, vec![0xC3; 2000]),
            (4 * BAND as u64, vec![0u8; 512]),
            (5 * BAND as u64 + 1, vec![0xD4; 9000]),
            (7 * BAND as u64 + 4000, vec![0xE5; 96]),
        ];
        let target = SparseBundleTarget::new(&live.0).unwrap();
        for (at, data) in &session {
            target.write_at(*at, data).unwrap();
        }
        target.flush().unwrap();
        let log = target.log.lock().unwrap().clone();
        drop(target);
        assert!(
            log.len() > 12,
            "the session made {} file operations",
            log.len()
        );
        let mut model = old.clone();
        for (at, data) in &session {
            model[*at as usize..*at as usize + data.len()].copy_from_slice(data);
        }
        // All of it applied is exactly the model.
        let whole = Temp::bundle(8);
        fs::remove_dir_all(&whole.0).unwrap();
        copy_folder(&start.0, &whole.0);
        for op in &log {
            apply(&whole.0, op, false);
        }
        assert_eq!(all(&SparseBundleSource::new(&whole.0).unwrap()), model);

        let mut states = 0usize;
        let scratch = Temp::bundle(8);
        for k in 0..=log.len() {
            // Failing at k, dropping silently after k, tearing the k-th write: the first k operations
            // are applied (the torn one only in part); and three random subsets of the operations that
            // no later sync of their band made durable.
            let mut variants: Vec<Vec<(usize, bool)>> = Vec::new();
            variants.push((0..k).map(|i| (i, false)).collect());
            if k > 0 && matches!(log[k - 1], FileOp::Write { .. }) {
                variants.push((0..k).map(|i| (i, i + 1 == k)).collect());
            }
            for s in 0..3u64 {
                let mut rng = 0x9E37_79B9 ^ (k as u64 * 131 + s);
                let kept: Vec<(usize, bool)> = (0..k)
                    .filter(|&i| {
                        let pinned = log[i + 1..k].iter().any(|later| {
                            matches!(later, FileOp::Sync { .. })
                                && band_of(later) == band_of(&log[i])
                        });
                        pinned
                            || matches!(log[i], FileOp::Sync { .. })
                            || lcg(&mut rng).is_multiple_of(2)
                    })
                    .map(|i| (i, false))
                    .collect();
                variants.push(kept);
            }
            for variant in variants {
                fs::remove_dir_all(&scratch.0).unwrap();
                copy_folder(&start.0, &scratch.0);
                for &(i, torn) in &variant {
                    apply(&scratch.0, &log[i], torn);
                }
                judge(&scratch.0, &old, &session)
                    .unwrap_or_else(|e| panic!("a cut after {k} of {} operations: {e}", log.len()));
                states += 1;
            }
        }
        assert!(states > 60, "{states} states judged");
        eprintln!("{states} states of {} file operations judged", log.len());
    }
}

#[cfg(test)]
#[allow(clippy::print_stderr)]
mod outside {
    //! The bundle of an outside tool, written and handed back to it.

    use super::*;

    /// `Y4_F6_BUNDLE_IN` is a bundle made by `fstool`, `Y4_F6_BUNDLE_OUT` the
    /// folder of the copy to write; the disk it should now show is written
    /// beside it as `<out>.expect.raw`.
    #[test]
    #[ignore = "needs a bundle made by fstool"]
    fn outside_bundle() {
        fn copy_dir(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for e in std::fs::read_dir(from).unwrap() {
                let e = e.unwrap();
                let target = to.join(e.file_name());
                if e.file_type().unwrap().is_dir() {
                    copy_dir(&e.path(), &target);
                } else {
                    std::fs::copy(e.path(), target).unwrap();
                }
            }
        }
        let from = PathBuf::from(std::env::var("Y4_F6_BUNDLE_IN").unwrap());
        let out = PathBuf::from(std::env::var("Y4_F6_BUNDLE_OUT").unwrap());
        let _ = std::fs::remove_dir_all(&out);
        copy_dir(&from, &out);
        let t = SparseBundleTarget::new(&out).unwrap();
        let len = t.len();
        let mut want = vec![0u8; usize::try_from(len).unwrap()];
        t.read_at(0, &mut want).unwrap();
        let mut seed = 0x1234_5679u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..5 {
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
            t.flush().unwrap();
        }
        drop(t);
        let mut raw = out.clone().into_os_string();
        raw.push(".expect.raw");
        std::fs::write(raw, &want).unwrap();
    }
}
