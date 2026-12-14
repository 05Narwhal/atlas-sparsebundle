// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The sparse bundle writer on hostile band files: the input makes a bundle (a few bands with
//! whatever bytes the input gives them, some missing, one longer than the band), the writer applies
//! writes taken from the input's tail, and a fresh reader must show exactly what the model says.
#![no_main]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_sparsebundle::sparsebundle::{SparseBundleSource, SparseBundleTarget};
use libfuzzer_sys::fuzz_target;

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const BAND: usize = 4096;

fn plist(bands: usize) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\
         <key>diskimage-bundle-type</key><string>com.apple.diskimage.sparsebundle</string>\
         <key>bundle-backingstore-version</key><integer>1</integer>\
         <key>band-size</key><integer>{BAND}</integer><key>size</key><integer>{}</integer></dict></plist>",
        bands * BAND
    )
}

fuzz_target!(|data: &[u8]| {
    let Some((&head, rest)) = data.split_first() else {
        return;
    };
    let bands = 1 + usize::from(head) % 8;
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir: PathBuf = std::env::temp_dir().join(format!("sbfuzz-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("bands")).expect("a folder");
    let info = plist(bands);
    fs::write(dir.join("Info.plist"), &info).unwrap();
    fs::write(dir.join("Info.bckup"), &info).unwrap();
    fs::write(dir.join("token"), b"").unwrap();
    // Band files from the input: (band, length, fill) triples; a band the input skips stays missing.
    let (files, tail) = rest.split_at(rest.len().min(24));
    for t in files.chunks_exact(3) {
        let band = usize::from(t[0]) % bands;
        let len = usize::from(t[1]) * 24 + usize::from(t[2] % 64); // up to about 6 KiB: some past the band
        let bytes: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(t[2])).collect();
        fs::write(dir.join("bands").join(format!("{band:x}")), bytes).unwrap();
    }
    let result = (|| {
        let Ok(source) = SparseBundleSource::new(&dir) else {
            return;
        };
        let len = source.len() as usize;
        let mut model = vec![0u8; len];
        if source.read_at(0, &mut model).is_err() {
            return;
        }
        drop(source);
        let Ok(target) = SparseBundleTarget::new(&dir) else {
            return;
        };
        for t in tail.chunks_exact(6) {
            let at = (usize::from(u16::from_be_bytes([t[0], t[1]])) * 7 + usize::from(t[2])) % len;
            let count = (usize::from(u16::from_be_bytes([t[3], t[4]])) % 9000).min(len - at);
            if count == 0 {
                continue;
            }
            let bytes = vec![t[5]; count];
            if target.write_at(at as u64, &bytes).is_err() {
                return;
            }
            model[at..at + count].copy_from_slice(&bytes);
        }
        if target.flush().is_err() {
            return;
        }
        drop(target);
        let fresh = SparseBundleSource::new(&dir).expect("a written bundle opens again");
        let mut got = vec![0u8; len];
        fresh.read_at(0, &mut got).expect("a written bundle reads");
        assert_eq!(got, model, "the bundle reads back what the model says");
    })();
    let _ = fs::remove_dir_all(&dir);
    result
});
