// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes the sparse image writer: a header and table of any shape, then a
//! run of writes the input itself decides. Afterwards the file must still
//! open for reading and show every write.
//!
//! Input: the whole image file; the writes come from its last bytes.

#![no_main]

use std::collections::BTreeMap;
use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};
use atlas_sparsebundle::sparseimage::{SparseImageSource, SparseImageTarget};
use libfuzzer_sys::fuzz_target;

/// Most bytes a fuzzed header may claim in one band, so a write that
/// allocates stays cheap.
const MAX_BAND: u64 = 1 << 20;

fuzz_target!(|data: &[u8]| {
    let mem = Arc::new(MemTarget::new(data.to_vec()));
    let Ok(target) = SparseImageTarget::new(mem.clone()) else {
        return;
    };
    let band_sectors = data
        .get(8..12)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_be_bytes);
    if u64::from(band_sectors) * 512 > MAX_BAND {
        return;
    }
    let len = target.len();
    if len == 0 {
        return;
    }
    // The writes: (position, length, fill) triples from the input's tail.
    let tail = data.get(data.len().saturating_sub(48)..).unwrap_or_default();
    let mut model: BTreeMap<u64, u8> = BTreeMap::new();
    for t in tail.chunks_exact(6) {
        let at = (u64::from(u16::from_be_bytes([t[0], t[1]])) * 977 + u64::from(t[2])) % len;
        let n = (usize::from(u16::from_be_bytes([t[3], t[4]])) % 5000).min((len - at) as usize);
        let fill = t[5];
        if n == 0 {
            continue;
        }
        if target.write_at(at, &vec![fill; n]).is_err() {
            return;
        }
        for i in 0..n as u64 {
            model.insert(at + i, fill);
        }
    }
    if target.flush().is_err() {
        return;
    }
    // The bytes on file read, through a fresh reader, as the writer wrote.
    let bytes = mem.snapshot();
    let fresh = SparseImageSource::new(Arc::new(MemSource::new(bytes)))
        .expect("a written image opens again");
    let mut one = [0u8; 1];
    for (at, want) in model.iter().step_by(7) {
        fresh.read_at(*at, &mut one).expect("a written byte reads");
        assert_eq!(one[0], *want, "byte {at}");
    }
});
