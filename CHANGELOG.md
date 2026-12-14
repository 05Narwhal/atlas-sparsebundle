# Changelog

## 26.1.1-a

- Licence: MPL-2.0. The releases up to 26.0.x were published under MIT OR Apache-2.0 and keep that licence; the version moves to 26.1.1-a so the new licence is on crates.io.
- New: `sparseimage::SparseImageTarget` and `sparsebundle::SparseBundleTarget`, writable targets (bands in place, new bands with the table entry last).
- Changed: an empty `token` file no longer marks a sparse bundle as encrypted (`hdiutil` makes bundles with one); only a `token` with content does.
- Changed: a sparse image may end up to one band past its last mapped slot (a cut-off save), unless its table is full.
## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

- Initial release, extracted from Disk Atlas.
