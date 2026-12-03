// This file is part of midnight-zk.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: MIT OR Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Native, read-only mapped storage for proving-key polynomial columns.
//!
//! The mapping owns live field values through checked offsets and lengths.
//! Files are anonymous temporaries with physical backing reserved before mmap,
//! so a full disk yields an I/O error rather than a later page-fault SIGBUS.
//!
//! This module is only compiled for native builds with `disk-spill` enabled.

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
use std::io::Write;
use std::{io, marker::PhantomData, sync::Arc};

use crate::poly::{polynomial_views, Polynomial, PolynomialRead, PolynomialView};

/// One polynomial backed by a read-only mmap. Offsets are stored instead of
/// raw pointers, so moving or cloning this value cannot invalidate anything.
#[derive(Clone)]
struct MappedPolynomial<F, B> {
    mmap: Arc<memmap2::Mmap>,
    offset: usize,
    len: usize,
    _marker: PhantomData<(F, B)>,
}

impl<F, B> PolynomialRead<F> for MappedPolynomial<F, B> {
    type Basis = B;

    fn values(&self) -> &[F] {
        // SAFETY: `spill_iter_to_disk` sizes and aligns the mapping, writes a
        // live `F` to every element with `ptr::write`, and constructs offsets
        // wholly inside it. The Arc keeps the mapping alive and read-only.
        #[allow(unsafe_code)]
        unsafe {
            std::slice::from_raw_parts(self.mmap.as_ptr().add(self.offset) as *const F, self.len)
        }
    }
}

/// Read-only batch of polynomials backed by a mapped tempfile.
///
/// The struct holds mapped polynomial descriptors (`Arc<Mmap>` + offset +
/// length). The file descriptor used to create the mapping is closed before
/// this value is returned; the tempfile itself is unnamed.
///
/// `Sync`/`Send`: the descriptors are read-only; the compiler derives these
/// traits from `F`, `B`, and `Mmap`.
pub(crate) struct MmappedPolys<F, B> {
    polys: Vec<MappedPolynomial<F, B>>,
    mmap_bytes: usize,
}

impl<F, B> std::fmt::Debug for MmappedPolys<F, B> {
    // Custom Debug so callers that hold `MmappedPolys` as a field of
    // a `derive(Debug)` struct compile. We deliberately do NOT print
    // the polynomial values — they live in mmap pages, printing them
    // would force the OS to read the entire file into RAM.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmappedPolys")
            .field("n_polys", &self.polys.len())
            .field("mmap_bytes", &self.mmap_bytes)
            .finish()
    }
}

impl<F, B> MmappedPolys<F, B> {
    pub(crate) fn column(&self, index: usize) -> &[F] {
        self.polys[index].values()
    }

    /// Borrow in the same concrete representation used for owned polynomials.
    pub(crate) fn views(&self) -> Vec<PolynomialView<'_, F, B>> {
        polynomial_views(&self.polys)
    }

    #[cfg(all(unix, feature = "bench-trace-phases"))]
    pub(super) fn limit_read_ahead(&self) -> io::Result<()> {
        self.advise_reads(memmap2::Advice::Random)
    }

    #[cfg(all(unix, feature = "bench-trace-phases"))]
    pub(super) fn advise_reads(&self, advice: memmap2::Advice) -> io::Result<()> {
        let mut previous = None;
        for column in &self.polys {
            let identity = Arc::as_ptr(&column.mmap);
            if previous != Some(identity) {
                column.mmap.advise(advice)?;
                previous = Some(identity);
            }
        }
        Ok(())
    }
}

/// Request-owned writable scratch backed by a reserved private spill file.
#[cfg(feature = "bench-trace-phases")]
pub(super) struct MappedScratch<F> {
    mmap: memmap2::MmapMut,
    file: std::fs::File,
    base: *mut F,
    elements: usize,
}

#[cfg(feature = "bench-trace-phases")]
impl<F: Copy> MappedScratch<F> {
    pub(super) fn new(
        spill_dir: Option<&std::path::Path>,
        elements: usize,
        initial: F,
    ) -> io::Result<Self> {
        Self::from_indexed(spill_dir, elements, |_| initial, None)
    }

    fn from_indexed(
        spill_dir: Option<&std::path::Path>,
        elements: usize,
        mut value_at: impl FnMut(usize) -> F,
        reclaim_window: Option<std::num::NonZeroUsize>,
    ) -> io::Result<Self> {
        let bytes = elements
            .checked_mul(std::mem::size_of::<F>())
            .filter(|bytes| *bytes > 0)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid mapped scratch size")
            })?;
        if bytes > isize::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mapped scratch is too large",
            ));
        }
        let mut file = make_tempfile(spill_dir)?;
        reserve_spill_file(&mut file, bytes)?;
        // SAFETY: the file is exclusively owned and has exactly `bytes` bytes.
        #[allow(unsafe_code)]
        let mut mmap = unsafe { memmap2::MmapOptions::new().len(bytes).map_mut(&file)? };
        let base = mmap.as_mut_ptr().cast::<F>();
        if !base.is_aligned() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mapped scratch is misaligned",
            ));
        }
        let window = reclaim_window.map_or(elements, std::num::NonZeroUsize::get);
        for start in (0..elements).step_by(window) {
            let end = start + window.min(elements - start);
            for index in start..end {
                // SAFETY: the mapped file covers every element. This writes
                // each live value before any typed destination slice exists.
                #[allow(unsafe_code)]
                unsafe {
                    base.add(index).write(value_at(index));
                }
            }
            #[cfg(unix)]
            if reclaim_window.is_some() {
                let element_bytes = std::mem::size_of::<F>();
                reclaim_spill_pages(
                    &file,
                    &mmap,
                    start * element_bytes,
                    (end - start) * element_bytes,
                )?;
            }
        }
        Ok(Self {
            mmap,
            file,
            base,
            elements,
        })
    }

    pub(super) fn values_mut(&mut self) -> &mut [F] {
        // SAFETY: checked bounds and alignment cover exactly the live values
        // written at construction. The unique borrow prevents aliasing.
        #[allow(unsafe_code)]
        unsafe {
            std::slice::from_raw_parts_mut(self.base, self.elements)
        }
    }

    #[cfg(unix)]
    pub(super) fn reclaim_written_window(&mut self, start: usize, end: usize) -> io::Result<()> {
        assert!(start <= end && end <= self.elements);
        let element_bytes = std::mem::size_of::<F>();
        reclaim_spill_pages(
            &self.file,
            &self.mmap,
            start * element_bytes,
            (end - start) * element_bytes,
        )
    }

    fn into_mapped_column<B>(self) -> io::Result<MappedPolynomial<F, B>> {
        #[cfg(unix)]
        if std::env::var("MIDNIGHT_BENCH_RECLAIM_SPILL_PAGES").as_deref() == Ok("1") {
            reclaim_spill_pages(
                &self.file,
                &self.mmap,
                0,
                self.elements * std::mem::size_of::<F>(),
            )?;
        } else {
            self.mmap.flush()?;
        }
        #[cfg(not(unix))]
        {
            let _ = &self.file;
            self.mmap.flush()?;
        }
        Ok(MappedPolynomial {
            mmap: Arc::new(self.mmap.make_read_only()?),
            offset: 0,
            len: self.elements,
            _marker: PhantomData,
        })
    }
}

#[cfg(all(unix, feature = "bench-trace-phases"))]
pub(super) fn spill_segmented_cosets<F, P>(
    spill_dir: Option<&std::path::Path>,
    inputs: &[P],
    domain: &crate::poly::EvaluationDomain<F>,
    residue_storage: crate::config::FixedCosetResidueStorage,
    transforms: &mut crate::poly::FixedCosetTransforms,
) -> io::Result<MmappedPolys<F, crate::poly::ExtendedLagrangeCoeff>>
where
    F: ff::WithSmallOrderMulGroup<3>,
    P: PolynomialRead<F, Basis = crate::poly::Coeff>,
{
    use crate::config::FixedCosetResidueStorage;

    let residue_len = 1usize << transforms.report.residue_k;
    let extended_len = domain.extended_len();
    let residue_count = extended_len / residue_len;
    let element_bytes = std::num::NonZeroUsize::new(std::mem::size_of::<F>())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty coset element"))?
        .get();
    let mmap_bytes = extended_len
        .checked_mul(element_bytes)
        .and_then(|bytes| bytes.checked_mul(inputs.len()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "coset spill size overflows"))?;
    let window = std::num::NonZeroUsize::new((8 * 1024 * 1024 / element_bytes).max(1));
    let mut polys = Vec::with_capacity(inputs.len());
    let interleave = |views: &[PolynomialView<'_, F, crate::poly::ExtendedLagrangeCoeff>]| {
        MappedScratch::from_indexed(
            spill_dir,
            extended_len,
            |index| views[index % residue_count][index / residue_count],
            window,
        )?
        .into_mapped_column()
    };
    for input in inputs {
        let coefficients = input.values();
        let residues = (0..residue_count)
            .map(|residue| domain.extended_coset_residue(coefficients, residue, transforms));
        let column = match residue_storage {
            FixedCosetResidueStorage::Spill => {
                let residues = spill_iter_to_disk(spill_dir, residues, residue_count, residue_len)?;
                interleave(&residues.views())?
            }
            FixedCosetResidueStorage::Heap => {
                // Retain only the current column's residues. Interleaving writes
                // the final mapping once, with the same bounded reclaim window.
                let residues: Vec<_> = residues.collect();
                interleave(&polynomial_views(&residues))?
            }
        };
        polys.push(column);
    }
    if std::env::var("MIDNIGHT_BENCH_TRACE_SPILL_BYTES").as_deref() == Ok("1") {
        eprintln!("Midnight spill file: bytes={mmap_bytes}");
    }
    Ok(MmappedPolys { polys, mmap_bytes })
}

/// Build one extended coset at a time directly in its final spill mapping.
#[cfg(feature = "bench-trace-phases")]
pub(super) fn spill_transform_into<F, P, T>(
    spill_dir: Option<&std::path::Path>,
    inputs: &[P],
    base_elements: usize,
    elements: usize,
    zero: F,
    transform: T,
) -> io::Result<MmappedPolys<F, crate::poly::ExtendedLagrangeCoeff>>
where
    F: Copy,
    P: PolynomialRead<F, Basis = crate::poly::Coeff>,
    T: Fn(&mut [F]),
{
    let column_bytes = elements
        .checked_mul(std::mem::size_of::<F>())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "coset size overflows"))?;
    let mmap_bytes = column_bytes
        .checked_mul(inputs.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "coset spill size overflows"))?;
    let mut polys = Vec::with_capacity(inputs.len());
    for input in inputs {
        let coefficients = input.values();
        if coefficients.len() != base_elements || base_elements > elements {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "coset coefficient length does not match domain",
            ));
        }
        let mut scratch = MappedScratch::new(spill_dir, elements, zero)?;
        scratch.values_mut()[..base_elements].copy_from_slice(coefficients);
        transform(scratch.values_mut());
        polys.push(scratch.into_mapped_column()?);
    }
    if std::env::var("MIDNIGHT_BENCH_TRACE_SPILL_BYTES").as_deref() == Ok("1") {
        eprintln!("Midnight spill file: bytes={mmap_bytes}");
    }
    Ok(MmappedPolys { polys, mmap_bytes })
}

/// Open an anonymous temporary file in the caller-selected directory.
fn make_tempfile(spill_dir: Option<&std::path::Path>) -> io::Result<std::fs::File> {
    // The error names the operation and the directory. Without that a caller
    // sees "No such file or directory" for a file that was never meant to
    // exist, and a proof server turns a misconfigured spill volume into a
    // client error blaming the request.
    match spill_dir {
        Some(dir) => tempfile::tempfile_in(dir).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("create spill temp file in {}: {e}", dir.display()),
            )
        }),
        None => tempfile::tempfile().map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("create spill temp file in the OS temp dir: {e}"),
            )
        }),
    }
}

/// Whether a preallocation error means "this filesystem cannot preallocate"
/// rather than "there is no room".
///
/// `posix_fallocate` and `F_PREALLOCATE` are not universally implemented:
/// musl, ZFS, NFS and many FUSE filesystems reject them outright. Treating
/// that as fatal made the whole key load fail on hosts with plenty of free
/// space — a portability failure reported as a resource failure. Out of space
/// is different in kind and still fails: falling back there would write the
/// zero-fill until the volume filled, which is the SIGBUS this function
/// exists to prevent, only later.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn preallocation_unsupported(errno: i32) -> bool {
    matches!(
        errno,
        libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL | libc::ENOTTY | libc::EPERM
    )
}

/// Write the whole file out in zeroed blocks.
///
/// Portable and intentionally slower: every block is written, so an allocation
/// failure surfaces as an `io::Error` here rather than as a SIGBUS when the
/// mapping is later faulted in. This is the only path on platforms without a
/// preallocation syscall, and the fallback on platforms whose filesystem
/// refuses one.
fn zero_fill_spill_file(file: &mut std::fs::File, total_bytes: usize) -> io::Result<()> {
    use io::Write as _;

    // A `static`, not a `const`: a const of this size is materialised at each
    // use site (clippy's `large_const_arrays`), and one shared zero page-run is
    // exactly what a zero-fill wants.
    static ZERO_BLOCK: [u8; 1024 * 1024] = [0; 1024 * 1024];
    file.set_len(0)?;
    let mut remaining = total_bytes;
    while remaining != 0 {
        let n = remaining.min(ZERO_BLOCK.len());
        file.write_all(&ZERO_BLOCK[..n])?;
        remaining -= n;
    }
    file.flush()?;
    Ok(())
}

/// Ensure the spill has real backing store before a writable mapping can
/// fault pages in. Merely extending the file can create a sparse file; on a
/// full volume, writing that mapping may then terminate the process with
/// SIGBUS instead of returning an `io::Error`.
fn reserve_spill_file(file: &mut std::fs::File, total_bytes: usize) -> io::Result<()> {
    let file_len = u64::try_from(total_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "spill is too large"))?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        let allocation_len = libc::off_t::try_from(total_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "spill is too large for off_t")
        })?;
        #[cfg(all(target_os = "android", feature = "bench-trace-phases"))]
        if let Ok(reserve) = std::env::var("MIDNIGHT_BENCH_MIN_FREE_STORAGE_BYTES") {
            let reserve = reserve.parse::<u64>().map_err(io::Error::other)?;
            let mut volume = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // SAFETY: the open spill file supplies a valid descriptor and
            // fstatvfs initializes the writable struct on success.
            #[allow(unsafe_code)]
            let volume = unsafe {
                if libc::fstatvfs(file.as_raw_fd(), volume.as_mut_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                volume.assume_init()
            };
            let available = u64::from(volume.f_bavail).saturating_mul(volume.f_frsize);
            if available.saturating_sub(file_len) < reserve {
                eprintln!(
                    "midnight_bench_storage_guard=available:{available},requested:{file_len},reserve:{reserve}"
                );
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "prover spill allocation would cross the free-storage floor",
                ));
            }
        }
        // SAFETY: `file` owns a valid descriptor and the offset/length are
        // checked representations. `posix_fallocate` does not access Rust
        // memory and returns an errno value directly.
        #[allow(unsafe_code)]
        let status = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, allocation_len) };
        if status != 0 {
            if preallocation_unsupported(status) {
                tracing::debug!(
                    errno = status,
                    "posix_fallocate is unsupported on this filesystem; zero-filling the spill"
                );
                return zero_fill_spill_file(file, total_bytes);
            }
            return Err(io::Error::from_raw_os_error(status));
        }
        file.set_len(file_len)?;
        Ok(())
    }

    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;

        let allocation_len = libc::off_t::try_from(total_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "spill is too large for off_t")
        })?;
        let mut store = libc::fstore_t {
            // Require the contiguous attempt to be all-or-nothing. APFS may
            // otherwise report success after reserving only the largest
            // contiguous extent, which is insufficient for SIGBUS safety.
            fst_flags: libc::F_ALLOCATECONTIG | libc::F_ALLOCATEALL,
            fst_posmode: libc::F_PEOFPOSMODE,
            fst_offset: 0,
            fst_length: allocation_len,
            fst_bytesalloc: 0,
        };
        // Prefer one contiguous allocation, then accept any complete physical
        // allocation. Both attempts are all-or-nothing.
        // SAFETY: `store` is a valid writable `fstore_t` for the duration of
        // both calls and `file` owns a valid descriptor.
        #[allow(unsafe_code)]
        let mut status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
        if status == -1 {
            store.fst_flags = libc::F_ALLOCATEALL;
            #[allow(unsafe_code)]
            {
                status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
            }
        }
        if status == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error().is_some_and(preallocation_unsupported) {
                tracing::debug!(
                    errno = err.raw_os_error(),
                    "F_PREALLOCATE is unsupported on this filesystem; zero-filling the spill"
                );
                return zero_fill_spill_file(file, total_bytes);
            }
            return Err(err);
        }
        if store.fst_bytesalloc < allocation_len {
            // A short reservation is a space problem, not a support problem:
            // both `F_PREALLOCATE` attempts above are all-or-nothing, so
            // reaching here means the volume could not give us the extents.
            // Zero-filling would only discover the same shortage later, from
            // inside a mapping.
            return Err(io::Error::other(
                "filesystem did not reserve the complete spill",
            ));
        }
        file.set_len(file_len)?;
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = file_len;
        zero_fill_spill_file(file, total_bytes)
    }
}

/// Move each element of `polys` into a mutable file mapping, make the mapping
/// read-only, and return typed views over it.
///
/// The iterator MUST yield exactly `n_polys` values, each with
/// `values.len() == n_per_poly`. These invariants let the read-back
/// compute the i-th polynomial's offset as `i * n_per_poly` without
/// per-element headers; both are checked in release builds.
///
/// Peak transient heap stays at ~1 polynomial during the write — the
/// iterator yields owned `Polynomial<F, B>` values and each is
/// dropped immediately after its elements are copied into the mapping.
/// Constructing live values in the mapping avoids both allocator-forged
/// `Vec`s and assumptions about padding or a stable serialized layout.
///
/// # Errors
///
/// Returns an `io::Error` for invalid sizes or from tempfile/mmap operations.
pub(crate) fn spill_iter_to_disk<F, B, I>(
    spill_dir: Option<&std::path::Path>,
    polys: I,
    n_polys: usize,
    n_per_poly: usize,
) -> io::Result<MmappedPolys<F, B>>
where
    F: Copy,
    I: IntoIterator<Item = Polynomial<F, B>>,
{
    spill_try_iter_to_disk(
        spill_dir,
        polys.into_iter().map(Ok),
        n_polys,
        n_per_poly,
        |error| error,
    )
}

#[cfg(all(unix, feature = "bench-trace-phases"))]
fn reclaim_spill_pages(
    file: &std::fs::File,
    mmap: &memmap2::MmapMut,
    byte_offset: usize,
    byte_len: usize,
) -> io::Result<()> {
    mmap.flush_range(byte_offset, byte_len)?;
    // SAFETY: this is a checked, flushed range of an exclusive shared file
    // mapping. The writer has finished with the range and no slices or typed
    // views into the mapping exist. A later fault reads the same file bytes.
    #[allow(unsafe_code)]
    let result = unsafe {
        mmap.unchecked_advise_range(memmap2::UncheckedAdvice::DontNeed, byte_offset, byte_len)
    };
    if let Err(error) = result {
        tracing::debug!(%error, "spill mapping release hint was declined");
        return Ok(());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        if let (Ok(offset), Ok(len)) = (
            libc::off_t::try_from(byte_offset),
            libc::off_t::try_from(byte_len),
        ) {
            // SAFETY: the descriptor is live and the range has already been
            // flushed. Reclaim is advisory and can be declined.
            #[allow(unsafe_code)]
            let result = unsafe {
                libc::posix_fadvise(file.as_raw_fd(), offset, len, libc::POSIX_FADV_DONTNEED)
            };
            if result != 0 {
                tracing::debug!(result, "spill page-cache release hint was declined");
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = file;
    Ok(())
}

/// Map columns produced one at a time by a fallible decoder.
/// Apply the error mapper only to failures from the temporary backing.
pub(crate) fn spill_try_iter_to_disk<F, B, I>(
    spill_dir: Option<&std::path::Path>,
    polys: I,
    n_polys: usize,
    n_per_poly: usize,
    map_storage_error: impl Fn(io::Error) -> io::Error,
) -> io::Result<MmappedPolys<F, B>>
where
    F: Copy,
    I: IntoIterator<Item = io::Result<Polynomial<F, B>>>,
{
    let elem_size = std::mem::size_of::<F>();
    if elem_size == 0 || n_per_poly == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "spill requires non-empty rows of non-zero-sized elements",
        ));
    }

    let mut iter = polys.into_iter();
    let total_elems = n_polys.checked_mul(n_per_poly).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "spill element count overflows")
    })?;
    let total_bytes = total_elems
        .checked_mul(elem_size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "spill byte count overflows"))?;
    let mut tmp = make_tempfile(spill_dir).map_err(&map_storage_error)?;

    if total_bytes == 0 {
        if iter.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "spill iterator yielded more polynomials than promised",
            ));
        }
        return Ok(MmappedPolys {
            polys: Vec::new(),
            mmap_bytes: 0,
        });
    }

    reserve_spill_file(&mut tmp, total_bytes).map_err(&map_storage_error)?;
    // SAFETY: the file is exclusively owned and has exactly `total_bytes`.
    #[allow(unsafe_code)]
    let mut mmap = unsafe { memmap2::MmapOptions::new().len(total_bytes).map_mut(&tmp) }
        .map_err(&map_storage_error)?;
    let base_ptr = mmap.as_mut_ptr().cast::<F>();
    if !base_ptr.is_aligned() {
        return Err(map_storage_error(io::Error::new(
            io::ErrorKind::InvalidData,
            "spill mapping is misaligned for polynomial elements",
        )));
    }
    #[cfg(all(unix, feature = "bench-trace-phases"))]
    let reclaim_pages = std::env::var("MIDNIGHT_BENCH_RECLAIM_SPILL_PAGES").as_deref() == Ok("1");

    #[cfg(all(unix, feature = "bench-trace-phases"))]
    let write_window = if reclaim_pages
        && std::env::var("MIDNIGHT_BENCH_CHUNK_SPILL_WRITES").as_deref() == Ok("1")
    {
        // Bound the dirty portion of the shared mapping while the transformed
        // polynomial is still live on the heap.
        (16 * 1024 * 1024 / elem_size).max(1)
    } else {
        n_per_poly
    };
    #[cfg(not(all(unix, feature = "bench-trace-phases")))]
    let write_window = n_per_poly;

    let bytes_per_poly = n_per_poly * elem_size;
    let mut written_polys = 0usize;
    for (poly_index, poly) in iter.by_ref().enumerate() {
        let poly = poly?;
        // The declared count is checked on both sides of the loop. Reject
        // overproduction before pointer arithmetic and underproduction below.
        if poly_index >= n_polys {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "spill iterator yielded more polynomials than promised",
            ));
        }
        if poly.values.len() != n_per_poly {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "spill_iter_to_disk: polynomial size mismatch (got {}, expected {})",
                    poly.values.len(),
                    n_per_poly
                ),
            ));
        }
        for (window_index, values) in poly.values.chunks(write_window).enumerate() {
            let start = poly_index * n_per_poly + window_index * write_window;
            for (index, value) in values.iter().copied().enumerate() {
                // SAFETY: the checked declared count fixed the mapping length.
                // The window is within the checked column length, and this
                // copies an initialized value into the exclusively owned map.
                #[allow(unsafe_code)]
                unsafe {
                    base_ptr.add(start + index).write(value);
                }
            }
            #[cfg(all(unix, feature = "bench-trace-phases"))]
            if reclaim_pages {
                reclaim_spill_pages(&tmp, &mmap, start * elem_size, values.len() * elem_size)
                    .map_err(&map_storage_error)?;
            }
        }
        written_polys += 1;
    }
    if written_polys != n_polys {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "spill iterator yielded fewer polynomials than promised",
        ));
    }

    mmap.flush().map_err(&map_storage_error)?;
    let mmap_arc = Arc::new(mmap.make_read_only().map_err(map_storage_error)?);
    #[cfg(any(feature = "bench-internal", feature = "bench-trace-phases"))]
    if matches!(
        std::env::var("MIDNIGHT_BENCH_TRACE_SPILL_BYTES").as_deref(),
        Ok("1") | Ok("true")
    ) {
        eprintln!("Midnight spill file: bytes={total_bytes}");
    }
    let polys_view = (0..n_polys)
        .map(|index| MappedPolynomial {
            mmap: Arc::clone(&mmap_arc),
            offset: index * bytes_per_poly,
            len: n_per_poly,
            _marker: PhantomData,
        })
        .collect();

    Ok(MmappedPolys {
        polys: polys_view,
        mmap_bytes: total_bytes,
    })
}

/// Convenience: spill a `Vec<Polynomial<F, B>>` (consuming it).
///
/// Equivalent to `spill_iter_to_disk(polys.into_iter(), polys.len(),
/// n_per_poly)`. Draining drops each polynomial's value buffer after it is
/// copied; the small descriptor `Vec` retains its allocation until the call
/// returns.
// Proving-key integration consumes this helper.
pub(crate) fn spill_vec_to_disk<F, B>(
    spill_dir: Option<&std::path::Path>,
    mut polys: Vec<Polynomial<F, B>>,
    n_per_poly: usize,
) -> io::Result<MmappedPolys<F, B>>
where
    F: Copy,
{
    let n_polys = polys.len();
    spill_iter_to_disk(spill_dir, polys.drain(..), n_polys, n_per_poly)
}

/// Transform coefficient views one at a time into mapped extended cosets.
/// The source polynomials remain owned by the caller; only one transformed
/// polynomial is resident on the heap during the spill.
pub(crate) fn spill_with_transform<F, P, T>(
    spill_dir: Option<&std::path::Path>,
    inputs: &[P],
    mut transform: T,
) -> io::Result<MmappedPolys<F, crate::poly::ExtendedLagrangeCoeff>>
where
    F: Copy,
    P: PolynomialRead<F, Basis = crate::poly::Coeff>,
    T: for<'a> FnMut(
        PolynomialView<'a, F, crate::poly::Coeff>,
    ) -> Polynomial<F, crate::poly::ExtendedLagrangeCoeff>,
{
    let (first, rest) = inputs.split_first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot spill an empty coset batch",
        )
    })?;
    let first = transform(PolynomialView::new(first.values()));
    let width = first.values.len();
    let remaining = rest.iter().map(|input| transform(PolynomialView::new(input.values())));
    spill_iter_to_disk(
        spill_dir,
        std::iter::once(first).chain(remaining),
        inputs.len(),
        width,
    )
}

#[cfg(test)]
mod test {
    use midnight_curves::Fq as Fp;

    use super::*;
    use crate::poly::LagrangeCoeff;

    #[cfg(all(unix, feature = "bench-trace-phases"))]
    #[test]
    fn segmented_cosets_preserve_extended_domain_order() {
        use crate::config::{FixedCosetBackend, FixedCosetResidueStorage};
        use crate::poly::FixedCosetTransforms;

        for degree in [2, 4, 8] {
            let domain = crate::poly::EvaluationDomain::<Fp>::new(degree, 5);
            let inputs: Vec<_> = (1..=2u64)
                .map(|column| {
                    domain.coeff_from_vec(
                        (0..32).map(|row| Fp::from(column * row + row * row)).collect(),
                    )
                })
                .collect();
            for residue_storage in [
                FixedCosetResidueStorage::Spill,
                FixedCosetResidueStorage::Heap,
            ] {
                for residue_k in [domain.k(), domain.k() - 1] {
                    let mut transforms =
                        FixedCosetTransforms::new(residue_k, FixedCosetBackend::Cpu);
                    let actual = spill_segmented_cosets(
                        None,
                        &inputs,
                        &domain,
                        residue_storage,
                        &mut transforms,
                    )
                    .unwrap();
                    let ntt = transforms.report;
                    assert_eq!(
                        ntt.cpu_transforms,
                        inputs.len() * (domain.extended_len() >> residue_k)
                    );
                    assert_eq!(ntt.vulkan_128_transforms + ntt.vulkan_256_transforms, 0);
                    for (index, input) in inputs.iter().enumerate() {
                        let expected = domain.coeff_to_extended(input.clone());
                        assert_eq!(actual.column(index), &expected[..]);
                    }
                }
            }
        }
    }

    #[cfg(feature = "bench-trace-phases")]
    #[test]
    fn mapped_scratch_retains_initialized_and_mutated_values() {
        let initial = Fp::from(7);
        let mut scratch = MappedScratch::new(None, 8192, initial).unwrap();
        assert!(scratch.values_mut().iter().all(|value| *value == initial));
        scratch.values_mut()[4097] = Fp::from(21);
        assert_eq!(scratch.values_mut()[4097], Fp::from(21));
        assert_eq!(scratch.values_mut()[4096], initial);
    }

    #[cfg(feature = "bench-trace-phases")]
    #[test]
    fn direct_coset_transforms_match_heap_across_columns() {
        let domain = crate::poly::EvaluationDomain::<Fp>::new(4, 5);
        let inputs = [
            domain.coeff_from_vec((0u64..32).map(Fp::from).collect()),
            domain.coeff_from_vec((32u64..64).map(Fp::from).collect()),
        ];
        let mapped = spill_transform_into(
            None,
            &inputs,
            32,
            domain.extended_len(),
            Fp::from(0),
            |values| domain.transform_padded_coefficients(values),
        )
        .unwrap();
        for (index, input) in inputs.into_iter().enumerate() {
            assert_eq!(
                mapped.column(index),
                domain.coeff_to_extended(input).values(),
            );
        }
    }

    fn poly(vals: &[u64]) -> Polynomial<Fp, LagrangeCoeff> {
        Polynomial {
            values: vals.iter().map(|v| Fp::from(*v)).collect(),
            _marker: std::marker::PhantomData,
        }
    }

    #[test]
    fn spill_round_trips_values() {
        let src = vec![poly(&[1, 2, 3, 4]), poly(&[5, 6, 7, 8])];
        let expected: Vec<Vec<Fp>> = src.iter().map(|p| p.values.clone()).collect();

        let spilled = spill_iter_to_disk(None, src, 2, 4).unwrap();
        let got = spilled.views();

        assert_eq!(got.len(), 2);
        for (i, p) in got.iter().enumerate() {
            assert_eq!(p.len(), 4, "poly {i} length");
            assert_eq!(
                &p[..],
                &expected[i],
                "poly {i} values survived the round trip"
            );
        }
    }

    #[test]
    fn spill_handles_the_empty_batch() {
        let spilled: MmappedPolys<Fp, LagrangeCoeff> =
            spill_iter_to_disk(None, Vec::new(), 0, 4).unwrap();
        assert!(spilled.views().is_empty());
        // Dropping an empty mapping must not fault either.
        drop(spilled);
    }

    #[test]
    fn dropping_does_not_free_mmap_pages() {
        // The descriptors own only Arcs, offsets, and lengths, so dropping them
        // must never send a mapped pointer to the global allocator.
        for _ in 0..8 {
            let spilled = spill_iter_to_disk(None, vec![poly(&[9, 9, 9, 9])], 1, 4).unwrap();
            assert_eq!(spilled.views()[0][0], Fp::from(9u64));
            drop(spilled);
        }
    }

    #[test]
    fn values_stay_readable_after_the_source_is_gone() {
        // The source polynomials are consumed and dropped during the spill; the
        // mapping must not alias their freed heap.
        let spilled = {
            let src = vec![poly(&[11, 22, 33, 44])];
            spill_iter_to_disk(None, src, 1, 4).unwrap()
        };
        assert_eq!(
            &spilled.views()[0][..],
            vec![
                Fp::from(11u64),
                Fp::from(22u64),
                Fp::from(33u64),
                Fp::from(44u64)
            ]
        );
    }

    #[test]
    fn rejects_a_mismatched_polynomial_length() {
        let error = spill_iter_to_disk(None, vec![poly(&[1, 2, 3])], 1, 4).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_a_wrong_declared_count_before_exposing_uninitialised_memory() {
        let too_many = vec![poly(&[1]), poly(&[2])];
        assert_eq!(
            spill_iter_to_disk(None, too_many, 1, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let too_few = vec![poly(&[1])];
        assert_eq!(
            spill_iter_to_disk(None, too_few, 2, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            spill_iter_to_disk(None, vec![poly(&[1])], 0, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
