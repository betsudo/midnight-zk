//! Bounded, authenticated reads from a staged native SRS companion.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

const MAGIC: &[u8; 8] = b"MNSRSH01";
const HEADER_BYTES: usize = MAGIC.len() + size_of::<u64>();
const CHUNK_BYTES: usize = 4 * 1024 * 1024;
const DIGEST_BYTES: usize = 32;

fn digest(bytes: &[u8]) -> [u8; DIGEST_BYTES] {
    blake2b_simd::Params::new()
        .hash_length(DIGEST_BYTES)
        .hash(bytes)
        .as_bytes()
        .try_into()
        .expect("BLAKE2b-256 digest")
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Seekable view of an SRS companion verified one chunk at a time.
///
/// The reader authenticates chunks before copying out any bytes. It retains
/// at most one 4 MiB chunk and its digest table. It owns the checked snapshot
/// of the current chunk even if the source file changes after the read.
#[derive(Debug)]
pub struct AuthenticatedSrsReader {
    file: File,
    length: u64,
    position: u64,
    digests: Vec<[u8; DIGEST_BYTES]>,
    buffer: Vec<u8>,
    cached: Option<usize>,
}

impl AuthenticatedSrsReader {
    /// Open a regular companion file and authenticate its digest manifest.
    ///
    /// The caller supplies the expected BLAKE2b-256 manifest digest from a
    /// trusted source, such as a release pin or authenticated catalog. Generate
    /// the manifest from the already authenticated companion for this build
    /// and domain. A digest calculated from the untrusted manifest at the
    /// point of use does not authenticate it.
    ///
    /// The manifest contains the 8-byte magic `MNSRSH01`, the file length as
    /// a little-endian u64, and one BLAKE2b-256 digest per consecutive 4 MiB
    /// chunk. The final digest covers only the remaining file bytes.
    pub fn open(
        file: File,
        manifest: &[u8],
        expected_manifest_digest: [u8; DIGEST_BYTES],
    ) -> io::Result<Self> {
        if digest(manifest) != expected_manifest_digest {
            return Err(invalid("SRS manifest digest mismatch"));
        }
        let Some(header) = manifest.get(..HEADER_BYTES) else {
            return Err(invalid("SRS manifest header truncated"));
        };
        if &header[..MAGIC.len()] != MAGIC {
            return Err(invalid("unknown SRS manifest version"));
        }
        let length = u64::from_le_bytes(header[MAGIC.len()..].try_into().unwrap());
        let metadata = file.metadata()?;
        if length == 0 || !metadata.is_file() || metadata.len() != length {
            return Err(invalid("SRS file type or length mismatch"));
        }
        let expected_bytes = length.div_ceil(CHUNK_BYTES as u64) * DIGEST_BYTES as u64;
        if manifest[HEADER_BYTES..].len() as u64 != expected_bytes {
            return Err(invalid("SRS manifest chunk count mismatch"));
        }
        let digests = manifest[HEADER_BYTES..]
            .chunks_exact(DIGEST_BYTES)
            .map(|bytes| bytes.try_into().unwrap())
            .collect();
        Ok(Self {
            file,
            length,
            position: 0,
            digests,
            buffer: Vec::new(),
            cached: None,
        })
    }

    fn load_chunk(&mut self, index: usize) -> io::Result<()> {
        if self.cached == Some(index) {
            return Ok(());
        }
        let start = index as u64 * CHUNK_BYTES as u64;
        let size = (self.length - start).min(CHUNK_BYTES as u64) as usize;
        self.cached = None;
        self.buffer.resize(size, 0);
        self.file.seek(SeekFrom::Start(start))?;
        self.file.read_exact(&mut self.buffer)?;
        if digest(&self.buffer) != self.digests[index] {
            return Err(invalid("SRS chunk digest mismatch"));
        }
        self.cached = Some(index);
        Ok(())
    }
}

impl Read for AuthenticatedSrsReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position >= self.length {
            return Ok(0);
        }
        let index = (self.position / CHUNK_BYTES as u64) as usize;
        let offset = (self.position % CHUNK_BYTES as u64) as usize;
        self.load_chunk(index)?;
        let size = (self.buffer.len() - offset).min(output.len());
        output[..size].copy_from_slice(&self.buffer[offset..offset + size]);
        self.position += size as u64;
        Ok(size)
    }
}

impl Seek for AuthenticatedSrsReader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let next = match position {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(delta) => self.length.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        };
        self.position = next.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "SRS seek outside u64 range")
        })?;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn fixture() -> (tempfile::NamedTempFile, Vec<u8>, Vec<u8>) {
        let bytes = [vec![0x35; CHUNK_BYTES], vec![0x41; 7]].concat();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();
        let mut manifest = MAGIC.to_vec();
        manifest.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        for chunk in bytes.chunks(CHUNK_BYTES) {
            manifest.extend_from_slice(&digest(chunk));
        }
        (file, bytes, manifest)
    }

    #[test]
    fn authenticates_ranges_across_chunks() {
        let (file, bytes, manifest) = fixture();
        let mut reader =
            AuthenticatedSrsReader::open(file.reopen().unwrap(), &manifest, digest(&manifest))
                .unwrap();
        reader.seek(SeekFrom::End(-10)).unwrap();
        let mut observed = [0; 10];
        reader.read_exact(&mut observed).unwrap();
        assert_eq!(observed, bytes[bytes.len() - 10..]);
        assert_eq!(reader.read(&mut observed).unwrap(), 0);
        assert!(reader.seek(SeekFrom::End(i64::MIN)).is_err());
    }

    #[test]
    fn rejects_manifest_changes_and_malformed_shapes() {
        let (file, _, mut manifest) = fixture();
        let expected = digest(&manifest);
        manifest.pop();
        let result = AuthenticatedSrsReader::open(file.reopen().unwrap(), &manifest, expected);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        let result =
            AuthenticatedSrsReader::open(file.reopen().unwrap(), &manifest, digest(&manifest));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn owned_chunk_is_stable_and_changed_chunks_are_rejected_after_reload() {
        let (mut file, _, manifest) = fixture();
        let mut reader =
            AuthenticatedSrsReader::open(file.reopen().unwrap(), &manifest, digest(&manifest))
                .unwrap();
        let mut byte = [0; 1];
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [0x35]);

        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&[0x91]).unwrap();
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [0x35]);

        reader.seek(SeekFrom::End(-1)).unwrap();
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [0x41]);
        reader.seek(SeekFrom::Start(0)).unwrap();
        for _ in 0..2 {
            let error = reader.read(&mut byte).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(byte, [0x41]);
            assert_eq!(reader.stream_position().unwrap(), 0);
        }
    }

    #[test]
    fn truncation_after_open_fails_without_exposing_partial_bytes() {
        let (file, _, manifest) = fixture();
        let mut reader =
            AuthenticatedSrsReader::open(file.reopen().unwrap(), &manifest, digest(&manifest))
                .unwrap();
        file.as_file().set_len(10).unwrap();
        let mut bytes = [0x91; 40];
        assert_eq!(
            reader.read(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof,
        );
        assert_eq!(bytes, [0x91; 40]);
    }
}
