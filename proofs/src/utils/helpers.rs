//! HELPER FUNCTIONS

use std::{
    io,
    io::{Read, Write},
};

use ff::PrimeField;
use group::{Curve, GroupEncoding};
use midnight_curves::serde::SerdeObject;

use crate::poly::Polynomial;

/// This enum specifies how various types are serialized and deserialized.
#[derive(Clone, Copy, Debug)]
pub enum SerdeFormat {
    /// Curve elements are serialized in compressed form.
    /// Field elements are serialized in standard form, with endianness
    /// specified by the `PrimeField` implementation.
    Processed,
    /// Curve elements are serialized in uncompressed form. Field elements are
    /// serialized in their internal Montgomery representation.
    /// When deserializing, checks are performed to ensure curve elements indeed
    /// lie on the curve and field elements are less than modulus.
    RawBytes,
    /// Serialization is the same as `RawBytes`, but no checks are performed.
    RawBytesUnchecked,
}

/// Interface for Serde objects that can be represented in compressed form.
pub trait ProcessedSerdeObject: GroupEncoding {
    /// Reads an element from the buffer and parses it according to the
    /// `format`:
    /// - `Processed`: Reads a compressed element and decompress it
    /// - `RawBytes`: Reads an uncompressed element and checks its correctness
    /// - `RawBytesUnchecked`: Reads an uncompressed element without performing
    ///   any checks
    fn read<R: io::Read>(reader: &mut R, format: SerdeFormat) -> io::Result<Self>;

    /// Writes an element according to `format`:
    /// - `Processed`: Writes a compressed element
    /// - Otherwise: Writes an uncompressed element
    fn write<W: io::Write>(&self, writer: &mut W, format: SerdeFormat) -> io::Result<()>;
}

/// Byte length of an affine curve element according to `format`.
pub fn byte_length<T: ProcessedSerdeObject>(format: SerdeFormat) -> usize {
    match format {
        SerdeFormat::Processed => <T as GroupEncoding>::Repr::default().as_ref().len(),
        _ => <T as GroupEncoding>::Repr::default().as_ref().len() * 2,
    }
}

/// Helper function to read a field element with a serde format. There is no way
/// to compress field elements, so `Processed` and `RawBytes` act equivalently.
pub(crate) fn read_f<F: PrimeField + SerdeObject, R: io::Read>(
    reader: &mut R,
    format: SerdeFormat,
) -> io::Result<F> {
    match format {
        SerdeFormat::Processed => <F as SerdeObject>::read_raw(reader),
        SerdeFormat::RawBytes => <F as SerdeObject>::read_raw(reader),
        SerdeFormat::RawBytesUnchecked => <F as SerdeObject>::try_read_raw_unchecked(reader),
    }
}

/// Trait for serialising SerdeObjects
impl<C> ProcessedSerdeObject for C
where
    C: Curve + Default + GroupEncoding + From<C::AffineRepr>,
    C::AffineRepr: SerdeObject,
{
    /// Reads an element from the buffer and parses it according to the
    /// `format`:
    /// - `Processed`: Reads a compressed curve element and decompress it
    /// - `RawBytes`: Reads an uncompressed curve element with coordinates in
    ///   Montgomery form. Checks that field elements are less than modulus, and
    ///   then checks that the point is on the curve.
    /// - `RawBytesUnchecked`: Reads an uncompressed curve element with
    ///   coordinates in Montgomery form; does not perform any checks
    fn read<R: Read>(reader: &mut R, format: SerdeFormat) -> io::Result<Self> {
        {
            match format {
                SerdeFormat::Processed => {
                    let mut compressed = <Self as GroupEncoding>::Repr::default();
                    reader.read_exact(compressed.as_mut())?;
                    Option::from(Self::from_bytes(&compressed))
                        .ok_or_else(|| io::Error::other("Invalid point encoding in proof"))
                }
                SerdeFormat::RawBytes => {
                    <Self as Curve>::AffineRepr::read_raw(reader).map(|p| p.into())
                }
                SerdeFormat::RawBytesUnchecked => {
                    <Self as Curve>::AffineRepr::try_read_raw_unchecked(reader).map(Into::into)
                }
            }
        }
    }

    /// Writes a curve element according to `format`:
    /// - `Processed`: Writes a compressed curve element
    /// - Otherwise: Writes an uncompressed curve element with coordinates in
    ///   Montgomery form
    fn write<W: Write>(&self, writer: &mut W, format: SerdeFormat) -> io::Result<()> {
        match format {
            SerdeFormat::Processed => writer.write_all(self.to_bytes().as_ref()),
            _ => self.to_affine().write_raw(writer),
        }
    }
}

/// Convert a slice of `bool` into a `u8`.
///
/// Panics if the slice has length greater than 8.
pub fn pack(bits: &[bool]) -> u8 {
    let mut value = 0u8;
    assert!(bits.len() <= 8);
    for (bit_index, bit) in bits.iter().enumerate() {
        value |= (*bit as u8) << bit_index;
    }
    value
}

/// Writes the first `bits.len()` bits of a `u8` into `bits`.
pub fn unpack(byte: u8, bits: &mut [bool]) {
    for (bit_index, bit) in bits.iter_mut().enumerate() {
        *bit = (byte >> bit_index) & 1 == 1;
    }
}

/// Reads a vector of polynomials from buffer
pub(crate) fn read_polynomial_vec<R: io::Read, F: PrimeField + SerdeObject, B>(
    reader: &mut R,
    format: SerdeFormat,
) -> io::Result<Vec<Polynomial<F, B>>> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len);

    (0..len)
        .map(|_| Polynomial::<F, B>::read(reader, format))
        .collect::<io::Result<Vec<_>>>()
}

/// Writes a homogeneous slice of owned or borrowed polynomials to a buffer.
pub(crate) fn write_polynomial_slice<W: io::Write, F: PrimeField + SerdeObject, P>(
    slice: &[P],
    writer: &mut W,
) -> io::Result<()>
where
    P: crate::poly::PolynomialRead<F>,
{
    writer.write_all(&(slice.len() as u32).to_be_bytes())?;
    for poly in slice.iter() {
        writer.write_all(&(poly.values().len() as u32).to_be_bytes())?;
        for value in poly.values() {
            value.write_raw(writer)?;
        }
    }
    Ok(())
}

/// Gets the total number of bytes written by [`write_polynomial_slice`].
pub(crate) fn polynomial_slice_byte_length<F: PrimeField, P>(slice: &[P]) -> usize
where
    P: crate::poly::PolynomialRead<F>,
{
    let field_len = F::default().to_repr().as_ref().len();
    4 + slice.iter().map(|poly| 4 + field_len * poly.values().len()).sum::<usize>()
}

#[cfg(test)]
mod polynomial_slice_tests {
    use midnight_curves::Fq;

    use super::{
        polynomial_slice_byte_length, read_polynomial_vec, write_polynomial_slice, SerdeFormat,
    };
    use crate::poly::{LagrangeCoeff, Polynomial};

    #[test]
    fn byte_length_matches_encoding_for_uneven_polynomials() {
        let polynomials: Vec<Polynomial<Fq, LagrangeCoeff>> =
            [0, 1, 3].into_iter().map(Polynomial::init).collect();
        let mut bytes = Vec::new();
        write_polynomial_slice(&polynomials, &mut bytes).unwrap();
        assert_eq!(polynomial_slice_byte_length(&polynomials), bytes.len());
        assert_eq!(polynomial_slice_byte_length::<Fq, _>(&polynomials[..0]), 4);
        let borrowed: Vec<_> = polynomials.iter().collect();
        let mut borrowed_bytes = Vec::new();
        write_polynomial_slice(&borrowed, &mut borrowed_bytes).unwrap();
        assert_eq!(borrowed_bytes, bytes);
        assert_eq!(polynomial_slice_byte_length(&borrowed), bytes.len());

        let decoded: Vec<Polynomial<Fq, LagrangeCoeff>> =
            read_polynomial_vec(&mut bytes.as_slice(), SerdeFormat::RawBytes).unwrap();
        assert_eq!(
            decoded.iter().map(|poly| &poly.values).collect::<Vec<_>>(),
            polynomials.iter().map(|poly| &poly.values).collect::<Vec<_>>()
        );
        for format in [SerdeFormat::RawBytes, SerdeFormat::RawBytesUnchecked] {
            let error =
                read_polynomial_vec::<_, Fq, LagrangeCoeff>(&mut &bytes[..bytes.len() - 1], format)
                    .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        }
    }
}

#[cfg(test)]
mod raw_read_tests {
    use std::io::{self, Read};

    use group::Group;
    use midnight_curves::{Fq, G1Projective};

    use super::{read_f, ProcessedSerdeObject, SerdeFormat};

    #[test]
    fn raw_unchecked_reads_preserve_io_errors() {
        struct ErrorReader;
        impl Read for ErrorReader {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        }

        let format = SerdeFormat::RawBytesUnchecked;
        let error = read_f::<Fq, _>(&mut ErrorReader, format).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        let point = G1Projective::generator();
        let mut bytes = Vec::new();
        point.write(&mut bytes, format).unwrap();
        assert_eq!(
            G1Projective::read(&mut bytes.as_slice(), format).unwrap(),
            point,
        );
        let error = G1Projective::read(&mut &bytes[..bytes.len() - 1], format).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        let error = G1Projective::read(&mut ErrorReader, format).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
