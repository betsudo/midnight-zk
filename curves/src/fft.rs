use ff::Field;
use group::{GroupOpsOwned, ScalarMulOwned};

pub use crate::{CurveAffine, CurveExt};

/// This represents an element of a group with basic operations that can be
/// performed. This allows an FFT implementation (for example) to operate
/// generically over either a field or elliptic curve group.
pub trait FftGroup<Scalar: Field>:
    Copy + Send + Sync + 'static + GroupOpsOwned + ScalarMulOwned<Scalar>
{
}

impl<T, Scalar> FftGroup<Scalar> for T
where
    Scalar: Field,
    T: Copy + Send + Sync + 'static + GroupOpsOwned + ScalarMulOwned<Scalar>,
{
}

/// Performs a radix-$2$ Fast-Fourier Transformation (FFT) on a vector of size
/// $n = 2^k$, when provided `log_n` = $k$ and an element of multiplicative
/// order $n$ called `omega` ($\omega$). The result is that the vector `a`, when
/// interpreted as the coefficients of a polynomial of degree $n - 1$, is
/// transformed into the evaluations of this polynomial at each of the $n$
/// distinct powers of $\omega$. This transformation is invertible by providing
/// $\omega^{-1}$ in place of $\omega$ and dividing each resulting field element
/// by $n$.
///
/// This will use multithreading if beneficial.
pub fn best_fft<Scalar: Field, G: FftGroup<Scalar>>(a: &mut [G], omega: Scalar, log_n: u32) {
    let threads = rayon::current_num_threads();
    let log_threads = threads.ilog2();
    let n = a.len();
    assert_eq!(n, 1 << log_n);
    bit_reverse_in_place(a, log_n);

    // precompute twiddle factors
    let twiddles: Vec<_> = (0..(n / 2))
        .scan(Scalar::ONE, |w, _| {
            let tw = *w;
            *w *= &omega;
            Some(tw)
        })
        .collect();

    if log_n <= log_threads {
        let mut chunk = 2_usize;
        let mut twiddle_chunk = n / 2;
        for _ in 0..log_n {
            a.chunks_mut(chunk).for_each(|coeffs| {
                let (left, right) = coeffs.split_at_mut(chunk / 2);

                // case when twiddle factor is one
                let (a, left) = left.split_at_mut(1);
                let (b, right) = right.split_at_mut(1);
                let t = b[0];
                b[0] = a[0];
                a[0] += &t;
                b[0] -= &t;

                left.iter_mut().zip(right.iter_mut()).enumerate().for_each(|(i, (a, b))| {
                    let mut t = *b;
                    t *= &twiddles[(i + 1) * twiddle_chunk];
                    *b = *a;
                    *a += &t;
                    *b -= &t;
                });
            });
            chunk *= 2;
            twiddle_chunk /= 2;
        }
    } else {
        recursive_butterfly_arithmetic(a, n, 1, &twiddles)
    }
}

/// Run the same radix-2 FFT with two small power tables for the twiddle
/// factors.
///
/// The split exponent representation keeps the support tables proportional to
/// the square root of the domain. Each lookup combines its high and low powers.
#[cfg(feature = "bench-factored-twiddles")]
pub fn fft_with_factored_twiddles<Scalar: Field, G: FftGroup<Scalar>>(
    a: &mut [G],
    omega: Scalar,
    log_n: u32,
) {
    let n = a.len();
    assert_eq!(n, 1 << log_n);
    if log_n <= 1 {
        best_fft(a, omega, log_n);
        return;
    }

    let factor_bits = (log_n - 1).div_ceil(2);
    let factor_len = 1usize << factor_bits;
    let mask = factor_len - 1;
    let high_root = omega.pow_vartime([factor_len as u64, 0, 0, 0]);
    let powers = |root, count| {
        let mut powers = Vec::with_capacity(count);
        let mut current = Scalar::ONE;
        for _ in 0..count {
            powers.push(current);
            current *= &root;
        }
        powers
    };
    let low = powers(omega, factor_len);
    let high = powers(high_root, (n / 2).div_ceil(factor_len));
    bit_reverse_in_place(a, log_n);
    let twiddle = |index: usize| {
        let high = high[index >> factor_bits];
        let low_index = index & mask;
        if low_index == 0 {
            high
        } else {
            high * low[low_index]
        }
    };
    recursive_butterflies_with_lookup(a, n, 1, &twiddle);
}

fn bit_reverse_in_place<G>(values: &mut [G], log_n: u32) {
    fn bitreverse(mut index: usize, log_n: u32) -> usize {
        let mut reversed = 0;
        for _ in 0..log_n {
            reversed = (reversed << 1) | (index & 1);
            index >>= 1;
        }
        reversed
    }
    for index in 0..values.len() {
        let reversed = bitreverse(index, log_n);
        if index < reversed {
            values.swap(index, reversed);
        }
    }
}

/// This perform recursive butterfly arithmetic
pub fn recursive_butterfly_arithmetic<Scalar: Field, G: FftGroup<Scalar>>(
    a: &mut [G],
    n: usize,
    twiddle_chunk: usize,
    twiddles: &[Scalar],
) {
    recursive_butterflies_with_lookup(a, n, twiddle_chunk, &|index| twiddles[index]);
}

fn recursive_butterflies_with_lookup<Scalar: Field, G: FftGroup<Scalar>>(
    a: &mut [G],
    n: usize,
    twiddle_chunk: usize,
    twiddle_at: &(impl Fn(usize) -> Scalar + Sync),
) {
    if n == 2 {
        let t = a[1];
        a[1] = a[0];
        a[0] += &t;
        a[1] -= &t;
    } else {
        let (left, right) = a.split_at_mut(n / 2);
        rayon::join(
            || recursive_butterflies_with_lookup(left, n / 2, twiddle_chunk * 2, twiddle_at),
            || recursive_butterflies_with_lookup(right, n / 2, twiddle_chunk * 2, twiddle_at),
        );

        // case when twiddle factor is one
        let (a, left) = left.split_at_mut(1);
        let (b, right) = right.split_at_mut(1);
        let t = b[0];
        b[0] = a[0];
        a[0] += &t;
        b[0] -= &t;

        left.iter_mut().zip(right.iter_mut()).enumerate().for_each(|(i, (a, b))| {
            let mut t = *b;
            t *= &twiddle_at((i + 1) * twiddle_chunk);
            *b = *a;
            *a += &t;
            *b -= &t;
        });
    }
}

#[cfg(all(test, feature = "bench-factored-twiddles"))]
mod tests {
    use ff::PrimeField;

    use super::*;
    use crate::Fq;

    #[test]
    fn factored_twiddles_match_full_table() {
        for log_n in 0..=10 {
            let mut omega = Fq::ROOT_OF_UNITY;
            for _ in log_n..Fq::S {
                omega = omega.square();
            }
            let input: Vec<_> =
                (0..1 << log_n).map(|index| Fq::from((3 * index + 1) as u64)).collect();
            let mut expected = input.clone();
            let mut actual = input;
            best_fft(&mut expected, omega, log_n);
            fft_with_factored_twiddles(&mut actual, omega, log_n);
            assert_eq!(actual, expected);
        }
    }
}
