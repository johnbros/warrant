//! The checks on codecs with known faults (M4b): each fault is caught by
//! the check whose property it breaks, and a sound codec passes both.

use warrant_testing::{Failure, canonical, mutations, roundtrip};

#[derive(Clone, Copy, Debug, PartialEq)]
struct Pair {
    a: u8,
    b: u8,
}

fn encode_pair(pair: &Pair) -> Vec<u8> {
    vec![pair.a, pair.b]
}

fn decode_pair(bytes: &[u8]) -> Option<Pair> {
    match bytes {
        [a, b] => Some(Pair { a: *a, b: *b }),
        _ => None,
    }
}

/// Every value of a list, and every mutation of each one's encoding.
fn sound<T: PartialEq + std::fmt::Debug>(
    values: &[T],
    encode: impl Fn(&T) -> Vec<u8> + Copy,
    decode: impl Fn(&[u8]) -> Option<T> + Copy,
) -> Result<(), Failure> {
    for value in values {
        roundtrip(value, encode, decode)?;
        for bytes in mutations(&encode(value)) {
            canonical(&bytes, decode, encode)?;
        }
    }
    Ok(())
}

#[test]
fn a_sound_codec_passes() {
    let pairs = [Pair { a: 0, b: 0 }, Pair { a: 1, b: 255 }];
    assert_eq!(sound(&pairs, encode_pair, decode_pair), Ok(()));
    // A `Result` decoder reads the same way.
    let decode = |bytes: &[u8]| decode_pair(bytes).ok_or("short");
    assert_eq!(roundtrip(&pairs[1], encode_pair, decode), Ok(()));
    assert_eq!(canonical(&[1], decode, encode_pair), Ok(()));
}

#[test]
fn a_lossy_decoder_fails_the_round_trip() {
    // The encoder writes `b`, and the decoder drops it.
    let lossy = |bytes: &[u8]| decode_pair(bytes).map(|pair| Pair { b: 0, ..pair });
    let error = roundtrip(&Pair { a: 1, b: 2 }, encode_pair, lossy).unwrap_err();
    assert_eq!(
        error.to_string(),
        "round trip: Pair { a: 1, b: 2 } encodes to [01 02], which decodes to Pair { a: 1, b: 0 }"
    );
    // The value `b` is lost from is caught; one where it is 0 is not.
    assert_eq!(roundtrip(&Pair { a: 1, b: 0 }, encode_pair, lossy), Ok(()));
}

#[test]
fn a_lossy_encoder_fails_the_round_trip() {
    // The encoder never writes `b`: the bytes come back the same, the value
    // does not.
    let encode = |pair: &Pair| vec![pair.a];
    let decode = |bytes: &[u8]| match bytes {
        [a] => Some(Pair { a: *a, b: 0 }),
        _ => None,
    };
    assert!(matches!(
        roundtrip(&Pair { a: 7, b: 9 }, encode, decode),
        Err(Failure::Differs { .. })
    ));
}

#[test]
fn a_bool_byte_other_than_0_or_1_fails_canonical_form() {
    let encode = |value: &bool| vec![u8::from(*value)];
    let lenient = |bytes: &[u8]| match bytes {
        [byte] => Some(*byte != 0),
        _ => None,
    };
    // Round trip holds: `true` and `false` come back.
    assert_eq!(roundtrip(&true, encode, lenient), Ok(()));
    // Flipping a bit of `01` gives `03`, which the decoder reads as `true`.
    let error = mutations(&encode(&true))
        .find_map(|bytes| canonical(&bytes, lenient, encode).err())
        .expect("a mutation the decoder accepts");
    assert_eq!(
        error.to_string(),
        "canonical form: the decoder accepts [03], as true, which encodes to [01] (first \
         difference at byte 0): two encodings of one value"
    );
    // A strict decoder refuses it.
    let strict = |bytes: &[u8]| match bytes {
        [0] => Some(false),
        [1] => Some(true),
        _ => None,
    };
    assert_eq!(sound(&[false, true], encode, strict), Ok(()));
}

#[test]
fn trailing_bytes_accepted_fail_canonical_form() {
    // Reads the two bytes it needs and ignores the rest.
    let trailing = |bytes: &[u8]| decode_pair(bytes.get(..2)?);
    assert_eq!(
        roundtrip(&Pair { a: 3, b: 4 }, encode_pair, trailing),
        Ok(())
    );
    let errors: Vec<Failure> = mutations(&[3, 4])
        .filter_map(|bytes| canonical(&bytes, trailing, encode_pair).err())
        .collect();
    assert_eq!(
        errors,
        [Failure::NotCanonical {
            bytes: vec![3, 4, 0],
            decoded: "Pair { a: 3, b: 4 }".to_owned(),
            again: vec![3, 4],
        }]
    );
    // The closure states the policy: a whole value and nothing after it.
    let exact = |bytes: &[u8]| trailing(bytes).filter(|_| bytes.len() == 2);
    assert_eq!(sound(&[Pair { a: 3, b: 4 }], encode_pair, exact), Ok(()));
}

#[test]
fn a_nan_is_compared_by_its_bytes() {
    let encode = |value: &f32| value.to_le_bytes().to_vec();
    let decode = |bytes: &[u8]| Some(f32::from_le_bytes(bytes.try_into().ok()?));
    // `NaN != NaN`, but its bytes come back, payload and all.
    let payload = f32::from_bits(0x7fc0_0001);
    assert_eq!(roundtrip(&f32::NAN, encode, decode), Ok(()));
    assert_eq!(roundtrip(&payload, encode, decode), Ok(()));
    assert_eq!(sound(&[0.0, -0.0, 1.5, payload], encode, decode), Ok(()));
    // A decoder that folds every NaN into one loses the payload: the
    // round trip of that NaN fails on its bytes, and its bytes are a
    // second encoding of the folded NaN.
    let folding = |bytes: &[u8]| decode(bytes).map(|v| if v.is_nan() { f32::NAN } else { v });
    let error = roundtrip(&payload, encode, folding).unwrap_err();
    assert_eq!(
        error.to_string(),
        "round trip: NaN encodes to [01 00 c0 7f], which decodes to NaN, which encodes to [00 00 \
         c0 7f] (first difference at byte 0)"
    );
    assert!(matches!(
        canonical(&encode(&payload), folding, encode),
        Err(Failure::NotCanonical { .. })
    ));
}

#[test]
fn a_refused_encoding_fails_the_round_trip() {
    let refusing = |_: &[u8]| -> Result<Pair, &str> { Err("no") };
    assert_eq!(
        roundtrip(&Pair { a: 1, b: 2 }, encode_pair, refusing)
            .unwrap_err()
            .to_string(),
        "round trip: Pair { a: 1, b: 2 } encodes to [01 02], which the decoder refuses: \"no\""
    );
}

#[test]
fn a_long_encoding_is_abbreviated() {
    // A page of 64 bytes whose decoder zeroes the byte at 40: the message
    // shows the ends and the bytes around 40, not all 64 twice.
    let encode = |page: &Vec<u8>| page.clone();
    let zeroing = |bytes: &[u8]| {
        let mut page = bytes.to_vec();
        page[40] = 0;
        Some(page)
    };
    let page: Vec<u8> = (1..=64).collect();
    let error = roundtrip(&page, encode, zeroing).unwrap_err();
    assert!(matches!(error, Failure::Differs { .. }));
    let error = canonical(&page, zeroing, encode).unwrap_err();
    assert_eq!(
        format!("{error:?}"),
        format!(
            "NotCanonical {{ bytes: [01 02 03 04 05 06 07 08 .. @32 21 22 23 24 25 26 27 28 29 \
             2a 2b 2c 2d 2e 2f 30 .. @56 39 3a 3b 3c 3d 3e 3f 40] (64 bytes), decoded: {:?}, \
             again: [01 02 03 04 05 06 07 08 .. @32 21 22 23 24 25 26 27 28 00 2a 2b 2c 2d 2e 2f \
             30 .. @56 39 3a 3b 3c 3d 3e 3f 40] (64 bytes) }}",
            format!("{:?}", zeroing(&page).unwrap())
        )
    );
}
