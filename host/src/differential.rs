use std::io::Write;

use ckb_testtool::ckb_types::bytes::Bytes;
use crrl::{
    field::{GFb127, GFb254},
    gls254::{Point, Scalar},
};

use crate::{Deployment, insert_witness, seed};

const MASK: u128 = (1u128 << 127) - 1;
const POLY: u128 = (1u128 << 63) | 1;
// ((r+1)/2 + delta) / e modulo r. The offsets -1, 0 and 1
// straddle the rounding threshold for each of the lattice constants e=s,t.
const ROUNDING_EDGES: [Scalar; 6] = [
    Scalar::w64be(
        0x1520EB4DF1F1F171,
        0xB8F204D5756FFF72,
        0x8BD2D0E0C6AA7501,
        0xB5F4A7F6923A7E14,
    ),
    Scalar::w64be(
        0x0ADF14B20E0E0E8E,
        0x470DFB2A8A90008D,
        0xB34776FE156FA8AB,
        0x86C93B8662000EE1,
    ),
    Scalar::w64be(
        0x009D3E162A2A2BAA,
        0xD529F17F9FB001A8,
        0xDABC1D1B6434DC55,
        0x579DCF1631C59FAE,
    ),
    Scalar::w64be(
        0x0B578ED77DF32202,
        0x99904D6A6746A3FB,
        0x3525FEB47DFED611,
        0xDFBF51805E1AE7B4,
    ),
    Scalar::w64be(
        0x14A87128820CDDFD,
        0x666FB29598B95C05,
        0x09F4492A5E1B479B,
        0x5CFE91FC961FA541,
    ),
    Scalar::w64be(
        0x1DF95379862699F8,
        0x334F17C0CA2C140E,
        0xDEC293A03E37B924,
        0xDA3DD278CE2462CE,
    ),
];

fn normalized(a: u128) -> u128 {
    (a & MASK) ^ ((a >> 127) * POLY)
}

fn multiply(a: u128, b: u128) -> u128 {
    let mut a = normalized(a);
    let mut b = normalized(b);
    let mut out = 0;
    for _ in 0..127 {
        if b & 1 == 1 {
            out ^= a;
        }
        a = normalized(a << 1);
        b >>= 1;
    }
    out
}

fn from_u128(a: u128) -> GFb127 {
    GFb127::w64le(a as u64, (a >> 64) as u64)
}

fn record(index: usize, out: &mut Vec<u8>) {
    const EDGES: &[u128] = &[
        0,
        1,
        2,
        1 << 63,
        1 << 64,
        1 << 126,
        1 << 127,
        (1 << 127) | POLY,
        MASK,
        u128::MAX,
    ];
    let [a, b, c, d] = if index < EDGES.len().pow(2) {
        let i = index / EDGES.len();
        let j = index % EDGES.len();
        [
            EDGES[i],
            EDGES[j],
            EDGES[EDGES.len() - j - 1],
            EDGES[EDGES.len() - i - 1],
        ]
    } else {
        core::array::from_fn(|i| {
            let bytes = seed(b"field", index * 4 + i);
            u128::from_le_bytes(bytes[..16].try_into().unwrap())
        })
    };
    for a in [a, b, c, d] {
        out.extend_from_slice(&a.to_le_bytes());
    }

    let ab = GFb254::from_b127(from_u128(a), from_u128(b));
    let cd = GFb254::from_b127(from_u128(c), from_u128(d));
    let outputs = [
        multiply(a, b),
        multiply(a, a),
        multiply(a, c) ^ multiply(b, d),
        multiply(a, d) ^ multiply(b, c) ^ multiply(b, d),
        multiply(a, a) ^ multiply(b, b),
        multiply(b, b),
    ];
    let mut reference = Vec::new();
    reference.extend_from_slice(&(from_u128(a) * from_u128(b)).encode());
    reference.extend_from_slice(&from_u128(a).square().encode());
    reference.extend_from_slice(&(ab * cd).encode());
    reference.extend_from_slice(&ab.square().encode());
    let expected: Vec<u8> = outputs.into_iter().flat_map(u128::to_le_bytes).collect();
    assert_eq!(expected, reference);
    out.extend_from_slice(&expected);

    let scalar = match index {
        0 => Scalar::ZERO,
        1 => Scalar::ONE,
        2 => -Scalar::ONE,
        3 => Scalar::MU,
        4 => -Scalar::MU,
        5..=10 => ROUNDING_EDGES[index - 5],
        _ => Scalar::decode_reduce(&seed(b"scalar", index)),
    };
    out.extend_from_slice(&scalar.encode());
    let (n0, s0, n1, s1) = Point::split_mu(&scalar);
    let term = |n: u128, sign| {
        let t = Scalar::decode_reduce(&n.to_le_bytes());
        if sign == 0 { t } else { -t }
    };
    assert_eq!(
        (term(n0, s0) + term(n1, s1) * Scalar::MU).encode(),
        scalar.encode()
    );
    assert!(n0 < (1 << 127) && n1 < (1 << 127));
    out.extend_from_slice(&n0.to_le_bytes());
    out.extend_from_slice(&s0.to_le_bytes());
    out.extend_from_slice(&n1.to_le_bytes());
    out.extend_from_slice(&s1.to_le_bytes());

    let point = if index == 3 {
        Point::NEUTRAL
    } else {
        Point::mulgen(&Scalar::decode_reduce(&seed(b"point", index)))
    };
    let (u0, u1) = match index {
        0 => (0, 0),
        1 => (u64::MAX, u64::MAX),
        2 => (1, u64::MAX),
        3 => (u64::MAX, 0),
        _ => {
            let bytes = seed(b"challenge", index);
            (
                u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            )
        }
    };
    let challenge = Scalar::decode_reduce(&u0.to_le_bytes())
        + Scalar::MU * Scalar::decode_reduce(&u1.to_le_bytes());
    let independent = point * challenge + Point::mulgen(&scalar);
    let expected = point.mul64mu_add_mulgen_vartime(u0, u1, &scalar);
    assert_eq!(independent.encode(), expected.encode());
    out.extend_from_slice(&point.encode());
    out.extend_from_slice(&u0.to_le_bytes());
    out.extend_from_slice(&u1.to_le_bytes());
    out.extend_from_slice(&expected.encode());
}

pub fn check(trial: &str, elf: Bytes, out: &mut impl Write) {
    let mut deployment = Deployment::new(elf, false);
    const RECORDS: usize = 256;
    const BATCH: usize = 16;
    for start in (0..RECORDS).step_by(BATCH) {
        let mut expected = Vec::with_capacity(BATCH * 312);
        for index in start..start + BATCH {
            record(index, &mut expected);
        }
        assert_eq!(expected.len(), BATCH * 312);
        let tx = deployment.build(&[0; 20], start, 1);
        let corrupt = if start == 0 {
            let mut bad = expected.clone();
            bad[64] ^= 1;
            Some(bad)
        } else {
            None
        };
        let tx_valid = insert_witness(&tx, expected.into(), &[]);
        deployment.verify_tx(&tx_valid).unwrap_or_else(|err| {
            panic!("{trial} probe records {start}..{}: {err}", start + BATCH)
        });
        if let Some(bad) = corrupt {
            let tx_bad = insert_witness(&tx, bad.into(), &[]);
            let error = deployment.verify_tx(&tx_bad).unwrap_err().to_string();
            assert!(error.contains("error code 20 "), "{error}");
        }
    }
    writeln!(
        out,
        "{trial}\tfield_reduction_glv_points\tmatched_reference\t{RECORDS} records"
    )
    .unwrap();
    writeln!(
        out,
        "{trial}\tprobe_corrupted_expected_result\trejected\terror code 20"
    )
    .unwrap();
}
