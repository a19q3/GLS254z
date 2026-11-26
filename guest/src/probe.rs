// This ELF is separate from the measured transaction locks. Each record
// contains upstream outputs computed on the host before the ELF is run.
use crate::{ENCODING, LockResult, Source, read_prefix};
use crrl::{
    field::{GFb127, GFb254},
    gls254::{Point, Scalar},
};

fn field(a: &[u8]) -> GFb127 {
    GFb127::w64le(
        u64::from_le_bytes(a[..8].try_into().unwrap()),
        u64::from_le_bytes(a[8..16].try_into().unwrap()),
    )
}

pub fn run() -> LockResult<()> {
    // a, b, c, d (raw 128-bit limbs), a*b, a^2, (a+b*u)*(c+d*u),
    // (a+b*u)^2, canonical scalar, GLV decomposition, encoded point,
    // the two u64 challenge limbs, and the expected multiscalar point.
    let mut record = [0; 312];
    let mut offset = 0;
    loop {
        let remaining = read_prefix(&mut record, offset, 0, Source::GroupInput)?;
        if remaining % record.len() != 0 {
            return Err(ENCODING);
        }
        let [a, b, c, d] = core::array::from_fn(|i| field(&record[16 * i..16 * (i + 1)]));
        let ab = GFb254::from_b127(a, b);
        let cd = GFb254::from_b127(c, d);
        if (a * b).encode() != record[64..80]
            || a.square().encode() != record[80..96]
            || (ab * cd).encode() != record[96..128]
            || ab.square().encode() != record[128..160]
        {
            return Err(20);
        }
        let scalar = Scalar::decode(&record[160..192]).ok_or(ENCODING)?;
        let (n0, s0, n1, s1) = Point::split_mu_verify(&scalar);
        if n0.to_le_bytes() != record[192..208]
            || s0.to_le_bytes() != record[208..212]
            || n1.to_le_bytes() != record[212..228]
            || s1.to_le_bytes() != record[228..232]
        {
            return Err(21);
        }
        let point = Point::decode(&record[232..264]).ok_or(ENCODING)?;
        let u0 = u64::from_le_bytes(record[264..272].try_into().unwrap());
        let u1 = u64::from_le_bytes(record[272..280].try_into().unwrap());
        if point.mul64mu_add_mulgen_vartime(u0, u1, &scalar).encode() != record[280..312] {
            return Err(22);
        }
        if remaining == record.len() {
            return Ok(());
        }
        offset += record.len();
    }
}
