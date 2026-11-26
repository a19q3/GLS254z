#![no_std]
#![no_main]

use blake2b_ref::{Blake2b, Blake2bBuilder};
use ckb_std::{
    ckb_constants::Source,
    ckb_types::{packed::ScriptReader, prelude::*},
    error::SysError,
    syscalls,
};

ckb_std::entry!(main);
ckb_std::default_alloc!(1024, 4096, 64);

const KEY_BYTES: usize = 32;
#[cfg(any(feature = "gls", feature = "jq"))]
const SIG_BYTES: usize = 48;
#[cfg(any(feature = "ed", feature = "bip340"))]
const SIG_BYTES: usize = 64;
const LOCK_BYTES: usize = KEY_BYTES + SIG_BYTES;
const LOCK_OFFSET: usize = 20;
const HASH_PERSONAL: &[u8; 16] = b"ckb-default-hash";

type LockResult<T> = Result<T, i8>;
const ENCODING: i8 = 10;
const KEY_MISMATCH: i8 = 11;
const SIGNATURE: i8 = 12;
const SYSCALL: i8 = 13;

fn hasher() -> Blake2b {
    Blake2bBuilder::new(32).personal(HASH_PERSONAL).build()
}

fn length(result: Result<usize, SysError>) -> LockResult<usize> {
    match result {
        Ok(n) | Err(SysError::LengthNotEnough(n)) => Ok(n),
        Err(_) => Err(SYSCALL),
    }
}

fn read_prefix(buf: &mut [u8], offset: usize, index: usize, source: Source) -> LockResult<usize> {
    let n = length(syscalls::load_witness(buf, offset, index, source))?;
    if n < buf.len() {
        return Err(ENCODING);
    }
    Ok(n)
}

fn le32(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes.try_into().unwrap()) as usize
}

fn read_lock() -> LockResult<([u8; LOCK_BYTES], usize)> {
    let mut prefix = [0; LOCK_OFFSET + LOCK_BYTES];
    let total = read_prefix(&mut prefix, 0, 0, Source::GroupInput)?;
    let input_type = le32(&prefix[8..12]);
    let output_type = le32(&prefix[12..16]);
    if le32(&prefix[..4]) != total
        || le32(&prefix[4..8]) != 16
        || input_type != prefix.len()
        || !(input_type..=total).contains(&output_type)
        || le32(&prefix[16..20]) != LOCK_BYTES
    {
        return Err(ENCODING);
    }
    // WitnessArgs has two more BytesOpt fields. They may be present and
    // are signed as received, including their Molecule length prefixes.
    for (start, end) in [(input_type, output_type), (output_type, total)] {
        if start != end {
            let span = end - start;
            if span < 4 {
                return Err(ENCODING);
            }
            let mut count = [0; 4];
            read_prefix(&mut count, start, 0, Source::GroupInput)?;
            if le32(&count) != span - 4 {
                return Err(ENCODING);
            }
        }
    }
    Ok((prefix[LOCK_OFFSET..].try_into().unwrap(), total))
}

fn hash_witness(
    hash: &mut Blake2b,
    index: usize,
    source: Source,
    len: usize,
    blank_lock: bool,
) -> LockResult<()> {
    hash.update(&(len as u64).to_le_bytes());
    let mut chunk = [0; 4096];
    let mut offset = 0;
    while offset < len {
        let take = (len - offset).min(chunk.len());
        let bytes = &mut chunk[..take];
        if read_prefix(bytes, offset, index, source)? != len - offset {
            return Err(SYSCALL);
        }
        if blank_lock && offset == 0 {
            bytes[LOCK_OFFSET..LOCK_OFFSET + LOCK_BYTES].fill(0);
        }
        hash.update(bytes);
        offset += take;
    }
    Ok(())
}

fn hash_witnesses(hash: &mut Blake2b, mut index: usize, source: Source) -> LockResult<()> {
    loop {
        let result = syscalls::load_witness(&mut [], 0, index, source);
        if result == Err(SysError::IndexOutOfBound) {
            return Ok(());
        }
        hash_witness(hash, index, source, length(result)?, false)?;
        index += 1;
    }
}

fn sighash(first_len: usize) -> LockResult<[u8; 32]> {
    let mut tx_hash = [0; 32];
    if length(syscalls::load_tx_hash(&mut tx_hash, 0))? != tx_hash.len() {
        return Err(SYSCALL);
    }
    let mut hash = hasher();
    hash.update(&tx_hash);
    hash_witness(&mut hash, 0, Source::GroupInput, first_len, true)?;
    hash_witnesses(&mut hash, 1, Source::GroupInput)?;
    let mut inputs = 0;
    loop {
        match syscalls::load_input(&mut [], 0, inputs, Source::Input) {
            Err(SysError::IndexOutOfBound) => break,
            result => {
                length(result)?;
            }
        }
        inputs += 1;
    }
    hash_witnesses(&mut hash, inputs, Source::Input)?;
    let mut digest = [0; 32];
    hash.finalize(&mut digest);
    Ok(digest)
}

fn verify_transaction() -> LockResult<()> {
    let mut script = [0; 73];
    if length(syscalls::load_script(&mut script, 0))? != script.len() {
        return Err(ENCODING);
    }
    let script = ScriptReader::from_slice(&script).map_err(|_| ENCODING)?;
    let args = script.args().raw_data();
    if args.len() != 20 {
        return Err(ENCODING);
    }

    let (lock, first_len) = read_lock()?;
    let (key, signature) = lock.split_at(KEY_BYTES);
    let mut hash = hasher();
    hash.update(key);
    let mut actual = [0; 32];
    hash.finalize(&mut actual);
    if actual[..20] != *args {
        return Err(KEY_MISMATCH);
    }

    if verify(
        key.try_into().unwrap(),
        signature.try_into().unwrap(),
        &sighash(first_len)?,
    ) {
        Ok(())
    } else {
        Err(SIGNATURE)
    }
}

#[cfg(feature = "gls")]
fn verify(key: &[u8; 32], signature: &[u8; SIG_BYTES], digest: &[u8; 32]) -> bool {
    crrl::gls254::PublicKey::decode(key).is_some_and(|pk| pk.verify(signature, "", digest))
}

#[cfg(feature = "jq")]
fn verify(key: &[u8; 32], signature: &[u8; SIG_BYTES], digest: &[u8; 32]) -> bool {
    crrl::jq255e::PublicKey::decode(key).is_some_and(|pk| pk.verify(signature, "", digest))
}

#[cfg(feature = "ed")]
fn verify(key: &[u8; 32], signature: &[u8; SIG_BYTES], digest: &[u8; 32]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    VerifyingKey::from_bytes(key).is_ok_and(|pk| {
        pk.verify_strict(digest, &Signature::from_bytes(signature))
            .is_ok()
    })
}

#[cfg(feature = "bip340")]
fn verify(key: &[u8; 32], signature: &[u8; SIG_BYTES], digest: &[u8; 32]) -> bool {
    use k256::schnorr::{Signature, VerifyingKey};
    let Ok(sig) = Signature::try_from(signature.as_slice()) else {
        return false;
    };
    VerifyingKey::from_bytes(key).is_ok_and(|pk| pk.verify_raw(digest, &sig).is_ok())
}

#[cfg(feature = "probe")]
mod probe;

fn main() -> i8 {
    #[cfg(feature = "probe")]
    if ckb_std::env::argv().is_empty() {
        return probe::run().err().unwrap_or(0);
    }
    verify_transaction().err().unwrap_or(0)
}
