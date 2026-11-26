use ckb_testtool::ckb_hash::blake2b_256;
use crrl::{gls254, jq255e};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use secp256k1::{
    All, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Gls,
    Jq,
    Ed,
    Bip340,
    Ckb,
}

impl Scheme {
    pub fn signature_bytes(self) -> usize {
        match self {
            Self::Gls | Self::Jq => 48,
            Self::Ed | Self::Bip340 => 64,
            Self::Ckb => 65,
        }
    }

    pub fn lock_bytes(self) -> usize {
        self.signature_bytes() + if self == Self::Ckb { 0 } else { 32 }
    }
}

pub enum Key {
    Gls(gls254::PrivateKey),
    Jq(jq255e::PrivateKey),
    Ed(SigningKey),
    Bip340(Keypair),
    Ckb(SecretKey),
}

impl Key {
    pub fn from_seed(scheme: Scheme, seed: &[u8; 32], secp: &Secp256k1<All>) -> Self {
        match scheme {
            Scheme::Gls => Self::Gls(gls254::PrivateKey::from_scalar(
                &gls254::Scalar::decode_reduce(seed),
            )),
            Scheme::Jq => Self::Jq(jq255e::PrivateKey::from_scalar(
                &jq255e::Scalar::decode_reduce(seed),
            )),
            Scheme::Ed => Self::Ed(SigningKey::from_bytes(seed)),
            Scheme::Bip340 => Self::Bip340(Keypair::from_seckey_byte_array(secp, *seed).unwrap()),
            Scheme::Ckb => Self::Ckb(SecretKey::from_byte_array(*seed).unwrap()),
        }
    }

    pub fn public_key(&self, secp: &Secp256k1<All>) -> Vec<u8> {
        match self {
            Self::Gls(sk) => sk.public_key.encode().to_vec(),
            Self::Jq(sk) => sk.public_key.encode().to_vec(),
            Self::Ed(sk) => sk.verifying_key().to_bytes().to_vec(),
            Self::Bip340(sk) => sk.x_only_public_key().0.serialize().to_vec(),
            Self::Ckb(sk) => sk.public_key(secp).serialize().to_vec(),
        }
    }

    pub fn sign(&self, digest: &[u8; 32], secp: &Secp256k1<All>) -> Vec<u8> {
        match self {
            Self::Gls(sk) => sk.sign("", digest).to_vec(),
            Self::Jq(sk) => sk.sign("", digest).to_vec(),
            Self::Ed(sk) => sk.sign(digest).to_bytes().to_vec(),
            Self::Bip340(sk) => secp
                .sign_schnorr_no_aux_rand(digest, sk)
                .to_byte_array()
                .to_vec(),
            Self::Ckb(sk) => {
                let (id, compact) = secp
                    .sign_ecdsa_recoverable(Message::from_digest(*digest), sk)
                    .serialize_compact();
                let mut sig = compact.to_vec();
                sig.push(i32::from(id) as u8);
                sig
            }
        }
    }
}

pub fn key_hash(key: &[u8]) -> [u8; 20] {
    blake2b_256(key)[..20].try_into().unwrap()
}

pub fn verify(
    scheme: Scheme,
    key: &[u8],
    signature: &[u8],
    digest: &[u8; 32],
    secp: &Secp256k1<All>,
) -> bool {
    if signature.len() != scheme.signature_bytes() {
        return false;
    }
    match scheme {
        Scheme::Gls => {
            gls254::PublicKey::decode(key).is_some_and(|pk| pk.verify(signature, "", digest))
        }
        Scheme::Jq => {
            jq255e::PublicKey::decode(key).is_some_and(|pk| pk.verify(signature, "", digest))
        }
        Scheme::Ed => {
            let Ok(key_bytes) = key.try_into() else {
                return false;
            };
            VerifyingKey::from_bytes(key_bytes).is_ok_and(|pk| {
                pk.verify_strict(
                    digest,
                    &Signature::from_bytes(signature.try_into().unwrap()),
                )
                .is_ok()
            })
        }
        Scheme::Bip340 => {
            let Ok(pubkey) = key.try_into() else {
                return false;
            };
            XOnlyPublicKey::from_byte_array(pubkey).is_ok_and(|pk| {
                let sig =
                    secp256k1::schnorr::Signature::from_byte_array(signature.try_into().unwrap());
                secp.verify_schnorr(&sig, digest, &pk).is_ok()
            })
        }
        Scheme::Ckb => {
            let Ok(id) = RecoveryId::try_from(i32::from(signature[64])) else {
                return false;
            };
            let Ok(sig) = RecoverableSignature::from_compact(&signature[..64], id) else {
                return false;
            };
            secp.recover_ecdsa(Message::from_digest(*digest), &sig)
                .is_ok_and(|pk| key_hash(&pk.serialize()) == key_hash(key))
        }
    }
}

pub fn reference_check(scheme: Scheme, key: &[u8], sig: &[u8], digest: &[u8; 32]) {
    match scheme {
        Scheme::Ed => {
            assert!(
                crrl::ed25519::PublicKey::decode(key)
                    .unwrap()
                    .verify_raw(sig, digest)
            );
        }
        Scheme::Bip340 => {
            let signature = k256::schnorr::Signature::try_from(sig).unwrap();
            k256::schnorr::VerifyingKey::from_bytes(key)
                .unwrap()
                .verify_raw(digest, &signature)
                .unwrap();
        }
        _ => {}
    }
}
