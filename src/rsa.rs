use rsa::{
    PrivateKey, PublicKey,
    pkcs1v15::{Signature, SigningKey, VerifyingKey},
};

pub use rand;
pub use rsa::{BoxedUint as BigUint, Oaep, pkcs1v15};
pub use sha2::{Sha256, Sha384};

// Per recent NIST/NSA PQC concerns, raise to 3072
pub const MIN_BITS: usize = 3072;

pub type RS256PrivateKey = PrivateKey;
pub type RS256PublicKey = PublicKey;
pub type RS256Signature = Signature;
pub type RS256Digest = Sha256;
pub type RS256VerifyingKey = VerifyingKey<Sha256>;
pub type RS256SigningKey = SigningKey<Sha256>;

pub type RS384Digest = Sha384;
pub type RS384VerifyingKey = VerifyingKey<Sha384>;
pub type RS384SigningKey = SigningKey<Sha384>;

pub fn new_key(bits: usize) -> rsa::errors::Result<PrivateKey> {
    let bits = std::cmp::max(bits, MIN_BITS);
    let mut rng = rand::rng();
    PrivateKey::new(&mut rng, bits)
}

pub fn oaep_sha256_encrypt(public_key: &PublicKey, data: &[u8]) -> rsa::errors::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let padding = Oaep::<Sha256>::new();
    public_key.encrypt(&mut rng, padding, data)
}

pub fn oaep_sha256_decrypt(
    private_key: &PrivateKey,
    ciphertext: &[u8],
) -> rsa::errors::Result<Vec<u8>> {
    let padding = Oaep::<Sha256>::new();
    private_key.decrypt(padding, ciphertext)
}
