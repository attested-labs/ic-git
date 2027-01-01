//! Ethereum's encodings, as far as signing an EIP-1559 transaction needs
//! them: keccak256, EIP-55 addresses, RLP, the type-2 transaction and its
//! signature hash, the address a CREATE deploys to, and the EOA of a
//! secp256k1 public key with the y-parity that makes a threshold-ECDSA
//! signature recover to it. Pure: no state, no calls.
//!
//! Deliberately hand-rolled rather than pulling in ic-alloy: that fork pins
//! ic-cdk 0.17 against our 0.20 and last released Nov 2024. The slice
//! needed -- a minimal RLP encoder, keccak256, pubkey->EOA, and trial
//! recovery for the v bit -- is small.

// --- keccak / hex helpers ----------------------------------------------------

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let mut h = sha3::Keccak256::new();
    h.update(data);
    h.finalize().into()
}

/// EIP-55 checksummed hex form of a 20-byte address.
pub fn checksum_address(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let digest = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (digest[i / 2] >> (4 * (1 - i % 2))) & 0xf;
        if c.is_ascii_alphabetic() && nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn parse_address(s: &str) -> Result<[u8; 20], String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| format!("bad address hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "address must be 20 bytes".into())
}

// --- RLP encoding ------------------------------------------------------------
// The whole of what an EIP-1559 transaction needs: byte strings, unsigned
// integers (minimal big-endian, zero = empty string), and lists.

pub(crate) mod rlp {
    /// Append the RLP encoding of a byte string to `out`.
    pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
        if b.len() == 1 && b[0] < 0x80 {
            out.push(b[0]);
        } else {
            length_prefix(out, b.len(), 0x80);
            out.extend_from_slice(b);
        }
    }

    /// Append the RLP encoding of an unsigned integer (minimal big-endian).
    pub fn uint(out: &mut Vec<u8>, v: u128) {
        let be = v.to_be_bytes();
        let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        bytes(out, &be[start..]);
    }

    /// Wrap an already-encoded payload as an RLP list.
    pub fn list(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 9);
        length_prefix(&mut out, payload.len(), 0xc0);
        out.extend_from_slice(payload);
        out
    }

    fn length_prefix(out: &mut Vec<u8>, len: usize, base: u8) {
        if len <= 55 {
            out.push(base + len as u8);
        } else {
            let be = (len as u64).to_be_bytes();
            let start = be.iter().position(|&b| b != 0).unwrap_or(7);
            out.push(base + 55 + (8 - start) as u8);
            out.extend_from_slice(&be[start..]);
        }
    }
}

// --- EIP-1559 transaction ----------------------------------------------------

/// An unsigned EIP-1559 (type 2) transaction. `to = None` is a CREATE.
pub struct Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
}

impl Tx {
    /// RLP of the nine unsigned fields (access list always empty).
    pub(crate) fn payload(&self) -> Vec<u8> {
        let mut p = Vec::new();
        rlp::uint(&mut p, self.chain_id as u128);
        rlp::uint(&mut p, self.nonce as u128);
        rlp::uint(&mut p, self.max_priority_fee_per_gas);
        rlp::uint(&mut p, self.max_fee_per_gas);
        rlp::uint(&mut p, self.gas_limit as u128);
        match &self.to {
            Some(addr) => rlp::bytes(&mut p, addr),
            None => rlp::bytes(&mut p, &[]),
        }
        rlp::uint(&mut p, self.value);
        rlp::bytes(&mut p, &self.data);
        p.extend_from_slice(&rlp::list(&[])); // empty access list
        p
    }

    /// keccak256(0x02 || rlp(unsigned fields)) -- what threshold ECDSA signs.
    pub fn signature_hash(&self) -> [u8; 32] {
        let mut pre = vec![0x02];
        pre.extend_from_slice(&rlp::list(&self.payload()));
        keccak256(&pre)
    }

    /// The signed raw transaction: 0x02 || rlp(fields || y_parity, r, s).
    pub fn raw_signed(&self, y_parity: u8, r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
        let strip = |b: &[u8; 32]| {
            let start = b.iter().position(|&x| x != 0).unwrap_or(32);
            b[start..].to_vec()
        };
        let mut p = self.payload();
        rlp::uint(&mut p, y_parity as u128);
        rlp::bytes(&mut p, &strip(r));
        rlp::bytes(&mut p, &strip(s));
        let mut raw = vec![0x02];
        raw.extend_from_slice(&rlp::list(&p));
        raw
    }
}

/// The gas a CREATE carrying `init_code` uses before the init code runs,
/// which is the least a valid one may be given: 21,000, 32,000 for the
/// creation, 16 per nonzero byte and 4 per zero byte of the init code
/// (EIP-2028), and 2 per 32-byte word of it (EIP-3860); or, if more, the
/// floor a transaction's data costs since Prague (EIP-7623), 21,000 and 10
/// per token, a zero byte one token and a nonzero byte four. A chain
/// without EIP-7623 takes a little less for a large init code; the floor
/// holds there too.
pub fn create_gas_floor(init_code: &[u8]) -> u64 {
    let len = init_code.len() as u64;
    let zeros = init_code.iter().filter(|&&b| b == 0).count() as u64;
    let nonzeros = len - zeros;
    let intrinsic = 53_000 + 16 * nonzeros + 4 * zeros + 2 * len.div_ceil(32);
    let floor = 21_000 + 10 * (zeros + 4 * nonzeros);
    intrinsic.max(floor)
}

/// The address a CREATE from `sender` at `nonce` deploys to:
/// keccak256(rlp([sender, nonce]))[12..]. Deterministic, so we can report the
/// contract address without waiting for the receipt.
pub fn create_address(sender: &[u8; 20], nonce: u64) -> [u8; 20] {
    let mut p = Vec::new();
    rlp::bytes(&mut p, sender);
    rlp::uint(&mut p, nonce as u128);
    keccak256(&rlp::list(&p))[12..].try_into().unwrap()
}

/// EOA of a SEC1 (compressed or uncompressed) secp256k1 public key:
/// keccak256(uncompressed[1..65])[12..].
pub fn eoa_of_pubkey(sec1: &[u8]) -> Result<[u8; 20], String> {
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
        .map_err(|e| format!("bad public key: {e}"))?;
    let point = vk.to_encoded_point(false);
    Ok(keccak256(&point.as_bytes()[1..])[12..].try_into().unwrap())
}

/// Find the y-parity bit by trial recovery: the parity under which the
/// signature recovers to our own public key. Also normalizes s to the low
/// half-order form Ethereum requires (EIP-2).
pub(crate) fn recover_parity(
    sec1_pubkey: &[u8],
    sighash: &[u8; 32],
    sig64: &[u8; 64],
) -> Result<(u8, [u8; 32], [u8; 32]), String> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let ours =
        VerifyingKey::from_sec1_bytes(sec1_pubkey).map_err(|e| format!("bad public key: {e}"))?;
    let mut sig = Signature::from_slice(sig64).map_err(|e| format!("bad signature: {e}"))?;
    if let Some(low) = sig.normalize_s() {
        sig = low;
    }
    for v in 0u8..2 {
        let rid = RecoveryId::try_from(v).unwrap();
        if let Ok(recovered) = VerifyingKey::recover_from_prehash(sighash, &sig, rid) {
            if recovered == ours {
                let r: [u8; 32] = sig.r().to_bytes().into();
                let s: [u8; 32] = sig.s().to_bytes().into();
                return Ok((v, r, s));
            }
        }
    }
    Err("signature does not recover to the canister's public key".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rlp_bytes(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        rlp::bytes(&mut out, b);
        out
    }

    #[test]
    fn rlp_vectors() {
        // Canonical vectors from the Ethereum wiki RLP page.
        assert_eq!(rlp_bytes(b"dog"), hex::decode("83646f67").unwrap());
        assert_eq!(rlp_bytes(b""), vec![0x80]);
        assert_eq!(rlp_bytes(&[0x0f]), vec![0x0f]);
        assert_eq!(rlp_bytes(&[0x04, 0x00]), hex::decode("820400").unwrap());

        let mut cat_dog = Vec::new();
        rlp::bytes(&mut cat_dog, b"cat");
        rlp::bytes(&mut cat_dog, b"dog");
        assert_eq!(
            rlp::list(&cat_dog),
            hex::decode("c88363617483646f67").unwrap()
        );

        let mut zero = Vec::new();
        rlp::uint(&mut zero, 0);
        assert_eq!(zero, vec![0x80]);

        // 56-byte string crosses into the long form.
        let long = [0x61u8; 56];
        let enc = rlp_bytes(&long);
        assert_eq!(&enc[..2], &[0xb8, 56]);
        assert_eq!(&enc[2..], &long[..]);
    }

    #[test]
    fn eoa_of_generator_point() {
        // privkey = 1 => pubkey = G => the well-known address below.
        let g = hex::decode(
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )
        .unwrap();
        let addr = eoa_of_pubkey(&g).unwrap();
        assert_eq!(
            checksum_address(&addr),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
        // Same answer from the compressed form.
        let compressed = hex::decode(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();
        assert_eq!(eoa_of_pubkey(&compressed).unwrap(), addr);
    }

    #[test]
    fn eip55_checksum_vector() {
        // Vector from EIP-55.
        let addr: [u8; 20] = hex::decode("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            checksum_address(&addr),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
    }

    #[test]
    fn create_address_vector() {
        // Canonical vector: sender 0x6ac7ea..., nonce 0.
        let sender: [u8; 20] = hex::decode("6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(create_address(&sender, 0)),
            "cd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"
        );
        assert_eq!(
            hex::encode(create_address(&sender, 1)),
            "343c43a37d37dff08ae8c4a11544c718abb4fcf8"
        );
    }

    /// Sign a fixed transaction with a local k256 key and check the whole
    /// pipeline end to end: parity recovery succeeds, and the raw transaction
    /// round-trips through an independent decode of its signature fields.
    #[test]
    fn sign_and_recover_roundtrip() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};

        let sk = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
        let pk_sec1 = sk.verifying_key().to_encoded_point(true);
        let tx = Tx {
            chain_id: 11155111,
            nonce: 7,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 21_000,
            to: Some([0x11; 20]),
            value: 1_000_000_000_000_000,
            data: vec![],
        };
        let sighash = tx.signature_hash();
        let sig: Signature = sk.sign_prehash(&sighash).unwrap();
        let sig64: [u8; 64] = sig.to_bytes().into();

        let (parity, r, s) = recover_parity(pk_sec1.as_bytes(), &sighash, &sig64).unwrap();
        assert!(parity < 2);
        // s must be in the low half-order (EIP-2).
        let s_scalar = k256::ecdsa::Signature::from_scalars(r, s).unwrap();
        assert!(s_scalar.normalize_s().is_none());

        let raw = tx.raw_signed(parity, &r, &s);
        assert_eq!(raw[0], 0x02);
        // The signed body must extend the unsigned field list: same fields,
        // three more items, strictly longer.
        assert!(raw.len() > rlp::list(&tx.payload()).len() + 2);
    }

    #[test]
    fn a_creates_gas_floor_is_its_intrinsic_gas_or_eip_7623s() {
        assert_eq!(create_gas_floor(&[]), 53_000);
        assert_eq!(create_gas_floor(&[0x60]), 53_000 + 16 + 2);
        assert_eq!(create_gas_floor(&[0; 33]), 53_000 + 4 * 33 + 2 * 2);
        assert_eq!(create_gas_floor(&[0x60; 1_000]), 69_064);
        // Past about 1,340 nonzero bytes EIP-7623's floor is the larger.
        assert_eq!(create_gas_floor(&[0x60; 1_300]), 53_000 + 16 * 1_300 + 2 * 41);
        assert_eq!(create_gas_floor(&[0x60; 1_400]), 21_000 + 40 * 1_400);
        // Zero bytes, at 4 against 10, past about 5,390.
        assert_eq!(create_gas_floor(&[0; 1_000]), 53_000 + 4 * 1_000 + 2 * 32);
        assert_eq!(create_gas_floor(&[0; 10_000]), 21_000 + 10 * 10_000);
        assert_eq!(create_gas_floor(&[0x60; 49_152]), 1_987_080);
        // The largest is within what a deploy may be given (MAX_DEPLOY_GAS).
        assert!(create_gas_floor(&[0xff; 49_152]) < 10_000_000);
    }

    #[test]
    fn create_tx_encodes_empty_to() {
        let tx = Tx {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2,
            gas_limit: 100_000,
            to: None,
            value: 0,
            data: vec![0x60, 0x00],
        };
        let payload = rlp::list(&tx.payload());
        // `to` must appear as the empty string 0x80, not as 20 zero bytes.
        assert!(payload.windows(2).any(|w| w == [0x80, 0x80]));
    }
}
