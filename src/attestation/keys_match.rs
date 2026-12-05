use crypto_for_rust_laravel::hash::constant_time_equals;
use crypto_for_rust_laravel::signature::PublicKey;

/// Whether two public keys are the same key: same type, same curve and point, same modulus and
/// exponent, or the same Ed25519 bytes. Compared in constant time.
pub fn keys_match(a: &PublicKey, b: &PublicKey) -> bool {
    match (a, b) {
        (PublicKey::Ec(a), PublicKey::Ec(b)) => {
            if a.curve() != b.curve() {
                return false;
            }
            let (a, b) = (a.coordinates(), b.coordinates());
            constant_time_equals(&a.x, &b.x) & constant_time_equals(&a.y, &b.y)
        }
        (PublicKey::Rsa(a), PublicKey::Rsa(b)) => {
            constant_time_equals(a.modulus(), b.modulus()) & constant_time_equals(a.exponent(), b.exponent())
        }
        (PublicKey::Okp(a), PublicKey::Okp(b)) => constant_time_equals(a.public_key(), b.public_key()),
        _ => false,
    }
}
