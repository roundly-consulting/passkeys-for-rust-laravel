//! The shipped trust anchors are exactly the vendor certificates `resources/roots/README.md`
//! lists, pinned by their SHA-256 fingerprints.

use crypto_for_rust_laravel::hash::HashAlgorithm;
use crypto_for_rust_laravel::x509::Chain;

const DIR: &str = env!("CARGO_MANIFEST_DIR");

const PINNED: &[(&str, &str)] = &[
    (
        "apple/apple-webauthn-root-ca.pem",
        "0915dd5c07a28db549d1f677bb5a75d4bfbe9561a773424327762e9e02f9bb29",
    ),
    (
        "android-key/google-hardware-attestation-2016.pem",
        "c1984a3ef45c1e2a918551de10603c86f7051b2249c4891cae3230eabd0c97d5",
    ),
    (
        "android-key/google-hardware-attestation-2019.pem",
        "1ef1a04b8ba58ab94589ac498c8982a783f24ea7307e0159a0c3a73b377d87cc",
    ),
    (
        "android-key/google-hardware-attestation-2021.pem",
        "ab6641178a36e179aa0c1cdddf9a16eb45fa20943e2b8cd7c7c05c26cf8b487a",
    ),
    (
        "android-key/google-hardware-attestation-2022.pem",
        "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
    ),
    (
        "android-key/google-key-attestation-ca1-2025.pem",
        "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
    ),
];

#[test]
fn every_shipped_root_matches_its_pinned_fingerprint() {
    for (file, fingerprint) in PINNED {
        let pem = std::fs::read(format!("{DIR}/resources/roots/{file}")).unwrap();
        let chain = Chain::from_pem_bundle(&pem).unwrap();
        let actual: Vec<String> = chain
            .fingerprints(HashAlgorithm::Sha256)
            .into_iter()
            .map(|print| print.replace(':', "").to_lowercase())
            .collect();
        assert_eq!(actual, [(*fingerprint).to_owned()], "{file}");
    }
}

#[test]
fn nothing_else_is_shipped() {
    let mut shipped = Vec::new();
    for format in ["apple", "android-key"] {
        for entry in std::fs::read_dir(format!("{DIR}/resources/roots/{format}")).unwrap() {
            shipped.push(format!("{format}/{}", entry.unwrap().file_name().to_string_lossy()));
        }
    }
    shipped.sort();
    let mut pinned: Vec<String> = PINNED.iter().map(|(file, _)| (*file).to_owned()).collect();
    pinned.sort();
    assert_eq!(shipped, pinned);
    let formats: Vec<String> = std::fs::read_dir(format!("{DIR}/resources/roots"))
        .unwrap()
        .filter_map(|entry| entry.ok().filter(|entry| entry.path().is_dir()))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(formats.len(), 2, "{formats:?}");
}
