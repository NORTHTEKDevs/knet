// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Northtek
//! The certificates and keys of the TLS tests, made when the tests run, so that no private
//! key lies in the repository: a CA, a server certificate for localhost that it signed, and
//! a second CA that signed nothing. They are written to Cargo's folder for test files.
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256};
use std::{path::PathBuf, sync::OnceLock};

/// The path of `ca.pem`, `other-ca.pem`, `server.pem` or `server.key`.
pub fn fixture(name: &str) -> String {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(make).join(name).to_string_lossy().into_owned()
}

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

fn authority(name: &str) -> (CertificateParams, KeyPair) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    (p, key())
}

fn make() -> PathBuf {
    // a folder of this process's own: several test programs run one after another
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("certs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: String| std::fs::write(dir.join(name), text).unwrap();

    let (ca, ca_key) = authority("kryos test ca");
    write("ca.pem", ca.self_signed(&ca_key).unwrap().pem());
    let (other, other_key) = authority("kryos test other-ca");
    write("other-ca.pem", other.self_signed(&other_key).unwrap().pem());

    let mut server = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    server.distinguished_name.push(DnType::CommonName, "localhost");
    let server_key = key();
    let signed = server.signed_by(&server_key, &Issuer::new(ca, ca_key)).unwrap();
    write("server.pem", signed.pem());
    write("server.key", server_key.serialize_pem());
    dir
}
