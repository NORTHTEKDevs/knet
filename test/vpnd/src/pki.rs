// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! Certificates made here, good for nothing but tests. Two shapes, as measured at the real
//! services: `riseup`, with elliptic curves, one authority for servers and another for clients;
//! and `vpngate`, with RSA, an intermediate authority, and one client certificate for all that
//! is of version 1 and signed with SHA-1.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, DigitallySignedStruct, ServerConfig, SignatureScheme};

use crate::util::{b64, lock, random, unb64};

const DAY: Duration = Duration::from_secs(86400);

pub struct Pki {
    /// What clients check the server against.
    pub ca: String,
    pub client_cert: String,
    pub client_key: String,
    gate: bool,
    /// What signs servers, its key, and the certificates between it and the root.
    issuer_key: KeyPair,
    chain: Vec<u8>,
    /// What clients have to be signed by, for a service that looks.
    client_ca: Vec<u8>,
}

fn pem(label: &str, der: &[u8]) -> String {
    let lines: String = b64(der).as_bytes().chunks(64).map(|line| String::from_utf8_lossy(line).into_owned() + "\n").collect();
    format!("-----BEGIN {label}-----\n{lines}-----END {label}-----\n")
}

fn unpem(text: &str) -> Option<Vec<u8>> {
    let body = text.split("-----BEGIN ").nth(1)?.split_once("-----")?.1.split("-----END").next()?;
    unb64(&body.split_whitespace().collect::<String>())
}

fn rsa_key(bits: usize) -> Result<(rsa::PrivateKey, KeyPair), String> {
    let key = rsa::PrivateKey::new(&mut rand::rng(), bits).map_err(|error| error.to_string())?;
    let der = key.to_pkcs8_der().map_err(|error| error.to_string())?.as_bytes().to_vec();
    let pair = KeyPair::from_pkcs8_der_and_sign_algo(&der.into(), &rcgen::PKCS_RSA_SHA256).map_err(|error| error.to_string())?;
    Ok((key, pair))
}

fn curve_key() -> Result<KeyPair, String> {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|error| error.to_string())
}

fn name(common: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common);
    name
}

fn authority(common: &str, below: u8) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = name(common);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(below));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = (SystemTime::now() - 50 * DAY).into();
    params.not_after = (SystemTime::now() + 5 * 365 * DAY).into();
    params
}

const ROOT: &str = "vpnd test root";
const CLIENTS: &str = "vpnd test root (client certificates only!)";
const BETWEEN: &str = "vpnd test R1";

/// How the server shows itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Look {
    Good,
    /// Signed by an authority that the client does not know.
    Other,
    /// Good for a client, not for a server.
    Client,
    Expired,
    /// Not valid yet.
    Early,
    /// In another name.
    Name,
    /// The right certificate, but the server does not have its key.
    Stolen,
}

pub const LOOKS: [(&str, Look); 7] = [("good", Look::Good), ("other", Look::Other), ("client", Look::Client), ("expired", Look::Expired), ("early", Look::Early), ("name", Look::Name), ("stolen", Look::Stolen)];

impl Pki {
    pub fn new(gate: bool, root_bits: usize) -> Result<Pki, String> {
        let say = |error: rcgen::Error| format!("certificates: {error}");
        if !gate {
            let (root_key, client_root) = (curve_key()?, curve_key()?);
            let root = authority(ROOT, 1).self_signed(&root_key).map_err(say)?;
            let for_clients = authority(CLIENTS, 1).self_signed(&client_root).map_err(say)?;
            let (rsa, pair) = rsa_key(2048)?;
            let mut client = CertificateParams::default();
            client.distinguished_name = name(&format!("UNLIMITED{}", crate::util::hex(&random::<8>())));
            client.not_before = (SystemTime::now() - DAY).into();
            client.not_after = (SystemTime::now() + 35 * DAY).into();
            client.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            client.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            client.use_authority_key_identifier_extension = true;
            let client = client.signed_by(&pair, &Issuer::new(authority(CLIENTS, 1), client_root)).map_err(say)?;
            return Ok(Pki {
                ca: root.pem(),
                client_cert: client.pem(),
                client_key: rsa_pem(&rsa)?,
                gate,
                issuer_key: root_key,
                chain: Vec::new(),
                client_ca: for_clients.der().to_vec(),
            });
        }
        // RSA keys take their time, so they are made side by side.
        let (root, between, client) = std::thread::scope(|scope| {
            let root = scope.spawn(|| rsa_key(root_bits));
            let between = scope.spawn(|| rsa_key(2048));
            let client = scope.spawn(|| rsa_key(2048));
            let wait = |thread: std::thread::ScopedJoinHandle<'_, Result<_, String>>| thread.join().map_err(|_| "a key failed".to_string())?;
            Ok::<_, String>((wait(root)?, wait(between)?, wait(client)?))
        })?;
        let ca = authority(ROOT, 1).self_signed(&root.1).map_err(say)?;
        let mut middle = authority(BETWEEN, 0);
        middle.use_authority_key_identifier_extension = true;
        let chain = middle.signed_by(&between.1, &Issuer::new(authority(ROOT, 1), root.1)).map_err(say)?;
        let old = version_one("vpnd test client", &client.0)?;
        Ok(Pki { ca: ca.pem(), client_cert: pem("CERTIFICATE", &old), client_key: rsa_pem(&client.0)?, gate, issuer_key: between.1, chain: chain.der().to_vec(), client_ca: Vec::new() })
    }

    /// Writes all of it to a folder, for other servers of the same service.
    pub fn save(&self, folder: &Path) -> Result<(), String> {
        std::fs::create_dir_all(folder).map_err(|error| error.to_string())?;
        let put = |file: &str, text: &str| std::fs::write(folder.join(file), text).map_err(|error| format!("{file}: {error}"));
        put("kind", if self.gate { "vpngate" } else { "riseup" })?;
        put("ca.crt", &self.ca)?;
        put("client.crt", &self.client_cert)?;
        put("client.key", &self.client_key)?;
        put("issuer.key", &self.issuer_key.serialize_pem())?;
        put("chain.crt", &if self.gate { pem("CERTIFICATE", &self.chain) } else { String::new() })?;
        put("client-ca.crt", &if self.gate { String::new() } else { pem("CERTIFICATE", &self.client_ca) })
    }

    pub fn load(folder: &Path) -> Result<Pki, String> {
        let get = |file: &str| std::fs::read_to_string(folder.join(file)).map_err(|error| format!("{}: {error}", folder.join(file).display()));
        let gate = get("kind")? == "vpngate";
        let key = get("issuer.key")?;
        let der = unpem(&key).ok_or("issuer.key is no key")?;
        let algorithm = if gate { &rcgen::PKCS_RSA_SHA256 } else { &rcgen::PKCS_ECDSA_P256_SHA256 };
        Ok(Pki {
            ca: get("ca.crt")?,
            client_cert: get("client.crt")?,
            client_key: get("client.key")?,
            gate,
            issuer_key: KeyPair::from_pkcs8_der_and_sign_algo(&der.into(), algorithm).map_err(|error| format!("issuer.key: {error}"))?,
            chain: unpem(&get("chain.crt")?).unwrap_or_default(),
            client_ca: unpem(&get("client-ca.crt")?).unwrap_or_default(),
        })
    }

    /// A certificate for a server with these names and addresses.
    fn server(&self, names: &[String], look: Look) -> Result<Arc<CertifiedKey>, String> {
        let say = |error: rcgen::Error| format!("certificates: {error}");
        let pair = || if self.gate { rsa_key(2048).map(|key| key.1) } else { curve_key() };
        let own = pair()?;
        let mut params = CertificateParams::default();
        let other = ["somebody-else.test".to_string()];
        let names = if look == Look::Name { &other[..] } else { names };
        params.distinguished_name = name(&names[0]);
        for name in names {
            params.subject_alt_names.push(match name.parse() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => SanType::DnsName(name.as_str().try_into().map_err(say)?),
            });
        }
        let now = SystemTime::now();
        let (from, until) = match look {
            Look::Expired => (now - 90 * DAY, now - DAY),
            Look::Early => (now + 2 * DAY, now + 90 * DAY),
            _ => (now - 2 * DAY, now + 90 * DAY),
        };
        (params.not_before, params.not_after) = (from.into(), until.into());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if self.gate {
            params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
        }
        params.extended_key_usages = vec![if look == Look::Client { ExtendedKeyUsagePurpose::ClientAuth } else { ExtendedKeyUsagePurpose::ServerAuth }];
        params.use_authority_key_identifier_extension = true;
        let above = authority(if self.gate { BETWEEN } else { ROOT }, u8::from(!self.gate));
        let cert = if look == Look::Other {
            // The same name above, another key.
            params.signed_by(&own, &Issuer::new(above, pair()?))
        } else {
            params.signed_by(&own, &Issuer::new(above, &self.issuer_key))
        }
        .map_err(say)?;
        let mut chain = vec![cert.der().clone()];
        if self.gate {
            chain.push(CertificateDer::from(self.chain.clone()));
        }
        let key = if look == Look::Stolen { pair()? } else { own };
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|error| error.to_string())?;
        Ok(Arc::new(CertifiedKey::new(chain, key)))
    }

    fn config(versions: &[&'static rustls::SupportedProtocolVersion], check: Arc<dyn ClientCertVerifier>, shown: Arc<dyn ResolvesServerCert>) -> Result<ServerConfig, String> {
        // Deprecated only because it has no key exchange against quantum computers.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|error| error.to_string())?
            .with_client_cert_verifier(check)
            .with_cert_resolver(shown);
        // OpenVPN never resumes a session.
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        Ok(config)
    }

    /// TLS for the control channel of OpenVPN, and the switch for the server's certificate.
    pub fn control(self: &Arc<Pki>, host: &str, versions: &[&'static rustls::SupportedProtocolVersion], rule: ClientRule) -> Result<(Arc<ServerConfig>, Arc<Shown>), String> {
        if rule == ClientRule::Ours && self.client_ca.is_empty() {
            return Err("certificates of this kind have no authority for clients: they can only be asked for".into());
        }
        let names = vec![host.to_string()];
        let now = Mutex::new((Look::Good, self.server(&names, Look::Good)?));
        let shown = Arc::new(Shown { pki: self.clone(), names, now });
        let check = Check { rule, ca: self.client_ca.clone(), hints: Parts::read(&self.client_ca).map(|ca| rustls::DistinguishedName::from(ca.subject.to_vec())).into_iter().collect() };
        Ok((Arc::new(Pki::config(versions, Arc::new(check), shown.clone())?), shown))
    }

    /// TLS for the name server.
    pub fn names(self: &Arc<Pki>, names: Vec<String>) -> Result<Arc<ServerConfig>, String> {
        let now = Mutex::new((Look::Good, self.server(&names, Look::Good)?));
        let check = Check { rule: ClientRule::None, ca: Vec::new(), hints: Vec::new() };
        let mut config = Pki::config(&[&rustls::version::TLS13, &rustls::version::TLS12], Arc::new(check), Arc::new(Shown { pki: self.clone(), names, now }))?;
        config.alpn_protocols = vec![b"dot".to_vec()];
        Ok(Arc::new(config))
    }
}

fn rsa_pem(key: &rsa::PrivateKey) -> Result<String, String> {
    key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).map(|text| text.to_string()).map_err(|error| error.to_string())
}

/// The certificate a server shows, which can change while it runs.
pub struct Shown {
    pki: Arc<Pki>,
    names: Vec<String>,
    now: Mutex<(Look, Arc<CertifiedKey>)>,
}

impl Shown {
    pub fn look(&self, look: Look) -> Result<(), String> {
        let fresh = self.pki.server(&self.names, look)?;
        *lock(&self.now) = (look, fresh);
        Ok(())
    }
}

impl std::fmt::Debug for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", lock(&self.now).0)
    }
}

impl ResolvesServerCert for Shown {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(lock(&self.now).1.clone())
    }
}

/// What the server wants to see from clients.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientRule {
    None,
    /// Any certificate, or none.
    Any,
    /// One that this service has signed, and that has not expired.
    Ours,
}

/// Looks at the certificates of clients. The usual checkers cannot read version 1.
#[derive(Debug)]
struct Check {
    rule: ClientRule,
    ca: Vec<u8>,
    hints: Vec<rustls::DistinguishedName>,
}

impl ClientCertVerifier for Check {
    fn offer_client_auth(&self) -> bool {
        self.rule != ClientRule::None
    }

    fn client_auth_mandatory(&self) -> bool {
        self.rule == ClientRule::Ours
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(&self, cert: &CertificateDer<'_>, _: &[CertificateDer<'_>], now: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        let parts = Parts::read(cert).ok_or(CertificateError::BadEncoding)?;
        if self.rule == ClientRule::Ours {
            let ca = Parts::read(&self.ca).ok_or(CertificateError::UnknownIssuer)?;
            if parts.issuer != ca.subject {
                return Err(CertificateError::UnknownIssuer.into());
            }
            let algorithm: &dyn VerificationAlgorithm = &signature::ECDSA_P256_SHA256_ASN1;
            UnparsedPublicKey::new(algorithm, ca.key).verify(parts.signed, parts.signature).map_err(|_| CertificateError::BadSignature)?;
            let now = digits(now.as_secs());
            if now > parts.until {
                return Err(CertificateError::Expired.into());
            }
            if now < parts.from {
                return Err(CertificateError::NotValidYet.into());
            }
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        let parts = Parts::read(cert).ok_or(CertificateError::BadEncoding)?;
        let algorithm: &dyn VerificationAlgorithm = match signed.scheme {
            SignatureScheme::RSA_PKCS1_SHA1 => &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            SignatureScheme::RSA_PSS_SHA256 => &signature::RSA_PSS_2048_8192_SHA256,
            SignatureScheme::RSA_PSS_SHA384 => &signature::RSA_PSS_2048_8192_SHA384,
            SignatureScheme::RSA_PSS_SHA512 => &signature::RSA_PSS_2048_8192_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256 => &signature::ECDSA_P256_SHA256_ASN1,
            SignatureScheme::ECDSA_NISTP384_SHA384 => &signature::ECDSA_P384_SHA384_ASN1,
            SignatureScheme::ED25519 => &signature::ED25519,
            _ => return Err(CertificateError::BadSignature.into()),
        };
        UnparsedPublicKey::new(algorithm, parts.key).verify(message, signed.signature()).map_err(|_| CertificateError::BadSignature)?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.3 has done away with the older padding for RSA.
        if matches!(signed.scheme, SignatureScheme::RSA_PKCS1_SHA1 | SignatureScheme::RSA_PKCS1_SHA256 | SignatureScheme::RSA_PKCS1_SHA384 | SignatureScheme::RSA_PKCS1_SHA512) {
            return Err(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        }
        self.verify_tls12_signature(message, cert, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme as S;
        vec![S::ECDSA_NISTP256_SHA256, S::ECDSA_NISTP384_SHA384, S::ED25519, S::RSA_PSS_SHA256, S::RSA_PSS_SHA384, S::RSA_PSS_SHA512, S::RSA_PKCS1_SHA256, S::RSA_PKCS1_SHA384, S::RSA_PKCS1_SHA512, S::RSA_PKCS1_SHA1]
    }
}

/// One value of DER: its tag, the whole of it, its content, and what follows it.
fn value(data: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let first = usize::from(*data.get(1)?);
    let (head, len) = match first {
        0..=127 => (2, first),
        0x81 => (3, usize::from(*data.get(2)?)),
        0x82 => (4, usize::from(*data.get(2)?) << 8 | usize::from(*data.get(3)?)),
        _ => return None,
    };
    let whole = data.get(..head + len)?;
    Some((data[0], whole, &whole[head..], &data[head + len..]))
}

fn wrap(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut out = vec![tag];
    match content.len() {
        len @ 0..=127 => out.push(len as u8),
        len @ 128..=255 => out.extend([0x81, len as u8]),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend(content);
    out
}

/// What the check needs from a certificate of any version.
struct Parts<'a> {
    signed: &'a [u8],
    signature: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    from: String,
    until: String,
    /// The bits of the public key.
    key: &'a [u8],
}

impl Parts<'_> {
    fn read(der: &[u8]) -> Option<Parts<'_>> {
        let (_, _, cert, _) = value(der)?;
        let (_, signed, mut body, rest) = value(cert)?;
        let (_, _, _, rest) = value(rest)?;
        let (_, _, signature, _) = value(rest)?;
        // Only versions 2 and 3 say which they are.
        if body.first() == Some(&0xa0) {
            body = value(body)?.3;
        }
        let (_, _, _, body) = value(body)?;
        let (_, _, _, body) = value(body)?;
        let (_, issuer, _, body) = value(body)?;
        let (_, _, dates, body) = value(body)?;
        let (_, subject, _, body) = value(body)?;
        let (_, _, key, _) = value(body)?;
        let (_, _, _, bits) = value(key)?;
        let date = |tag: u8, text: &[u8]| {
            let text = std::str::from_utf8(text).ok()?.trim_end_matches('Z').to_string();
            Some(if tag == 0x17 { format!("{}{text}", if text.as_bytes().first()? < &b'5' { "20" } else { "19" }) } else { text })
        };
        let (from_tag, _, from, dates) = value(dates)?;
        let (until_tag, _, until, _) = value(dates)?;
        Some(Parts { signed, signature: signature.get(1..)?, issuer, subject, from: date(from_tag, from)?, until: date(until_tag, until)?, key: value(bits)?.2.get(1..)? })
    }
}

/// The name of whom a certificate is for.
pub fn common_name(cert: &[u8]) -> Option<String> {
    let subject = Parts::read(cert)?.subject;
    let at = subject.windows(5).position(|five| five == [6, 3, 0x55, 4, 3])?;
    Some(String::from_utf8_lossy(value(&subject[at + 5..])?.2).into_owned())
}

/// A moment as year, month, day, hour, minute and second in fourteen digits.
fn digits(seconds: u64) -> String {
    // Days to a date, by the way Howard Hinnant has written down.
    let days = (seconds / 86400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let clock = seconds % 86400;
    format!("{year:04}{month:02}{day:02}{:02}{:02}{:02}", clock / 3600, clock / 60 % 60, clock % 60)
}

/// A certificate as they were made before 1996: no extensions, signed by its own key.
fn version_one(common: &str, key: &rsa::PrivateKey) -> Result<Vec<u8>, String> {
    let sha1_with_rsa = wrap(0x30, &[&[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5], &[5, 0]]);
    let part = |oid: u8, tag: u8, text: &str| wrap(0x31, &[&wrap(0x30, &[&[0x06, 3, 0x55, 4, oid], &wrap(tag, &[text.as_bytes()])])]);
    let name = wrap(0x30, &[&part(3, 0x0c, common), &part(6, 0x13, "JP")]);
    let dates = wrap(0x30, &[&wrap(0x17, &[b"130211034949Z"]), &wrap(0x17, &[b"370119031407Z"])]);
    let public = key.to_public_key().to_public_key_der().map_err(|error| error.to_string())?;
    let signed = wrap(0x30, &[&[2, 1, 0], &sha1_with_rsa, &name, &dates, &name, public.as_bytes()]);
    let signature = key.pkcs1v15_sign::<sha1::Sha1>(&signed).map_err(|error| error.to_string())?;
    Ok(wrap(0x30, &[&signed, &sha1_with_rsa, &wrap(3, &[&[0], &signature])]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> u64 {
        SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs())
    }

    #[test]
    fn dates_are_written_as_certificates_have_them() {
        assert_eq!(digits(0), "19700101000000");
        assert_eq!(digits(951_782_399), "20000228235959");
        assert_eq!(digits(951_782_400), "20000229000000");
        assert_eq!(digits(1_798_502_400), "20261229000000");
    }

    #[test]
    fn the_checker_takes_ours_and_no_others() {
        let (ours, others) = (Pki::new(false, 0).unwrap(), Pki::new(false, 0).unwrap());
        let check = Check { rule: ClientRule::Ours, ca: ours.client_ca.clone(), hints: Vec::new() };
        let cert = |pki: &Pki| CertificateDer::from(unpem(&pki.client_cert).unwrap());
        let at = |days: i64| UnixTime::since_unix_epoch(Duration::from_secs((now() as i64 + days * 86400) as u64));
        assert!(check.verify_client_cert(&cert(&ours), &[], at(0)).is_ok());
        assert!(matches!(check.verify_client_cert(&cert(&others), &[], at(0)), Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature))));
        assert!(matches!(check.verify_client_cert(&cert(&ours), &[], at(36)), Err(rustls::Error::InvalidCertificate(CertificateError::Expired))));
        assert!(matches!(check.verify_client_cert(&cert(&ours), &[], at(-3)), Err(rustls::Error::InvalidCertificate(CertificateError::NotValidYet))));
        let mut broken = cert(&ours).to_vec();
        let middle = broken.len() / 2;
        broken[middle] ^= 1;
        assert!(check.verify_client_cert(&CertificateDer::from(broken), &[], at(0)).is_err());
    }

    #[test]
    fn a_version_one_certificate_is_its_own_authority() {
        let (key, _) = rsa_key(2048).unwrap();
        let der = version_one("test", &key).unwrap();
        let parts = Parts::read(&der).unwrap();
        assert_eq!((&parts.from[..], &parts.until[..], parts.issuer), ("20130211034949", "20370119031407", parts.subject));
        UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, parts.key).verify(parts.signed, parts.signature).unwrap();
        assert!(Parts::read(&der[..100]).is_none() && Parts::read(&[]).is_none());
    }

    #[test]
    fn a_folder_gives_back_what_was_put_in() {
        let folder = std::env::temp_dir().join(format!("vpnd-pki-{}", crate::util::hex(&random::<6>())));
        let pki = Pki::new(false, 0).unwrap();
        pki.save(&folder).unwrap();
        let again = Arc::new(Pki::load(&folder).unwrap());
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!((pki.ca, pki.client_cert, pki.client_ca), (again.ca.clone(), again.client_cert.clone(), again.client_ca.clone()));
        again.control("gate.test", &[&rustls::version::TLS13], ClientRule::Ours).unwrap();
    }
}
