//! Test certificates shaped like RENIEC's (`… FIR 12345678 hard`), EC P-256. Each one gets its own CA, whose
//! key is dropped right after signing: nobody can issue more under it, and nothing trusts it.

use api_domain::{
    DomainError, Result, TEST_CA_NAME, TestCertificateIssuer, TestCertificateRequest,
};
use p12_keystore::{Certificate as P12Cert, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use time::OffsetDateTime;

const ORGANIZATION: &str = "PRUEBA - SIN VALOR LEGAL";
/// Subject `serialNumber` (2.5.4.5), where Peruvian certificates also carry the DNI.
const SERIAL_NUMBER: &[u64] = &[2, 5, 4, 5];

#[derive(Debug, Default, Clone, Copy)]
pub struct TestCa;

fn failed(e: impl std::fmt::Display) -> DomainError {
    DomainError::internal(format!("no se pudo generar el certificado de prueba: {e}"))
}

fn base(name: &str, req: &TestCertificateRequest) -> Result<CertificateParams> {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, "PE");
    dn.push(DnType::OrganizationName, ORGANIZATION);
    dn.push(DnType::CommonName, name);
    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.not_before = OffsetDateTime::from_unix_timestamp(req.not_before).map_err(failed)?;
    params.not_after = OffsetDateTime::from_unix_timestamp(req.not_after).map_err(failed)?;
    Ok(params)
}

impl TestCertificateIssuer for TestCa {
    fn issue(&self, req: &TestCertificateRequest) -> Result<Vec<u8>> {
        let mut ca = base(TEST_CA_NAME, req)?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().map_err(failed)?;
        let ca_cert = ca.self_signed(&ca_key).map_err(failed)?;

        let cn = format!("{} FIR {} hard", req.full_name, req.dni);
        let mut leaf = base(&cn, req)?;
        leaf.distinguished_name.push(
            DnType::CustomDnType(SERIAL_NUMBER.to_vec()),
            format!("PNOPE-{}", req.dni),
        );
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::ContentCommitment,
        ];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
        leaf.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().map_err(failed)?;
        let cert = leaf
            .signed_by(&key, &Issuer::new(ca, ca_key))
            .map_err(failed)?;

        let chain = PrivateKeyChain::new(
            vec![1u8],
            PrivateKey::from_der(&key.serialize_der()).map_err(failed)?,
            [
                P12Cert::from_der(cert.der()).map_err(failed)?,
                P12Cert::from_der(ca_cert.der()).map_err(failed)?,
            ],
        );
        let mut store = KeyStore::new();
        store.add_entry("prueba", KeyStoreEntry::PrivateKeyChain(chain));
        store.writer(&req.password).write().map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use td_domain::ports::Pkcs12Opener;
    use td_x509::ParsedCert;

    #[test]
    fn the_engine_opens_it_and_reads_the_holder() {
        let req = TestCertificateRequest {
            full_name: "PRUEBA NÚÑEZ ROJAS LUIS".into(),
            dni: "12345678".into(),
            not_before: 1_800_000_000,
            not_after: 1_830_000_000,
            password: "secreta".into(),
        };
        let pfx = TestCa.issue(&req).unwrap();
        assert!(td_pkcs12::Pkcs12Files.open(&pfx, "otra").is_err());
        let signer = td_pkcs12::Pkcs12Files.open(&pfx, "secreta").unwrap();
        let chain = signer.certificate_chain();
        assert_eq!(chain.len(), 2);
        let leaf = ParsedCert::from_der(&chain[0].0).unwrap();
        assert_eq!(
            leaf.common_name(),
            "PRUEBA NÚÑEZ ROJAS LUIS FIR 12345678 hard"
        );
        assert_eq!(td_x509::dni::of_cert(&leaf), "12345678");
        assert!(leaf.issuer_human().contains(TEST_CA_NAME));
        assert_eq!(leaf.key_usage_allows_signing(), Some(true));
        assert_eq!(
            (leaf.not_before(), leaf.not_after()),
            (1_800_000_000, 1_830_000_000)
        );
        // Every certificate has its own key and CA.
        assert_ne!(pfx, TestCa.issue(&req).unwrap());
    }
}
