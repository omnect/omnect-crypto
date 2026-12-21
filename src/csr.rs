use crate::{CaRights, Error};
use anyhow::Result;
use log::debug;
use std::collections::HashSet;
use x509_parser::asn1_rs::{
    oid, Any, DerParser, Error as Asn1Error, Oid, Sequence, SequenceIterator, Set,
};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::OID_PKCS9_EXTENSION_REQUEST;
use x509_parser::prelude::FromDer;

const OID_MS_EXTENSION_REQUEST: Oid = oid!(1.3.6 .1 .4 .1 .311 .2 .1 .14);

// RFC 5280 defines 9 key usage bits.
const KNOWN_KEY_USAGES: u16 = 0x1ff;

/// Accepts an ASCII host name, also with `*` as the complete first label.
/// The last label must not have only digits: an IPv4 address belongs in an
/// iPAddress entry.
pub(crate) fn is_valid_dns_name(name: &str) -> bool {
    let host = name.strip_prefix("*.").unwrap_or(name);
    let last_label = host.rsplit('.').next().unwrap_or(host);
    name.len() <= 253
        && !last_label.bytes().all(|byte| byte.is_ascii_digit())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// `Oid::to_string` reads the first two numbers only from the first byte, which
/// is wrong for `2.40` and above. An invalid OID or one with a number above 63
/// bits is returned as hex bytes.
pub(crate) fn oid_to_string(oid: &Oid) -> String {
    // The last byte of each number has the top bit cleared.
    let numbers: Option<Vec<u64>> = oid
        .as_bytes()
        .split_inclusive(|byte| byte & 0x80 == 0)
        .map(|number| {
            let valid = number.len() <= 9 && number[0] != 0x80 && number[number.len() - 1] < 0x80;
            valid.then(|| {
                number
                    .iter()
                    .fold(0, |value, byte| value << 7 | u64::from(byte & 0x7f))
            })
        })
        .collect();
    match numbers.as_deref() {
        Some([first, rest @ ..]) => {
            // The encoding joins the first two numbers: 40 * a + b, with a <= 2.
            let a = (first / 40).min(2);
            [a, first - 40 * a]
                .iter()
                .chain(rest)
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(".")
        }
        _ => format!("{:02x?}", oid.as_bytes()),
    }
}

/// Returns the number of values of each extension request attribute. OpenSSL
/// reads both OIDs, but returns the extensions of only one value.
pub(crate) fn extension_request_values(csr: &[u8]) -> Result<Vec<usize>> {
    let (_, csr) = Sequence::from_der(csr)?;
    let (_, info) = Sequence::from_der(&csr.content)?;
    // version, subject, public key, attributes
    let fields = info.der_sequence_of::<Any, Asn1Error>()?;
    let attributes = fields.get(3).map_or(&[][..], |field| field.data);

    let mut requests = vec![];
    for attribute in SequenceIterator::<Sequence, DerParser>::new(attributes) {
        let attribute = attribute?;
        let (values, oid) = Oid::from_der(&attribute.content)?;
        if oid == OID_PKCS9_EXTENSION_REQUEST || oid == OID_MS_EXTENSION_REQUEST {
            let (_, values) = Set::from_der(values)?;
            requests.push(values.der_set_of::<Any, Asn1Error>()?.len());
        }
    }
    Ok(requests)
}

/// What the extensions of a CSR request. The defaults and the CA rights check
/// depend on it.
#[derive(Default)]
pub(crate) struct Requested {
    basic_constraints: bool,
    key_usage: bool,
    extended_key_usage: bool,
    ca: bool,
    key_cert_sign: bool,
    crl_sign: bool,
}

/// Adds the defaults for what is not requested: basic constraints, and key
/// usage and extended key usage if neither of them is requested.
pub(crate) fn append_defaults(
    cert_builder: &mut openssl::x509::X509Builder,
    requested: &Requested,
) -> Result<(), openssl::error::ErrorStack> {
    use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};

    if !requested.basic_constraints {
        cert_builder.append_extension(BasicConstraints::new().critical().build()?)?;
    }
    // A default next to a requested usage can contradict it, e.g. clientAuth
    // next to a key usage without digitalSignature.
    if !requested.key_usage && !requested.extended_key_usage {
        cert_builder.append_extension(ExtendedKeyUsage::new().critical().client_auth().build()?)?;
        cert_builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    }
    Ok(())
}

fn copy_san(
    san: &x509_parser::extensions::SubjectAlternativeName,
    critical: bool,
    context: &openssl::x509::X509v3Context,
) -> Result<openssl::x509::X509Extension, Error> {
    ensure_input!(
        !san.general_names.is_empty(),
        "CSR has an empty subject alternative name extension"
    );
    let mut out = openssl::x509::extension::SubjectAlternativeName::new();
    if critical {
        out.critical();
    }
    for item in san.general_names.iter() {
        let unsupported = match item {
            GeneralName::DNSName(name) => {
                ensure_input!(
                    is_valid_dns_name(name),
                    "CSR has an invalid entry in the subject alternative name: DNS name {name:?}"
                );
                out.dns(name);
                continue;
            }
            GeneralName::IPAddress(ip) => {
                let ip: std::net::IpAddr = if let Ok(octets) = <[u8; 4]>::try_from(*ip) {
                    octets.into()
                } else if let Ok(octets) = <[u8; 16]>::try_from(*ip) {
                    octets.into()
                } else {
                    bail_input!(
                        "CSR has an invalid entry in the subject alternative name: IP address with {} bytes",
                        ip.len()
                    );
                };
                out.ip(&ip.to_string());
                continue;
            }
            // The parser reports an undecodable name as `Invalid`.
            GeneralName::Invalid(tag, _) => {
                bail_input!(
                    "CSR has an invalid entry in the subject alternative name: GeneralName type {}",
                    tag.0
                );
            }
            GeneralName::OtherName(oid, _) => format!("otherName {}", oid_to_string(oid)),
            GeneralName::RFC822Name(name) => format!("rfc822Name {name:?}"),
            GeneralName::X400Address(_) => "x400Address".to_string(),
            GeneralName::DirectoryName(_) => "directoryName".to_string(),
            GeneralName::EDIPartyName(_) => "ediPartyName".to_string(),
            GeneralName::URI(uri) => format!("URI {uri:?}"),
            GeneralName::RegisteredID(oid) => format!("registeredID {}", oid_to_string(oid)),
        };
        bail_input!("CSR has an unsupported entry in the subject alternative name: {unsupported}");
    }
    out.build(context).map_err(Error::internal)
}

fn copy_key_usage(
    ku: &x509_parser::extensions::KeyUsage,
    critical: bool,
) -> Result<openssl::x509::X509Extension, Error> {
    ensure_input!(
        ku.flags & KNOWN_KEY_USAGES != 0,
        "CSR has a key usage extension without a known usage"
    );
    let mut out = openssl::x509::extension::KeyUsage::new();
    if critical {
        out.critical();
    }
    if ku.crl_sign() {
        out.crl_sign();
    }
    if ku.data_encipherment() {
        out.data_encipherment();
    }
    if ku.decipher_only() {
        out.decipher_only();
    }
    if ku.digital_signature() {
        out.digital_signature();
    }
    if ku.encipher_only() {
        out.encipher_only();
    }
    if ku.key_agreement() {
        out.key_agreement();
    }
    if ku.key_cert_sign() {
        out.key_cert_sign();
    }
    if ku.key_encipherment() {
        out.key_encipherment();
    }
    if ku.non_repudiation() {
        out.non_repudiation();
    }
    out.build().map_err(Error::internal)
}

fn copy_basic_constraints(
    bc: &x509_parser::extensions::BasicConstraints,
    critical: bool,
) -> Result<openssl::x509::X509Extension, Error> {
    let mut out = openssl::x509::extension::BasicConstraints::new();
    if critical {
        out.critical();
    }
    // pathlen is always 0, also if the CSR requests more: the new CA can sign
    // only leaf certificates.
    if bc.ca {
        out.ca().pathlen(0);
    }
    out.build().map_err(Error::internal)
}

fn copy_extended_key_usage(
    eku: &x509_parser::extensions::ExtendedKeyUsage,
    critical: bool,
) -> Result<openssl::x509::X509Extension, Error> {
    ensure_input!(
        !eku.ocsp_signing && !eku.any,
        "CSR requests a forbidden extended key usage (OCSPSigning or anyExtendedKeyUsage)"
    );
    ensure_input!(
        eku.other.is_empty(),
        "CSR requests an unsupported extended key usage: {}",
        eku.other
            .iter()
            .map(oid_to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    ensure_input!(
        eku.client_auth
            || eku.code_signing
            || eku.email_protection
            || eku.server_auth
            || eku.time_stamping,
        "CSR has an empty extended key usage extension"
    );
    let mut out = openssl::x509::extension::ExtendedKeyUsage::new();
    if critical {
        out.critical();
    }
    if eku.client_auth {
        out.client_auth();
    }
    if eku.code_signing {
        out.code_signing();
    }
    if eku.email_protection {
        out.email_protection();
    }
    if eku.server_auth {
        out.server_auth();
    }
    if eku.time_stamping {
        out.time_stamping();
    }
    out.build().map_err(Error::internal)
}

/// Copies the supported extensions of a CSR. If it does not request a CA
/// certificate, missing basic constraints get the default, and so do key
/// usage and extended key usage if the CSR has neither of them.
/// An extension that occurs more than once is an error.
///
/// The caller must reject a CSR with more than one extension request:
/// `X509Req::extensions` returns the extensions of only one.
pub(crate) fn copy_extensions(
    extensions: &openssl::stack::Stack<openssl::x509::X509Extension>,
    cert_builder: &mut openssl::x509::X509Builder,
    ca_cert: &openssl::x509::X509,
    ca_rights: CaRights,
) -> Result<(), Error> {
    let mut requested = Requested::default();
    let mut seen_oids = HashSet::new();
    for ext in extensions.iter() {
        let ext_der = ext.to_der().map_err(Error::internal)?;
        let (_, ext) =
            x509_parser::extensions::X509Extension::from_der(&ext_der).map_err(|err| {
                Error::InvalidInput(anyhow::anyhow!(
                    "CSR has an extension that cannot be parsed: {err}"
                ))
            })?;
        debug!("Extension OID: {}", ext.oid);
        debug!("  Critical: {}", ext.critical);
        // RFC 5280 allows each extension only once.
        ensure_input!(
            seen_oids.insert(ext.oid.as_bytes().to_vec()),
            "CSR has the extension {} more than once",
            oid_to_string(&ext.oid)
        );
        let copy = match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => copy_san(
                san,
                ext.critical,
                &cert_builder.x509v3_context(Some(ca_cert), None),
            )?,
            ParsedExtension::KeyUsage(ku) => {
                requested.key_usage = true;
                requested.key_cert_sign = ku.key_cert_sign();
                requested.crl_sign = ku.crl_sign();
                copy_key_usage(ku, ext.critical)?
            }
            ParsedExtension::BasicConstraints(bc) => {
                requested.basic_constraints = true;
                requested.ca = bc.ca;
                copy_basic_constraints(bc, ext.critical)?
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                requested.extended_key_usage = true;
                copy_extended_key_usage(eku, ext.critical)?
            }
            ParsedExtension::ParseError { error } => {
                bail_input!(
                    "CSR has an extension {} that cannot be parsed: {error}",
                    oid_to_string(&ext.oid)
                );
            }
            _ => {
                ensure_input!(
                    !ext.critical,
                    "CSR has a critical extension {} that is not supported",
                    oid_to_string(&ext.oid)
                );
                debug!("ignore extension: {}", oid_to_string(&ext.oid));
                continue;
            }
        };
        cert_builder
            .append_extension(copy)
            .map_err(Error::internal)?;
    }

    ensure_input!(
        ca_rights == CaRights::Allow
            || !(requested.ca || requested.key_cert_sign || requested.crl_sign),
        "CSR requests CA rights (CA:TRUE, keyCertSign or cRLSign), but the caller does not allow them"
    );
    // The defaults do not fit a CA: without keyCertSign it cannot sign, and
    // its extended key usage also limits the certificates below it.
    if requested.ca {
        return Ok(());
    }
    // RFC 5280 allows keyCertSign only together with CA:TRUE.
    ensure_input!(
        !requested.key_cert_sign,
        "CSR requests the key usage keyCertSign without the basic constraint CA:TRUE"
    );
    append_defaults(cert_builder, &requested).map_err(Error::internal)
}
