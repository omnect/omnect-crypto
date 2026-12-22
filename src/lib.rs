/// Like `anyhow::ensure!`, but returns [`Error::InvalidInput`].
macro_rules! ensure_input {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err($crate::Error::InvalidInput(anyhow::anyhow!($($arg)+)));
        }
    };
}

/// Like `anyhow::bail!`, but returns [`Error::InvalidInput`].
macro_rules! bail_input {
    ($($arg:tt)+) => {
        return Err($crate::Error::InvalidInput(anyhow::anyhow!($($arg)+)))
    };
}

mod csr;

use crate::csr::{append_defaults, copy_extensions, extension_request_values, Requested};
use anyhow::{Context, Result};
use std::sync::Once;

/// The error of the functions that check input from outside: a CSR, a public
/// key or a certificate.
#[derive(Debug)]
pub enum Error {
    /// The input is not acceptable, e.g. a CSR that requests CA rights or a
    /// certificate that the CA chain does not verify.
    InvalidInput(anyhow::Error),
    /// A failure that the input did not cause, e.g. an OpenSSL error or a CA
    /// certificate that fails the check.
    Internal(anyhow::Error),
}

impl Error {
    fn invalid_input(err: impl Into<anyhow::Error>, context: &'static str) -> Self {
        Error::InvalidInput(err.into().context(context))
    }

    fn internal(err: impl Into<anyhow::Error>) -> Self {
        Error::Internal(err.into())
    }
}

// `{}` shows only the outermost message, so that a caller can show it without
// the causes, which can contain OpenSSL internals. `{:#}` adds the causes.
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidInput(err) | Error::Internal(err) if f.alternate() => {
                write!(f, "{err:#}")
            }
            Error::InvalidInput(err) | Error::Internal(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::InvalidInput(err) | Error::Internal(err) => err.source(),
        }
    }
}

static OPENSSL_INIT_ONCE: Once = Once::new();

/// Verification errors about a name of the checked certificate that the name
/// constraints of the CA chain do not allow or cannot read.
const NAME_ERRORS: [std::ffi::c_int; 3] = [
    openssl_sys::X509_V_ERR_PERMITTED_VIOLATION,
    openssl_sys::X509_V_ERR_EXCLUDED_VIOLATION,
    openssl_sys::X509_V_ERR_UNSUPPORTED_NAME_SYNTAX,
];

fn verify_error(reason: openssl::x509::X509VerifyResult) -> anyhow::Error {
    anyhow::anyhow!("couldn't verify certificate against ca chain, reason: {reason}")
}

const MIN_RSA_BITS: u32 = 2048;
const MIN_SECURITY_BITS: i32 = 128;

/// OpenSSL rounds the security bits, so RSA keys a little smaller than 2048
/// bits also get 112 and a security bits limit cannot reject them.
fn check_key_size<T: openssl::pkey::HasPublic>(key: &openssl::pkey::PKeyRef<T>) -> Result<()> {
    match key.id() {
        openssl::pkey::Id::RSA | openssl::pkey::Id::RSA_PSS => anyhow::ensure!(
            key.bits() >= MIN_RSA_BITS,
            "RSA key has {} bits, the minimum is {MIN_RSA_BITS}",
            key.bits()
        ),
        _ => {
            // OpenSSL 1.1 returns a negative value when it cannot tell the
            // security bits, and the openssl crate casts it to u32.
            let security_bits = key.security_bits() as i32;
            if security_bits <= 0 {
                // OpenSSL 3.2 and later also put an error on the queue, which
                // would show up in the next unrelated error.
                drop(openssl::error::ErrorStack::get());
            }
            anyhow::ensure!(
                security_bits >= MIN_SECURITY_BITS,
                "key has {security_bits} security bits, the minimum is {MIN_SECURITY_BITS}"
            )
        }
    }
    Ok(())
}

/// Decides whether a CSR may request CA rights: the basic constraint CA:TRUE or
/// the key usages keyCertSign and cRLSign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaRights {
    /// A CSR that requests CA rights is an error.
    Deny,
    /// The certificate gets the CA rights that the CSR requests.
    Allow,
}

#[derive(Clone)]
pub struct Crypto {
    ca_key: openssl::pkey::PKey<openssl::pkey::Private>,
    ca_cert_stack: Vec<openssl::x509::X509>,
    verify_flags: openssl::x509::verify::X509VerifyFlags,
}

impl Crypto {
    /// `ca_cert` is the CA chain that starts with the certificate of `ca_key`.
    pub fn new(ca_key: &[u8], ca_cert: &[u8]) -> Result<Self> {
        OPENSSL_INIT_ONCE.call_once(openssl::init);

        let ca_key = openssl::rsa::Rsa::private_key_from_pem(ca_key)?;
        let ca_key = openssl::pkey::PKey::from_rsa(ca_key)?;
        check_key_size(&ca_key).context("CA key is too small")?;
        let ca_cert_stack = openssl::x509::X509::stack_from_pem(ca_cert)?;
        anyhow::ensure!(!ca_cert_stack.is_empty(), "no CA certificate found");
        for (i, cert) in ca_cert_stack.iter().enumerate() {
            let key = cert.public_key()?;
            check_key_size(&key)
                .with_context(|| format!("CA certificate {} key is too small", i + 1))?;
        }
        anyhow::ensure!(
            ca_key.public_eq(&*ca_cert_stack[0].public_key()?),
            "CA key does not match the first CA certificate"
        );
        let verify_flags = openssl::x509::verify::X509VerifyFlags::POLICY_CHECK;

        Ok(Crypto {
            ca_key,
            ca_cert_stack,
            verify_flags,
        })
    }

    pub fn ca_key(&self) -> &openssl::pkey::PKeyRef<openssl::pkey::Private> {
        &self.ca_key
    }

    /// The CA chain, starting with the certificate of [`Self::ca_key`].
    pub fn ca_cert_stack(&self) -> &[openssl::x509::X509] {
        &self.ca_cert_stack
    }

    /// Accepts expired and not yet valid certificates in [`Self::verify_cert`]
    /// and in the check of each new certificate.
    pub fn skip_time_check(&mut self) {
        self.verify_flags |= openssl::x509::verify::X509VerifyFlags::NO_CHECK_TIME;
    }

    pub fn create_cert_and_key(&self, name: &str, days: u32) -> Result<(Vec<u8>, Vec<u8>)> {
        let key = openssl::rsa::Rsa::generate(4096).with_context(|| "Could not generate key.")?;
        let private_key_pem = key.private_key_to_pem()?;

        let pub_key =
            openssl::rsa::Rsa::from_public_components(key.n().to_owned()?, key.e().to_owned()?)?;

        let pkey = openssl::pkey::PKey::from_rsa(pub_key)?;

        let device_cert = self.create_cert_for_cn(&pkey, name, days)?;
        let device_cert_pem = device_cert.to_pem()?;

        Ok((device_cert_pem, private_key_pem))
    }

    /// Signs the key of `csr` with the subject and the supported extensions of
    /// `csr`. The signature of `csr` is not checked.
    ///
    /// It is an error if a subject value has a control character (Unicode
    /// category Cc, e.g. NUL, LF or U+0085), or is no string and its attribute
    /// is not x500UniqueIdentifier. It is also an error if the subject equals
    /// the subject of a CA certificate in the chain, or if the key is an RSA
    /// key with less than 2048 bits or another key with less than 128 security
    /// bits, or a key that cannot be encoded, e.g. an EC key at the point at
    /// infinity.
    ///
    /// Two subjects are equal if OpenSSL's name compare says so, or if they
    /// have the same attribute types in the same order and the values are
    /// equal after a string preparation based on RFC 4518. A verifier can
    /// still take more names as equal than this second compare does:
    ///
    /// - There is no full case folding. Each character is lowercased on its
    ///   own, so e.g. `ß` and `ss` are different.
    /// - Only the characters that RFC 4518 maps to nothing are removed, not
    ///   every character of the Unicode category Cf.
    /// - The values of a multi-valued RDN are compared in their order, not as
    ///   a set.
    /// - Letters from other scripts that look the same, e.g. Cyrillic `а` and
    ///   Latin `a`, are different.
    /// - A T61String is decoded as Latin-1, as OpenSSL does. A verifier that
    ///   decodes it as UTF-8 can get another value.
    pub fn create_cert_from_csr(
        &self,
        csr: &openssl::x509::X509ReqRef,
        days: u32,
        ca_rights: CaRights,
    ) -> Result<openssl::x509::X509, Error> {
        let requests = extension_request_values(&csr.to_der().map_err(Error::internal)?)
            .map_err(|err| Error::invalid_input(err, "CSR is not valid DER"))?;
        ensure_input!(
            !requests.contains(&0),
            "CSR has an extension request without a value"
        );
        ensure_input!(
            requests.iter().sum::<usize>() <= 1,
            "CSR has more than one extension request"
        );
        let extensions = csr
            .extensions()
            .map_err(|err| Error::invalid_input(err, "CSR has extensions that cannot be parsed"))?;
        let pub_key = csr
            .public_key()
            .map_err(|err| Error::invalid_input(err, "CSR has a public key that cannot be read"))?;
        self.build_cert(&pub_key, csr.subject_name(), days, |builder| {
            copy_extensions(&extensions, builder, self.ca_cert()?, ca_rights)
        })
    }

    /// Signs `pub_key` with the subject `C=DE, ST=BY, O=conplement AG, CN=<cn>`
    /// and the default extensions of a device certificate. The checks of the
    /// subject and the key are those of [`Self::create_cert_from_csr`].
    pub fn create_cert_for_cn(
        &self,
        pub_key: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
        cn: &str,
        days: u32,
    ) -> Result<openssl::x509::X509, Error> {
        let mut subject_name = openssl::x509::X509NameBuilder::new().map_err(Error::internal)?;
        for (field, value) in [("C", "DE"), ("ST", "BY"), ("O", "conplement AG")] {
            subject_name
                .append_entry_by_text(field, value)
                .map_err(Error::internal)?;
        }
        subject_name
            .append_entry_by_text("CN", cn)
            .map_err(|err| Error::invalid_input(err, "CN must have 1 to 64 characters"))?;
        self.build_cert(pub_key, &subject_name.build(), days, |builder| {
            append_defaults(builder, &Requested::default()).map_err(Error::internal)
        })
    }

    fn build_cert(
        &self,
        pub_key: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
        subject_name: &openssl::x509::X509NameRef,
        days: u32,
        add_extensions: impl FnOnce(&mut openssl::x509::X509Builder) -> Result<(), Error>,
    ) -> Result<openssl::x509::X509, Error> {
        check_key_size(pub_key).map_err(Error::InvalidInput)?;
        // OpenSSL can read some keys that it cannot encode into the certificate.
        pub_key
            .public_key_to_der()
            .map_err(|err| Error::invalid_input(err, "public key cannot be encoded"))?;

        check_subject_values(subject_name)?;

        // A certificate with the subject of a CA can stand in for that CA:
        // verifiers take it as self-issued, which pathlen does not count,
        // and can take it as the issuer of a chain or a CRL.
        for ca_cert in &self.ca_cert_stack {
            let equal = subject_name
                .try_cmp(ca_cert.subject_name())
                .map_err(|err| Error::invalid_input(err, "subject cannot be compared"))?
                == std::cmp::Ordering::Equal;
            ensure_input!(
                !equal && !names_equal_after_normalization(subject_name, ca_cert.subject_name()),
                "subject is the subject of a CA certificate in the chain"
            );
        }

        let mut cert_builder = self
            .cert_builder(pub_key, subject_name, days)
            .map_err(Error::Internal)?;
        add_extensions(&mut cert_builder)?;
        let created_cert = self.sign(cert_builder).map_err(Error::Internal)?;
        // A new certificate can be for any use, so no purpose.
        let Some((reason, depth)) = self
            .verify_result(&created_cert, None)
            .map_err(Error::Internal)?
        else {
            return Ok(created_cert);
        };
        let err = verify_error(reason);
        // The input sets only the names and the checked extensions of the new
        // certificate, so other failures come from the CA chain, the arguments
        // of the caller, or an OpenSSL limit, e.g. on the work of the name
        // constraints check, which a CSR with very many names can reach.
        if depth == 0 && NAME_ERRORS.contains(&reason.as_raw()) {
            Err(Error::InvalidInput(err))
        } else {
            Err(Error::Internal(err))
        }
    }

    fn cert_builder(
        &self,
        pub_key: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
        subject_name: &openssl::x509::X509NameRef,
        days: u32,
    ) -> Result<openssl::x509::X509Builder> {
        // RFC 5280: the serial number must be positive and have at most 20 bytes. DER needs one bit for the sign.
        let mut serial_number = openssl::bn::BigNum::new()?;
        serial_number.rand(159, openssl::bn::MsbOption::ONE, false)?;
        let serial_number_asn = openssl::asn1::Asn1Integer::from_bn(&serial_number)?;
        let not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
        let not_after = openssl::asn1::Asn1Time::days_from_now(days)?;

        let mut cert_builder = openssl::x509::X509Builder::new()?;
        cert_builder.set_version(2)?;
        cert_builder.set_not_before(&not_before)?;
        cert_builder.set_not_after(&not_after)?;
        cert_builder.set_serial_number(&serial_number_asn)?;
        cert_builder.set_subject_name(subject_name)?;
        cert_builder.set_pubkey(pub_key)?;
        let ca_cert = self.ca_cert()?;
        let issuer = ca_cert.subject_name();
        cert_builder.set_issuer_name(issuer)?;
        Ok(cert_builder)
    }

    fn sign(&self, mut cert_builder: openssl::x509::X509Builder) -> Result<openssl::x509::X509> {
        let ca_cert = self.ca_cert()?;
        let ski = openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&cert_builder.x509v3_context(Some(ca_cert), None))?;
        cert_builder.append_extension(ski)?;
        let aki = openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&cert_builder.x509v3_context(Some(ca_cert.as_ref()), None))?;
        cert_builder.append_extension(aki)?;
        cert_builder.sign(&self.ca_key, openssl::hash::MessageDigest::sha256())?;
        Ok(cert_builder.build())
    }

    fn ca_cert(&self) -> Result<&openssl::x509::X509, Error> {
        self.ca_cert_stack
            .first()
            .ok_or_else(|| Error::Internal(anyhow::anyhow!("empty ca cert chain")))
    }

    /// Checks that the CA chain verifies the PEM certificate `cert` for TLS
    /// client authentication: OpenSSL's purpose `sslclient` must accept each
    /// certificate of the chain, the CA certificates included. A certificate
    /// without extended key usage, key usage or Netscape cert type passes
    /// this purpose check, and basicConstraints CA:TRUE alone does not make
    /// it fail.
    ///
    /// OpenSSL reports a failure at a depth of the chain: at `cert` it is
    /// [`Error::InvalidInput`], above it [`Error::Internal`]. Some failures of
    /// the CA chain come at the depth of `cert`, e.g. a chain that requires an
    /// explicit policy.
    pub fn verify_cert(&self, cert: &[u8]) -> Result<(), Error> {
        let cert = openssl::x509::X509::from_pem(cert)
            .map_err(|err| Error::invalid_input(err, "certificate is not valid PEM"))?;
        let Some((reason, depth)) = self
            .verify_result(&cert, Some(openssl::x509::X509PurposeId::SSL_CLIENT))
            .map_err(Error::Internal)?
        else {
            return Ok(());
        };
        let err = verify_error(reason);
        // The chain has no certificates from the caller, so each one above
        // `cert` is a CA certificate.
        if depth == 0 {
            Err(Error::InvalidInput(err))
        } else {
            Err(Error::Internal(err.context(format!(
                "CA certificate at depth {depth} fails the check"
            ))))
        }
    }

    /// Returns the reason and depth of a failed verification.
    fn verify_result(
        &self,
        cert: &openssl::x509::X509Ref,
        purpose: Option<openssl::x509::X509PurposeId>,
    ) -> Result<Option<(openssl::x509::X509VerifyResult, u32)>> {
        let mut truststore_builder = openssl::x509::store::X509StoreBuilder::new()?;
        for i in self.ca_cert_stack.iter() {
            truststore_builder.add_cert(i.clone())?;
        }
        truststore_builder.set_flags(self.verify_flags)?;
        if let Some(purpose) = purpose {
            truststore_builder.set_purpose(purpose)?;
        }
        let truststore = truststore_builder.build();
        let mut truststore_context = openssl::x509::X509StoreContext::new()?;
        let empty_cert_chain = openssl::stack::Stack::new()?;

        Ok(
            truststore_context.init(&truststore, cert, &empty_cert_chain, |c| {
                Ok((!c.verify_cert()?).then(|| (c.error(), c.error_depth())))
            })?,
        )
    }

    pub fn get_csr_builder_from_key_and_cert(
        client_key: &openssl::pkey::PKey<openssl::pkey::Private>,
        client_cert: &openssl::x509::X509,
    ) -> Result<openssl::x509::X509ReqBuilder> {
        let mut exts = openssl::stack::Stack::new()?;
        exts.push(
            openssl::x509::extension::ExtendedKeyUsage::new()
                .client_auth()
                .build()?,
        )?;
        let mut csr_builder = openssl::x509::X509Req::builder()?;
        csr_builder.set_version(0)?;
        csr_builder.set_subject_name(client_cert.subject_name())?;
        csr_builder.add_extensions(&exts)?;
        csr_builder.set_pubkey(client_key)?;
        csr_builder.sign(client_key, openssl::hash::MessageDigest::sha256())?;

        Ok(csr_builder)
    }

    pub fn create_csr_from_key_and_cert_raw(
        cert_key_pem: &[u8],
        cert_pem: &[u8],
    ) -> Result<Vec<u8>> {
        let client_cert = openssl::x509::X509::from_pem(cert_pem)?;
        let client_key = openssl::rsa::Rsa::private_key_from_pem(cert_key_pem)?;
        let client_key = openssl::pkey::PKey::from_rsa(client_key)?;

        let csr_builder = Self::get_csr_builder_from_key_and_cert(&client_key, &client_cert)?;

        Ok(csr_builder.build().to_pem()?)
    }

    pub fn get_csr_builder(&self) -> Result<openssl::x509::X509ReqBuilder> {
        Self::get_csr_builder_from_key_and_cert(&self.ca_key, self.ca_cert()?)
    }
}

// A reader that stops at NUL or a line break sees another name than the
// verifier, e.g. the name of another device.
fn check_subject_values(subject_name: &openssl::x509::X509NameRef) -> Result<(), Error> {
    for entry in subject_name.entries() {
        match entry.data().to_string() {
            Ok(value) => ensure_input!(
                !value.chars().any(char::is_control),
                "subject {} has a control character",
                attribute_name(entry.object())
            ),
            // A value that is no string does not convert to UTF-8. A reader
            // that copies its bytes still takes them as text, so only the
            // attribute that is a BIT STRING by definition can have one.
            Err(_) => ensure_input!(
                entry.object().nid() == openssl::nid::Nid::X500UNIQUEIDENTIFIER,
                "subject {} is not a string",
                attribute_name(entry.object())
            ),
        }
    }
    Ok(())
}

// The OID comes from the CSR, so it is formatted here: the `Display` of
// `Asn1ObjectRef` can cut a long OID and keep the NUL that ends its C string.
fn attribute_name(object: &openssl::asn1::Asn1ObjectRef) -> String {
    match object.nid().short_name() {
        Ok(name) if object.nid() != openssl::nid::Nid::UNDEF => name.to_string(),
        _ => csr::oid_to_string(&x509_parser::asn1_rs::Oid::new(
            object.to_owned().as_slice().into(),
        )),
    }
}

// OpenSSL ignores only ASCII case and spaces in a name compare. A verifier
// with Unicode matching also takes e.g. fullwidth letters, ligatures or
// non-ASCII case as equal.
fn names_equal_after_normalization(
    a: &openssl::x509::X509NameRef,
    b: &openssl::x509::X509NameRef,
) -> bool {
    a.entries().count() == b.entries().count()
        && a.entries().zip(b.entries()).all(|(a, b)| {
            a.object().to_owned().as_slice() == b.object().to_owned().as_slice()
                // A value that is no string, e.g. a BIT STRING, does not
                // convert to UTF-8.
                && match (a.data().to_string(), b.data().to_string()) {
                    (Ok(a), Ok(b)) => normalize(&a) == normalize(&b),
                    (Err(_), Err(_)) => a.data().as_slice() == b.data().as_slice(),
                    _ => false,
                }
        })
}

// Based on the string preparation of RFC 4518. In place of full case folding,
// each char is lowercased on its own and a final sigma becomes a sigma. NFKC
// also runs before that because lowercase does not change some compatibility
// letters, e.g. U+1D40E.
fn normalize(value: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let value = value
        .chars()
        .filter(|c| !is_mapped_to_nothing(*c))
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ς' { 'σ' } else { c })
        .nfkc()
        .collect::<String>();
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

// RFC 4518, section 2.2
fn is_mapped_to_nothing(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{1806}'
            | '\u{034F}'
            | '\u{180B}'..='\u{180D}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFFC}'
            | '\u{200B}'
            | '\u{0000}'..='\u{0008}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{0084}'
            | '\u{0086}'..='\u{009F}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{180E}'
            | '\u{200C}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2063}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use log::debug;

    // the DER values of extensions in a CSR
    const OCTET_STRING: &[u8] = b"\x04\x01\x00";
    const EMPTY_SEQUENCE: &[u8] = b"\x30\x00";
    const CA_TRUE: &[u8] = b"\x30\x03\x01\x01\xff";
    const DIGITAL_SIGNATURE: &[u8] = b"\x03\x02\x07\x80";
    const KEY_CERT_SIGN: &[u8] = b"\x03\x02\x02\x04";
    const CRL_SIGN: &[u8] = b"\x03\x02\x01\x02";
    const CLIENT_AUTH: &[u8] = b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02";
    const SERVER_AUTH: &[u8] = b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01";

    fn test_key() -> openssl::rsa::Rsa<openssl::pkey::Private> {
        openssl::rsa::Rsa::generate(2048).unwrap()
    }

    fn create_cert_from_scratch(key: &openssl::rsa::Rsa<openssl::pkey::Private>) -> Vec<u8> {
        let mut subject_name = openssl::x509::X509NameBuilder::new().unwrap();
        subject_name
            .append_entry_by_text("CN", "test_ca_cert")
            .unwrap();
        self_signed_ca(key, &subject_name.build())
    }

    fn self_signed_ca(
        key: &openssl::rsa::Rsa<openssl::pkey::Private>,
        subject_name: &openssl::x509::X509NameRef,
    ) -> Vec<u8> {
        self_signed_ca_with(key, subject_name, vec![])
    }

    fn self_signed_ca_with(
        key: &openssl::rsa::Rsa<openssl::pkey::Private>,
        subject_name: &openssl::x509::X509NameRef,
        exts: Vec<openssl::x509::X509Extension>,
    ) -> Vec<u8> {
        let serial_number = openssl::bn::BigNum::from_u32(1).unwrap();
        let serial_number_asn = openssl::asn1::Asn1Integer::from_bn(&serial_number).unwrap();
        let not_before = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let not_after = openssl::asn1::Asn1Time::days_from_now(1).unwrap();

        let mut cert_builder = openssl::x509::X509Builder::new().unwrap();
        cert_builder.set_version(2).unwrap();
        cert_builder.set_not_before(&not_before).unwrap();
        cert_builder.set_not_after(&not_after).unwrap();
        cert_builder.set_serial_number(&serial_number_asn).unwrap();
        cert_builder.set_subject_name(subject_name).unwrap();
        let pkey = openssl::pkey::PKey::from_rsa(key.clone()).unwrap();
        cert_builder.set_pubkey(&pkey).unwrap();
        cert_builder.set_issuer_name(subject_name).unwrap();
        let basic_constraints = openssl::x509::extension::BasicConstraints::new()
            .ca()
            .critical()
            .build()
            .unwrap();
        cert_builder.append_extension(basic_constraints).unwrap();
        let key_usage = openssl::x509::extension::KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .digital_signature()
            .build()
            .unwrap();
        cert_builder.append_extension(key_usage).unwrap();
        let subject_key_identitfier = openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&cert_builder.x509v3_context(None, None))
            .unwrap();
        cert_builder
            .append_extension(subject_key_identitfier)
            .unwrap();
        let authority_key_identifier = openssl::x509::extension::AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&cert_builder.x509v3_context(None, None))
            .unwrap();
        cert_builder
            .append_extension(authority_key_identifier)
            .unwrap();
        for ext in exts {
            cert_builder.append_extension(ext).unwrap();
        }
        cert_builder
            .sign(&pkey, openssl::hash::MessageDigest::sha256())
            .unwrap();
        cert_builder.build().to_pem().unwrap()
    }

    #[test]
    fn returns_valid_keys_and_certs() -> Result<(), anyhow::Error> {
        let crypto = ca_with_subject(&name(&[("CN", "test_ca_cert")]));
        let (device_cert_pem, device_key_pem) = crypto.create_cert_and_key("TestDevice", 1)?;

        // keys and certs need to be parseable PEM
        let device_private_key = openssl::rsa::Rsa::private_key_from_pem(&device_key_pem)?;
        assert!(device_private_key.check_key()?);

        // key in cert needs to match input parameter
        let device_cert = openssl::x509::X509::from_pem(&device_cert_pem)?;
        assert_eq!(format!("{:?}", device_cert.subject_name()), "[countryName = \"DE\", stateOrProvinceName = \"BY\", organizationName = \"conplement AG\", commonName = \"TestDevice\"]");
        assert_eq!(
            format!("{:?}", device_cert.issuer_name()),
            "[commonName = \"test_ca_cert\"]"
        );
        assert_eq!(
            format!("{:?}", device_cert.signature_algorithm().object()),
            "sha256WithRSAEncryption"
        );
        for (name, value) in [
            ("Basic Constraints", "critical CA:FALSE"),
            ("Key Usage", "critical Digital Signature"),
            (
                "Extended Key Usage",
                "critical TLS Web Client Authentication",
            ),
        ] {
            assert_eq!(extension_values(&device_cert, name), [value]);
        }
        Ok(())
    }

    #[test]
    fn device_cert_passes_strict_verification() {
        let mut crypto = ca_with_subject(&name(&[("CN", "test_ca_cert")]));
        crypto.verify_flags |= openssl::x509::verify::X509VerifyFlags::X509_STRICT;

        // verifies the new certificate with the flags of `crypto`
        let (cert, key) = crypto.create_cert_and_key("TestDevice", 1).unwrap();

        // this CSR has only the extended key usage clientAuth
        let csr = super::Crypto::create_csr_from_key_and_cert_raw(&key, &cert).unwrap();
        let csr = openssl::x509::X509Req::from_pem(&csr).unwrap();
        crypto
            .create_cert_from_csr(&csr, 1, super::CaRights::Deny)
            .unwrap();
    }

    #[test]
    fn returns_valid_csr() {
        let key = test_key();
        let private_key_pem = key.private_key_to_pem().unwrap();
        let cert_pem = create_cert_from_scratch(&key);
        let crypto = super::Crypto::new(&private_key_pem, &cert_pem).unwrap();
        let csr =
            super::Crypto::create_csr_from_key_and_cert_raw(&private_key_pem, &cert_pem).unwrap();
        let cert = crypto.ca_cert_stack().first().unwrap();
        let csr = openssl::x509::X509Req::from_pem(&csr).unwrap();
        let csr_subject = csr.subject_name().to_der().unwrap();
        let cert_subject = cert.subject_name().to_der().unwrap();

        assert!(csr.verify(csr.public_key().unwrap().as_ref()).unwrap());
        assert!(csr.verify(cert.public_key().unwrap().as_ref()).unwrap());
        assert_eq!(csr_subject, cert_subject);
    }

    #[test]
    fn can_sign_intermediate_from_csr() {
        env_logger::init();
        let rootca_key_str = std::fs::read_to_string("test-data/root-ca.key").unwrap();
        let rootca_cert_str = std::fs::read_to_string("test-data/root-ca.crt").unwrap();
        let crypto =
            crate::Crypto::new(rootca_key_str.as_bytes(), rootca_cert_str.as_bytes()).unwrap();

        let intermediate_csr_str =
            std::fs::read_to_string("test-data/intermediate-ca.csr").unwrap();
        let pkcs10 = openssl::x509::X509Req::from_pem(intermediate_csr_str.as_bytes())
            .with_context(|| "couldn't read in certificate sign request as pem")
            .unwrap();

        debug!("pkcs10 subject_name: {:?}", pkcs10.subject_name());

        let cert = crypto
            .create_cert_from_csr(&pkcs10, 1, crate::CaRights::Allow)
            .unwrap();
        let response = String::from_utf8(cert.to_text().unwrap()).unwrap();

        assert!(response.contains("CA:TRUE, pathlen:0")); // Basic Constaints CA, pathlen 0 - note that CSR has pathlen 1, this change is intentional.
        assert!(response.contains("DNS:testdomain.de, IP Address:127.0.0.1")); // Subject Alternative Name
        assert!(response.contains("Digital Signature, Certificate Sign, CRL Sign"));
    }

    fn extension(name: &str, der: &[u8]) -> openssl::x509::X509Extension {
        build_extension(name, false, der)
    }

    fn critical_extension(name: &str, der: &[u8]) -> openssl::x509::X509Extension {
        build_extension(name, true, der)
    }

    fn build_extension(name: &str, critical: bool, der: &[u8]) -> openssl::x509::X509Extension {
        openssl::x509::X509Extension::new_from_der(
            &openssl::asn1::Asn1Object::from_str(name).unwrap(),
            critical,
            &openssl::asn1::Asn1OctetString::new_from_bytes(der).unwrap(),
        )
        .unwrap()
    }

    fn test_ca() -> crate::Crypto {
        let ca_key = std::fs::read("test-data/root-ca.key").unwrap();
        let ca_cert = std::fs::read("test-data/root-ca.crt").unwrap();
        crate::Crypto::new(&ca_key, &ca_cert).unwrap()
    }

    fn sign_csr_with(exts: Vec<openssl::x509::X509Extension>) -> openssl::x509::X509 {
        try_sign_csr_with(exts).unwrap()
    }

    fn try_sign_csr_with(
        exts: Vec<openssl::x509::X509Extension>,
    ) -> Result<openssl::x509::X509, crate::Error> {
        try_sign_csr(&test_ca(), csr_with(exts), crate::CaRights::Deny)
    }

    fn csr_with(exts: Vec<openssl::x509::X509Extension>) -> openssl::x509::X509Req {
        csr_with_subject(
            &openssl::x509::X509NameBuilder::new().unwrap().build(),
            exts,
        )
    }

    fn csr_with_subject(
        subject: &openssl::x509::X509NameRef,
        exts: Vec<openssl::x509::X509Extension>,
    ) -> openssl::x509::X509Req {
        let key = test_key();
        let key = openssl::pkey::PKey::from_rsa(key).unwrap();
        let mut csr_builder = openssl::x509::X509Req::builder().unwrap();
        csr_builder.set_pubkey(&key).unwrap();
        csr_builder.set_subject_name(subject).unwrap();
        if !exts.is_empty() {
            let mut stack = openssl::stack::Stack::new().unwrap();
            for ext in exts {
                stack.push(ext).unwrap();
            }
            csr_builder.add_extensions(&stack).unwrap();
        }
        csr_builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        csr_builder.build()
    }

    fn try_sign_csr(
        ca: &crate::Crypto,
        csr: openssl::x509::X509Req,
        ca_rights: crate::CaRights,
    ) -> Result<openssl::x509::X509, crate::Error> {
        ca.create_cert_from_csr(&csr, 1, ca_rights)
    }

    fn cert_text(cert: &openssl::x509::X509) -> String {
        String::from_utf8(cert.to_text().unwrap()).unwrap()
    }

    /// Returns the error of an [`crate::Error::InvalidInput`].
    fn invalid_input<T>(result: Result<T, crate::Error>) -> anyhow::Error {
        match result {
            Ok(_) => panic!("no error"),
            Err(crate::Error::InvalidInput(err)) => err,
            Err(err) => panic!("not an invalid input error: {err:#}"),
        }
    }

    /// Returns the error of an [`crate::Error::Internal`].
    fn internal<T>(result: Result<T, crate::Error>) -> anyhow::Error {
        match result {
            Ok(_) => panic!("no error"),
            Err(crate::Error::Internal(err)) => err,
            Err(err) => panic!("not an internal error: {err:#}"),
        }
    }

    fn assert_err(result: Result<openssl::x509::X509, crate::Error>, expected: &str) {
        if let Ok(cert) = &result {
            panic!("no error '{expected}', got: {}", cert_text(cert));
        }
        let err = invalid_input(result);
        assert!(err.to_string().contains(expected), "{expected}: {err:#}");
    }

    fn assert_rejected(ext: openssl::x509::X509Extension, expected: &str) {
        assert_err(try_sign_csr_with(vec![ext]), expected);
    }

    #[test]
    fn rejects_extensions_that_cannot_be_parsed() {
        // An OCTET STRING is not valid content for any of these extensions.
        for (name, oid) in [
            ("keyUsage", "2.5.29.15"),
            ("subjectAltName", "2.5.29.17"),
            ("basicConstraints", "2.5.29.19"),
            ("certificatePolicies", "2.5.29.32"),
            ("extendedKeyUsage", "2.5.29.37"),
        ] {
            assert_rejected(
                extension(name, OCTET_STRING),
                &format!("extension {oid} that cannot be parsed"),
            );
        }
    }

    #[test]
    fn rejects_broken_extension_list() {
        let csr = std::fs::read("test-data/intermediate-ca.csr").unwrap();
        let csr = openssl::x509::X509Req::from_pem(&csr).unwrap();
        let mut der = csr.to_der().unwrap();
        // The SEQUENCE tag of the first extension is 2 bytes before its OID (2.5.29.x).
        let oid = der
            .windows(4)
            .position(|bytes| bytes == b"\x06\x03\x55\x1d")
            .unwrap();
        assert_eq!(der[oid - 2], 0x30);
        der[oid - 2] = 0x04;
        let csr = openssl::x509::X509Req::from_der(&der).unwrap();

        assert_err(
            try_sign_csr(&test_ca(), csr, crate::CaRights::Deny),
            "CSR has extensions that cannot be parsed",
        );
    }

    #[test]
    fn rejects_duplicate_extensions() {
        let key_usage = || extension("keyUsage", DIGITAL_SIGNATURE);
        let san = |name| san_with_dns_names(&[name]);
        let client_auth = || extension("extendedKeyUsage", CLIENT_AUTH);
        let ca = critical_extension("basicConstraints", CA_TRUE);
        let no_ca = critical_extension("basicConstraints", EMPTY_SEQUENCE);
        let key_id = || extension("subjectKeyIdentifier", OCTET_STRING);
        let unknown = |der| extension("2.999.1", der);

        for (exts, oid) in [
            (vec![key_usage(), key_usage()], "2.5.29.15"),
            (
                vec![
                    key_usage(),
                    critical_extension("keyUsage", b"\x03\x02\x05\x20"),
                ],
                "2.5.29.15",
            ),
            (vec![key_usage(), client_auth(), key_usage()], "2.5.29.15"),
            (vec![san("a.de"), san("b.de")], "2.5.29.17"),
            (vec![client_auth(), client_auth()], "2.5.29.37"),
            (vec![ca, no_ca], "2.5.29.19"),
            (vec![key_id(), key_id()], "2.5.29.14"),
            (
                vec![unknown(OCTET_STRING), unknown(b"\x04\x01\x01")],
                "2.999.1",
            ),
        ] {
            let expected = format!("CSR has the extension {oid} more than once");
            assert_err(try_sign_csr_with(exts), &expected);
        }
    }

    #[test]
    fn skips_unsupported_extension() {
        let text = cert_text(&sign_csr_with(vec![
            extension("1.2.3.4", OCTET_STRING),
            extension("keyUsage", DIGITAL_SIGNATURE),
        ]));
        assert!(!text.contains("1.2.3.4"), "{text}");
        assert!(text.contains("Digital Signature"), "{text}");
    }

    #[test]
    fn rejects_critical_extensions_that_are_not_copied() {
        let exts: [(&str, &[u8], &str); 4] = [
            ("1.2.3.4", OCTET_STRING, "1.2.3.4"),
            ("2.999.1", OCTET_STRING, "2.999.1"),
            ("subjectKeyIdentifier", OCTET_STRING, "2.5.29.14"),
            // permitted subtree DNS:a.de
            (
                "nameConstraints",
                b"\x30\x0a\xa0\x08\x30\x06\x82\x04a.de",
                "2.5.29.30",
            ),
        ];
        for (name, der, oid) in exts {
            assert_rejected(
                critical_extension(name, der),
                &format!("critical extension {oid} that is not supported"),
            );
        }
    }

    #[test]
    fn rejects_san_with_invalid_entry() {
        // each SAN has the valid entry DNS:ok.de first
        let invalid_utf8 = extension("subjectAltName", b"\x30\x0a\x82\x05ok.de\x82\x01\xff");
        let ip_with_5_bytes = extension(
            "subjectAltName",
            b"\x30\x0e\x82\x05ok.de\x87\x05\x01\x02\x03\x04\x05",
        );
        for san in [invalid_utf8, ip_with_5_bytes] {
            assert_rejected(san, "invalid entry in the subject alternative name");
        }
    }

    fn san_with_dns_names(names: &[&str]) -> openssl::x509::X509Extension {
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        for name in names {
            san.dns(name);
        }
        let builder = openssl::x509::X509Builder::new().unwrap();
        san.build(&builder.x509v3_context(None, None)).unwrap()
    }

    #[test]
    fn rejects_san_with_invalid_dns_name() {
        let long_label = format!("{}.de", "a".repeat(64));
        let long_name = format!("{}aa", "a.".repeat(126));
        assert_eq!(long_name.len(), 254);
        for name in [
            "",
            "*",
            "*.",
            ".",
            ".a.de",
            "a..de",
            "a.de.",
            "a.de\0.b.de",
            "\u{e4}.de",
            "a b.de",
            "a.de,IP:1.2.3.4",
            "a_b.de",
            "-a.de",
            "a-.de",
            "a*.de",
            "a.*.de",
            "*.*.de",
            "192.168.0.1",
            "123",
            "*.1",
            &long_label,
            &long_name,
        ] {
            assert_rejected(
                san_with_dns_names(&["ok.de", name]),
                &format!("invalid entry in the subject alternative name: DNS name {name:?}"),
            );
        }
    }

    #[test]
    fn copies_valid_dns_names() {
        let long_label = format!("{}.de", "a".repeat(63));
        let long_name = format!("{}a", "a.".repeat(126));
        assert_eq!(long_name.len(), 253);
        let names = [
            "localhost",
            "Sub-1.Example.de",
            "1a.xn--4ca.de",
            "1.example.com",
            "example.1a",
            "*.example.de",
            &long_label,
            &long_name,
        ];
        let cert = sign_csr_with(vec![san_with_dns_names(&names)]);
        let sans = cert.subject_alt_names().unwrap();
        let copied: Vec<_> = sans.iter().map(|san| san.dnsname().unwrap()).collect();
        assert_eq!(copied, names);
    }

    #[test]
    fn copies_ip_addresses() {
        let ips: [std::net::IpAddr; 2] = [
            "192.168.0.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        for ip in &ips {
            san.ip(&ip.to_string());
        }
        let builder = openssl::x509::X509Builder::new().unwrap();
        let san = san.build(&builder.x509v3_context(None, None)).unwrap();
        let cert = sign_csr_with(vec![san]);
        let sans = cert.subject_alt_names().unwrap();
        let copied: Vec<_> = sans
            .iter()
            .map(|san| san.ipaddress().unwrap().to_vec())
            .collect();
        let expected = ips.map(|ip| match ip {
            std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
            std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
        });
        assert_eq!(copied, expected);
    }

    #[test]
    fn rejects_empty_extensions() {
        assert_rejected(
            extension("keyUsage", b"\x03\x01\x00"),
            "key usage extension without a known usage",
        );
        assert_rejected(
            extension("extendedKeyUsage", EMPTY_SEQUENCE),
            "empty extended key usage",
        );
        assert_rejected(
            extension("subjectAltName", EMPTY_SEQUENCE),
            "empty subject alternative name",
        );
    }

    #[test]
    fn rejects_san_with_unsupported_entry() {
        let entries: [(&[u8], &str); 8] = [
            // the value is UTF8String:a
            (
                b"\xa0\x0a\x06\x03\x88\x37\x01\xa0\x03\x0c\x01a",
                "otherName 2.999.1",
            ),
            (b"\x81\x03a@b", "rfc822Name \"a@b\""),
            (b"\xa3\x00", "x400Address"),
            (b"\xa4\x02\x30\x00", "directoryName"),
            (b"\xa5\x00", "ediPartyName"),
            (b"\x86\x03a:b", "URI \"a:b\""),
            (b"\x86\x03a\nb", "URI \"a\\nb\""),
            (b"\x88\x03\x88\x37\x01", "registeredID 2.999.1"),
        ];
        for (entry, name) in entries {
            let expected = format!("unsupported entry in the subject alternative name: {name}");
            for dns_name in [&b""[..], b"\x82\x05ok.de"] {
                let names = [dns_name, entry].concat();
                let san = [&[0x30, names.len() as u8], &names[..]].concat();
                assert_rejected(extension("subjectAltName", &san), &expected);
                assert_rejected(critical_extension("subjectAltName", &san), &expected);
            }
        }
    }

    #[test]
    fn copies_critical_san() {
        let san = critical_extension("subjectAltName", b"\x30\x07\x82\x05ok.de");
        let text = cert_text(&sign_csr_with(vec![san]));
        let (_, san) = text.split_once("Subject Alternative Name: ").unwrap();
        let lines: Vec<_> = san.lines().take(2).map(str::trim).collect();
        assert_eq!(lines, ["critical", "DNS:ok.de"], "{text}");
    }

    #[test]
    fn rejects_ocsp_signing_and_any_extended_key_usage() {
        for usage in ["OCSPSigning", "anyExtendedKeyUsage"] {
            let eku = openssl::x509::extension::ExtendedKeyUsage::new()
                .client_auth()
                .other(usage)
                .build()
                .unwrap();
            assert_rejected(eku, "forbidden extended key usage");
        }
    }

    #[test]
    fn rejects_unsupported_extended_key_usage() {
        use openssl::x509::extension::ExtendedKeyUsage;

        let mixed = ExtendedKeyUsage::new()
            .client_auth()
            .other("1.2.3.4")
            .other("1.2.3.5")
            .build();
        let custom_only = ExtendedKeyUsage::new().other("2.999.1").build();
        for (eku, oids) in [(mixed, "1.2.3.4, 1.2.3.5"), (custom_only, "2.999.1")] {
            assert_rejected(
                eku.unwrap(),
                &format!("unsupported extended key usage: {oids}"),
            );
        }
    }

    #[test]
    fn converts_oid_to_string() {
        let oids: [(&[u8], &str); 8] = [
            (b"\x2b\x06\x01", "1.3.6.1"),
            (b"\x78", "2.40"),
            (b"\x88\x37\x01", "2.999.1"),
            (
                b"\x2a\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
                "1.2.9223372036854775807",
            ),
            // too large number
            (
                b"\x2a\x81\x80\x80\x80\x80\x80\x80\x80\x80\x00",
                "[2a, 81, 80, 80, 80, 80, 80, 80, 80, 80, 00]",
            ),
            // last number without an end
            (b"\x2a\x03\x82", "[2a, 03, 82]"),
            // number with a leading zero
            (b"\x2a\x80\x02", "[2a, 80, 02]"),
            (b"", "[]"),
        ];
        let texts = oids
            .map(|(der, _)| crate::csr::oid_to_string(&x509_parser::asn1_rs::Oid::new(der.into())));
        assert_eq!(texts, oids.map(|(_, text)| text));
    }

    #[test]
    fn uses_default_extensions_for_csr_without_extensions() {
        let text = cert_text(&sign_csr_with(vec![]));
        assert!(text.contains("CA:FALSE"), "{text}");
        assert!(!text.contains("pathlen"), "{text}");
        assert!(text.contains("TLS Web Client Authentication"), "{text}");
        assert!(text.contains("Digital Signature\n"), "{text}");
    }

    /// Returns the values of all extensions with this name in the text output.
    fn extension_values(cert: &openssl::x509::X509, name: &str) -> Vec<String> {
        let text = cert_text(cert);
        let lines: Vec<_> = text.lines().map(str::trim).collect();
        lines
            .windows(2)
            .filter_map(|pair| {
                let flag = pair[0].strip_prefix(&format!("X509v3 {name}:"))?;
                Some(format!("{flag} {}", pair[1]).trim().to_string())
            })
            .collect()
    }

    #[test]
    fn adds_defaults_for_missing_extensions() {
        const DEFAULT_BASIC_CONSTRAINTS: &str = "critical CA:FALSE";
        const DEFAULT_KEY_USAGE: &str = "critical Digital Signature";
        const DEFAULT_EXTENDED_KEY_USAGE: &str = "critical TLS Web Client Authentication";

        // name and value in the CSR; basic constraints, key usage and extended
        // key usage in the certificate
        let exts: [(&str, &[u8], [&str; 3]); 7] = [
            (
                "extendedKeyUsage",
                CLIENT_AUTH,
                [
                    DEFAULT_BASIC_CONSTRAINTS,
                    "",
                    "TLS Web Client Authentication",
                ],
            ),
            (
                "extendedKeyUsage",
                SERVER_AUTH,
                [
                    DEFAULT_BASIC_CONSTRAINTS,
                    "",
                    "TLS Web Server Authentication",
                ],
            ),
            (
                "keyUsage",
                DIGITAL_SIGNATURE,
                [DEFAULT_BASIC_CONSTRAINTS, "Digital Signature", ""],
            ),
            (
                "keyUsage",
                b"\x03\x02\x05\xe0",
                [
                    DEFAULT_BASIC_CONSTRAINTS,
                    "Digital Signature, Non Repudiation, Key Encipherment",
                    "",
                ],
            ),
            (
                "basicConstraints",
                EMPTY_SEQUENCE,
                ["CA:FALSE", DEFAULT_KEY_USAGE, DEFAULT_EXTENDED_KEY_USAGE],
            ),
            // DNS:ok.de
            (
                "subjectAltName",
                b"\x30\x07\x82\x05ok.de",
                [
                    DEFAULT_BASIC_CONSTRAINTS,
                    DEFAULT_KEY_USAGE,
                    DEFAULT_EXTENDED_KEY_USAGE,
                ],
            ),
            (
                "1.2.3.4",
                OCTET_STRING,
                [
                    DEFAULT_BASIC_CONSTRAINTS,
                    DEFAULT_KEY_USAGE,
                    DEFAULT_EXTENDED_KEY_USAGE,
                ],
            ),
        ];
        for (name, der, expected) in exts {
            let cert = sign_csr_with(vec![extension(name, der)]);
            let values = ["Basic Constraints", "Key Usage", "Extended Key Usage"]
                .map(|name| extension_values(&cert, name).join("; "));
            assert_eq!(values, expected, "{name} {der:x?}");
        }
    }

    #[test]
    fn adds_no_defaults_for_ca() {
        // the extensions that IoT Edge requests for its CA certificate
        let key_usage = critical_extension("keyUsage", b"\x03\x02\x02\x84");
        let ca = || critical_extension("basicConstraints", b"\x30\x06\x01\x01\xff\x02\x01\x00");
        for (exts, expected) in [
            (
                vec![key_usage, ca()],
                vec!["critical Digital Signature, Certificate Sign"],
            ),
            (vec![ca()], vec![]),
        ] {
            let cert = try_sign_csr(&test_ca(), csr_with(exts), crate::CaRights::Allow).unwrap();
            assert_eq!(
                extension_values(&cert, "Basic Constraints"),
                ["critical CA:TRUE, pathlen:0"]
            );
            assert_eq!(extension_values(&cert, "Key Usage"), expected);
            assert!(extension_values(&cert, "Extended Key Usage").is_empty());
        }
    }

    #[test]
    fn rejects_key_cert_sign_without_ca() {
        let key_cert_sign = || extension("keyUsage", KEY_CERT_SIGN);
        let ca_false = extension("basicConstraints", EMPTY_SEQUENCE);
        for exts in [vec![key_cert_sign()], vec![key_cert_sign(), ca_false]] {
            assert_err(
                try_sign_csr(&test_ca(), csr_with(exts), crate::CaRights::Allow),
                "keyCertSign without",
            );
        }
    }

    #[test]
    fn rejects_ca_rights_without_permission() {
        let ca = || critical_extension("basicConstraints", CA_TRUE);
        let digital_signature = extension("keyUsage", DIGITAL_SIGNATURE);
        let key_cert_sign = extension("keyUsage", KEY_CERT_SIGN);
        let crl_sign = extension("keyUsage", CRL_SIGN);
        let intermediate_csr = std::fs::read("test-data/intermediate-ca.csr").unwrap();

        for csr in [
            openssl::x509::X509Req::from_pem(&intermediate_csr).unwrap(),
            csr_with(vec![ca()]),
            csr_with(vec![ca(), digital_signature]),
            csr_with(vec![key_cert_sign]),
            csr_with(vec![crl_sign]),
        ] {
            assert_err(
                try_sign_csr(&test_ca(), csr, crate::CaRights::Deny),
                "CSR requests CA rights",
            );
        }
    }

    #[test]
    fn permission_for_ca_rights_adds_none() {
        let crl_sign = extension("keyUsage", CRL_SIGN);
        for (exts, key_usage) in [
            (vec![], "critical Digital Signature"),
            (vec![crl_sign], "CRL Sign"),
        ] {
            let cert = try_sign_csr(&test_ca(), csr_with(exts), crate::CaRights::Allow).unwrap();
            assert_eq!(
                extension_values(&cert, "Basic Constraints"),
                ["critical CA:FALSE"]
            );
            assert_eq!(extension_values(&cert, "Key Usage"), [key_usage]);
        }
    }

    #[test]
    fn accepts_only_one_extension_request() {
        const EXT_REQ: &str = "1.2.840.113549.1.9.14";
        const MS_EXT_REQ: &str = "1.3.6.1.4.1.311.2.1.14";
        const MORE_THAN_ONE: &str = "more than one extension request";

        let usage = extension("keyUsage", DIGITAL_SIGNATURE).to_der().unwrap();
        let list = der(0x30, &[&usage]);
        let other = critical_extension("nameConstraints", EMPTY_SEQUENCE);
        let other = der(0x30, &[&other.to_der().unwrap()]);
        let empty = der(0x30, &[]);
        let indefinite_length = [b"\x30\x80", &usage[..], b"\x00\x00"].concat();
        let utf8_password = attribute("1.2.840.113549.1.9.7", &[b"\x0c\x02pw"]);
        let ia5_password = attribute("1.2.840.113549.1.9.7", &[b"\x16\x02pw"]);
        let request = attribute(EXT_REQ, &[&list]);
        let ms_request = attribute(MS_EXT_REQ, &[&list]);

        for attributes in [
            vec![&request],
            vec![&ms_request],
            vec![&utf8_password, &request],
            vec![&request, &utf8_password],
            vec![&ia5_password, &request],
        ] {
            let cert = try_sign_csr(
                &test_ca(),
                csr_with_attributes(&attributes),
                crate::CaRights::Deny,
            )
            .unwrap();
            let key_usage = extension_values(&cert, "Key Usage");
            assert_eq!(key_usage, ["Digital Signature"], "{attributes:02x?}");
        }

        for csr in [
            encode_csr(b"\x30\x00", b""),
            csr_with_attributes(&[&utf8_password]),
            csr_with_attributes(&[&attribute(EXT_REQ, &[&empty])]),
        ] {
            let cert = try_sign_csr(&test_ca(), csr, crate::CaRights::Deny).unwrap();
            let usage = extension_values(&cert, "Extended Key Usage");
            assert_eq!(usage, ["critical TLS Web Client Authentication"]);
        }

        for (attributes, expected) in [
            (
                vec![&request, &attribute(EXT_REQ, &[&other])],
                MORE_THAN_ONE,
            ),
            (vec![&attribute(EXT_REQ, &[&list, &other])], MORE_THAN_ONE),
            (
                vec![&attribute(MS_EXT_REQ, &[&list, &other])],
                MORE_THAN_ONE,
            ),
            (
                vec![&request, &attribute(MS_EXT_REQ, &[&other])],
                MORE_THAN_ONE,
            ),
            (
                vec![&attribute(MS_EXT_REQ, &[&other]), &request],
                MORE_THAN_ONE,
            ),
            (
                vec![&request, &utf8_password, &attribute(EXT_REQ, &[&other])],
                MORE_THAN_ONE,
            ),
            (
                vec![
                    &attribute(EXT_REQ, &[&empty]),
                    &attribute(EXT_REQ, &[&other]),
                ],
                MORE_THAN_ONE,
            ),
            (
                vec![&attribute(EXT_REQ, &[]), &request],
                "extension request without a value",
            ),
            (
                vec![&attribute(EXT_REQ, &[&indefinite_length, &other])],
                "not valid DER",
            ),
        ] {
            assert_err(
                try_sign_csr(
                    &test_ca(),
                    csr_with_attributes(&attributes),
                    crate::CaRights::Deny,
                ),
                expected,
            );
        }
    }

    #[test]
    fn rejects_csr_with_indefinite_length() {
        let err = invalid_input(try_sign_csr(
            &test_ca(),
            encode_csr(b"\x30\x80\x00\x00", b"\xa0\x00"),
            crate::CaRights::Deny,
        ));
        assert_eq!(err.to_string(), "CSR is not valid DER");
    }

    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let content = parts.concat();
        let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
        let header = match content.len() {
            0..=0x7f => vec![tag, low],
            0x80..=0xff => vec![tag, 0x81, low],
            _ => vec![tag, 0x82, high, low],
        };
        [header, content].concat()
    }

    fn attribute(oid: &str, values: &[&[u8]]) -> Vec<u8> {
        let oid = openssl::asn1::Asn1Object::from_str(oid).unwrap();
        der(0x30, &[&der(0x06, &[oid.as_slice()]), &der(0x31, values)])
    }

    fn csr_with_attributes(attributes: &[&Vec<u8>]) -> openssl::x509::X509Req {
        let attributes: Vec<&[u8]> = attributes.iter().map(|attr| attr.as_slice()).collect();
        encode_csr(b"\x30\x00", &der(0xa0, &attributes))
    }

    /// `X509ReqBuilder` cannot add a second extension request attribute, so the
    /// CSR is encoded here. Its signature is not valid.
    fn encode_csr(subject: &[u8], attributes: &[u8]) -> openssl::x509::X509Req {
        encode_csr_with_key(
            subject,
            &test_key().public_key_to_der().unwrap(),
            attributes,
        )
    }

    fn encode_csr_with_key(
        subject: &[u8],
        public_key: &[u8],
        attributes: &[u8],
    ) -> openssl::x509::X509Req {
        let version = b"\x02\x01\x00";
        let info = der(0x30, &[version, subject, public_key, attributes]);
        let sha256_with_rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
        let csr = der(0x30, &[&info, sha256_with_rsa, b"\x03\x02\x00\x00"]);
        openssl::x509::X509Req::from_der(&csr).unwrap()
    }

    fn name(entries: &[(&str, &str)]) -> openssl::x509::X509Name {
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        for (field, value) in entries {
            name.append_entry_by_text(field, value).unwrap();
        }
        name.build()
    }

    fn assert_rejected_subject(result: Result<openssl::x509::X509, crate::Error>) {
        assert_err(result, "subject is the subject of a CA certificate");
    }

    #[test]
    fn rejects_subject_of_ca() {
        let ca = test_ca();
        let root_subject = ca.ca_cert_stack()[0].subject_name().to_owned().unwrap();
        let variant = name(&[
            ("C", "de"),
            ("ST", "BAVARIA"),
            ("L", "Nuernberg"),
            ("O", "conplement  AG"),
            ("OU", " TEST root CA"),
            ("CN", "test root ca "),
        ]);
        for subject in [&root_subject, &variant] {
            for ca_rights in [crate::CaRights::Deny, crate::CaRights::Allow] {
                assert_rejected_subject(try_sign_csr(
                    &test_ca(),
                    csr_with_subject(subject, vec![]),
                    ca_rights,
                ));
            }
        }
    }

    #[test]
    fn rejects_subject_of_any_ca_in_chain() {
        let ca_key = std::fs::read("test-data/intermediate-ca.key").unwrap();
        let mut ca_cert = std::fs::read("test-data/intermediate-ca.crt").unwrap();
        ca_cert.extend(std::fs::read("test-data/root-ca.crt").unwrap());
        let ca = crate::Crypto::new(&ca_key, &ca_cert).unwrap();
        let root_subject = ca.ca_cert_stack()[1].subject_name();
        let csr = csr_with_subject(root_subject, vec![]);

        assert_rejected_subject(try_sign_csr(&ca, csr, crate::CaRights::Deny));
    }

    #[test]
    fn rejects_cn_that_gives_subject_of_ca() {
        let key = test_key();
        let subject = name(&[
            ("C", "DE"),
            ("ST", "BY"),
            ("O", "conplement AG"),
            ("CN", "Edge CA"),
        ]);
        let ca_cert = self_signed_ca(&key, &subject);
        let ca = crate::Crypto::new(&key.private_key_to_pem().unwrap(), &ca_cert).unwrap();
        let pub_key = csr_with(vec![]).public_key().unwrap();

        assert_rejected_subject(ca.create_cert_for_cn(&pub_key, "Edge CA", 1));
        assert!(ca.create_cert_for_cn(&pub_key, "Device", 1).is_ok());
    }

    #[test]
    fn rejects_fullwidth_cn_that_gives_subject_of_ca() {
        let ca = ca_with_subject(&name(&[
            ("C", "DE"),
            ("ST", "BY"),
            ("O", "conplement AG"),
            ("CN", "Edge CA"),
        ]));
        let pub_key = csr_with(vec![]).public_key().unwrap();

        assert_rejected_subject(ca.create_cert_for_cn(&pub_key, "Ｅｄｇｅ ＣＡ", 1));
    }

    fn ca_with_subject(subject: &openssl::x509::X509NameRef) -> crate::Crypto {
        let key = test_key();
        let ca_cert = self_signed_ca(&key, subject);
        crate::Crypto::new(&key.private_key_to_pem().unwrap(), &ca_cert).unwrap()
    }

    #[test]
    fn rejects_subject_of_ca_after_unicode_normalization() {
        let ca = ca_with_subject(&name(&[("O", "conplement AG"), ("CN", "Édge Office")]));
        for cn in [
            "Édge Ｏｆｆｉｃｅ",
            "Édge Oﬃce",
            "édge office",
            "E\u{301}dge Office",
            " Édge  Ｏｆｆｉｃｅ",
            "É\u{200B}dge Of\u{AD}fice\u{FEFF}",
            "Édge 𝐎ffice",
        ] {
            let subject = name(&[("O", "conplement AG"), ("CN", cn)]);
            assert_rejected_subject(try_sign_csr(
                &ca,
                csr_with_subject(&subject, vec![]),
                crate::CaRights::Allow,
            ));
        }
    }

    #[test]
    fn rejects_subject_of_ca_after_lowercase() {
        for (ca_cn, cn) in [("ǰ CA", "J\u{30C} CA"), ("ΟΔΟΣ", "οδοσ"), ("οδος", "ΟΔΟΣ")]
        {
            let ca = ca_with_subject(&name(&[("CN", ca_cn)]));
            let subject = name(&[("CN", cn)]);
            assert_rejected_subject(try_sign_csr(
                &ca,
                csr_with_subject(&subject, vec![]),
                crate::CaRights::Allow,
            ));
        }
    }

    #[test]
    fn handles_value_that_is_no_string() {
        let unique_id = |cn| {
            let mut name = openssl::x509::X509NameBuilder::new().unwrap();
            name.append_entry_by_nid_with_type(
                openssl::nid::Nid::X500UNIQUEIDENTIFIER,
                "id",
                openssl::asn1::Asn1Type::BIT_STRING,
            )
            .unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            name.build()
        };
        let ca = ca_with_subject(&unique_id("Edge CA"));
        let subject = unique_id("Ｅｄｇｅ ＣＡ");
        assert_rejected_subject(try_sign_csr(
            &ca,
            csr_with_subject(&subject, vec![]),
            crate::CaRights::Allow,
        ));
        let subject = unique_id("Device");
        assert!(try_sign_csr(
            &ca,
            csr_with_subject(&subject, vec![]),
            crate::CaRights::Allow
        )
        .is_ok());
    }

    #[test]
    fn accepts_non_ascii_subject_that_differs_from_ca() {
        let ca = ca_with_subject(&name(&[("O", "conplement AG"), ("CN", "Édge Office")]));
        for subject in [
            name(&[("O", "conplement AG"), ("CN", "Èdge Office")]),
            name(&[("O", "conplement AG"), ("CN", "Édge Office 2")]),
            name(&[("CN", "Édge Office"), ("O", "conplement AG")]),
            name(&[("OU", "conplement AG"), ("CN", "Édge Office")]),
            name(&[("CN", "Édge Office")]),
        ] {
            let cert = try_sign_csr(
                &ca,
                csr_with_subject(&subject, vec![]),
                crate::CaRights::Allow,
            )
            .unwrap();
            assert_eq!(
                cert.subject_name().to_der().unwrap(),
                subject.to_der().unwrap()
            );
        }
    }

    #[test]
    fn accepts_subject_that_differs_from_ca() {
        let subject = name(&[
            ("C", "DE"),
            ("ST", "Bavaria"),
            ("L", "Nuernberg"),
            ("O", "conplement AG"),
            ("OU", "TEST Root CA"),
            ("CN", "TEST Device"),
        ]);
        let cert = try_sign_csr(
            &test_ca(),
            csr_with_subject(&subject, vec![]),
            crate::CaRights::Deny,
        )
        .unwrap();
        assert_eq!(
            cert.subject_name().to_der().unwrap(),
            subject.to_der().unwrap()
        );
    }

    #[test]
    fn creates_certs_with_different_positive_serial_numbers() {
        let certs = [sign_csr_with(vec![]), sign_csr_with(vec![])];
        let serials = certs.map(|cert| cert.serial_number().to_bn().unwrap());
        for serial in &serials {
            assert!(!serial.is_negative(), "{serial}");
            assert_eq!(serial.num_bits(), 159, "{serial}");
        }
        assert_ne!(serials[0], serials[1]);
    }

    #[test]
    fn rejects_ca_without_certificate() {
        let ca_key = std::fs::read("test-data/root-ca.key").unwrap();
        let err = crate::Crypto::new(&ca_key, b"no certificate here")
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "no CA certificate found");
    }

    #[test]
    fn rejects_small_ca_key() {
        let ca_key = rsa_key(1024).private_key_to_pem_pkcs8().unwrap();
        let ca_cert = std::fs::read("test-data/root-ca.crt").unwrap();
        let err = crate::Crypto::new(&ca_key, &ca_cert).err().unwrap();
        assert_eq!(
            format!("{err:#}"),
            "CA key is too small: RSA key has 1024 bits, the minimum is 2048"
        );
    }

    fn ca_chain_error(ca_cert: &[u8]) -> String {
        let ca_key = std::fs::read("test-data/root-ca.key").unwrap();
        format!("{:#}", crate::Crypto::new(&ca_key, ca_cert).err().unwrap())
    }

    #[test]
    fn rejects_small_key_in_ca_certificate() {
        let small_root = create_cert_from_scratch(&openssl::rsa::Rsa::generate(1024).unwrap());
        assert_eq!(
            ca_chain_error(&small_root),
            "CA certificate 1 key is too small: RSA key has 1024 bits, the minimum is 2048"
        );
    }

    #[test]
    fn rejects_small_key_in_any_ca_certificate_of_chain() {
        let mut ca_cert = std::fs::read("test-data/intermediate-ca.crt").unwrap();
        ca_cert.extend(create_cert_from_scratch(
            &openssl::rsa::Rsa::generate(1024).unwrap(),
        ));
        assert_eq!(
            ca_chain_error(&ca_cert),
            "CA certificate 2 key is too small: RSA key has 1024 bits, the minimum is 2048"
        );
    }

    fn public_key(
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
    ) -> openssl::pkey::PKey<openssl::pkey::Public> {
        openssl::pkey::PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap()
    }

    fn rsa_key(bits: u32) -> openssl::pkey::PKey<openssl::pkey::Private> {
        openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(bits).unwrap()).unwrap()
    }

    fn rsa_pss_key(bits: u32) -> openssl::pkey::PKey<openssl::pkey::Private> {
        let mut ctx = openssl::pkey_ctx::PkeyCtx::new_id(openssl::pkey::Id::RSA_PSS).unwrap();
        ctx.keygen_init().unwrap();
        ctx.set_rsa_keygen_bits(bits).unwrap();
        ctx.keygen().unwrap()
    }

    fn ec_key(curve: openssl::nid::Nid) -> openssl::pkey::PKey<openssl::pkey::Private> {
        let group = openssl::ec::EcGroup::from_curve_name(curve).unwrap();
        openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap()
    }

    fn try_sign_key(
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
    ) -> Result<openssl::x509::X509, crate::Error> {
        test_ca().create_cert_for_cn(&public_key(key), "TEST Device", 1)
    }

    fn key_error(key: &openssl::pkey::PKey<openssl::pkey::Private>) -> String {
        invalid_input(try_sign_key(key)).to_string()
    }

    #[test]
    fn rejects_small_rsa_keys() {
        assert_eq!(
            key_error(&rsa_key(1024)),
            "RSA key has 1024 bits, the minimum is 2048"
        );
        assert_eq!(
            key_error(&rsa_key(2047)),
            "RSA key has 2047 bits, the minimum is 2048"
        );
        assert_eq!(
            key_error(&rsa_pss_key(2047)),
            "RSA key has 2047 bits, the minimum is 2048"
        );
    }

    #[test]
    fn rejects_small_ec_keys() {
        for (curve, security_bits) in [
            (openssl::nid::Nid::X9_62_PRIME192V1, 80),
            (openssl::nid::Nid::SECP224R1, 112),
        ] {
            // Some OpenSSL builds, e.g. on Fedora and RHEL, leave out small curves.
            let Ok(group) = openssl::ec::EcGroup::from_curve_name(curve) else {
                eprintln!("skip {curve:?}: the curve is not available");
                continue;
            };
            let key = openssl::ec::EcKey::generate(&group).unwrap();
            assert_eq!(
                key_error(&openssl::pkey::PKey::from_ec_key(key).unwrap()),
                format!("key has {security_bits} security bits, the minimum is 128")
            );
        }
    }

    #[test]
    fn clears_openssl_errors_of_key_with_unknown_security_bits() {
        // OpenSSL gives a DSA key below 1024 bits no security bits.
        let dsa = openssl::dsa::Dsa::generate(512).unwrap();
        let key = openssl::pkey::PKey::from_dsa(dsa).unwrap();
        assert_eq!(
            key_error(&key),
            "key has 0 security bits, the minimum is 128"
        );
        assert!(openssl::error::ErrorStack::get().errors().is_empty());
    }

    #[test]
    fn accepts_keys_with_the_minimum_size() {
        for key in [
            rsa_key(2048),
            rsa_pss_key(2048),
            ec_key(openssl::nid::Nid::X9_62_PRIME256V1),
            openssl::pkey::PKey::generate_ed25519().unwrap(),
        ] {
            let cert = try_sign_key(&key).unwrap();
            assert!(cert.public_key().unwrap().public_eq(&key));
        }
    }

    #[test]
    fn checks_the_key_of_the_csr() {
        let key = rsa_key(1024);
        let mut csr = openssl::x509::X509Req::builder().unwrap();
        csr.set_pubkey(&key).unwrap();
        csr.sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        assert_err(
            try_sign_csr(&test_ca(), csr.build(), crate::CaRights::Deny),
            "RSA key has 1024 bits, the minimum is 2048",
        );
    }

    #[test]
    fn rejects_ca_key_of_another_certificate() {
        let ca_key = std::fs::read("test-data/root-ca.key").unwrap();
        let ca_cert = std::fs::read("test-data/intermediate-ca.crt").unwrap();
        assert_eq!(
            ca_chain_error(&ca_cert),
            "CA key does not match the first CA certificate"
        );
        assert!(
            crate::Crypto::new(&ca_key, &std::fs::read("test-data/root-ca.crt").unwrap()).is_ok()
        );
    }

    /// Signs a new RSA key with `exts`, valid until `not_after`.
    fn issue(
        issuer: &openssl::x509::X509NameRef,
        issuer_key: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
        cn: &str,
        not_after: &openssl::asn1::Asn1TimeRef,
        exts: Vec<openssl::x509::X509Extension>,
    ) -> (
        openssl::pkey::PKey<openssl::pkey::Private>,
        openssl::x509::X509,
    ) {
        let key = rsa_key(2048);
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name(&[("CN", cn)])).unwrap();
        builder.set_issuer_name(issuer).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::from_unix(0).unwrap())
            .unwrap();
        builder.set_not_after(not_after).unwrap();
        let ski = openssl::x509::extension::SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(ski).unwrap();
        for ext in exts {
            builder.append_extension(ext).unwrap();
        }
        builder
            .sign(issuer_key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        (key, builder.build())
    }

    fn tomorrow() -> openssl::asn1::Asn1Time {
        openssl::asn1::Asn1Time::days_from_now(1).unwrap()
    }

    /// A leaf certificate of `ca`, valid until `not_after`.
    fn leaf_of(
        ca: &crate::Crypto,
        not_after: &openssl::asn1::Asn1TimeRef,
        exts: Vec<openssl::x509::X509Extension>,
    ) -> Vec<u8> {
        let issuer = ca.ca_cert_stack()[0].subject_name();
        let (_, cert) = issue(issuer, ca.ca_key(), "Device", not_after, exts);
        cert.to_pem().unwrap()
    }

    /// A CA with an intermediate that the test root CA signs with `exts`.
    fn intermediate_with(
        not_after: &openssl::asn1::Asn1TimeRef,
        exts: Vec<openssl::x509::X509Extension>,
    ) -> crate::Crypto {
        let root = test_ca();
        let root_cert = &root.ca_cert_stack()[0];
        let (key, cert) = issue(
            root_cert.subject_name(),
            root.ca_key(),
            "Intermediate",
            not_after,
            exts,
        );
        let chain = [cert.to_pem().unwrap(), root_cert.to_pem().unwrap()].concat();
        crate::Crypto::new(&key.private_key_to_pem_pkcs8().unwrap(), &chain).unwrap()
    }

    fn intermediate_extensions() -> Vec<openssl::x509::X509Extension> {
        vec![
            critical_extension("basicConstraints", CA_TRUE),
            // digitalSignature, keyCertSign
            critical_extension("keyUsage", b"\x03\x02\x02\x84"),
        ]
    }

    #[test]
    fn skips_time_check() {
        let mut ca = test_ca();
        let expired = leaf_of(&ca, &openssl::asn1::Asn1Time::from_unix(1).unwrap(), vec![]);

        let err = invalid_input(ca.verify_cert(&expired));
        assert!(err.to_string().contains("expired"), "{err}");
        ca.skip_time_check();
        ca.verify_cert(&expired).unwrap();
    }

    #[test]
    fn verify_cert_rejects_leaf_not_for_client_auth() {
        let any_eku = b"\x30\x06\x06\x04\x55\x1d\x25\x00";
        let key_encipherment = b"\x03\x02\x05\x20";
        let ssl_server = b"\x03\x02\x06\x40";
        for ext in [
            extension("extendedKeyUsage", SERVER_AUTH),
            extension("extendedKeyUsage", any_eku),
            extension("keyUsage", key_encipherment),
            extension("nsCertType", ssl_server),
        ] {
            let leaf = leaf_of(&test_ca(), &tomorrow(), vec![ext]);
            let err = invalid_input(test_ca().verify_cert(&leaf));
            assert!(
                err.to_string().contains("unsuitable certificate purpose"),
                "{err}"
            );
        }
    }

    #[test]
    fn verify_cert_accepts_leaf_for_client_auth() {
        let key_agreement = b"\x03\x02\x03\x08";
        let ssl_client = b"\x03\x02\x07\x80";
        for exts in [
            vec![],
            vec![extension("extendedKeyUsage", CLIENT_AUTH)],
            vec![extension("keyUsage", key_agreement)],
            vec![extension("nsCertType", ssl_client)],
            vec![
                critical_extension("basicConstraints", CA_TRUE),
                extension("keyUsage", DIGITAL_SIGNATURE),
            ],
        ] {
            let leaf = leaf_of(&test_ca(), &tomorrow(), exts);
            test_ca().verify_cert(&leaf).unwrap();
        }
    }

    #[test]
    fn verify_cert_checks_client_auth_of_ca_chain() {
        let mut exts = intermediate_extensions();
        exts.push(extension("extendedKeyUsage", SERVER_AUTH));
        let ca = intermediate_with(&tomorrow(), exts);
        // The check of a new certificate has no purpose.
        let cert = ca
            .create_cert_for_cn(&public_key(&rsa_key(2048)), "Device", 1)
            .unwrap();

        let err = internal(ca.verify_cert(&cert.to_pem().unwrap()));
        assert_eq!(
            format!("{err:#}"),
            "CA certificate at depth 1 fails the check: couldn't verify certificate against ca chain, reason: unsuitable certificate purpose"
        );
    }

    #[test]
    fn verify_cert_accepts_intermediate_for_client_auth() {
        let ca = intermediate_with(&tomorrow(), intermediate_extensions());
        let leaf = leaf_of(&ca, &tomorrow(), vec![]);
        ca.verify_cert(&leaf).unwrap();
    }

    #[test]
    fn verify_cert_rejects_invalid_pem() {
        let err = invalid_input(test_ca().verify_cert(b"no certificate"));
        assert_eq!(err.to_string(), "certificate is not valid PEM");
    }

    #[test]
    fn expired_ca_certificate_is_internal_error() {
        let ca = intermediate_with(
            &openssl::asn1::Asn1Time::from_unix(1).unwrap(),
            intermediate_extensions(),
        );
        let err = internal(ca.create_cert_for_cn(&public_key(&rsa_key(2048)), "Device", 1));
        assert!(format!("{err:#}").contains("expired"), "{err:#}");
    }

    #[test]
    fn rejects_ec_key_at_point_at_infinity() {
        let ec_public_key = b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";
        let prime256v1 = b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
        let algorithm = der(0x30, &[ec_public_key, prime256v1]);
        // the encoding of the point at infinity is the single byte 0
        let infinity = der(0x30, &[&algorithm, b"\x03\x02\x00\x00"]);
        let csr = encode_csr_with_key(b"\x30\x00", &infinity, b"\xa0\x00");

        assert_err(
            try_sign_csr(&test_ca(), csr, crate::CaRights::Deny),
            "public key cannot be encoded",
        );
    }

    /// A CA with a self-signed certificate that has `exts`.
    fn root_with(exts: Vec<openssl::x509::X509Extension>) -> crate::Crypto {
        let key = test_key();
        let cert = self_signed_ca_with(&key, &name(&[("CN", "Root")]), exts);
        crate::Crypto::new(&key.private_key_to_pem().unwrap(), &cert).unwrap()
    }

    #[test]
    fn verify_cert_checks_client_auth_of_root() {
        let ca = root_with(vec![extension("extendedKeyUsage", SERVER_AUTH)]);
        let leaf = leaf_of(&ca, &tomorrow(), vec![]);
        let err = internal(ca.verify_cert(&leaf));
        assert!(
            format!("{err:#}").starts_with("CA certificate at depth 1 fails the check"),
            "{err:#}"
        );
    }

    #[test]
    fn verify_cert_rejects_leaf_of_other_ca() {
        let other_ca = ca_with_subject(&name(&[("CN", "Other CA")]));
        let leaf = leaf_of(&other_ca, &tomorrow(), vec![]);
        let err = invalid_input(test_ca().verify_cert(&leaf));
        assert!(
            err.to_string()
                .contains("unable to get local issuer certificate"),
            "{err}"
        );
    }

    #[test]
    fn verify_cert_rejects_broken_signature() {
        let leaf = leaf_of(&test_ca(), &tomorrow(), vec![]);
        let mut der = openssl::x509::X509::from_pem(&leaf)
            .unwrap()
            .to_der()
            .unwrap();
        *der.last_mut().unwrap() ^= 1;
        let leaf = openssl::x509::X509::from_der(&der).unwrap();
        let err = invalid_input(test_ca().verify_cert(&leaf.to_pem().unwrap()));
        assert!(
            err.to_string().contains("certificate signature failure"),
            "{err}"
        );
    }

    #[test]
    fn rejects_name_that_ca_chain_does_not_allow() {
        // permitted subtree DNS:a.de
        let name_constraints =
            critical_extension("nameConstraints", b"\x30\x0a\xa0\x08\x30\x06\x82\x04a.de");
        let ca = root_with(vec![name_constraints]);
        let csr = |name| csr_with(vec![san_with_dns_names(&[name])]);

        try_sign_csr(&ca, csr("a.de"), crate::CaRights::Deny).unwrap();
        assert_err(
            try_sign_csr(&ca, csr("b.de"), crate::CaRights::Deny),
            "permitted subtree violation",
        );
    }

    #[test]
    fn failed_check_of_new_certificate_is_internal_error() {
        // requireExplicitPolicy:0, and a new certificate has no policy
        let policy_constraints = critical_extension("policyConstraints", b"\x30\x03\x80\x01\x00");
        let mut exts = intermediate_extensions();
        exts.push(policy_constraints);
        let ca = intermediate_with(&tomorrow(), exts);
        let err = internal(ca.create_cert_for_cn(&public_key(&rsa_key(2048)), "Device", 1));
        assert!(err.to_string().contains("no explicit policy"), "{err}");

        // a certificate that is valid for 0 days has expired at once
        let err = internal(test_ca().create_cert_for_cn(&public_key(&rsa_key(2048)), "Device", 0));
        assert!(err.to_string().contains("expired"), "{err}");
    }

    #[test]
    fn rejects_cn_with_invalid_length() {
        let pub_key = public_key(&rsa_key(2048));
        for cn in [String::new(), "a".repeat(65)] {
            let err = invalid_input(test_ca().create_cert_for_cn(&pub_key, &cn, 1));
            assert_eq!(err.to_string(), "CN must have 1 to 64 characters");
        }
        test_ca()
            .create_cert_for_cn(&pub_key, &"a".repeat(64), 1)
            .unwrap();
    }

    fn assert_control_character(result: Result<openssl::x509::X509, crate::Error>) {
        let err = invalid_input(result);
        assert_eq!(err.to_string(), "subject CN has a control character");
    }

    #[test]
    fn rejects_cn_with_control_character() {
        let pub_key = public_key(&rsa_key(2048));
        for cn in ["dev1\0x", "dev1\nx", "\tdev1", "dev1\u{7F}", "dev1\u{85}x"] {
            assert_control_character(test_ca().create_cert_for_cn(&pub_key, cn, 1));
        }
        test_ca().create_cert_for_cn(&pub_key, "Édge 1", 1).unwrap();
    }

    #[test]
    fn rejects_csr_subject_with_control_character() {
        use openssl::asn1::Asn1Type;
        for (value, ty) in [
            ("dev1\0x", Asn1Type::UTF8STRING),
            ("dev1\0x", Asn1Type::PRINTABLESTRING),
            // UTF-16BE of "d\0"
            ("\0d\0\0", Asn1Type::BMPSTRING),
        ] {
            let mut subject = openssl::x509::X509NameBuilder::new().unwrap();
            subject
                .append_entry_by_nid_with_type(openssl::nid::Nid::COMMONNAME, value, ty)
                .unwrap();
            let csr = csr_with_subject(&subject.build(), vec![]);
            assert_control_character(try_sign_csr(&test_ca(), csr, crate::CaRights::Deny));
        }
    }

    fn subject_with_cn(tag: u8, value: &[u8]) -> Vec<u8> {
        subject_with(b"\x55\x04\x03", tag, value)
    }

    fn subject_with(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
        let entry = der(0x30, &[&der(0x06, &[oid]), &der(tag, &[value])]);
        der(0x30, &[&der(0x31, &[&entry])])
    }

    #[test]
    fn names_unknown_attribute_by_oid() {
        // 1.3.10 followed by 37 times .1: its dotted text has 80 characters.
        let oid = [b"\x2b\x0a".as_slice(), &[1; 37]].concat();
        let csr = encode_csr(&subject_with(&oid, 0x0c, b"a\x01"), b"\xa0\x00");
        let err = invalid_input(try_sign_csr(&test_ca(), csr, crate::CaRights::Deny));
        assert_eq!(
            err.to_string(),
            format!("subject 1.3.10{} has a control character", ".1".repeat(37))
        );
    }

    #[test]
    fn rejects_cn_that_is_no_string() {
        for (tag, value) in [
            (0x03, b"\x00dev2\x00x".as_slice()),
            (0x03, b"\x00dev2"),
            (0x07, b"dev2"),
            (0x1d, b"dev2"),
        ] {
            let csr = encode_csr(&subject_with_cn(tag, value), b"\xa0\x00");
            let err = invalid_input(try_sign_csr(&test_ca(), csr, crate::CaRights::Deny));
            assert_eq!(
                err.to_string(),
                "subject CN is not a string",
                "tag {tag:#x}"
            );
        }
    }

    #[test]
    fn rejects_t61_cn_with_c1_control() {
        let csr = encode_csr(&subject_with_cn(0x14, b"dev1\x85"), b"\xa0\x00");
        assert_control_character(try_sign_csr(&test_ca(), csr, crate::CaRights::Deny));
    }

    #[test]
    fn rejects_csr_with_unknown_key_algorithm() {
        let algorithm = der(0x30, &[b"\x06\x03\x88\x37\x01"]);
        let key = der(0x30, &[&algorithm, b"\x03\x02\x00\x00"]);
        let csr = encode_csr_with_key(b"\x30\x00", &key, b"\xa0\x00");

        assert_err(
            try_sign_csr(&test_ca(), csr, crate::CaRights::Deny),
            "CSR has a public key that cannot be read",
        );
    }

    #[test]
    fn name_of_ca_certificate_that_chain_does_not_allow_is_internal_error() {
        // permitted subtree DNS:a.de
        let name_constraints =
            critical_extension("nameConstraints", b"\x30\x0a\xa0\x08\x30\x06\x82\x04a.de");
        let root = root_with(vec![name_constraints]);
        let root_cert = &root.ca_cert_stack()[0];
        let mut exts = intermediate_extensions();
        exts.push(san_with_dns_names(&["b.de"]));
        let (key, cert) = issue(
            root_cert.subject_name(),
            root.ca_key(),
            "Intermediate",
            &tomorrow(),
            exts,
        );
        let chain = [cert.to_pem().unwrap(), root_cert.to_pem().unwrap()].concat();
        let ca = crate::Crypto::new(&key.private_key_to_pem_pkcs8().unwrap(), &chain).unwrap();

        let err = internal(ca.create_cert_for_cn(&public_key(&rsa_key(2048)), "Device", 1));
        assert!(
            err.to_string().contains("permitted subtree violation"),
            "{err}"
        );
    }
}
