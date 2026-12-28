//! Client configuration, TLS certificates, platform selection and registry URLs.
//! For OCI image configuration, see [`crate::config`].

use std::{collections::HashMap, time::Duration};

use http::HeaderValue;
use oci_spec::image::{Arch, Os};
use url::Url;

use crate::{
    errors::*, manifest::ImageIndexEntry, transport, Reference, DEFAULT_MAX_CONCURRENT_DOWNLOAD,
    DEFAULT_MAX_CONCURRENT_UPLOAD, DEFAULT_MAX_LISTING_PAGES, DEFAULT_TOKEN_EXPIRATION_SECS,
};

static DEFAULT_USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// The encoding of the certificate
#[derive(Debug, Clone)]
pub enum CertificateEncoding {
    #[allow(missing_docs)]
    Der,
    #[allow(missing_docs)]
    Pem,
}

/// A x509 certificate
#[derive(Debug, Clone)]
pub struct Certificate {
    /// Which encoding is used by the certificate
    pub encoding: CertificateEncoding,

    /// Actual certificate
    pub data: Vec<u8>,
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(
        feature = "native-tls",
        feature = "rustls-tls",
        feature = "rustls-tls-no-provider"
    )
))]
impl TryFrom<&Certificate> for reqwest::Certificate {
    type Error = OciDistributionError;

    fn try_from(cert: &Certificate) -> Result<Self> {
        match cert.encoding {
            CertificateEncoding::Der => Ok(reqwest::Certificate::from_der(cert.data.as_slice())?),
            CertificateEncoding::Pem => Ok(reqwest::Certificate::from_pem(cert.data.as_slice())?),
        }
    }
}

/// A client configuration
pub struct ClientConfig {
    /// Which protocol the client should use
    pub protocol: ClientProtocol,

    /// Extra HTTPS origins that can receive credentials for a registry.
    /// An origin is the URL scheme, host, and port.
    ///
    /// Use [`Reference::resolve_registry`] to get the key. For each service,
    /// enter only its origin, for example `https://auth.example.com:8443`.
    /// Only add services that you trust with the registry credentials.
    ///
    /// The registry origin does not need an entry. Docker Hub can also use
    /// `https://auth.docker.io` without an entry.
    pub trusted_token_origins: HashMap<String, Vec<Url>>,

    /// Accept invalid hostname. Defaults to false
    #[cfg(feature = "native-tls")]
    pub accept_invalid_hostnames: bool,

    /// Accept invalid certificates. Defaults to false
    pub accept_invalid_certificates: bool,

    /// Use monolithic push for pushing blobs. Defaults to false
    pub use_monolithic_push: bool,

    /// Use only the provided certificate roots.
    ///
    /// This option disables any native or built-in roots, and **only** uses
    /// the roots provided to this method.
    pub tls_certs_only: Vec<Certificate>,

    /// A list of extra root certificate to trust. This can be used to connect
    /// to servers using self-signed certificates
    pub extra_root_certificates: Vec<Certificate>,

    /// A function that defines the client's behaviour if an Image Index Manifest
    /// (i.e Manifest List) is encountered when pulling an image.
    /// Defaults to [current_platform_resolver],
    /// which attempts to choose an image matching the running OS and Arch.
    ///
    /// If set to None, an error is raised if an Image Index manifest is received
    /// during an image pull.
    pub platform_resolver: Option<Box<PlatformResolverFn>>,

    /// Maximum number of concurrent uploads to perform during a `push`
    /// operation.
    ///
    /// This defaults to [`DEFAULT_MAX_CONCURRENT_UPLOAD`].
    pub max_concurrent_upload: usize,

    /// Maximum number of concurrent downloads to perform during a `pull`
    /// operation.
    ///
    /// This defaults to [`DEFAULT_MAX_CONCURRENT_DOWNLOAD`].
    pub max_concurrent_download: usize,

    /// Maximum pages to fetch per tag, catalog, or referrers listing, including
    /// the first page. Defaults to [`DEFAULT_MAX_LISTING_PAGES`]. Set to 0 for no limit.
    ///
    /// If there is another page after the limit is reached, the client returns
    /// [`OciDistributionError::TooManyListingPages`] instead of a partial listing.
    pub max_listing_pages: usize,

    /// Default token expiration in seconds, to use when the token claim
    /// doesn't provide a value.
    ///
    /// This defaults to [`DEFAULT_TOKEN_EXPIRATION_SECS`].
    pub default_token_expiration_secs: usize,

    /// Enables a read timeout for the client.
    ///
    /// See [`reqwest::ClientBuilder::read_timeout`] for more information.
    pub read_timeout: Option<Duration>,

    /// Set a timeout for the connect phase for the client.
    ///
    /// See [`reqwest::ClientBuilder::connect_timeout`] for more information.
    pub connect_timeout: Option<Duration>,

    /// Set the `User-Agent` used by the client.
    ///
    /// This defaults to `oci-client/<version>` where `<version>` is the crate version.
    pub user_agent: &'static str,

    /// Set the `HTTPS PROXY` used by the client.
    ///
    /// This defaults to `None`.
    pub https_proxy: Option<String>,

    /// Set the `HTTP PROXY` used by the client.
    ///
    /// This defaults to `None`.
    pub http_proxy: Option<String>,

    /// Set the `NO PROXY` used by the client.
    ///
    /// This defaults to `None`.
    pub no_proxy: Option<String>,

    /// Set a custom DNS resolver for the client.
    ///
    /// The client passes this resolver to [`reqwest::ClientBuilder::dns_resolver`]
    /// for both the regular and the no-redirect HTTP clients, so it also
    /// resolves the hostname of a token service.
    ///
    /// This defaults to `None`, which uses the default resolver of `reqwest`.
    ///
    /// This field is not available on `wasm32-unknown-unknown`, where the
    /// browser resolves hostnames.
    #[cfg(not(all(target_arch = "wasm32", any(target_os = "unknown", target_os = "none"))))]
    pub dns_resolver: Option<std::sync::Arc<dyn reqwest::dns::Resolve>>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            protocol: ClientProtocol::default(),
            trusted_token_origins: HashMap::new(),
            #[cfg(feature = "native-tls")]
            accept_invalid_hostnames: false,
            accept_invalid_certificates: false,
            use_monolithic_push: false,
            tls_certs_only: Vec::new(),
            extra_root_certificates: Vec::new(),
            platform_resolver: Some(Box::new(current_platform_resolver)),
            max_concurrent_upload: DEFAULT_MAX_CONCURRENT_UPLOAD,
            max_concurrent_download: DEFAULT_MAX_CONCURRENT_DOWNLOAD,
            max_listing_pages: DEFAULT_MAX_LISTING_PAGES,
            default_token_expiration_secs: DEFAULT_TOKEN_EXPIRATION_SECS,
            read_timeout: None,
            connect_timeout: None,
            user_agent: DEFAULT_USER_AGENT,
            https_proxy: None,
            http_proxy: None,
            no_proxy: None,
            #[cfg(not(all(
                target_arch = "wasm32",
                any(target_os = "unknown", target_os = "none")
            )))]
            dns_resolver: None,
        }
    }
}

// URL construction helpers shared by the asynchronous and blocking clients.
impl ClientConfig {
    /// Builds the registry URL with the protocol set in this configuration.
    fn registry_url(&self, registry: &str) -> Result<Url> {
        Url::parse(&format!(
            "{}://{registry}",
            self.protocol.scheme_for(registry)
        ))
        .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))
    }

    /// Tests whether the final response URL has the same origin as the registry.
    pub(super) fn is_registry_response(
        &self,
        response: &transport::Response,
        registry: &str,
    ) -> Result<bool> {
        let registry_origin = self.registry_url(registry)?.origin();
        // Unlike error reporting, authentication must not assume that the
        // requested URL is the final URL when the transport gives no evidence.
        Ok(response
            .extensions()
            .get::<transport::EffectiveUrl>()
            .and_then(|url| Url::parse(&url.0.to_string()).ok())
            .is_some_and(|url| {
                matches!(url.scheme(), "http" | "https") && url.origin() == registry_origin
            }))
    }

    /// Returns the parsed token URL if this registry can use its origin.
    pub(super) fn token_realm(&self, registry: &str, realm: &str) -> Result<Url> {
        let rejected = || OciDistributionError::UntrustedTokenRealm {
            registry: registry.to_owned(),
        };
        // Require an explicit authority; the URL parser also accepts and repairs
        // forms such as `https:example.com` and `https:///example.com`.
        let (_, authority_and_path) = realm.split_once("://").ok_or_else(&rejected)?;
        let authority = authority_and_path
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || realm.contains('\\')
            || realm.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(rejected());
        }
        let realm = Url::parse(realm).map_err(|_| rejected())?;
        if !matches!(realm.scheme(), "http" | "https")
            || realm.host().is_none()
            || !realm.username().is_empty()
            || realm.password().is_some()
            || realm.fragment().is_some()
        {
            return Err(rejected());
        }

        let registry_url = self.registry_url(registry)?;
        let origin = realm.origin();
        if origin == registry_url.origin() {
            return Ok(realm);
        }
        let docker_hub = registry_url.scheme() == "https"
            && registry_url.port_or_known_default() == Some(443)
            && matches!(
                registry_url.host_str(),
                Some("index.docker.io" | "registry-1.docker.io")
            )
            && realm.host_str() == Some("auth.docker.io")
            && realm.port_or_known_default() == Some(443);
        let explicitly_trusted = self
            .trusted_token_origins
            .get(registry)
            .is_some_and(|origins| {
                origins.iter().any(|url| {
                    url.scheme() == "https"
                        && url.origin() == origin
                        && url.path() == "/"
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && url.username().is_empty()
                        && url.password().is_none()
                })
            });
        if realm.scheme() == "https" && (docker_hub || explicitly_trusted) {
            return Ok(realm);
        }
        Err(rejected())
    }

    /// Returns whether a request to `target` is addressed to the registry the
    /// credentials of `image` belong to.
    ///
    /// The upload `Location` returned by a registry may be absolute and point at
    /// another host (e.g. a signed URL of a cloud storage provider), which the
    /// distribution specification permits. Sending the `Authorization` header
    /// there is what it does not permit: clients "MUST NOT forward Authorization
    /// headers across host boundaries unless explicitly configured to do so".
    /// See also CVE-2020-15157.
    ///
    /// A same-host location that drops back from https to http is treated the
    /// same way, since the credentials would otherwise go out in the clear.
    pub(super) fn targets_credential_registry(
        &self,
        target: &Url,
        image: &Reference,
    ) -> Result<bool> {
        let registry_url = self.registry_url(image.resolve_registry())?;

        if target.host_str() != registry_url.host_str() {
            return Ok(false);
        }
        if target.port_or_known_default() != registry_url.port_or_known_default() {
            return Ok(false);
        }
        // The registry is reached over https, the credentials must not go out
        // in the clear.
        if registry_url.scheme() == "https" && target.scheme() != "https" {
            return Ok(false);
        }

        Ok(true)
    }

    /// Helper function to convert location header to URL
    ///
    /// Location may be absolute (containing the protocol and/or hostname), or relative (containing just the URL path)
    /// Returns a properly formatted absolute URL
    ///
    /// An absolute location pointing at a different host is returned as is and
    /// will be followed, but requests to it are never authenticated (see
    /// `RequestBuilder::apply_auth`).
    pub(super) fn location_header_to_url(
        &self,
        image: &Reference,
        location_header: &HeaderValue,
    ) -> Result<String> {
        let lh = location_header.to_str()?;
        if lh.starts_with("/") {
            let registry = image.resolve_registry();
            Ok(format!(
                "{scheme}://{registry}{lh}",
                scheme = self.protocol.scheme_for(registry)
            ))
        } else {
            Ok(lh.to_string())
        }
    }

    /// Convert a Reference to a v2 manifest URL.
    pub(super) fn to_v2_manifest_url(&self, reference: &Reference) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/{repository}/manifests/{reference}{ns}",
            scheme = self.protocol.scheme_for(registry),
            repository = reference.repository(),
            reference = if let Some(digest) = reference.digest() {
                digest
            } else {
                reference.tag().unwrap_or("latest")
            },
            ns = reference
                .namespace()
                .map(|ns| format!("?ns={ns}"))
                .unwrap_or_default(),
        )
    }

    /// Convert a Reference to a v2 blob (layer) URL.
    pub(super) fn to_v2_blob_url(&self, reference: &Reference, digest: &str) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/{repository}/blobs/{digest}{ns}",
            scheme = self.protocol.scheme_for(registry),
            repository = reference.repository(),
            ns = reference
                .namespace()
                .map(|ns| format!("?ns={ns}"))
                .unwrap_or_default(),
        )
    }

    /// Convert a Reference to a v2 blob upload URL.
    pub(super) fn to_v2_blob_upload_url(&self, reference: &Reference) -> String {
        self.to_v2_blob_url(reference, "uploads/")
    }

    pub(super) fn to_list_tags_url(&self, reference: &Reference) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/{repository}/tags/list{ns}",
            scheme = self.protocol.scheme_for(registry),
            repository = reference.repository(),
            ns = reference
                .namespace()
                .map(|ns| format!("?ns={ns}"))
                .unwrap_or_default(),
        )
    }

    pub(super) fn to_catalog_url(&self, reference: &Reference) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/_catalog",
            scheme = self.protocol.scheme_for(registry),
        )
    }

    /// Convert a Reference to a v2 referrers URL.
    pub(super) fn to_v2_referrers_url(
        &self,
        reference: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<String> {
        let digest = reference
            .digest()
            .ok_or_else(|| OciDistributionError::DigestRequired(reference.whole()))?;

        let registry = reference.resolve_registry();
        let base = format!(
            "{scheme}://{registry}",
            scheme = self.protocol.scheme_for(registry),
        );
        let mut url =
            Url::parse(&base).map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| {
                OciDistributionError::GenericError(Some(
                    "cannot build referrers URL: base URL is cannot-be-a-base".into(),
                ))
            })?
            .push("v2")
            .extend(reference.repository().split('/'))
            .push("referrers")
            .push(digest);
        if let Some(at) = artifact_type {
            url.query_pairs_mut().append_pair("artifactType", at);
        }
        Ok(url.into())
    }
}

// Be explicit about the traits supported by this type. This is needed to use
// the Client behind a dynamic reference.
// Something similar to what is described here: https://users.rust-lang.org/t/how-to-send-function-closure-to-another-thread/43549
type PlatformResolverFn = dyn Fn(&[ImageIndexEntry]) -> Option<String> + Send + Sync;

/// A platform resolver that chooses the first linux/amd64 variant, if present
pub fn linux_amd64_resolver(manifests: &[ImageIndexEntry]) -> Option<String> {
    manifests
        .iter()
        .find(|entry| {
            entry.platform.as_ref().is_some_and(|platform| {
                platform.os == Os::Linux && platform.architecture == Arch::Amd64
            })
        })
        .map(|entry| entry.digest.clone())
}

/// A platform resolver that chooses the first windows/amd64 variant, if present
pub fn windows_amd64_resolver(manifests: &[ImageIndexEntry]) -> Option<String> {
    manifests
        .iter()
        .find(|entry| {
            entry.platform.as_ref().is_some_and(|platform| {
                platform.os == Os::Windows && platform.architecture == Arch::Amd64
            })
        })
        .map(|entry| entry.digest.clone())
}

/// A platform resolver that chooses the first variant matching the running OS/Arch, if present.
/// Doesn't currently handle platform.variants.
pub fn current_platform_resolver(manifests: &[ImageIndexEntry]) -> Option<String> {
    manifests
        .iter()
        .find(|entry| {
            entry.platform.as_ref().is_some_and(|platform| {
                platform.os == Os::default() && platform.architecture == Arch::default()
            })
        })
        .map(|entry| entry.digest.clone())
}

/// The protocol that the client should use to connect
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ClientProtocol {
    #[allow(missing_docs)]
    Http,
    #[allow(missing_docs)]
    #[default]
    Https,
    #[allow(missing_docs)]
    HttpsExcept(Vec<String>),
}

impl ClientProtocol {
    pub(super) fn scheme_for(&self, registry: &str) -> &str {
        match self {
            ClientProtocol::Https => "https",
            ClientProtocol::Http => "http",
            ClientProtocol::HttpsExcept(exceptions) => {
                if exceptions.contains(&registry.to_owned()) {
                    "http"
                } else {
                    "https"
                }
            }
        }
    }
}
