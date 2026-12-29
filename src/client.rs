//! Pull and push OCI images and work with individual registry resources.
//!
//! Use [`Client::pull`] and [`Client::push`] for whole images, or use the
//! manifest, blob, and discovery methods separately. [`ClientConfig`] controls
//! registry connections, platform selection, and transfer limits.

use std::{collections::HashMap, sync::Arc};

use http::Method;
use tokio::sync::RwLock;
use tower::{Service, ServiceExt};
use tracing::warn;

use self::{request::RequestBuilder, uploads::PUSH_CHUNK_MAX_SIZE};
use crate::{
    errors::*,
    secrets::RegistryAuth,
    token_cache::TokenCache,
    transport::{self, Transport},
};

mod auth;
mod blobs;
mod config;
mod discovery;
mod image;
mod manifests;
mod request;
pub(crate) mod types;
mod uploads;

pub use blobs::{BlobResponse, SizedStream};
pub use config::{
    current_platform_resolver, linux_amd64_resolver, windows_amd64_resolver, Certificate,
    CertificateEncoding, ClientConfig, ClientProtocol,
};
pub use types::*;

pub use crate::{
    DEFAULT_MAX_CONCURRENT_DOWNLOAD, DEFAULT_MAX_CONCURRENT_UPLOAD, DEFAULT_MAX_LISTING_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TOKEN_EXPIRATION_SECS,
};

/// The OCI client connects to an OCI registry and fetches OCI images.
///
/// An OCI registry is a container registry that adheres to the OCI Distribution
/// specification. DockerHub is one example, as are ACR and GCR. This client
/// provides a native Rust implementation for pulling OCI images.
///
/// Some OCI registries support completely anonymous access. But most require
/// at least an Oauth2 handshake. Typically, you will want to create a new
/// client, and then run the `auth()` method, which will attempt to get
/// a read-only bearer token. From there, pulling images can be done with
/// the `pull_*` functions.
///
/// For true anonymous access, you can skip `auth()`. This is not recommended
/// unless you are sure that the remote registry does not require Oauth2.
#[derive(Clone)]
pub struct Client {
    config: Arc<ClientConfig>,
    // Registry -> RegistryAuth
    auth_store: Arc<RwLock<HashMap<String, RegistryAuth>>>,
    /// Token cache for the client
    pub tokens: TokenCache,
    /// The HTTP transport that the client sends its requests through
    transport: Transport,
    push_chunk_size: usize,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            config: Arc::default(),
            auth_store: Arc::default(),
            tokens: TokenCache::new(DEFAULT_TOKEN_EXPIRATION_SECS),
            transport: transport::default_transport(),
            push_chunk_size: PUSH_CHUNK_MAX_SIZE,
        }
    }
}

/// Provides a [`ClientConfig`] for [`Client::from_source`].
///
/// Implement this trait once on your application's settings. Both the async
/// client and the optional blocking client accept the same implementation.
///
/// ```
/// use oci_client::{Client, client::{ClientConfig, ClientConfigSource}};
///
/// struct Settings {
///     download_limit: usize,
/// }
///
/// impl ClientConfigSource for Settings {
///     fn client_config(&self) -> ClientConfig {
///         ClientConfig {
///             max_concurrent_download: self.download_limit,
///             ..ClientConfig::default()
///         }
///     }
/// }
///
/// let settings = Settings { download_limit: 4 };
/// let client = Client::from_source(&settings);
/// #[cfg(feature = "blocking")]
/// let blocking_client = oci_client::blocking::Client::from_source(&settings);
/// ```
pub trait ClientConfigSource {
    /// Provides a `ClientConfig`.
    fn client_config(&self) -> ClientConfig;
}

impl TryFrom<ClientConfig> for Client {
    type Error = OciDistributionError;

    fn try_from(config: ClientConfig) -> std::result::Result<Self, Self::Error> {
        let default_token_expiration_secs = config.default_token_expiration_secs;
        let transport = transport::configured_transport(&config)?;
        Ok(Self {
            config: Arc::new(config),
            auth_store: Arc::default(),
            tokens: TokenCache::new(default_token_expiration_secs),
            transport,
            push_chunk_size: PUSH_CHUNK_MAX_SIZE,
        })
    }
}

impl Client {
    /// Create a new client with the supplied config
    pub fn new(config: ClientConfig) -> Self {
        let default_token_expiration_secs = config.default_token_expiration_secs;
        Client::try_from(config).unwrap_or_else(|err| {
            warn!("Cannot create OCI client from config: {:?}", err);
            warn!("Creating client with default configuration");
            Self {
                tokens: TokenCache::new(default_token_expiration_secs),
                push_chunk_size: PUSH_CHUNK_MAX_SIZE,
                ..Default::default()
            }
        })
    }

    /// Create a new client with the supplied config
    pub fn from_source(config_source: &impl ClientConfigSource) -> Self {
        Self::new(config_source.client_config())
    }

    /// Creates a client that sends its requests through `transport`, not
    /// through the default reqwest client.
    ///
    /// The transport receives all the requests of the client: the registry
    /// requests and the token requests. Before the client gives a request to
    /// the transport, it sets the URL, the headers, the credentials and the
    /// body. The transport does all the other work, and it must follow
    /// redirects.
    ///
    /// This constructor does not build a reqwest client or a TLS backend. As a
    /// result, it ignores some fields of `config`. The [`crate::transport`]
    /// module gives the contract of the transport, the fields that the client
    /// ignores, and an example with hyper and rustls.
    ///
    /// The example that follows shows a minimal transport. It answers each
    /// request with an empty response.
    ///
    /// ```
    /// use std::convert::Infallible;
    ///
    /// use oci_client::client::ClientConfig;
    /// use oci_client::{transport, Client};
    /// use tower::service_fn;
    ///
    /// let transport = service_fn(|_request: transport::Request| async move {
    ///     Ok::<_, Infallible>(http::Response::new(transport::Body::empty()))
    /// });
    /// let _client = Client::new_with_transport(ClientConfig::default(), transport);
    /// ```
    pub fn new_with_transport<T, E>(config: ClientConfig, transport: T) -> Self
    where
        T: Service<transport::Request, Response = transport::Response, Error = E>
            + Clone
            + Send
            + Sync
            + 'static,
        T::Future: Send + 'static,
        E: Into<transport::BoxError> + 'static,
    {
        let default_token_expiration_secs = config.default_token_expiration_secs;
        Self {
            config: Arc::new(config),
            auth_store: Arc::default(),
            tokens: TokenCache::new(default_token_expiration_secs),
            transport: tower::util::BoxCloneSyncService::new(transport.map_err(Into::into)),
            push_chunk_size: PUSH_CHUNK_MAX_SIZE,
        }
    }

    /// Starts a request to `url`. The client sends this request through its transport.
    fn request(&self, method: Method, url: impl AsRef<str>) -> Result<RequestBuilder<'_>> {
        RequestBuilder::from_client(self, method, url)
    }

    /// Sets the maximum size of one chunk when the client pushes a blob
    /// in chunks.
    ///
    /// This method is `pub(crate)`. The blocking client and the tests use
    /// it to change the chunk size. Applications do not need a public
    /// setter for this.
    #[cfg(test)]
    pub(crate) fn set_push_chunk_size(&mut self, size: usize) {
        self.push_chunk_size = size;
    }
}

#[cfg(test)]
mod tests;
