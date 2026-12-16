//! OCI distribution client for fetching oci images from an OCI compliant remote store
use std::collections::HashMap;
use std::convert::TryFrom;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use futures_util::stream::{self, BoxStream, StreamExt, TryStreamExt};
use futures_util::{future, Stream};
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, LINK, LOCATION, RANGE, USER_AGENT, WWW_AUTHENTICATE,
};
use http::{Method, StatusCode};
use http_auth::{parser::ChallengeParser, ChallengeRef};
use http_body::Body as _;
use http_body_util::BodyExt;
use oci_spec::image::{Arch, Os};
use olpc_cjson::CanonicalFormatter;
use serde::Serialize;
use sha2::Digest as _;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::RwLock;
use tower::{Service, ServiceExt};
use tracing::{debug, trace, warn};
use url::Url;

pub use crate::blob::*;
pub use crate::types::*;

use crate::digest::{digest_header_value, validate_digest, Digest, Digester};
use crate::errors::*;
use crate::manifest::{
    ImageIndexEntry, OciImageIndex, OciImageManifest, OciManifest, Versioned,
    IMAGE_MANIFEST_LIST_MEDIA_TYPE, IMAGE_MANIFEST_MEDIA_TYPE, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MEDIA_TYPE,
};
use crate::secrets::RegistryAuth;
use crate::sha256_digest;
use crate::token_cache::{
    merge_scopes, scopes_for, RegistryOperation, RegistryToken, RegistryTokenType, TokenCache,
};
use crate::transport::{self, Transport};
use crate::Reference;

pub use crate::{
    DEFAULT_MAX_CONCURRENT_DOWNLOAD, DEFAULT_MAX_CONCURRENT_UPLOAD, DEFAULT_MAX_LISTING_PAGES,
    DEFAULT_TOKEN_EXPIRATION_SECS,
};
use crate::{DEFAULT_USER_AGENT, MIME_TYPES_DISTRIBUTION_MANIFEST, PUSH_CHUNK_MAX_SIZE};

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

/// A source that can provide a `ClientConfig`.
/// If you are using this crate in your own application, you can implement this
/// trait on your configuration type so that it can be passed to `Client::from_source`.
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

/// How the client sends a blob. [`Client::push_mode`] selects it from
/// the client configuration.
pub(crate) enum PushMode {
    /// One PUT request with a `Content-Length` header of `size`.
    Monolithic { size: u64 },
    /// A series of PATCH requests. The size is not needed up front.
    Chunked,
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
    fn request(&self, method: Method, url: impl AsRef<str>) -> Result<RequestBuilderWrapper<'_>> {
        RequestBuilderWrapper::from_client(self, method, url)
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

    /// Sends `request` through the transport of the client.
    async fn send_request(&self, request: transport::Request) -> Result<transport::Response> {
        self.transport
            .clone()
            .oneshot(request)
            .await
            .map_err(transport::into_oci_error)
    }

    pub(crate) async fn store_auth(&self, registry: &str, auth: RegistryAuth) {
        self.auth_store
            .write()
            .await
            .insert(registry.to_string(), auth);
    }

    async fn is_stored_auth(&self, registry: &str) -> bool {
        self.auth_store.read().await.contains_key(registry)
    }

    /// Store the authentication information for this registry if it's not already stored in the client.
    ///
    /// Most of the time, you don't need to call this method directly. It's called by other
    /// methods (where you have to provide the authentication information as parameter).
    ///
    /// But if you want to pull/push a blob without calling any of the other methods first, which would
    /// store the authentication information, you can call this method to store the authentication
    /// information manually.
    pub async fn store_auth_if_needed(&self, registry: &str, auth: &RegistryAuth) {
        if !self.is_stored_auth(registry).await {
            self.store_auth(registry, auth.clone()).await;
        }
    }

    /// Returns what the client already holds to authenticate a request that needs
    /// `scopes` at `registry`: a bearer token for these scopes, or the HTTP Basic
    /// credentials that the registry accepted before.
    async fn cached_token(&self, registry: &str, scopes: &[String]) -> Option<RegistryTokenType> {
        match self.tokens.get_for_scopes(registry, scopes).await {
            Some(token) => Some(token),
            None => self.tokens.get_for_scopes(registry, &[]).await,
        }
    }

    /// Answers the challenge in `headers`, the headers of a `401 Unauthorized`
    /// response to a request that carried the `sent` `Authorization` header.
    ///
    /// Returns the `Authorization` header to send the request again with. Returns
    /// `None` if the client has nothing more to offer than what it sent.
    ///
    /// For a bearer challenge, the token covers the scopes that the client expected
    /// the request to need and the scopes that the registry names in the challenge.
    /// Returns an error if the token service refuses the token.
    async fn answer_challenge(
        &self,
        auth: &RequestAuth,
        headers: &HeaderMap,
        sent: Option<&HeaderValue>,
    ) -> Result<Option<HeaderValue>> {
        // A token that the caller supplied cannot be exchanged for another one.
        if let RegistryAuth::Bearer(_) = auth.credentials {
            return Ok(None);
        }
        let Some(header) = headers.get(WWW_AUTHENTICATE) else {
            return Ok(None);
        };

        let challenge = match BearerChallenge::try_from(header) {
            Ok(challenge) => challenge,
            Err(e) => {
                debug!(error = ?e, "Falling back to HTTP Basic Auth");
                let RegistryAuth::Basic(username, password) = &auth.credentials else {
                    return Ok(None);
                };
                let authorization = basic_authorization(username, password)?;
                if sent == Some(&authorization) {
                    // The registry refused these credentials.
                    return Ok(None);
                }
                let token = RegistryTokenType::Basic(username.clone(), password.clone());
                self.tokens
                    .insert_for_scopes(&auth.registry, &[], token)
                    .await;
                return Ok(Some(authorization));
            }
        };

        let realm = self.config.token_realm(&auth.registry, &challenge.realm)?;
        let challenged = challenge
            .scope
            .iter()
            .flat_map(|scope| scope.split_whitespace())
            .map(String::from);
        let scopes = merge_scopes(auth.scopes.iter().cloned().chain(challenged));

        // If the registry requires more than the client expected, the client did not
        // look for a token under these scopes before it sent the request.
        let cached = if scopes == auth.scopes {
            None
        } else {
            self.tokens.get_for_scopes(&auth.registry, &scopes).await
        };
        let token = match cached {
            Some(token) => token,
            None => {
                let token = self
                    .fetch_token(&realm, &challenge, &scopes, &auth.credentials)
                    .await?;
                self.tokens
                    .insert_for_scopes(&auth.registry, &scopes, token.clone())
                    .await;
                token
            }
        };
        token_authorization(&token).map(Some)
    }

    /// Sends `request` for one page of a listing.
    ///
    /// Returns the page, and the URL of the next page if the registry gave
    /// one in the `Link` header.
    async fn get_listing_page<T: serde::de::DeserializeOwned>(
        &self,
        image: &Reference,
        scopes: &[String],
        request: RequestBuilderWrapper<'_>,
        url: &str,
    ) -> Result<(T, Option<String>)> {
        let res = request
            .apply_auth_for_scopes(image, scopes.to_vec())
            .await?
            .send()
            .await?;
        let status = res.status();
        let effective_url = response_url(&res, url);
        let link = res.headers().get(LINK).cloned();
        let body = transport::collect(res.into_body()).await?;

        validate_registry_response(status, &body, &effective_url)?;

        let page = serde_json::from_str(std::str::from_utf8(&body)?)?;
        let next = next_page_url(link.as_ref(), &effective_url)?;
        Ok((page, next))
    }

    /// Fetches the available Tags for the given Reference
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A registry can answer with one page of the tags and a `Link` header
    /// for the next page:
    ///
    /// - If `n` is `None`, the client follows the `Link` headers and returns
    ///   the tags of every page.
    /// - If `n` is `Some`, it is the page size, and the client returns one
    ///   page. To get the next page, call again with `last` set to the last
    ///   tag of this page.
    ///
    /// The response starts after the tag `last`, if it is given. A `Link`
    /// header that points to another origin is an error. Automatic pagination
    /// is subject to [`ClientConfig::max_listing_pages`].
    pub async fn list_tags(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<TagResponse> {
        let op = RegistryOperation::Pull;
        let url = self.config.to_list_tags_url(image);

        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let mut request = self.request(Method::GET, &url)?;
        if let Some(num) = n {
            request = request.query("n", num);
        }
        if let Some(last) = last {
            request = request.query("last", last);
        }
        let scopes = scopes_for(image, op);
        let mut limit = ListingPageLimit::new(self.config.max_listing_pages);
        limit.reserve_page()?;
        let (mut response, mut next): (TagResponse, _) =
            self.get_listing_page(image, &scopes, request, &url).await?;

        // A caller that gives a page size asks for one page.
        if n.is_none() {
            while let Some(url) = next {
                limit.reserve_page()?;
                let request = self.request(Method::GET, &url)?;
                let (page, link): (TagResponse, _) =
                    self.get_listing_page(image, &scopes, request, &url).await?;
                response.tags.extend(page.tags);
                next = link;
            }
        }

        Ok(response)
    }

    /// Pull an image and return the bytes
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    pub async fn pull(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        accepted_media_types: Vec<&str>,
    ) -> Result<ImageData> {
        debug!("Pulling image: {:?}", image);
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let (manifest, digest, config) = self._pull_manifest_and_config(image).await?;

        self.validate_layers(&manifest, accepted_media_types)
            .await?;

        let layers = stream::iter(&manifest.layers)
            .map(|layer| {
                // This avoids moving `self` which is &Self
                // into the async block. We only want to capture
                // as &Self
                let this = &self;
                async move {
                    let mut out: Vec<u8> = Vec::new();
                    debug!("Pulling image layer");
                    this.pull_blob(image, layer, &mut out).await?;
                    Ok::<_, OciDistributionError>(ImageLayer::new(
                        out,
                        layer.media_type.clone(),
                        layer.annotations.clone(),
                    ))
                }
            })
            .boxed() // Workaround to rustc issue https://github.com/rust-lang/rust/issues/104382
            .buffer_unordered(self.config.max_concurrent_download)
            .try_collect()
            .await?;

        Ok(ImageData {
            layers,
            manifest: Some(manifest),
            config,
            digest: Some(digest),
        })
    }

    /// Checks if a blob exists in the remote registry
    pub async fn blob_exists(&self, image: &Reference, digest: &str) -> Result<bool> {
        let url = self.config.to_v2_blob_url(image, digest);
        let res = self
            .request(Method::HEAD, &url)?
            .apply_auth(image, RegistryOperation::Pull)
            .await?
            .send()
            .await?;

        match res.status() {
            status if status.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => {
                let effective_url = response_url(&res, &url);
                let body = transport::collect(res.into_body()).await?;
                Err(registry_error(status, &body, &effective_url))
            }
        }
    }

    /// Push an image and return the uploaded URL of the image
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// If a manifest is not provided, the client will attempt to generate
    /// it from the provided image and config data.
    ///
    /// Returns pullable URL for the image
    pub async fn push(
        &self,
        image_ref: &Reference,
        layers: &[ImageLayer],
        config: Config,
        auth: &RegistryAuth,
        manifest: Option<OciImageManifest>,
    ) -> Result<PushResponse> {
        debug!("Pushing image: {:?}", image_ref);
        self.store_auth_if_needed(image_ref.resolve_registry(), auth)
            .await;

        let manifest: OciImageManifest = match manifest {
            Some(m) => m,
            None => OciImageManifest::build(layers, &config, None),
        };

        // Upload layers.
        //
        // Reuse the per-layer digests already computed while building (or
        // supplied with) the manifest, rather than hashing every layer a
        // second time here. For large layers this avoids a full redundant
        // SHA-256 pass over the data. When `build` produced the manifest its
        // `layers` are in the same order as `layers`; if a caller supplied a
        // manifest whose layer count does not match, fall back to hashing each
        // layer so behaviour is unchanged.
        let layer_digests: Vec<String> = if manifest.layers.len() == layers.len() {
            manifest.layers.iter().map(|d| d.digest.clone()).collect()
        } else {
            layers.iter().map(|l| l.sha256_digest()).collect()
        };
        stream::iter(layers.iter().zip(layer_digests))
            .map(|(layer, digest)| {
                // This avoids moving `self` which is &Self
                // into the async block. We only want to capture
                // as &Self
                let this = &self;
                async move {
                    this.push_blob(image_ref, layer.data.clone(), &digest)
                        .await?;
                    Result::Ok(())
                }
            })
            .boxed() // Workaround to rustc issue https://github.com/rust-lang/rust/issues/104382
            .buffer_unordered(self.config.max_concurrent_upload)
            .try_for_each(future::ok)
            .await?;

        let config_url = self
            .push_blob(image_ref, config.data, &manifest.config.digest)
            .await?;
        let manifest_push_response = self.push_manifest(image_ref, &manifest.into()).await?;

        Ok(PushResponse {
            config_url,
            manifest_url: manifest_push_response.url,
            manifest_digest: manifest_push_response.digest,
        })
    }

    /// Pushes a blob to the registry
    pub async fn push_blob(
        &self,
        image_ref: &Reference,
        data: impl Into<bytes::Bytes>,
        digest: &str,
    ) -> Result<String> {
        let data = data.into();
        // `size` is `Some` here, so `push_mode` is never going to fail.
        match self.push_mode(Some(data.len() as u64))? {
            PushMode::Monolithic { .. } => {
                self.push_blob_monolithically(image_ref, data, digest).await
            }
            PushMode::Chunked => {
                // Cloning the bytes here is cheap (e.g. doesn't allocate anything except some space for
                // some pointers). If any cloning happened, it is because the caller's passed data was not
                // already a `Bytes` type or static data.
                match self
                    .push_blob_chunked(image_ref, data.clone(), digest)
                    .await
                {
                    Ok(url) => Ok(url),
                    Err(OciDistributionError::SpecViolationError(violation)) => {
                        warn!(?violation, "Registry is not respecting the OCI Distribution Specification when doing chunked push operations");
                        warn!("Attempting monolithic push");
                        self.push_blob_monolithically(image_ref, data, digest).await
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Pushes a blob to the registry as a monolith
    ///
    /// Returns the pullable location of the blob
    async fn push_blob_monolithically(
        &self,
        image: &Reference,
        blob_data: impl Into<bytes::Bytes>,
        blob_digest: &str,
    ) -> Result<String> {
        let location = self.begin_push_monolithical_session(image).await?;
        self.push_monolithically(&location, image, blob_data, blob_digest)
            .await
    }

    /// Pushes a blob to the registry as a series of chunks
    ///
    /// Returns the pullable location of the blob
    pub(crate) async fn push_blob_chunked(
        &self,
        image: &Reference,
        blob_data: impl Into<bytes::Bytes>,
        blob_digest: &str,
    ) -> Result<String> {
        let mut location = self.begin_push_chunked_session(image).await?;
        let mut start: usize = 0;

        let mut blob_data: bytes::Bytes = blob_data.into();
        while !blob_data.is_empty() {
            let chunk_size = self.push_chunk_size.min(blob_data.len());
            let chunk = blob_data.split_to(chunk_size);
            (location, start) = self.push_chunk(&location, image, chunk, start).await?;
        }
        self.end_push_chunked_session(&location, image, blob_digest)
            .await
    }

    /// Selects the push mode from the client configuration and `size`.
    ///
    /// A monolithic push sends the whole blob in one PUT request. That
    /// request needs the `Content-Length` header up front, so the push
    /// needs `size`.
    ///
    /// Returns an error when the client uses monolithic
    /// push and `size` is `None`.
    pub(crate) fn push_mode(&self, size: Option<u64>) -> Result<PushMode> {
        match (self.config.use_monolithic_push, size) {
            (true, Some(size)) => Ok(PushMode::Monolithic { size }),
            (true, None) => Err(OciDistributionError::GenericError(Some(
                "size must be provided when use_monolithic_push is enabled".to_string(),
            ))),
            (false, _) => Ok(PushMode::Chunked),
        }
    }

    /// Pushes a blob to the registry from an input stream.
    ///
    /// If `use_monolithic_push` is set in the client config, a single PUT is used (monolithic
    /// push). In that case `size` must be `Some`, as it is required to set `Content-Length` on the
    /// request. If `size` is `None` and `use_monolithic_push` is true, an error is returned.
    ///
    /// If `use_monolithic_push` is false the blob is sent as a series of chunked PATCH requests
    /// and `size` is ignored.
    ///
    /// Note: unlike [`Self::push_blob`], there is no automatic fallback to monolithic push on a
    /// `SpecViolationError` from the chunked path, because a stream cannot be replayed after
    /// it has been consumed.
    ///
    /// Returns the pullable location of the blob.
    pub async fn push_blob_stream<T: Stream<Item = Result<bytes::Bytes>> + Send + 'static>(
        &self,
        image: &Reference,
        blob_data_stream: T,
        blob_digest: &str,
        size: Option<u64>,
    ) -> Result<String> {
        let mode = self.push_mode(size)?;
        self.push_blob_stream_with_mode(image, blob_data_stream, blob_digest, mode)
            .await
    }

    /// Pushes a blob from a stream in the given `mode`. Callers get `mode`
    /// from [`Self::push_mode`], so this method does not look at the
    /// client configuration again.
    pub(crate) async fn push_blob_stream_with_mode<
        T: Stream<Item = Result<bytes::Bytes>> + Send + 'static,
    >(
        &self,
        image: &Reference,
        blob_data_stream: T,
        blob_digest: &str,
        mode: PushMode,
    ) -> Result<String> {
        if let PushMode::Monolithic { size } = mode {
            let location = self.begin_push_monolithical_session(image).await?;
            return self
                .push_stream_monolithically(&location, image, blob_data_stream, size, blob_digest)
                .await;
        }

        let location = self.begin_push_chunked_session(image).await?;
        let (location, _size) = self
            .push_stream_chunks(location, image, blob_data_stream, |_| {})
            .await?;
        self.end_push_chunked_session(&location, image, blob_digest)
            .await
    }

    /// Pushes a blob to the registry from an input stream using chunked transfer, computing
    /// the SHA256 digest on-the-fly.
    ///
    /// Unlike [`Self::push_blob_stream`], the caller does not need to know the digest upfront.
    /// The digest is computed incrementally as each chunk is sent, then supplied to the
    /// registry in the final commit request.
    ///
    /// Monolithic push is not supported by this method; the blob is always sent as a series
    /// of chunked PATCH requests regardless of the `use_monolithic_push` setting.
    ///
    /// Returns the pullable location of the blob, the computed digest, and the blob size.
    pub async fn push_blob_stream_chunked<
        T: Stream<Item = Result<bytes::Bytes>> + Send + 'static,
    >(
        &self,
        image: &Reference,
        blob_data_stream: T,
    ) -> Result<PushBlobStreamChunkedResponse> {
        if self.config.use_monolithic_push {
            debug!(
                "use_monolithic_push is enabled, but push_blob_stream_chunked always uses chunked PATCH requests; ignoring"
            );
        }

        let location = self.begin_push_chunked_session(image).await?;

        let mut digester = Digester::Sha256(sha2::Sha256::new());
        let (location, size) = self
            .push_stream_chunks(location, image, blob_data_stream, |chunk| {
                digester.update(chunk)
            })
            .await?;

        if size == 0 {
            return Err(OciDistributionError::PushNoDataError);
        }

        let blob_digest = digester.finalize();
        let location = self
            .end_push_chunked_session(&location, image, &blob_digest)
            .await?;

        Ok(PushBlobStreamChunkedResponse {
            blob_url: location,
            blob_digest,
            size,
        })
    }

    /// Perform an OAuth v2 auth request if necessary.
    ///
    /// This performs authorization and then stores the token internally to be used
    /// on other requests.
    pub async fn auth(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<Option<String>> {
        self.store_auth_if_needed(image.resolve_registry(), authentication)
            .await;
        // preserve old caching behavior
        match self._auth(image, authentication, operation).await {
            Ok(Some(RegistryTokenType::Bearer(token))) => {
                self.tokens
                    .insert(image, operation, RegistryTokenType::Bearer(token.clone()))
                    .await;
                Ok(Some(token.token().to_string()))
            }
            Ok(Some(RegistryTokenType::Basic(username, password))) => {
                self.tokens
                    .insert(
                        image,
                        operation,
                        RegistryTokenType::Basic(username, password),
                    )
                    .await;
                Ok(None)
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Internal auth that retrieves token.
    async fn _auth(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<Option<RegistryTokenType>> {
        debug!("Authorizing for image: {:?}", image);
        // The version request will tell us where to go.
        let url = format!(
            "{}://{}/v2/",
            self.config.protocol.scheme_for(image.resolve_registry()),
            image.resolve_registry()
        );
        debug!(?url);

        if let RegistryAuth::Bearer(token) = authentication {
            return Ok(Some(RegistryTokenType::Bearer(RegistryToken::Token {
                token: token.clone(),
            })));
        }

        let res = self.request(Method::GET, &url)?.send().await?;
        // Only answer a 401 from the registry. A redirect can end at another server.
        if res.status() != StatusCode::UNAUTHORIZED
            || !self
                .config
                .is_registry_response(&res, image.resolve_registry())?
        {
            return Ok(None);
        }
        let dist_hdr = match res.headers().get(WWW_AUTHENTICATE) {
            Some(h) => h,
            None => return Ok(None),
        };

        let challenge = match BearerChallenge::try_from(dist_hdr) {
            Ok(c) => c,
            Err(e) => {
                debug!(error = ?e, "Falling back to HTTP Basic Auth");
                if let RegistryAuth::Basic(username, password) = authentication {
                    return Ok(Some(RegistryTokenType::Basic(
                        username.to_string(),
                        password.to_string(),
                    )));
                }
                return Ok(None);
            }
        };

        let realm = self
            .config
            .token_realm(image.resolve_registry(), &challenge.realm)?;
        let scopes = scopes_for(image, operation);
        let token = self
            .fetch_token(&realm, &challenge, &scopes, authentication)
            .await?;
        debug!("Successfully authorized for image '{:?}'", image);
        Ok(Some(token))
    }

    /// Requests a token for `scopes` from the URL returned by [`ClientConfig::token_realm`].
    async fn fetch_token(
        &self,
        realm: &Url,
        challenge: &BearerChallenge,
        scopes: &[String],
        authentication: &RegistryAuth,
    ) -> Result<RegistryTokenType> {
        let service = challenge.service.as_ref();
        debug!(origin = %realm.origin().ascii_serialization(), ?service, ?scopes, "Making authentication call");

        let mut request_builder = self.request(Method::GET, realm.as_str())?;
        for scope in scopes {
            request_builder = request_builder.query("scope", scope);
        }
        if let Some(service) = service {
            request_builder = request_builder.query("service", service);
        }
        let mut request = request_builder.apply_credentials(authentication)?.build()?;
        request.extensions_mut().insert(transport::NoRedirect);
        let auth_res = self.send_request(request).await?;

        match auth_res.status() {
            StatusCode::OK => {
                let text = response_text(auth_res).await?;
                debug!("Received response from auth request");
                let token: RegistryToken = serde_json::from_str(&text)
                    .map_err(|e| OciDistributionError::RegistryTokenDecodeError(e.to_string()))?;
                Ok(RegistryTokenType::Bearer(token))
            }
            status => {
                let reason = response_text(auth_res).await?;
                debug!(?scopes, "Failed to authenticate: {}", reason);
                Err(OciDistributionError::AuthenticationFailure {
                    status: status.as_u16(),
                    reason,
                })
            }
        }
    }

    /// Fetch a manifest's digest from the remote OCI Distribution service.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    ///
    /// Will first attempt to read the `Docker-Content-Digest` header using a
    /// HEAD request. If this header is not present, will make a second GET
    /// request and return the SHA256 of the response body.
    pub async fn fetch_manifest_digest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<String> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let url = self.config.to_v2_manifest_url(image);
        debug!("HEAD image manifest from {}", url);
        let res = self
            .request(Method::HEAD, &url)?
            .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
            .apply_auth(image, RegistryOperation::Pull)
            .await?
            .send()
            .await?;

        if let Some(digest) = digest_header_value(res.headers().clone())? {
            let status = res.status();
            let effective_url = response_url(&res, &url);
            let body = transport::collect(res.into_body()).await?;
            validate_registry_response(status, &body, &effective_url)?;

            // If the reference has a digest and the digest header has a matching algorithm, compare
            // them and return an error if they don't match.
            if let Some(img_digest) = image.digest() {
                let header_digest = Digest::new(&digest)?;
                let image_digest = Digest::new(img_digest)?;
                if header_digest.algorithm == image_digest.algorithm
                    && header_digest != image_digest
                {
                    return Err(DigestError::VerificationError {
                        expected: img_digest.to_string(),
                        actual: digest,
                    }
                    .into());
                }
            }

            Ok(digest)
        } else {
            debug!("GET image manifest from {}", url);
            let res = self
                .request(Method::GET, &url)?
                .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
                .apply_auth(image, RegistryOperation::Pull)
                .await?
                .send()
                .await?;
            let status = res.status();
            trace!(headers = ?res.headers(), "Got Headers");
            let headers = res.headers().clone();
            let effective_url = response_url(&res, &url);
            let body = transport::collect(res.into_body()).await?;
            validate_registry_response(status, &body, &effective_url)?;

            validate_digest(&body, digest_header_value(headers)?, image.digest())
                .map_err(OciDistributionError::from)
        }
    }

    async fn validate_layers(
        &self,
        manifest: &OciImageManifest,
        accepted_media_types: Vec<&str>,
    ) -> Result<()> {
        if manifest.layers.is_empty() {
            return Err(OciDistributionError::PullNoLayersError);
        }

        for layer in &manifest.layers {
            if !accepted_media_types.iter().any(|i| i.eq(&layer.media_type)) {
                return Err(OciDistributionError::IncompatibleLayerMediaTypeError(
                    layer.media_type.clone(),
                ));
            }
        }

        Ok(())
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing the [OciImageManifest]
    /// and the manifest content digest hash.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub async fn pull_image_manifest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_image_manifest(image).await
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// Returns `(image_manifest, manifest_digest, Option<manifest_list_digest>)`.
    /// The manifest list digest is `Some` when the original reference pointed to
    /// an image index / manifest list; `None` when it pointed directly to a
    /// single-platform image manifest.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub async fn pull_image_manifest_and_list_digest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String, Option<String>)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_image_manifest_and_list_digest(image).await
    }

    /// Pull a manifest from the remote OCI Distribution service without parsing it.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing raw byte representation of the manifest
    /// and the manifest content digest.
    pub async fn pull_manifest_raw(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_manifest_raw(image, accepted_media_types).await
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing the [Manifest](crate::manifest::OciImageManifest)
    /// and the manifest content digest hash.
    pub async fn pull_manifest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciManifest, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_manifest(image).await
    }

    /// Pull an image manifest from the remote OCI Distribution service.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub(crate) async fn _pull_image_manifest(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String)> {
        let (manifest, digest, _list_digest) =
            self._pull_image_manifest_and_list_digest(image).await?;
        Ok((manifest, digest))
    }

    /// Pull an image manifest from the remote OCI Distribution service,
    /// also returning the manifest list digest if the image is multi-arch.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    ///
    /// Returns `(image_manifest, manifest_digest, Option<manifest_list_digest>)`.
    /// The manifest list digest is `Some` when the original reference pointed to
    /// an image index / manifest list; `None` when it pointed directly to a
    /// single-platform image manifest.
    async fn _pull_image_manifest_and_list_digest(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String, Option<String>)> {
        let (manifest, digest) = self._pull_manifest(image).await?;
        match manifest {
            OciManifest::Image(image_manifest) => Ok((image_manifest, digest, None)),
            OciManifest::ImageIndex(image_index_manifest) => {
                let list_digest = digest;
                debug!("Inspecting Image Index Manifest");
                let platform_digest = if let Some(resolver) = &self.config.platform_resolver {
                    resolver(&image_index_manifest.manifests)
                } else {
                    return Err(OciDistributionError::ImageIndexParsingNoPlatformResolverError);
                };

                match platform_digest {
                    Some(platform_digest) => {
                        debug!("Selected manifest entry with digest: {}", platform_digest);
                        let manifest_entry_reference =
                            image.clone_with_digest(platform_digest.clone());
                        self._pull_manifest(&manifest_entry_reference)
                            .await
                            .and_then(|(manifest, _digest)| match manifest {
                                OciManifest::Image(manifest) => {
                                    Ok((manifest, platform_digest, Some(list_digest)))
                                }
                                OciManifest::ImageIndex(_) => {
                                    Err(OciDistributionError::ImageManifestNotFoundError(
                                        "received Image Index manifest instead".to_string(),
                                    ))
                                }
                            })
                    }
                    None => Err(OciDistributionError::ImageManifestNotFoundError(
                        "no entry found in image index manifest matching client's default platform"
                            .to_string(),
                    )),
                }
            }
        }
    }

    /// Pull a manifest from the remote OCI Distribution service without parsing it.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    async fn _pull_manifest_raw(
        &self,
        image: &Reference,
        accepted_media_types: &[&str],
    ) -> Result<(bytes::Bytes, String)> {
        let url = self.config.to_v2_manifest_url(image);
        debug!("Pulling image manifest from {}", url);

        let res = self
            .request(Method::GET, &url)?
            .apply_accept(accepted_media_types)
            .apply_auth(image, RegistryOperation::Pull)
            .await?
            .send()
            .await?;
        let status = res.status();
        let headers = res.headers().clone();
        let effective_url = response_url(&res, &url);
        let body = transport::collect(res.into_body()).await?;

        validate_registry_response(status, &body, &effective_url)?;

        let digest_header = digest_header_value(headers)?;
        let digest = validate_digest(&body, digest_header, image.digest())?;

        Ok((body, digest))
    }

    /// Pull a manifest from the remote OCI Distribution service.
    ///
    /// If the connection has already gone through authentication, this will
    /// use the bearer token. Otherwise, this will attempt an anonymous pull.
    async fn _pull_manifest(&self, image: &Reference) -> Result<(OciManifest, String)> {
        let (body, digest) = self
            ._pull_manifest_raw(image, MIME_TYPES_DISTRIBUTION_MANIFEST)
            .await?;

        self.validate_image_manifest(&body).await?;

        debug!("Parsing response as Manifest");
        let manifest = serde_json::from_slice(&body)
            .map_err(|e| OciDistributionError::ManifestParsingError(e.to_string()))?;
        Ok((manifest, digest))
    }

    async fn validate_image_manifest(&self, body: &[u8]) -> Result<()> {
        let versioned: Versioned = serde_json::from_slice(body)
            .map_err(|e| OciDistributionError::VersionedParsingError(e.to_string()))?;
        debug!(?versioned, "validating manifest");
        if versioned.schema_version != 2 {
            return Err(OciDistributionError::UnsupportedSchemaVersionError(
                versioned.schema_version,
            ));
        }
        if let Some(media_type) = versioned.media_type {
            if media_type != IMAGE_MANIFEST_MEDIA_TYPE
                && media_type != OCI_IMAGE_MEDIA_TYPE
                && media_type != IMAGE_MANIFEST_LIST_MEDIA_TYPE
                && media_type != OCI_IMAGE_INDEX_MEDIA_TYPE
            {
                return Err(OciDistributionError::UnsupportedMediaTypeError(media_type));
            }
        }

        Ok(())
    }

    /// Pull a manifest and its config from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A Tuple is returned containing the [OciImageManifest],
    /// the manifest content digest hash and the contents of the manifests config layer
    /// as a String.
    pub async fn pull_manifest_and_config(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String, String)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_manifest_and_config(image)
            .await
            .and_then(|(manifest, digest, config)| {
                Ok((
                    manifest,
                    digest,
                    String::from_utf8(config.data.into()).map_err(|e| {
                        OciDistributionError::GenericError(Some(format!(
                            "Cannot parse config as UTF-8 string: {e}"
                        )))
                    })?,
                ))
            })
    }

    /// Pull a manifest and its config from the remote OCI Distribution service.
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// Returns `(image_manifest, manifest_digest, config_json, Option<manifest_list_digest>)`.
    /// The manifest list digest is `Some` when the original reference pointed to
    /// an image index / manifest list; `None` when it pointed directly to a
    /// single-platform image manifest.
    ///
    /// If a multi-platform Image Index manifest is encountered, a platform-specific
    /// Image manifest will be selected using the client's default platform resolution.
    pub async fn pull_manifest_and_config_and_list_digest(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
    ) -> Result<(OciImageManifest, String, String, Option<String>)> {
        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        self._pull_manifest_and_config_and_list_digest(image)
            .await
            .and_then(|(manifest, digest, config, list_digest)| {
                Ok((
                    manifest,
                    digest,
                    String::from_utf8(config.data.into()).map_err(|e| {
                        OciDistributionError::GenericError(Some(format!(
                            "Cannot parse config as UTF-8 string: {e}"
                        )))
                    })?,
                    list_digest,
                ))
            })
    }

    async fn _pull_manifest_and_config(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String, Config)> {
        let (manifest, digest, config, _list_digest) = self
            ._pull_manifest_and_config_and_list_digest(image)
            .await?;
        Ok((manifest, digest, config))
    }

    async fn _pull_manifest_and_config_and_list_digest(
        &self,
        image: &Reference,
    ) -> Result<(OciImageManifest, String, Config, Option<String>)> {
        let (manifest, digest, list_digest) =
            self._pull_image_manifest_and_list_digest(image).await?;

        let mut out: Vec<u8> = Vec::new();
        debug!("Pulling config layer");
        self.pull_blob(image, &manifest.config, &mut out).await?;
        let media_type = manifest.config.media_type.clone();
        let annotations = manifest.annotations.clone();
        Ok((
            manifest,
            digest,
            Config::new(out, media_type, annotations),
            list_digest,
        ))
    }

    /// Push a manifest list to an OCI registry.
    ///
    /// This pushes a manifest list to an OCI registry.
    pub async fn push_manifest_list(
        &self,
        reference: &Reference,
        auth: &RegistryAuth,
        manifest: OciImageIndex,
    ) -> Result<ManifestPushResponse> {
        self.store_auth_if_needed(reference.resolve_registry(), auth)
            .await;
        self.push_manifest(reference, &OciManifest::ImageIndex(manifest))
            .await
    }

    /// Pull a single layer from an OCI registry.
    ///
    /// This pulls the layer for a particular image that is identified by the given layer
    /// descriptor. The layer descriptor can be anything that can be referenced as a layer
    /// descriptor. The image reference is used to find the repository and the registry, but it is
    /// not used to verify that the digest is a layer inside of the image. (The manifest is used for
    /// that.)
    pub async fn pull_blob<T: AsyncWrite>(
        &self,
        image: &Reference,
        layer: impl AsLayerDescriptor,
        out: T,
    ) -> Result<()> {
        let response = self.pull_blob_response(image, &layer, None, None).await?;

        let mut maybe_header_digester = digest_header_value(response.headers().clone())?
            .map(|digest| Digester::new(&digest).map(|d| (d, digest)))
            .transpose()?;

        // With a blob pull, we need to use the digest from the layer and not the image
        let layer_digest = layer.as_layer_descriptor().digest.to_string();
        let mut layer_digester = Digester::new(&layer_digest)?;

        let mut stream = response.into_body().into_data_stream();

        let mut out = pin!(out);

        while let Some(bytes) = stream.next().await {
            let bytes = bytes
                .map_err(transport::into_oci_error)
                .map_err(redact_blob_error_url)?;
            if let Some((ref mut digester, _)) = maybe_header_digester.as_mut() {
                digester.update(&bytes);
            }
            layer_digester.update(&bytes);
            out.write_all(&bytes).await?;
        }

        // Ensure all buffered writes are flushed before returning.
        out.flush().await?;

        if let Some((mut digester, expected)) = maybe_header_digester.take() {
            let digest = digester.finalize();

            if digest != expected {
                return Err(DigestError::VerificationError {
                    expected,
                    actual: digest,
                }
                .into());
            }
        }

        let digest = layer_digester.finalize();
        if digest != layer_digest {
            return Err(DigestError::VerificationError {
                expected: layer_digest,
                actual: digest,
            }
            .into());
        }

        Ok(())
    }

    /// Stream a single layer from an OCI registry.
    ///
    /// This is a streaming version of [`Client::pull_blob`]. Returns [`SizedStream`], which
    /// implements [`Stream`] or can be used directly to get the content
    /// length of the response
    ///
    /// # Example
    /// ```rust
    /// use std::future::Future;
    /// use std::io::Error;
    ///
    /// use futures_util::TryStreamExt;
    /// use oci_client::{Client, Reference};
    /// use oci_client::client::ClientConfig;
    /// use oci_client::manifest::OciDescriptor;
    ///
    /// async {
    ///   let client = Client::new(Default::default());
    ///   let imgRef: Reference = "busybox:latest".parse().unwrap();
    ///   let desc = OciDescriptor { digest: "sha256:deadbeef".to_owned(), ..Default::default() };
    ///   let mut stream = client.pull_blob_stream(&imgRef, &desc).await.unwrap();
    ///   // Check the optional content length
    ///   let content_length = stream.content_length.unwrap_or_default();
    ///   // Use as a stream
    ///   stream.try_next().await.unwrap().unwrap();
    ///   // Use the underlying stream
    ///   let mut stream = stream.stream;
    /// };
    /// ```
    pub async fn pull_blob_stream(
        &self,
        image: &Reference,
        layer: impl AsLayerDescriptor,
    ) -> Result<SizedStream> {
        let response = self.pull_blob_response(image, &layer, None, None).await?;
        stream_from_response(response, layer, true)
    }

    /// Stream a single layer from an OCI registry starting with a byte offset. This can be used to
    /// continue downloading a layer after a network error. Please note that when doing a partial
    /// download (meaning it returns the [`BlobResponse::Partial`] variant), the layer digest is not
    /// verified as all the bytes are not available. The returned blob response will contain the
    /// header from the request digest, if it was set, that can be used (in addition to the digest
    /// from the layer) to verify the blob once all the bytes have been downloaded. Failure to do
    /// this means your content will not be verified.
    ///
    /// Returns [`BlobResponse`] which indicates if the response was a full or partial response.
    pub async fn pull_blob_stream_partial(
        &self,
        image: &Reference,
        layer: impl AsLayerDescriptor,
        offset: u64,
        length: Option<u64>,
    ) -> Result<BlobResponse> {
        let response = self
            .pull_blob_response(image, &layer, Some(offset), length)
            .await?;

        // The helper already handles non-2xx statuses, including 416.
        match response.status() {
            StatusCode::OK => Ok(BlobResponse::Full(stream_from_response(
                response, layer, true,
            )?)),
            StatusCode::PARTIAL_CONTENT => Ok(BlobResponse::Partial(stream_from_response(
                response, layer, false,
            )?)),
            // An alternate storage server does not have to implement the OCI spec.
            status => Err(OciDistributionError::GenericError(Some(format!(
                "Expected HTTP 200 or 206 for a blob range request, got {status}"
            )))),
        }
    }

    /// Tries the registry and any alternate URLs. Returns only a successful response.
    /// This helper builds download errors so callers do not need the URL.
    async fn pull_blob_response(
        &self,
        image: &Reference,
        layer: impl AsLayerDescriptor,
        offset: Option<u64>,
        length: Option<u64>,
    ) -> Result<transport::Response> {
        let layer = layer.as_layer_descriptor();
        let range = match (offset, length) {
            (Some(offset), Some(length)) => {
                let end = (offset + length).saturating_sub(1);
                Some(format!("bytes={offset}-{end}"))
            }
            (Some(offset), None) => Some(format!("bytes={offset}-")),
            (None, _) => None,
        };

        let registry_url = self.config.to_v2_blob_url(image, layer.digest);
        let mut request = self
            .request(Method::GET, &registry_url)?
            .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
            .apply_auth(image, RegistryOperation::Pull)
            .await?;
        if let Some(range) = &range {
            request = request.header(RANGE, range);
        }
        let registry_uri = request
            .url
            .as_str()
            .parse::<http::Uri>()
            .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))?;
        let mut response = request.send_blob().await?;
        let mut alternate = None;

        if let Some(urls) = &layer.urls {
            for alternate_url in urls {
                if response.status().is_success() {
                    break;
                }

                let alternate_url = Url::parse(alternate_url)
                    .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;

                if alternate_url.scheme() == "http" || alternate_url.scheme() == "https" {
                    // NOTE: we must not authenticate on additional URLs as those
                    // can be abused to leak credentials or tokens.  Please
                    // refer to CVE-2020-15157 for more information.
                    let mut request = self
                        .request(Method::GET, &alternate_url)?
                        .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST);
                    if let Some(range) = &range {
                        request = request.header(RANGE, range);
                    }
                    response = request.send_blob().await?;
                    alternate = Some(alternate_url);
                }
            }
        }

        validate_blob_response(response, &registry_url, &registry_uri, alternate.as_ref()).await
    }

    /// Begins a session to push an image to registry in a monolithical way
    ///
    /// Returns URL with session UUID
    async fn begin_push_monolithical_session(&self, image: &Reference) -> Result<String> {
        let url = &self.config.to_v2_blob_upload_url(image);
        debug!(?url, "begin_push_monolithical_session");
        let res = self
            .request(Method::POST, url)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            // We set "Content-Length" to 0 here even though the OCI Distribution
            // spec does not strictly require that. In practice we have seen that
            // certain registries require "Content-Length" to be present for all
            // types of push sessions.
            .header(CONTENT_LENGTH, 0)
            .send()
            .await?;

        // OCI spec requires the status code be 202 Accepted to successfully begin the push process
        self.extract_location_header(image, res, url, &StatusCode::ACCEPTED)
            .await
    }

    /// Begins a session to push an image to registry as a series of chunks
    ///
    /// Returns URL with session UUID
    pub(crate) async fn begin_push_chunked_session(&self, image: &Reference) -> Result<String> {
        let url = &self.config.to_v2_blob_upload_url(image);
        debug!(?url, "begin_push_session");
        let res = self
            .request(Method::POST, url)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            .header(CONTENT_LENGTH, 0)
            .send()
            .await?;

        // OCI spec requires the status code be 202 Accepted to successfully begin the push process
        self.extract_location_header(image, res, url, &StatusCode::ACCEPTED)
            .await
    }

    /// Closes the chunked push session
    ///
    /// Returns the pullable URL for the image
    pub(crate) async fn end_push_chunked_session(
        &self,
        location: &str,
        image: &Reference,
        digest: &str,
    ) -> Result<String> {
        let url = Url::parse_with_params(location, &[("digest", digest)])
            .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))?;
        let res = self
            .request(Method::PUT, &url)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            .header(CONTENT_LENGTH, 0)
            .send()
            .await?;
        self.extract_location_header(image, res, url.as_str(), &StatusCode::CREATED)
            .await
    }

    /// Pushes a layer to a registry as a monolithical blob.
    ///
    /// Returns the URL location for the next layer
    async fn push_stream_monolithically(
        &self,
        location: &str,
        image: &Reference,
        layer: impl Stream<Item = Result<bytes::Bytes>> + Send + 'static,
        size: u64,
        blob_digest: &str,
    ) -> Result<String> {
        let mut url =
            Url::parse(location).map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
        url.query_pairs_mut().append_pair("digest", blob_digest);
        let url = url.to_string();

        debug!(size, location = ?url, "Pushing monolithically");
        let res = self
            .request(Method::PUT, &url)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            .header(CONTENT_LENGTH, size)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(transport::stream_body(layer))
            .send()
            .await?;

        // Returns location
        self.extract_location_header(image, res, &url, &StatusCode::CREATED)
            .await
    }

    /// Pushes a layer to a registry as a monolithical blob.
    ///
    /// Returns the URL location for the next layer
    async fn push_monolithically(
        &self,
        location: &str,
        image: &Reference,
        layer: impl Into<bytes::Bytes>,
        blob_digest: &str,
    ) -> Result<String> {
        let mut url =
            Url::parse(location).map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
        url.query_pairs_mut().append_pair("digest", blob_digest);
        let url = url.to_string();

        let layer = layer.into();
        debug!(size = layer.len(), location = ?url, "Pushing monolithically");
        if layer.is_empty() {
            return Err(OciDistributionError::PushNoDataError);
        };

        let res = self
            .request(Method::PUT, &url)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            .header(CONTENT_LENGTH, layer.len())
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(layer)
            .send()
            .await?;

        // Returns location
        self.extract_location_header(image, res, &url, &StatusCode::CREATED)
            .await
    }

    /// Pushes a single chunk of a blob to a registry, as part of a chunked blob upload.
    /// The caller is responsible for chunking the blob data into smaller parts, if needed.
    ///
    /// Returns the URL location for the next chunk, alongside the start of the next range to upload.
    pub(crate) async fn push_chunk(
        &self,
        location: &str,
        image: &Reference,
        blob_chunk: bytes::Bytes,
        range_start: usize,
    ) -> Result<(String, usize)> {
        if blob_chunk.is_empty() {
            return Err(OciDistributionError::PushNoDataError);
        };

        let chunk_size = blob_chunk.len();
        let end_range_inclusive = range_start + chunk_size - 1;
        let content_range = format!("{range_start}-{end_range_inclusive}");

        debug!(
            ?range_start,
            ?end_range_inclusive,
            chunk_size,
            ?location,
            ?content_range,
            "Pushing chunk"
        );

        let res = self
            .request(Method::PATCH, location)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            .header(CONTENT_RANGE, content_range)
            .header(CONTENT_LENGTH, chunk_size)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(blob_chunk)
            .send()
            .await?;

        // Returns location for next chunk and the start byte for the next range
        Ok((
            self.extract_location_header(image, res, location, &StatusCode::ACCEPTED)
                .await?,
            end_range_inclusive + 1,
        ))
    }

    /// Sends `stream` to an already-open chunked upload session as a series of PATCH requests.
    ///
    /// `on_chunk` is invoked with each chunk right before it is sent, allowing callers to
    /// incrementally compute a digest or otherwise observe the data without buffering it.
    ///
    /// `stream` can hand this function chunks of any size, for example the small, uneven
    /// pieces a [`std::io::Read`] with short reads produces. This function combines them
    /// into `self.push_chunk_size` batches before it sends each one, so the number of PATCH
    /// requests tracks the blob size, not how finely the input arrived. It still splits a
    /// stream item bigger than `self.push_chunk_size` into more than one PATCH. At most one
    /// batch's worth of bytes sits in memory beyond what `stream` itself buffers.
    ///
    /// Returns the upload location to use for the final commit request, alongside the total
    /// number of bytes sent.
    async fn push_stream_chunks(
        &self,
        location: String,
        image: &Reference,
        blob_data_stream: impl Stream<Item = Result<bytes::Bytes>> + Send + 'static,
        mut on_chunk: impl FnMut(&bytes::Bytes),
    ) -> Result<(String, u64)> {
        let mut location = location;
        let mut range_start = 0;
        let mut size = 0u64;
        // Bytes carried over from an earlier, smaller stream item,
        // until there are enough of them for a full chunk. Usually
        // stays empty: most callers already hand this function items
        // of `push_chunk_size` or more.
        let mut pending = bytes::BytesMut::new();

        let mut blob_data_stream = pin!(blob_data_stream);

        while let Some(blob_data) = blob_data_stream.next().await {
            let mut blob_data = blob_data?;
            if blob_data.is_empty() {
                continue;
            }

            // Send leftovers from the previous stream item first, if any. This is the only place
            // where `pending` is used, so it never grows beyond `push_chunk_size`.
            if !pending.is_empty() {
                let take = (self.push_chunk_size - pending.len()).min(blob_data.len());
                pending.extend_from_slice(&blob_data.split_to(take));
                if pending.len() < self.push_chunk_size {
                    continue;
                }
                let chunk = pending.split().freeze();
                size += chunk.len() as u64;
                on_chunk(&chunk);
                (location, range_start) = self
                    .push_chunk(&location, image, chunk, range_start)
                    .await?;
            }

            // Now send as many full chunks as we can from the current stream item. If the stream item is
            // larger than `push_chunk_size`, this will send multiple PATCH requests, each with a full chunk.
            // If the stream item is smaller than `push_chunk_size`, it will be carried over to the next iteration.
            while blob_data.len() >= self.push_chunk_size {
                let chunk = blob_data.split_to(self.push_chunk_size);
                size += chunk.len() as u64;
                on_chunk(&chunk);
                (location, range_start) = self
                    .push_chunk(&location, image, chunk, range_start)
                    .await?;
            }
            if !blob_data.is_empty() {
                pending.extend_from_slice(&blob_data);
            }
        }

        if !pending.is_empty() {
            let chunk = pending.freeze();
            size += chunk.len() as u64;
            on_chunk(&chunk);
            (location, _) = self
                .push_chunk(&location, image, chunk, range_start)
                .await?;
        }

        Ok((location, size))
    }

    /// Mounts a blob to the provided reference, from the given source
    pub async fn mount_blob(
        &self,
        image: &Reference,
        source: &Reference,
        digest: &str,
    ) -> Result<()> {
        let base_url = self.config.to_v2_blob_upload_url(image);
        let url = Url::parse_with_params(
            &base_url,
            &[("mount", digest), ("from", source.repository())],
        )
        .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;

        let res = self
            .request(Method::POST, &url)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            .send()
            .await?;

        self.extract_location_header(image, res, url.as_str(), &StatusCode::CREATED)
            .await?;

        Ok(())
    }

    /// Pushes the manifest for a specified image
    ///
    /// Returns the pullable manifest URL and the locally computed digest of
    /// the manifest that was sent.
    pub async fn push_manifest(
        &self,
        image: &Reference,
        manifest: &OciManifest,
    ) -> Result<ManifestPushResponse> {
        let mut headers = HeaderMap::new();
        let content_type = manifest.content_type();
        headers.insert("Content-Type", content_type.parse().unwrap());

        // Serialize the manifest with a canonical json formatter, as described at
        // https://github.com/opencontainers/image-spec/blob/main/considerations.md#json
        let mut body = Vec::new();
        let mut ser = serde_json::Serializer::with_formatter(&mut body, CanonicalFormatter::new());
        manifest.serialize(&mut ser).unwrap();

        self.push_manifest_raw(image, body, manifest.content_type().parse().unwrap())
            .await
    }

    /// Pushes the manifest, provided as raw bytes, for a specified image
    ///
    /// Returns the pullable manifest URL and the locally computed digest of
    /// the manifest that was sent.
    pub async fn push_manifest_raw(
        &self,
        image: &Reference,
        body: impl Into<bytes::Bytes>,
        content_type: HeaderValue,
    ) -> Result<ManifestPushResponse> {
        let url = self.config.to_v2_manifest_url(image);
        debug!(?url, ?content_type, "push manifest");

        let body = body.into();

        // Calculate the digest of the manifest ourselves rather than trusting
        // any digest the registry hands back. The distribution spec requires
        // the registry to store the manifest byte-for-byte and requires
        // `Docker-Content-Digest` to equal the client-provided digest, so this
        // is also useful as a fallback if the remote registry is violating the
        // OCI Distribution Specification and omits the `Location` header.
        // See below for more details.
        let manifest_hash = sha256_digest(&body);

        let res = self
            .request(Method::PUT, &url)?
            .apply_auth(image, RegistryOperation::Push)
            .await?
            .header(CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await?;

        let response_headers = res.headers().clone();

        let ret = self
            .extract_location_header(image, res, &url, &StatusCode::CREATED)
            .await;

        if matches!(ret, Err(OciDistributionError::RegistryNoLocationError)) {
            // The registry is violating the OCI Distribution Spec, BUT the OCI
            // image/artifact has been uploaded successfully.
            // The `Location` header contains the sha256 digest of the manifest,
            // we can reuse the value we calculated before.
            // The workaround is there because repositories such as
            // AWS ECR are violating this aspect of the spec. This at least let the
            // oci-distribution users interact with these registries.
            warn!("Registry is not respecting the OCI Distribution Specification: it didn't return the Location of the uploaded Manifest inside of the response headers. Working around this issue...");

            let url_base = url
                .strip_suffix(image.tag().unwrap_or("latest"))
                .expect("The manifest URL always ends with the image tag suffix");
            let url_by_digest = format!("{url_base}{manifest_hash}");

            return Ok(ManifestPushResponse {
                url: url_by_digest,
                digest: manifest_hash,
            });
        }

        let url = ret?;

        // The registry MAY return `Docker-Content-Digest` alongside the
        // Location header. When it does, the spec requires it to equal the
        // client-provided digest. A mismatch means the registry stored
        // something other than the bytes we sent, so treat it as a hard
        // error rather than silently trusting our own digest.
        if let Some(header_digest) = digest_header_value(response_headers)? {
            if header_digest != manifest_hash {
                return Err(OciDistributionError::DigestError(
                    DigestError::VerificationError {
                        expected: manifest_hash,
                        actual: header_digest,
                    },
                ));
            }
        }

        Ok(ManifestPushResponse {
            url,
            digest: manifest_hash,
        })
    }

    /// Pulls the referrers for the given image filtering by the optionally provided artifact type.
    ///
    /// The referrers API is defined on the digest of a manifest, so `image` must be a
    /// reference by digest. For a reference by tag, this function returns
    /// [`OciDistributionError::DigestRequired`] and sends no request. To get the
    /// referrers of a tag, resolve the tag with [`Client::fetch_manifest_digest`] and
    /// build the reference by digest with [`Reference::clone_with_digest`].
    ///
    /// Implements the [OCI Distribution Spec referrers API][oci-referrers] with an automatic
    /// fallback to the [referrers tag schema][oci-tag-schema] when the registry returns a
    /// `404 Not Found` for the native endpoint (as required by the spec).
    ///
    /// Many registries (e.g. ghcr.io) do not implement the native
    /// `/v2/<name>/referrers/<digest>` endpoint and return 404 instead. The OCI spec
    /// defines a fallback: the referrers index is stored as a regular OCI Image Index
    /// under a tag derived from the subject digest by replacing `:` with `-`
    /// (e.g. `sha256:abc…` → tag `sha256-abc…`).
    ///
    /// A registry may ignore the `artifact_type` filter. It reports a filter that it
    /// applied in the `OCI-Filters-Applied` header of the response. When the registry
    /// does not report the filter, it is applied client-side.
    ///
    /// When the fallback is used, `artifact_type` filtering is applied client-side,
    /// since the tag schema stores a single unfiltered index with no query-parameter
    /// support.
    ///
    /// If the native API answers `404` and the fallback tag does not exist, an empty
    /// `OciImageIndex` is returned, as per the spec recommendation. Any other error
    /// for the fallback tag, such as a `403` or a `429`, is returned.
    ///
    /// If the native API answers with a `Link` header for a next page, the client
    /// follows it, and the returned index has the referrers of every page. A `Link`
    /// header that points to another origin is an error. Automatic pagination
    /// is subject to [`ClientConfig::max_listing_pages`].
    ///
    /// [oci-referrers]: https://github.com/opencontainers/distribution-spec/blob/main/spec.md#listing-referrers
    /// [oci-tag-schema]: https://github.com/opencontainers/distribution-spec/blob/main/spec.md#referrers-tag-schema
    pub async fn pull_referrers(
        &self,
        image: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<OciImageIndex> {
        let mut url = self.config.to_v2_referrers_url(image, artifact_type)?;
        debug!("Pulling referrers from {}", url);

        // The index of the first page, with the referrers of the later pages added to it.
        let mut index: Option<OciImageIndex> = None;
        let mut limit = ListingPageLimit::new(self.config.max_listing_pages);
        loop {
            limit.reserve_page()?;
            let res = self
                .request(Method::GET, &url)?
                .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
                .apply_auth(image, RegistryOperation::Pull)
                .await?
                .send()
                .await?;
            let status = res.status();
            let effective_url = response_url(&res, &url);
            let link = res.headers().get(LINK).cloned();
            let filters_header = res
                .headers()
                .get(OCI_FILTERS_APPLIED_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = transport::collect(res.into_body()).await?;

            // Per the OCI Distribution Spec, a 404 on the native referrers endpoint means the
            // registry does not support it; fall back to the referrers tag schema.
            if index.is_none() && status == StatusCode::NOT_FOUND {
                debug!(
                    url = %url,
                    "Native referrers API returned 404; falling back to OCI referrers tag schema"
                );
                return self
                    .pull_referrers_via_tag_schema(image, artifact_type)
                    .await;
            }

            validate_registry_response(status, &body, &effective_url)?;
            let mut page: OciImageIndex = serde_json::from_slice(&body)
                .map_err(|e| OciDistributionError::ManifestParsingError(e.to_string()))?;
            let next = next_page_url(link.as_ref(), &effective_url)?;

            // The registry may ignore the filter. It reports a filter that it applied in a
            // header (spec v1.1.1), or in an annotation of the index (spec v1.1.0-rc1).
            // Each page says for itself whether it is filtered.
            if let Some(at) = artifact_type {
                let filters_annotation = page
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.get(REFERRERS_FILTERS_APPLIED_ANNOTATION))
                    .map(String::as_str);
                if !is_referrers_filter_applied(filters_header.as_deref(), ARTIFACT_TYPE_FILTER)
                    && !is_referrers_filter_applied(filters_annotation, ARTIFACT_TYPE_FILTER)
                {
                    page.manifests
                        .retain(|entry| entry.artifact_type.as_deref() == Some(at));
                }
            }

            let merged = match index.take() {
                Some(mut index) => {
                    index.manifests.extend(page.manifests);
                    index
                }
                None => page,
            };
            match next {
                Some(next) => {
                    url = next;
                    index = Some(merged);
                }
                None => return Ok(merged),
            }
        }
    }

    /// Pulls the referrers index using the OCI referrers tag schema fallback.
    ///
    /// The tag is the subject digest with `:` replaced by `-`
    /// (e.g. `sha256:abc…` → `sha256-abc…`).
    ///
    /// If `artifact_type` is provided, the returned index is filtered client-side
    /// to include only entries whose `artifact_type` matches.
    ///
    /// If the tag does not exist, an empty `OciImageIndex` is returned as per the OCI
    /// spec recommendation. Any other error is returned.
    async fn pull_referrers_via_tag_schema(
        &self,
        image: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<OciImageIndex> {
        let digest = image
            .digest()
            .ok_or_else(|| OciDistributionError::DigestRequired(image.whole()))?;

        let fallback_tag = digest.replace(':', "-");
        let fallback_ref = Reference::with_tag(
            image.resolve_registry().to_string(),
            image.repository().to_string(),
            fallback_tag.clone(),
        );

        debug!(
            tag = %fallback_tag,
            "Pulling referrers via tag schema"
        );

        let manifest = match self._pull_manifest(&fallback_ref).await {
            Ok((manifest, _digest)) => manifest,
            Err(e) => match &e {
                // Only "not found" means that there are no referrers. Any other
                // error, such as a 403 or a 429, is returned to the caller.
                OciDistributionError::ImageManifestNotFoundError(_)
                | OciDistributionError::RegistryError { code: 404, .. }
                | OciDistributionError::ServerError { code: 404, .. } => {
                    debug!(
                        error = ?e,
                        "Referrers tag schema not found; assuming no referrers"
                    );
                    return Ok(empty_image_index());
                }
                _ => return Err(e),
            },
        };

        let mut index = match manifest {
            OciManifest::ImageIndex(idx) => idx,
            OciManifest::Image(_) => {
                return Err(OciDistributionError::SpecViolationError(format!(
                    "referrers tag schema: tag '{fallback_tag}' contains an Image manifest; \
                     expected an OCI Image Index"
                )));
            }
        };

        // Apply client-side artifact_type filtering when requested, since the tag
        // schema stores a single unfiltered index.
        if let Some(at) = artifact_type {
            index.manifests.retain(|entry| {
                entry
                    .artifact_type
                    .as_deref()
                    .map(|t| t == at)
                    .unwrap_or(false)
            });
        }

        Ok(index)
    }

    /// Lists available repositories in the registry.
    ///
    /// Implements the OCI Distribution Spec catalog endpoint (`/v2/_catalog`).
    ///
    /// A registry can answer with one page of the repositories and a `Link`
    /// header for the next page:
    ///
    /// - If `n` is `None`, the client follows the `Link` headers and returns
    ///   the repositories of every page.
    /// - If `n` is `Some`, it is the page size, and the client returns one
    ///   page. To get the next page, call again with `last` set to the last
    ///   repository of this page.
    ///
    /// The response starts after the repository `last`, if it is given. A
    /// `Link` header that points to another origin is an error. Automatic
    /// pagination is subject to [`ClientConfig::max_listing_pages`].
    pub async fn catalog(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<CatalogResponse> {
        let url = self.config.to_catalog_url(image);

        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let mut request = self.request(Method::GET, &url)?;
        if let Some(num) = n {
            request = request.query("n", num);
        }
        if let Some(last) = last {
            request = request.query("last", last);
        }
        let scopes = [CATALOG_SCOPE.to_string()];
        let mut limit = ListingPageLimit::new(self.config.max_listing_pages);
        limit.reserve_page()?;
        let (mut response, mut next): (CatalogResponse, _) =
            self.get_listing_page(image, &scopes, request, &url).await?;

        // A caller that gives a page size asks for one page.
        if n.is_none() {
            while let Some(url) = next {
                limit.reserve_page()?;
                let request = self.request(Method::GET, &url)?;
                let (page, link): (CatalogResponse, _) =
                    self.get_listing_page(image, &scopes, request, &url).await?;
                response.repositories.extend(page.repositories);
                next = link;
            }
        }

        Ok(response)
    }

    /// Returns the `Location` header of a response that has the expected status.
    ///
    /// `url` is the URL that the response came from. The function uses it only
    /// in error messages.
    async fn extract_location_header(
        &self,
        image: &Reference,
        res: transport::Response,
        url: &str,
        expected_status: &StatusCode,
    ) -> Result<String> {
        debug!(expected_status_code=?expected_status.as_u16(),
            status_code=?res.status().as_u16(),
            "extract location header");
        if res.status().eq(expected_status) {
            let location_header = res.headers().get(LOCATION);
            debug!(location=?location_header, "Location header");
            match location_header {
                None => Err(OciDistributionError::RegistryNoLocationError),
                Some(lh) => self.config.location_header_to_url(image, lh),
            }
        } else if res.status().is_success() && expected_status.is_success() {
            Err(OciDistributionError::SpecViolationError(format!(
                "Expected HTTP Status {}, got {} instead",
                expected_status,
                res.status(),
            )))
        } else {
            let code = res.status().as_u16();
            let effective_url = response_url(&res, url);
            let message = response_text(res).await?;
            Err(OciDistributionError::ServerError {
                url: effective_url,
                code,
                message,
            })
        }
    }
}

/// Builds the error that corresponds to a non-`200 OK` registry response.
///
/// The OCI spec technically does not allow any codes but 200, 500, 401, and 404.
/// Obviously, HTTP servers are going to send other codes. This tries to catch the
/// obvious ones (4XX, 5XX). Anything else is just treated as an error.
pub(crate) fn registry_error(status: StatusCode, body: &[u8], url: &str) -> OciDistributionError {
    match status {
        StatusCode::UNAUTHORIZED => OciDistributionError::UnauthorizedError {
            url: url.to_string(),
        },
        s if s.is_success() => OciDistributionError::SpecViolationError(format!(
            "Expected HTTP Status {}, got {} instead",
            StatusCode::OK,
            status,
        )),
        // The HTTP transport must follow redirects. If a redirect gets to
        // this point, the transport did not follow it.
        s if s.is_redirection() => unfollowed_redirect_error(s, url),
        s if s.is_client_error() => {
            match serde_json::from_slice::<OciEnvelope>(body) {
                // According to the OCI spec, we should see an error in the message body.
                Ok(envelope) => OciDistributionError::RegistryError {
                    code: s.as_u16(),
                    envelope,
                    url: url.to_string(),
                },
                // Fall back to a plain server error if the body isn't a valid `OciEnvelope`
                Err(_) => OciDistributionError::ServerError {
                    code: s.as_u16(),
                    url: url.to_string(),
                    message: String::from_utf8_lossy(body).to_string(),
                },
            }
        }
        // All the other status codes: mostly 5xx, but also 1xx and non-standard codes.
        // Use a lossy conversion so a non UTF-8 body doesn't hide the status code
        s => OciDistributionError::ServerError {
            code: s.as_u16(),
            url: url.to_string(),
            message: String::from_utf8_lossy(body).to_string(),
        },
    }
}

// Blob downloads use this directly so they do not have to read a redirect
// body, which can contain a signed storage URL.
fn unfollowed_redirect_error(status: StatusCode, url: &str) -> OciDistributionError {
    OciDistributionError::ServerError {
        code: status.as_u16(),
        url: url.to_string(),
        message: "the registry redirected the request, but the HTTP transport of the client \
                  did not follow the redirect"
            .to_string(),
    }
}

/// Returns `Ok(())` if `status` is `200 OK`, otherwise returns the error built
/// by [`registry_error`].
pub(crate) fn validate_registry_response(status: StatusCode, body: &[u8], url: &str) -> Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(registry_error(status, body, url))
    }
}

/// Reads the body of a response as text.
async fn response_text(response: transport::Response) -> Result<String> {
    let body = transport::collect(response.into_body()).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Counts each page request, including the first, against a per-listing limit.
struct ListingPageLimit {
    max_pages: usize,
    pages: usize,
}

impl ListingPageLimit {
    fn new(max_pages: usize) -> Self {
        Self {
            max_pages,
            pages: 0,
        }
    }

    /// Reserves one page before the client sends the request.
    fn reserve_page(&mut self) -> Result<()> {
        if self.max_pages != 0 {
            if self.pages == self.max_pages {
                return Err(OciDistributionError::TooManyListingPages {
                    limit: self.max_pages,
                });
            }
            self.pages += 1;
        }
        Ok(())
    }
}

/// Returns the URL of the next page of a listing.
///
/// `link` is the `Link` header of the response for the current page, and
/// `page_url` is the URL of that page. A response without the header is the
/// last page, and the function returns `None`.
///
/// The URL is the first `<...>` target of the header, resolved against
/// `page_url`, because registries send relative links. A link to another
/// origin is an error: the registry controls the header, and it must not be
/// able to send the client to another host.
fn next_page_url(link: Option<&HeaderValue>, page_url: &str) -> Result<Option<String>> {
    let Some(link) = link.filter(|link| !link.is_empty()) else {
        return Ok(None);
    };
    let invalid = |reason: String| {
        OciDistributionError::SpecViolationError(format!("invalid next link {link:?}: {reason}"))
    };

    let target = link
        .to_str()
        .ok()
        .and_then(|link| link.strip_prefix('<'))
        .and_then(|rest| rest.split_once('>'))
        .map(|(target, _)| target)
        .ok_or_else(|| invalid("expected a `<...>` target".to_string()))?;

    let page_url =
        Url::parse(page_url).map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
    let next = page_url.join(target).map_err(|e| invalid(e.to_string()))?;
    if next.origin() != page_url.origin() {
        return Err(invalid(format!("not the same origin as {page_url}")));
    }
    Ok(Some(next.into()))
}

/// Returns the URL that produced `response`.
///
/// A transport that follows a redirect can record the URL it ended on in an
/// [`transport::EffectiveUrl`] extension of the response. If the response
/// carries no such record, the function returns `requested`, the URL of the
/// request.
fn response_url(response: &transport::Response, requested: &str) -> String {
    response
        .extensions()
        .get::<transport::EffectiveUrl>()
        .map(|effective| effective.0.to_string())
        .unwrap_or_else(|| requested.to_string())
}

/// Returns the value of the `Content-Length` header of `headers`.
fn content_length_header(headers: &HeaderMap) -> Option<u64> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

/// The header in which a registry lists the filters it applied to a referrers response.
const OCI_FILTERS_APPLIED_HEADER: &str = "OCI-Filters-Applied";
/// The index annotation which had the role of [`OCI_FILTERS_APPLIED_HEADER`] in version
/// 1.1.0-rc1 of the distribution specification.
const REFERRERS_FILTERS_APPLIED_ANNOTATION: &str = "org.opencontainers.referrers.filtersApplied";
/// The name of the `artifactType` filter in the list of applied filters.
const ARTIFACT_TYPE_FILTER: &str = "artifactType";

/// Returns whether `requested` is in `applied`, the comma-separated list of the filters
/// that a registry applied to a referrers response.
fn is_referrers_filter_applied(applied: Option<&str>, requested: &str) -> bool {
    applied.is_some_and(|applied| applied.split(',').any(|filter| filter == requested))
}

/// The scope that the client expects the catalog to need. Registries do not agree on
/// the scope of the catalog, so the challenge of the registry can name another one.
const CATALOG_SCOPE: &str = "registry:catalog:*";

/// Returns an empty OCI Image Index, as used when no referrers exist.
fn empty_image_index() -> OciImageIndex {
    OciImageIndex {
        schema_version: 2,
        media_type: Some(crate::manifest::OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
        artifact_type: None,
        annotations: None,
        manifests: vec![],
    }
}

/// Returns a successful blob response or builds an error based on its source.
async fn validate_blob_response(
    response: transport::Response,
    registry_url: &str,
    registry_uri: &http::Uri,
    alternate: Option<&Url>,
) -> Result<transport::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }

    let effective = response.extensions().get::<transport::EffectiveUrl>();
    // Compare the original URIs. Parsing as URLs can normalize distinct paths.
    let direct = alternate.is_none() && effective.is_some_and(|url| &url.0 == registry_uri);
    let unfollowed =
        status.is_redirection() && (direct || (alternate.is_none() && effective.is_none()));
    match (unfollowed, direct) {
        (true, _) => Err(unfollowed_redirect_error(status, registry_url)),
        (false, true) => {
            let body = transport::collect(response.into_body())
                .await
                .map_err(redact_blob_error_url)?;
            Err(registry_error(status, &body, registry_url))
        }
        (false, false) => {
            // Storage error bodies can repeat signed URLs. Report only the
            // origin and status when the source is storage or unknown.
            let origin = match effective {
                Some(url) => url
                    .0
                    .to_string()
                    .parse::<Url>()
                    .ok()
                    .map(|url| url.origin()),
                None => alternate.map(Url::origin),
            }
            .map(|origin| origin.ascii_serialization())
            .unwrap_or_else(|| "<unknown>".into());
            Err(OciDistributionError::ServerError {
                code: status.as_u16(),
                url: origin,
                message: "blob download failed".into(),
            })
        }
    }
}

// A transport can fail after following a redirect, before returning a
// response or while the caller reads the body.
fn redact_blob_error_url(error: OciDistributionError) -> OciDistributionError {
    match error {
        OciDistributionError::RequestError(err) => {
            OciDistributionError::RequestError(err.without_url())
        }
        other => other,
    }
}

fn redact_blob_body_error_url(error: transport::BoxError) -> transport::BoxError {
    match error.downcast::<reqwest::Error>() {
        Ok(err) => Box::new(err.without_url()),
        Err(other) => other,
    }
}

/// Converts a successful blob response into a stream.
fn stream_from_response(
    response: transport::Response,
    layer: impl AsLayerDescriptor,
    verify: bool,
) -> Result<SizedStream> {
    let headers = response.headers().clone();
    let content_length = response
        .body()
        .size_hint()
        .exact()
        .or_else(|| content_length_header(&headers));
    let stream = response
        .into_body()
        .into_data_stream()
        .map_err(redact_blob_body_error_url)
        .map_err(std::io::Error::other);

    let expected_layer_digest = layer.as_layer_descriptor().digest.to_string();
    let layer_digester = Digester::new(&expected_layer_digest)?;
    let header_digester_and_digest = match digest_header_value(headers)? {
        // If the digests match, we don't need to do both digesters
        Some(digest) if digest == expected_layer_digest => None,
        Some(digest) => Some((Digester::new(&digest)?, digest)),
        None => None,
    };
    let header_digest = header_digester_and_digest
        .as_ref()
        .map(|(_, digest)| digest.to_owned());
    let stream: BoxStream<'static, std::result::Result<bytes::Bytes, std::io::Error>> = if verify {
        Box::pin(VerifyingStream::new(
            Box::pin(stream),
            layer_digester,
            expected_layer_digest,
            header_digester_and_digest,
        ))
    } else {
        Box::pin(stream)
    };
    Ok(SizedStream {
        content_length,
        digest_header_value: header_digest,
        stream,
    })
}

/// Builds a request that a [`Client`] sends through its transport.
///
/// This type adds to [`http::request::Builder`] the operations that the
/// client needs: query parameters, registry credentials and a transport body.
struct RequestBuilderWrapper<'a> {
    client: &'a Client,
    url: Url,
    builder: http::request::Builder,
    body: transport::Body,
    /// How to answer a challenge of the registry. `None` for a request that
    /// carries no registry credentials.
    auth: Option<RequestAuth>,
}

/// What a request needs to answer an authentication challenge of the registry.
struct RequestAuth {
    registry: String,
    /// The scopes that the client expects the request to need.
    scopes: Vec<String>,
    /// The credentials that the client holds for the registry.
    credentials: RegistryAuth,
}

impl<'a> RequestBuilderWrapper<'a> {
    /// Creates a builder for a `method` request to `url`.
    ///
    /// The request has the `User-Agent` header from the client configuration.
    fn from_client(client: &'a Client, method: Method, url: impl AsRef<str>) -> Result<Self> {
        let url = Url::parse(url.as_ref())
            .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
        let builder = http::Request::builder()
            .method(method)
            .header(USER_AGENT, client.config.user_agent);
        Ok(Self {
            client,
            url,
            builder,
            body: transport::Body::empty(),
            auth: None,
        })
    }

    /// Appends a query parameter to the URL of the request.
    fn query(mut self, name: &str, value: impl std::fmt::Display) -> Self {
        self.url
            .query_pairs_mut()
            .append_pair(name, &value.to_string());
        self
    }

    /// Sets a header of the request.
    ///
    /// If the name or the value is not valid, [`Self::build`] returns an error.
    /// [`http::request::Builder::header`] works in the same way.
    fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.builder = self.builder.header(key, value);
        self
    }

    /// Sets the body of the request.
    fn body(mut self, body: impl Into<transport::Body>) -> Self {
        self.body = body.into();
        self
    }

    /// Sets the `Accept` header of the request.
    fn apply_accept(self, accept: &[&str]) -> Self {
        self.header(ACCEPT, accept.join(", "))
    }

    /// Returns whether the request being built is addressed to the registry the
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
    fn targets_credential_registry(&self, image: &Reference) -> Result<bool> {
        self.client
            .config
            .targets_credential_registry(&self.url, image)
    }

    /// Adds the credentials that the caller gives to the request.
    fn apply_credentials(self, auth: &RegistryAuth) -> Result<Self> {
        let authorization = match auth {
            RegistryAuth::Anonymous => return Ok(self),
            RegistryAuth::Basic(username, password) => basic_authorization(username, password)?,
            RegistryAuth::Bearer(token) => bearer_authorization(token)?,
        };
        Ok(self.header(AUTHORIZATION, authorization))
    }

    /// Updates request as necessary for authentication.
    ///
    /// If the client has a bearer token for `image` and `op`, this function
    /// puts the token in an `Authorization` header. If the client has HTTP
    /// Basic Auth credentials that the registry accepted before, this function
    /// puts them in that header. Otherwise the request goes out without
    /// credentials, and [`Self::send`] answers the challenge of the registry.
    ///
    /// If the request goes to a host that is not the registry of the
    /// credentials, this function does not add credentials. Refer to
    /// [`Self::targets_credential_registry`].
    async fn apply_auth(self, image: &Reference, op: RegistryOperation) -> Result<Self> {
        self.apply_auth_for_scopes(image, scopes_for(image, op))
            .await
    }

    /// Like [`Self::apply_auth`], for a request that is expected to need `scopes`.
    async fn apply_auth_for_scopes(
        mut self,
        image: &Reference,
        scopes: Vec<String>,
    ) -> Result<Self> {
        // NOTE: we must not authenticate requests addressed outside of the
        // registry, as those can be abused to leak credentials or tokens.
        // Please refer to CVE-2020-15157 for more information.
        if !self.targets_credential_registry(image)? {
            debug!(
                registry = image.resolve_registry(),
                "Not authenticating a request addressed outside of the registry"
            );
            return Ok(self);
        }

        let registry = image.resolve_registry();
        let Some(credentials) = self.client.auth_store.read().await.get(registry).cloned() else {
            return Ok(self);
        };
        let authorization = match &credentials {
            RegistryAuth::Bearer(token) => Some(bearer_authorization(token)?),
            _ => match self.client.cached_token(registry, &scopes).await {
                Some(token) => Some(token_authorization(&token)?),
                None => None,
            },
        };
        self.auth = Some(RequestAuth {
            registry: registry.to_string(),
            scopes,
            credentials,
        });
        Ok(match authorization {
            Some(authorization) => self.header(AUTHORIZATION, authorization),
            None => self,
        })
    }

    /// Builds the request.
    fn build(self) -> Result<transport::Request> {
        self.builder
            .uri(self.url.as_str())
            .body(self.body)
            .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))
    }

    /// Sends the request through the transport of the client.
    ///
    /// If the registry answers a request that [`Self::apply_auth`] prepared with
    /// `401 Unauthorized`, this function answers the challenge of the registry and
    /// sends the request one more time. A request with a streamed body cannot be
    /// sent again: the function then returns the `401 Unauthorized` response.
    async fn send(mut self) -> Result<transport::Response> {
        let Some(auth) = self.auth.take() else {
            return self.send_once().await;
        };
        let client = self.client;
        let (parts, body) = self.build()?.into_parts();
        let again = body.try_clone();

        let response = client.send_request(request_from(&parts, body)).await?;
        if response.status() != StatusCode::UNAUTHORIZED
            || !client
                .config
                .is_registry_response(&response, &auth.registry)?
        {
            return Ok(response);
        }
        let sent = parts.headers.get(AUTHORIZATION);
        let Some(authorization) = client
            .answer_challenge(&auth, response.headers(), sent)
            .await?
        else {
            return Ok(response);
        };
        let Some(body) = again else {
            debug!("Not sending a request with a streamed body again");
            return Ok(response);
        };

        let mut request = request_from(&parts, body);
        request.headers_mut().insert(AUTHORIZATION, authorization);
        client.send_request(request).await
    }

    /// Sends a blob request without exposing its URL in reqwest errors.
    async fn send_blob(self) -> Result<transport::Response> {
        self.send().await.map_err(redact_blob_error_url)
    }

    /// Sends the request through the transport of the client, and returns the
    /// response whatever its status is.
    async fn send_once(self) -> Result<transport::Response> {
        let client = self.client;
        client.send_request(self.build()?).await
    }
}

/// Builds a request with `body` from the parts of another request.
fn request_from(parts: &http::request::Parts, body: transport::Body) -> transport::Request {
    let mut request = http::Request::new(body);
    *request.method_mut() = parts.method.clone();
    *request.uri_mut() = parts.uri.clone();
    *request.version_mut() = parts.version;
    *request.headers_mut() = parts.headers.clone();
    request
}

/// Builds the value of an `Authorization` header for a token of the token cache.
fn token_authorization(token: &RegistryTokenType) -> Result<HeaderValue> {
    match token {
        RegistryTokenType::Bearer(token) => {
            debug!("Using bearer token authentication.");
            bearer_authorization(token.token())
        }
        RegistryTokenType::Basic(username, password) => {
            debug!("Using HTTP basic authentication.");
            basic_authorization(username, password)
        }
    }
}

/// Builds the value of an `Authorization` header for HTTP Basic Auth.
fn basic_authorization(username: &str, password: &str) -> Result<HeaderValue> {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    authorization_header_value(format!("Basic {credentials}"))
}

/// Builds the value of an `Authorization` header for a bearer token.
fn bearer_authorization(token: &str) -> Result<HeaderValue> {
    authorization_header_value(format!("Bearer {token}"))
}

/// Builds the value of an `Authorization` header. The function marks the value
/// as sensitive, so the debug output does not show the credentials.
fn authorization_header_value(value: String) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(&value)
        .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))?;
    value.set_sensitive(true);
    Ok(value)
}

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
    fn is_registry_response(&self, response: &transport::Response, registry: &str) -> Result<bool> {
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
    fn token_realm(&self, registry: &str, realm: &str) -> Result<Url> {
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
    pub(crate) fn targets_credential_registry(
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
    /// `RequestBuilderWrapper::apply_auth`).
    pub(crate) fn location_header_to_url(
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
    pub(crate) fn to_v2_manifest_url(&self, reference: &Reference) -> String {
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
    pub(crate) fn to_v2_blob_url(&self, reference: &Reference, digest: &str) -> String {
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
    pub(crate) fn to_v2_blob_upload_url(&self, reference: &Reference) -> String {
        self.to_v2_blob_url(reference, "uploads/")
    }

    pub(crate) fn to_list_tags_url(&self, reference: &Reference) -> String {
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

    pub(crate) fn to_catalog_url(&self, reference: &Reference) -> String {
        let registry = reference.resolve_registry();
        format!(
            "{scheme}://{registry}/v2/_catalog",
            scheme = self.protocol.scheme_for(registry),
        )
    }

    /// Convert a Reference to a v2 referrers URL.
    pub(crate) fn to_v2_referrers_url(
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
    pub(crate) fn scheme_for(&self, registry: &str) -> &str {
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

#[derive(Clone, Debug)]
pub(crate) struct BearerChallenge {
    pub realm: Box<str>,
    pub service: Option<String>,
    /// The scopes that the registry requires, separated by spaces.
    pub scope: Option<String>,
}

impl TryFrom<&HeaderValue> for BearerChallenge {
    type Error = String;

    fn try_from(value: &HeaderValue) -> std::result::Result<Self, Self::Error> {
        let parser = ChallengeParser::new(
            value
                .to_str()
                .map_err(|e| format!("cannot convert header value to string: {e:?}"))?,
        );
        parser
            .filter_map(|parser_res| {
                if let Ok(chalenge_ref) = parser_res {
                    let bearer_challenge = BearerChallenge::try_from(&chalenge_ref);
                    bearer_challenge.ok()
                } else {
                    None
                }
            })
            .next()
            .ok_or_else(|| "Cannot find Bearer challenge".to_string())
    }
}

impl TryFrom<&ChallengeRef<'_>> for BearerChallenge {
    type Error = String;

    fn try_from(value: &ChallengeRef<'_>) -> std::result::Result<Self, Self::Error> {
        if !value.scheme.eq_ignore_ascii_case("Bearer") {
            return Err(format!(
                "BearerChallenge doesn't support challenge scheme {:?}",
                value.scheme
            ));
        }
        let mut realm = None;
        let mut service = None;
        let mut scope = None;
        for (k, v) in &value.params {
            if k.eq_ignore_ascii_case("realm") {
                realm = Some(v.to_unescaped());
            }

            if k.eq_ignore_ascii_case("service") {
                service = Some(v.to_unescaped());
            }

            if k.eq_ignore_ascii_case("scope") {
                scope = Some(v.to_unescaped());
            }
        }

        let realm = realm.ok_or("missing required parameter realm")?;

        Ok(BearerChallenge {
            realm: realm.into_boxed_str(),
            service,
            scope,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::convert::{Infallible, TryFrom};
    use std::result::Result;

    use bytes::Bytes;
    use rstest::rstest;
    use tokio::io::AsyncReadExt;
    use tokio_util::io::StreamReader;

    use crate::errors::OciErrorCode;
    use crate::manifest::{self, OciDescriptor, IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE};

    #[rstest]
    #[case::missing(None, false)]
    #[case::empty(Some(""), false)]
    #[case::single_match(Some("artifactType"), true)]
    #[case::match_in_list(Some("digest,artifactType,mediaType"), true)]
    #[case::unrelated_filter(Some("digest"), false)]
    #[case::partial_match(Some("artifactTypeSuffix"), false)]
    #[case::wrong_case(Some("artifacttype"), false)]
    fn test_is_referrers_filter_applied(#[case] applied: Option<&str>, #[case] expected: bool) {
        assert_eq!(
            is_referrers_filter_applied(applied, ARTIFACT_TYPE_FILTER),
            expected
        );
    }

    #[rstest]
    #[case::registry(
        Some("https://registry.example/v2/repo/blobs/digest"),
        "https://registry.example/v2/repo/blobs/digest",
        true
    )]
    #[case::unknown(None, "https://registry.example/v2/repo/blobs/digest", true)]
    #[case::storage(
        Some("https://storage.example/blob?signature=secret"),
        "https://storage.example",
        false
    )]
    #[tokio::test]
    async fn test_validate_blob_response_does_not_read_redirect_body(
        #[case] effective: Option<&str>,
        #[case] expected_url: &str,
        #[case] unfollowed: bool,
    ) {
        let registry_url = "https://registry.example/v2/repo/blobs/digest";
        let registry_uri = registry_url.parse().unwrap();
        let mut response = http::Response::builder().status(StatusCode::TEMPORARY_REDIRECT);
        if let Some(url) = effective {
            response = response.extension(transport::EffectiveUrl(url.parse().unwrap()));
        }
        let unreadable = futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<Bytes, Infallible>>> {
                panic!("a blob redirect body must not be read")
            },
        );
        let response = response.body(transport::stream_body(unreadable)).unwrap();
        let error = validate_blob_response(response, registry_url, &registry_uri, None)
            .await
            .expect_err("expected a redirect error");
        let OciDistributionError::ServerError { code, url, message } = error else {
            panic!("expected a ServerError, got {error:?}");
        };
        assert_eq!(code, 307);
        assert_eq!(url, expected_url);
        assert_eq!(message.contains("did not follow the redirect"), unfollowed);
    }

    #[test]
    fn test_validate_registry_response_server_error_non_utf8_body() {
        let err = validate_registry_response(
            StatusCode::BAD_GATEWAY,
            &[0xff, 0xfe, b'o', b'k'],
            "https://example.com",
        )
        .expect_err("5xx should be an error");
        match err {
            OciDistributionError::ServerError { code, message, .. } => {
                assert_eq!(502, code);
                assert_eq!("\u{fffd}\u{fffd}ok", message);
            }
            e => panic!("expected ServerError, got {e:?}"),
        }
    }

    #[test]
    fn test_validate_registry_response_unknown_error_code() {
        let err = validate_registry_response(
            StatusCode::CONFLICT,
            br#"{"errors":[{"code":"ARTIFACT_LOCKED","message":"artifact is locked"}]}"#,
            "https://example.com",
        )
        .expect_err("4xx should be an error");
        match err {
            OciDistributionError::RegistryError { code, envelope, .. } => {
                assert_eq!(409, code);
                assert_eq!(
                    OciErrorCode::Other("ARTIFACT_LOCKED".to_string()),
                    envelope.errors[0].code
                );
                assert_eq!("artifact is locked", envelope.errors[0].message);
            }
            e => panic!("expected RegistryError, got {e:?}"),
        }
    }

    #[cfg(feature = "test-registry")]
    use testcontainers::{
        core::WaitFor, runners::AsyncRunner, ContainerRequest, CopyTargetOptions, GenericImage,
        ImageExt,
    };

    const HELLO_IMAGE_NO_TAG: &str = "webassembly.azurecr.io/hello-wasm";
    const HELLO_IMAGE_TAG: &str = "webassembly.azurecr.io/hello-wasm:v1";
    const HELLO_IMAGE_DIGEST: &str = "webassembly.azurecr.io/hello-wasm@sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7";
    const HELLO_IMAGE_TAG_AND_DIGEST: &str = "webassembly.azurecr.io/hello-wasm:v1@sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7";
    const TEST_IMAGES: &[&str] = &[
        // TODO(jlegrone): this image cannot be pulled currently because no `latest`
        //                 tag exists on the image repository. Re-enable this image
        //                 in tests once `latest` is published.
        // HELLO_IMAGE_NO_TAG,
        HELLO_IMAGE_TAG,
        HELLO_IMAGE_DIGEST,
        HELLO_IMAGE_TAG_AND_DIGEST,
    ];
    const GHCR_IO_IMAGE: &str = "ghcr.io/krustlet/oci-distribution/hello-wasm:v1";
    const DOCKER_IO_IMAGE: &str = "docker.io/library/hello-world@sha256:37a0b92b08d4919615c3ee023f7ddb068d12b8387475d64c622ac30f45c29c51";
    const HTPASSWD: &str = "testuser:$2y$05$8/q2bfRcX74EuxGf0qOcSuhWDQJXrgWiy6Fi73/JM2tKC66qSrLve";
    const HTPASSWD_USERNAME: &str = "testuser";
    const HTPASSWD_PASSWORD: &str = "testpassword";

    const EMPTY_JSON_BLOB: &str = "{}";
    const EMPTY_JSON_DIGEST: &str =
        "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

    #[test]
    fn requests_carry_the_configured_user_agent() -> anyhow::Result<()> {
        let client = Client::new_with_transport(
            ClientConfig {
                user_agent: "configured-agent",
                ..Default::default()
            },
            tower::service_fn(|_: transport::Request| async {
                Ok::<_, Infallible>(http::Response::new(transport::Body::empty()))
            }),
        );

        let request = client
            .request(Method::GET, "https://registry.example/v2/")?
            .build()?;

        assert_eq!(request.headers()[USER_AGENT], "configured-agent");
        Ok(())
    }

    #[tokio::test]
    async fn requests_are_sent_through_the_transport() -> anyhow::Result<()> {
        let client = Client::new_with_transport(
            ClientConfig::default(),
            tower::service_fn(|request: transport::Request| async move {
                let body = format!("{} {}", request.method(), request.uri());
                Ok::<_, Infallible>(http::Response::new(transport::Body::from(body)))
            }),
        );

        let response = client
            .request(Method::GET, "https://registry.example/v2/")?
            .query("n", 10)
            .send()
            .await?;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            transport::collect(response.into_body()).await?,
            "GET https://registry.example/v2/?n=10"
        );
        Ok(())
    }

    #[test]
    fn unfollowed_redirects_are_reported_as_a_transport_problem() {
        let err = validate_registry_response(
            StatusCode::TEMPORARY_REDIRECT,
            b"",
            "https://registry.example/v2/repo/blobs/sha256:abc",
        )
        .expect_err("3xx should be an error");
        match err {
            OciDistributionError::ServerError { code, message, .. } => {
                assert_eq!(307, code);
                assert!(message.contains("did not follow the redirect"), "{message}");
            }
            e => panic!("expected ServerError, got {e:?}"),
        }
    }

    /// The blocking client takes a custom transport the same way the
    /// async client does. It runs each request through that transport
    /// on its background thread.
    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_client_sends_requests_through_a_custom_transport() -> anyhow::Result<()> {
        let client = crate::blocking::Client::new_with_transport(
            ClientConfig {
                user_agent: "configured-agent",
                ..Default::default()
            },
            tower::service_fn(|request: transport::Request| async move {
                assert_eq!(request.headers()[USER_AGENT], "configured-agent");
                let body = br#"{"name":"hello-wasm","tags":["v1","v2"]}"#;
                Ok::<_, Infallible>(http::Response::new(transport::Body::from(body.to_vec())))
            }),
        );

        let image = Reference::try_from(HELLO_IMAGE_TAG)?;
        let response = client.list_tags(&image, &RegistryAuth::Anonymous, None, None)?;

        assert_eq!(response.name, "hello-wasm");
        assert_eq!(response.tags, vec!["v1", "v2"]);
        Ok(())
    }

    /// Which client implementation a test runs against.
    ///
    /// Tests exercising behaviour common to the asynchronous and the blocking
    /// client are parametrized over this enum, so a single test body covers
    /// both implementations.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ClientKind {
        Async,
        #[cfg(feature = "blocking")]
        Blocking,
    }

    /// The `RequestBuilderWrapper` operation exercised by
    /// [`TestClient::request_headers`].
    enum Apply {
        Accept(&'static [&'static str]),
        Auth(Reference, RegistryOperation),
    }

    /// Test-only adapter exposing the API shared by both clients through a
    /// single asynchronous interface.
    ///
    /// The blocking client runs each call on its own background thread.
    /// See `blocking::background_runtime` for the details.
    ///
    /// The blocking client is `Clone + Send + Sync`, like the async
    /// client. As a result, the adapter can hold it directly, with no
    /// lock.
    ///
    /// Calls still run inside `spawn_blocking`. This keeps a slow request
    /// off the test's own async worker thread.
    enum TestClient {
        Async(Client),
        #[cfg(feature = "blocking")]
        Blocking(crate::blocking::Client),
    }

    /// Dispatches a call to the wrapped client. The async arm is awaited in
    /// place; the blocking arm runs in `spawn_blocking`, so everything it
    /// captures must be owned.
    macro_rules! dispatch {
        ($self:expr, |$c:ident| $async_call:expr, |$b:ident| $blocking_call:expr) => {
            match $self {
                TestClient::Async($c) => $async_call.await,
                #[cfg(feature = "blocking")]
                TestClient::Blocking(client) => {
                    let $b = client.clone();
                    tokio::task::spawn_blocking(move || $blocking_call)
                        .await
                        .expect("blocking client task panicked")
                }
            }
        };
    }

    /// A [`std::io::Read`] that yields the elements of `pieces` one at
    /// a time, each from its own `read` call. Used to send the
    /// blocking client's push methods an input of a chosen shape, for
    /// example many pieces smaller than a configured chunk size.
    #[cfg(feature = "blocking")]
    struct PieceReader {
        pieces: VecDeque<Vec<u8>>,
    }

    #[cfg(feature = "blocking")]
    impl PieceReader {
        fn new(pieces: Vec<Vec<u8>>) -> Self {
            Self {
                pieces: pieces.into_iter().collect(),
            }
        }
    }

    #[cfg(feature = "blocking")]
    impl std::io::Read for PieceReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(piece) = self.pieces.pop_front() else {
                return Ok(0);
            };
            assert!(
                piece.len() <= buf.len(),
                "test piece of {} bytes does not fit the {}-byte read buffer",
                piece.len(),
                buf.len(),
            );
            buf[..piece.len()].copy_from_slice(&piece);
            Ok(piece.len())
        }
    }

    // Some methods are only exercised by the `test-registry` tests.
    #[cfg_attr(not(feature = "test-registry"), allow(dead_code))]
    impl TestClient {
        async fn new(kind: ClientKind, config: ClientConfig) -> Self {
            match kind {
                ClientKind::Async => TestClient::Async(Client::new(config)),
                #[cfg(feature = "blocking")]
                ClientKind::Blocking => {
                    let client =
                        tokio::task::spawn_blocking(move || crate::blocking::Client::new(config))
                            .await
                            .expect("cannot build blocking client");
                    TestClient::Blocking(client)
                }
            }
        }

        /// Builds a client that sends its requests through `transport`,
        /// instead of the default reqwest-based one.
        async fn new_with_transport<T, E>(
            kind: ClientKind,
            config: ClientConfig,
            transport: T,
        ) -> Self
        where
            T: Service<transport::Request, Response = transport::Response, Error = E>
                + Clone
                + Send
                + Sync
                + 'static,
            T::Future: Send + 'static,
            E: Into<transport::BoxError> + 'static,
        {
            match kind {
                ClientKind::Async => {
                    TestClient::Async(Client::new_with_transport(config, transport))
                }
                #[cfg(feature = "blocking")]
                ClientKind::Blocking => {
                    let client = tokio::task::spawn_blocking(move || {
                        crate::blocking::Client::new_with_transport(config, transport)
                    })
                    .await
                    .expect("cannot build blocking client");
                    TestClient::Blocking(client)
                }
            }
        }

        async fn with_default_config(kind: ClientKind) -> Self {
            Self::new(kind, ClientConfig::default()).await
        }

        fn set_push_chunk_size(&mut self, size: usize) {
            match self {
                TestClient::Async(c) => c.push_chunk_size = size,
                #[cfg(feature = "blocking")]
                TestClient::Blocking(client) => client.set_push_chunk_size(size),
            }
        }

        async fn store_auth(&self, registry: &str, auth: RegistryAuth) {
            let registry = registry.to_string();
            dispatch!(self, |c| c.store_auth(&registry, auth.clone()), |b| b
                .store_auth(&registry, auth))
        }

        async fn insert_token(
            &self,
            image: &Reference,
            op: RegistryOperation,
            token: RegistryTokenType,
        ) {
            let image = image.clone();
            dispatch!(self, |c| c.tokens.insert(&image, op, token.clone()), |b| b
                .insert_token(&image, op, token))
        }

        async fn cached_token(
            &self,
            image: &Reference,
            op: RegistryOperation,
        ) -> Option<RegistryTokenType> {
            let image = image.clone();
            dispatch!(self, |c| c.tokens.get(&image, op), |b| b
                .cached_token(&image, op))
        }

        async fn auth(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            op: RegistryOperation,
        ) -> crate::errors::Result<Option<String>> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.auth(&image, &auth, op), |b| b
                .auth(&image, &auth, op))
        }

        async fn pull_image_manifest(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
        ) -> crate::errors::Result<(OciImageManifest, String)> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.pull_image_manifest(&image, &auth), |b| b
                .pull_image_manifest(&image, &auth))
        }

        /// Pulls an image manifest relying on previously stored credentials
        /// (`Client::_pull_image_manifest`).
        async fn pull_image_manifest_stored_auth(
            &self,
            image: &Reference,
        ) -> crate::errors::Result<(OciImageManifest, String)> {
            let image = image.clone();
            dispatch!(self, |c| c._pull_image_manifest(&image), |b| b
                ._pull_image_manifest(&image))
        }

        async fn pull_manifest_and_config(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
        ) -> crate::errors::Result<(OciImageManifest, String, String)> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.pull_manifest_and_config(&image, &auth), |b| b
                .pull_manifest_and_config(&image, &auth))
        }

        async fn pull_manifest_raw(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            accepted_media_types: &'static [&'static str],
        ) -> crate::errors::Result<(Vec<u8>, String)> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(
                self,
                |c| async {
                    c.pull_manifest_raw(&image, &auth, accepted_media_types)
                        .await
                        .map(|(body, digest)| (body.to_vec(), digest))
                },
                |b| b.pull_manifest_raw(&image, &auth, accepted_media_types)
            )
        }

        async fn fetch_manifest_digest(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
        ) -> crate::errors::Result<String> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(self, |c| c.fetch_manifest_digest(&image, &auth), |b| b
                .fetch_manifest_digest(&image, &auth))
        }

        async fn blob_exists(
            &self,
            image: &Reference,
            digest: &str,
        ) -> crate::errors::Result<bool> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(self, |c| c.blob_exists(&image, &digest), |b| b
                .blob_exists(&image, &digest))
        }

        async fn catalog(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            n: Option<usize>,
            last: Option<&str>,
        ) -> crate::errors::Result<CatalogResponse> {
            let (image, auth, last) = (image.clone(), auth.clone(), last.map(str::to_owned));
            dispatch!(
                self,
                |c| c.catalog(&image, &auth, n, last.as_deref()),
                |b| b.catalog(&image, &auth, n, last.as_deref())
            )
        }

        async fn pull_blob(
            &self,
            image: &Reference,
            layer: &OciDescriptor,
        ) -> crate::errors::Result<Vec<u8>> {
            let (image, layer) = (image.clone(), layer.clone());
            dispatch!(
                self,
                |c| async {
                    let mut out = Vec::new();
                    c.pull_blob(&image, &layer, &mut out).await.map(|()| out)
                },
                |b| {
                    let mut out = Vec::new();
                    b.pull_blob(&image, &layer, &mut out).map(|()| out)
                }
            )
        }

        /// Pulls a layer through the streaming API of each client, and
        /// reads it to the end.
        ///
        /// The async arm calls [`Client::pull_blob_stream`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::pull_blob_read`]. Returns the
        /// bytes and the content length that each API reports before the
        /// first byte of the body.
        async fn pull_blob_stream(
            &self,
            image: &Reference,
            layer: &OciDescriptor,
        ) -> crate::errors::Result<(Vec<u8>, Option<u64>)> {
            let (image, layer) = (image.clone(), layer.clone());
            dispatch!(
                self,
                |c| async {
                    let stream = c.pull_blob_stream(&image, &layer).await?;
                    let content_length = stream.content_length;
                    let mut out = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(
                        &mut tokio_util::io::StreamReader::new(stream.stream),
                        &mut out,
                    )
                    .await?;
                    Ok((out, content_length))
                },
                |b| {
                    let mut reader = b.pull_blob_read(&image, &layer)?;
                    let content_length = reader.content_length;
                    let mut out = Vec::new();
                    std::io::Read::read_to_end(&mut reader, &mut out)?;
                    Ok((out, content_length))
                }
            )
        }

        async fn pull(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            accepted_media_types: Vec<&'static str>,
        ) -> crate::errors::Result<ImageData> {
            let (image, auth) = (image.clone(), auth.clone());
            dispatch!(
                self,
                |c| c.pull(&image, &auth, accepted_media_types.clone()),
                |b| b.pull(&image, &auth, accepted_media_types)
            )
        }

        async fn push(
            &self,
            image: &Reference,
            layers: &[ImageLayer],
            config: Config,
            auth: &RegistryAuth,
            manifest: Option<OciImageManifest>,
        ) -> crate::errors::Result<PushResponse> {
            let (image, layers, auth) = (image.clone(), layers.to_vec(), auth.clone());
            dispatch!(
                self,
                |c| c.push(&image, &layers, config.clone(), &auth, manifest.clone()),
                |b| b.push(&image, &layers, config, &auth, manifest)
            )
        }

        async fn push_blob(
            &self,
            image: &Reference,
            data: Vec<u8>,
            digest: &str,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(self, |c| c.push_blob(&image, data.clone(), &digest), |b| b
                .push_blob(&image, data, &digest))
        }

        async fn push_blob_chunked(
            &self,
            image: &Reference,
            data: Vec<u8>,
            digest: &str,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(
                self,
                |c| c.push_blob_chunked(&image, data.clone(), &digest),
                |b| b.push_blob_chunked(&image, data, &digest)
            )
        }

        /// Pushes `data` as a single-chunk stream.
        ///
        /// The async arm calls [`Client::push_blob_stream`]. The blocking
        /// arm calls [`crate::blocking::Client::push_blob_from_read`]. The
        /// blocking arm uses a [`std::io::Cursor`] as the blocking
        /// [`std::io::Read`] for that method.
        async fn push_blob_stream(
            &self,
            image: &Reference,
            data: Vec<u8>,
            digest: &str,
            size: Option<u64>,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(
                self,
                |c| async {
                    let bytes = Bytes::from(data.clone());
                    c.push_blob_stream(
                        &image,
                        futures_util::stream::once(async move { Ok(bytes) }),
                        &digest,
                        size,
                    )
                    .await
                },
                |b| b.push_blob_from_read(&image, std::io::Cursor::new(data), &digest, size)
            )
        }

        /// Pushes `data` as a single-chunk stream. This method computes
        /// the digest while it sends the data, instead of needing the
        /// digest up front.
        ///
        /// The async arm calls [`Client::push_blob_stream_chunked`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::push_blob_from_read_chunked`].
        async fn push_blob_stream_chunked(
            &self,
            image: &Reference,
            data: Vec<u8>,
        ) -> crate::errors::Result<PushBlobStreamChunkedResponse> {
            let image = image.clone();
            dispatch!(
                self,
                |c| async {
                    let bytes = Bytes::from(data.clone());
                    c.push_blob_stream_chunked(
                        &image,
                        futures_util::stream::once(async move { Ok(bytes) }),
                    )
                    .await
                },
                |b| b.push_blob_from_read_chunked(&image, std::io::Cursor::new(data))
            )
        }

        /// Pushes `pieces`, each as its own stream item (async arm) or
        /// its own [`std::io::Read::read`] call (blocking arm, through
        /// [`PieceReader`]). This exercises `push_stream_chunks`'s
        /// aggregation with input arriving in whatever sizes `pieces`
        /// names, for example many pieces smaller than the configured
        /// `push_chunk_size`.
        ///
        /// The async arm calls [`Client::push_blob_stream`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::push_blob_from_read`].
        async fn push_blob_stream_from_pieces(
            &self,
            image: &Reference,
            pieces: Vec<Vec<u8>>,
            digest: &str,
            size: Option<u64>,
        ) -> crate::errors::Result<String> {
            let (image, digest) = (image.clone(), digest.to_string());
            dispatch!(
                self,
                |c| {
                    let stream = futures_util::stream::iter(
                        pieces
                            .clone()
                            .into_iter()
                            .map(|piece| Ok(Bytes::from(piece))),
                    );
                    c.push_blob_stream(&image, stream, &digest, size)
                },
                |b| b.push_blob_from_read(&image, PieceReader::new(pieces), &digest, size)
            )
        }

        /// The same as [`Self::push_blob_stream_from_pieces`], but
        /// through the digest-computing API.
        ///
        /// The async arm calls [`Client::push_blob_stream_chunked`]. The
        /// blocking arm calls
        /// [`crate::blocking::Client::push_blob_from_read_chunked`].
        async fn push_blob_stream_chunked_from_pieces(
            &self,
            image: &Reference,
            pieces: Vec<Vec<u8>>,
        ) -> crate::errors::Result<PushBlobStreamChunkedResponse> {
            let image = image.clone();
            dispatch!(
                self,
                |c| {
                    let stream = futures_util::stream::iter(
                        pieces
                            .clone()
                            .into_iter()
                            .map(|piece| Ok(Bytes::from(piece))),
                    );
                    c.push_blob_stream_chunked(&image, stream)
                },
                |b| b.push_blob_from_read_chunked(&image, PieceReader::new(pieces))
            )
        }

        async fn begin_push_chunked_session(
            &self,
            image: &Reference,
        ) -> crate::errors::Result<String> {
            let image = image.clone();
            dispatch!(self, |c| c.begin_push_chunked_session(&image), |b| b
                .begin_push_chunked_session(&image))
        }

        async fn push_chunk(
            &self,
            location: &str,
            image: &Reference,
            data: Vec<u8>,
            start_byte: usize,
        ) -> crate::errors::Result<(String, usize)> {
            let (location, image) = (location.to_string(), image.clone());
            dispatch!(
                self,
                |c| c.push_chunk(&location, &image, Bytes::from(data.clone()), start_byte),
                |b| b.push_chunk(&location, &image, data, start_byte)
            )
        }

        async fn end_push_chunked_session(
            &self,
            location: &str,
            image: &Reference,
            digest: &str,
        ) -> crate::errors::Result<String> {
            let (location, image, digest) =
                (location.to_string(), image.clone(), digest.to_string());
            dispatch!(
                self,
                |c| c.end_push_chunked_session(&location, &image, &digest),
                |b| b.end_push_chunked_session(&location, &image, &digest)
            )
        }

        async fn mount_blob(
            &self,
            image: &Reference,
            source: &Reference,
            digest: &str,
        ) -> crate::errors::Result<()> {
            let (image, source, digest) = (image.clone(), source.clone(), digest.to_string());
            dispatch!(self, |c| c.mount_blob(&image, &source, &digest), |b| b
                .mount_blob(&image, &source, &digest))
        }

        async fn list_tags(
            &self,
            image: &Reference,
            auth: &RegistryAuth,
            n: Option<usize>,
            last: Option<&str>,
        ) -> crate::errors::Result<TagResponse> {
            let (image, auth, last) = (image.clone(), auth.clone(), last.map(str::to_owned));
            dispatch!(
                self,
                |c| c.list_tags(&image, &auth, n, last.as_deref()),
                |b| b.list_tags(&image, &auth, n, last.as_deref())
            )
        }

        /// Builds a request through the client's `RequestBuilderWrapper`,
        /// applies `apply` to it and returns the resulting headers.
        async fn request_headers(
            &self,
            method: Method,
            url: &str,
            apply: Apply,
        ) -> anyhow::Result<HeaderMap> {
            match self {
                TestClient::Async(c) => {
                    let wrapper = RequestBuilderWrapper::from_client(c, method, url)?;
                    let wrapper = match &apply {
                        Apply::Accept(accept) => wrapper.apply_accept(accept),
                        Apply::Auth(image, op) => wrapper.apply_auth(image, *op).await?,
                    };
                    Ok(wrapper.build()?.headers().clone())
                }
                #[cfg(feature = "blocking")]
                TestClient::Blocking(client) => {
                    let inner = client.inner.clone();
                    let block_on = client.clone();
                    let url = url.to_string();
                    tokio::task::spawn_blocking(move || -> anyhow::Result<HeaderMap> {
                        block_on.block_on_for_test(async move {
                            let wrapper = RequestBuilderWrapper::from_client(&inner, method, url)?;
                            let wrapper = match &apply {
                                Apply::Accept(accept) => wrapper.apply_accept(accept),
                                Apply::Auth(image, op) => wrapper.apply_auth(image, *op).await?,
                            };
                            Ok(wrapper.build()?.headers().clone())
                        })
                    })
                    .await
                    .expect("blocking client task panicked")
                }
            }
        }
    }

    /// A `202 Accepted` response with a `Location` header, the shape a
    /// registry answers `POST` (begin upload) and `PATCH` (chunk
    /// accepted) with.
    fn chunk_accepted_response() -> http::Response<transport::Body> {
        http::Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(
                LOCATION,
                "http://registry.example/v2/repo/blobs/uploads/session",
            )
            .body(transport::Body::empty())
            .unwrap()
    }

    /// A custom transport for the chunked-push tests below. It answers
    /// `POST` and `PATCH` with `202 Accepted`, and `PUT` with
    /// `201 Created`, so a push through it reaches completion. It
    /// records the body size of every `PATCH` request it receives, in
    /// order, in the returned list.
    fn push_chunk_recording_transport() -> (
        impl Service<
                transport::Request,
                Response = transport::Response,
                Error = Infallible,
                Future: Send,
            > + Clone
            + Send
            + Sync
            + 'static,
        Arc<std::sync::Mutex<Vec<usize>>>,
    ) {
        let patch_sizes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&patch_sizes);
        let service = tower::service_fn(move |request: transport::Request| {
            let recorded = Arc::clone(&recorded);
            async move {
                let response = match *request.method() {
                    Method::PATCH => {
                        let body = transport::collect(request.into_body())
                            .await
                            .expect("failed to collect the PATCH body");
                        recorded.lock().unwrap().push(body.len());
                        chunk_accepted_response()
                    }
                    Method::POST => chunk_accepted_response(),
                    Method::PUT => http::Response::builder()
                        .status(StatusCode::CREATED)
                        .header(
                            LOCATION,
                            "http://registry.example/v2/repo/blobs/sha256:final",
                        )
                        .body(transport::Body::empty())
                        .unwrap(),
                    _ => http::Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(transport::Body::empty())
                        .unwrap(),
                };
                Ok::<_, Infallible>(response)
            }
        });
        (service, patch_sizes)
    }

    /// `push_stream_chunks` combines small or uneven input chunks into
    /// batches of `push_chunk_size` bytes, instead of sending one PATCH
    /// request per input chunk. A caller can hand it chunks this
    /// small, for example a [`std::io::Read`] with short reads, on the
    /// blocking client.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn push_stream_chunks_combines_small_input_chunks(#[case] kind: ClientKind) {
        // Ten 1-byte pieces. With a chunk size of 3, that is three
        // full 3-byte chunks, then a final 1-byte chunk, not ten
        // 1-byte PATCH requests.
        let pieces: Vec<Vec<u8>> = (0u8..10).map(|byte| vec![byte]).collect();
        let data: Vec<u8> = pieces.iter().flatten().copied().collect();
        let digest = sha256_digest(&data);

        let (service, patch_sizes) = push_chunk_recording_transport();
        let mut client = TestClient::new_with_transport(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
            service,
        )
        .await;
        client.set_push_chunk_size(3);
        let reference = Reference::try_from("registry.example/repo:latest").unwrap();

        client
            .push_blob_stream_from_pieces(&reference, pieces, &digest, None)
            .await
            .expect("failed to push the blob");

        assert_eq!(*patch_sizes.lock().unwrap(), vec![3, 3, 3, 1]);
    }

    /// The digest-computing push API gets the same aggregation as
    /// [`push_stream_chunks_combines_small_input_chunks`]. Combining
    /// small pieces into bigger PATCH bodies must not change the
    /// digest or the reported size: `on_chunk` still sees every byte,
    /// in order, just grouped differently.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn push_stream_chunks_chunked_api_combines_small_input_chunks(#[case] kind: ClientKind) {
        // Uneven pieces. With a chunk size of 4, that is two full
        // 4-byte chunks, then a final 2-byte chunk.
        let pieces: Vec<Vec<u8>> = vec![vec![0, 1], vec![2], vec![3, 4, 5, 6], vec![7, 8, 9]];
        let data: Vec<u8> = pieces.iter().flatten().copied().collect();
        let expected_digest = sha256_digest(&data);

        let (service, patch_sizes) = push_chunk_recording_transport();
        let mut client = TestClient::new_with_transport(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
            service,
        )
        .await;
        client.set_push_chunk_size(4);
        let reference = Reference::try_from("registry.example/repo:latest").unwrap();

        let response = client
            .push_blob_stream_chunked_from_pieces(&reference, pieces)
            .await
            .expect("failed to push the blob");

        assert_eq!(*patch_sizes.lock().unwrap(), vec![4, 4, 2]);
        assert_eq!(response.blob_digest, expected_digest);
        assert_eq!(response.size, data.len() as u64);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_accept(#[case] kind: ClientKind) -> anyhow::Result<()> {
        let client = TestClient::with_default_config(kind).await;
        let url = "https://example.com/some/module.wasm";

        assert_eq!(
            client
                .request_headers(Method::GET, url, Apply::Accept(&["*/*"]))
                .await?["Accept"],
            "*/*"
        );

        assert_eq!(
            client
                .request_headers(
                    Method::GET,
                    url,
                    Apply::Accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
                )
                .await?["Accept"],
            MIME_TYPES_DISTRIBUTION_MANIFEST.join(", ")
        );

        Ok(())
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_auth_no_token(#[case] kind: ClientKind) -> anyhow::Result<()> {
        let client = TestClient::with_default_config(kind).await;
        let headers = client
            .request_headers(
                Method::GET,
                "https://example.com/some/module.wasm",
                Apply::Auth(
                    Reference::try_from(HELLO_IMAGE_TAG)?,
                    RegistryOperation::Pull,
                ),
            )
            .await?;
        assert!(!headers.contains_key("Authorization"));

        Ok(())
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_auth_bearer_token(#[case] kind: ClientKind) -> anyhow::Result<()> {
        let _ = tracing_subscriber::fmt::try_init();
        let client = TestClient::with_default_config(kind).await;
        let image = Reference::try_from(HELLO_IMAGE_TAG)?;
        // The token cache only reads the JWT payload; it never verifies signatures.
        let token = "e30.e30.signature".to_string();

        // we have to have it in the stored auth so we'll get to the token cache check.
        client
            .store_auth(image.resolve_registry(), RegistryAuth::Anonymous)
            .await;

        client
            .insert_token(
                &image,
                RegistryOperation::Pull,
                RegistryTokenType::Bearer(RegistryToken::Token {
                    token: token.clone(),
                }),
            )
            .await;

        let authorization = client
            .request_headers(
                Method::GET,
                "https://webassembly.azurecr.io/v2/hello-wasm/blobs/sha256:deadbeef",
                Apply::Auth(image.clone(), RegistryOperation::Pull),
            )
            .await?[AUTHORIZATION]
            .clone();
        assert_eq!(authorization, format!("Bearer {token}"));
        assert!(authorization.is_sensitive());
        assert!(!format!("{authorization:?}").contains(&token));

        // The token must not be sent to a host other than the registry it
        // belongs to.
        let headers = client
            .request_headers(
                Method::GET,
                "https://example.com/some/module.wasm",
                Apply::Auth(image, RegistryOperation::Pull),
            )
            .await?;
        assert!(!headers.contains_key("Authorization"));

        Ok(())
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_apply_auth_basic_not_forwarded_cross_host(
        #[case] kind: ClientKind,
    ) -> anyhow::Result<()> {
        let client = TestClient::with_default_config(kind).await;
        let image = Reference::try_from(HELLO_IMAGE_TAG)?;
        client
            .store_auth(
                image.resolve_registry(),
                RegistryAuth::Basic("user".to_string(), "pass".to_string()),
            )
            .await;
        client
            .insert_token(
                &image,
                RegistryOperation::Push,
                RegistryTokenType::Basic("user".to_string(), "pass".to_string()),
            )
            .await;

        let headers = client
            .request_headers(
                Method::PATCH,
                "https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
                Apply::Auth(image.clone(), RegistryOperation::Push),
            )
            .await?;
        let authorization = &headers[AUTHORIZATION];
        assert!(authorization.is_sensitive());
        assert!(!format!("{authorization:?}").contains("pass"));

        let headers = client
            .request_headers(
                Method::PATCH,
                "https://elsewhere.example.com/upload/abc",
                Apply::Auth(image, RegistryOperation::Push),
            )
            .await?;
        assert!(!headers.contains_key("Authorization"));

        Ok(())
    }

    #[rstest]
    #[case::registry("https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::explicit_default_port(
        "https://webassembly.azurecr.io:443/v2/hello-wasm/blobs/uploads/abc",
        true
    )]
    #[case::another_port(
        "https://webassembly.azurecr.io:8443/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    #[case::another_host("https://elsewhere.example.com/v2/hello-wasm/blobs/uploads/abc", false)]
    #[case::subdomain(
        "https://evil.webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    #[case::downgraded_to_http(
        "http://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    fn test_targets_credential_registry(#[case] location: &str, #[case] expected: bool) {
        let image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let location = Url::parse(location).expect("failed to parse location");

        assert_eq!(
            ClientConfig::default()
                .targets_credential_registry(&location, &image)
                .expect("failed to compare the location with the registry"),
            expected
        );
    }

    #[test]
    fn token_realm_trust_is_scoped_to_the_registry_and_uses_exact_origins() {
        let config = ClientConfig {
            protocol: ClientProtocol::HttpsExcept(vec!["local.example:5000".into()]),
            trusted_token_origins: HashMap::from([(
                "registry.example".into(),
                vec!["https://accounts.example:8443".parse().unwrap()],
            )]),
            ..Default::default()
        };
        let docker_hub: Reference = "busybox:latest".parse().unwrap();
        for (registry, realm, allowed) in [
            (
                docker_hub.resolve_registry(),
                "https://auth.docker.io/token",
                true,
            ),
            ("registry-1.docker.io", "https://auth.docker.io/token", true),
            ("index.docker.io:444", "https://auth.docker.io/token", false),
            ("registry.example", "https://auth.docker.io/token", false),
            (
                "registry.example",
                "https://REGISTRY.example:443/token",
                true,
            ),
            (
                "registry.example",
                "https://accounts.example:8443/token",
                true,
            ),
            ("registry.example", "https://accounts.example/token", false),
            (
                "other.example",
                "https://accounts.example:8443/token",
                false,
            ),
            (
                "local.example:5000",
                "http://local.example:5000/token",
                true,
            ),
            (
                "local.example:5000",
                "http://local.example:5001/token",
                false,
            ),
        ] {
            assert_eq!(
                config.token_realm(registry, realm).is_ok(),
                allowed,
                "{registry}: {realm}"
            );
        }
    }

    #[rstest]
    #[case::mirror("https://docker.mirror.io/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::upstream_registry(
        "https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
        false
    )]
    fn test_targets_credential_registry_with_mirror(
        #[case] location: &str,
        #[case] expected: bool,
    ) {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        image.set_mirror_registry("docker.mirror.io".to_owned());
        let location = Url::parse(location).expect("failed to parse location");

        assert_eq!(
            ClientConfig::default()
                .targets_credential_registry(&location, &image)
                .expect("failed to compare the location with the registry"),
            expected
        );
    }

    #[rstest]
    #[case::http_registry("http://localhost:5000/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::upgraded_to_https("https://localhost:5000/v2/hello-wasm/blobs/uploads/abc", true)]
    #[case::another_port("http://localhost:5001/v2/hello-wasm/blobs/uploads/abc", false)]
    fn test_targets_credential_registry_plain_http(#[case] location: &str, #[case] expected: bool) {
        let image =
            Reference::try_from("localhost:5000/hello-wasm:v1").expect("failed to parse reference");
        let config = ClientConfig {
            protocol: ClientProtocol::Http,
            ..Default::default()
        };
        let location = Url::parse(location).expect("failed to parse location");

        assert_eq!(
            config
                .targets_credential_registry(&location, &image)
                .expect("failed to compare the location with the registry"),
            expected
        );
    }

    #[test]
    fn test_to_v2_blob_url() {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let c = ClientConfig::default();

        assert_eq!(
            c.to_v2_blob_url(&image, "sha256:deadbeef"),
            "https://webassembly.azurecr.io/v2/hello-wasm/blobs/sha256:deadbeef"
        );

        image.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(
            c.to_v2_blob_url(&image, "sha256:deadbeef"),
            "https://docker.mirror.io/v2/hello-wasm/blobs/sha256:deadbeef?ns=webassembly.azurecr.io"
        );
    }

    #[rstest(image, expected_uri, expected_mirror_uri,
        case(HELLO_IMAGE_NO_TAG, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/latest", "https://docker.mirror.io/v2/hello-wasm/manifests/latest?ns=webassembly.azurecr.io"), // TODO: confirm this is the right translation when no tag
        case(HELLO_IMAGE_TAG, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/v1", "https://docker.mirror.io/v2/hello-wasm/manifests/v1?ns=webassembly.azurecr.io"),
        case(HELLO_IMAGE_DIGEST, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7", "https://docker.mirror.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7?ns=webassembly.azurecr.io"),
        case(HELLO_IMAGE_TAG_AND_DIGEST, "https://webassembly.azurecr.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7", "https://docker.mirror.io/v2/hello-wasm/manifests/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7?ns=webassembly.azurecr.io"),
    )]
    fn test_to_v2_manifest(image: &str, expected_uri: &str, expected_mirror_uri: &str) {
        let mut reference = Reference::try_from(image).expect("failed to parse reference");
        let c = ClientConfig::default();
        assert_eq!(c.to_v2_manifest_url(&reference), expected_uri);

        reference.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(c.to_v2_manifest_url(&reference), expected_mirror_uri);
    }

    #[test]
    fn test_to_v2_blob_upload_url() {
        let image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let blob_url = ClientConfig::default().to_v2_blob_upload_url(&image);

        assert_eq!(
            blob_url,
            "https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/"
        )
    }

    #[test]
    fn test_to_list_tags_url() {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let c = ClientConfig::default();

        assert_eq!(
            c.to_list_tags_url(&image),
            "https://webassembly.azurecr.io/v2/hello-wasm/tags/list"
        );

        image.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(
            c.to_list_tags_url(&image),
            "https://docker.mirror.io/v2/hello-wasm/tags/list?ns=webassembly.azurecr.io"
        );
    }

    #[test]
    fn test_to_catalog_url() {
        let mut image = Reference::try_from(HELLO_IMAGE_TAG).expect("failed to parse reference");
        let c = ClientConfig::default();

        assert_eq!(
            c.to_catalog_url(&image),
            "https://webassembly.azurecr.io/v2/_catalog"
        );

        image.set_mirror_registry("docker.mirror.io".to_owned());
        assert_eq!(
            c.to_catalog_url(&image),
            "https://docker.mirror.io/v2/_catalog"
        );
    }

    #[test]
    fn test_to_v2_referrers_url() {
        let image = Reference::try_from(HELLO_IMAGE_DIGEST).expect("failed to parse reference");
        let c = ClientConfig::default();

        // No filter: no query string.
        assert_eq!(
            c.to_v2_referrers_url(&image, None).unwrap(),
            "https://webassembly.azurecr.io/v2/hello-wasm/referrers/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7"
        );

        // With filter: the artifactType value is percent-encoded. The `+` in `+json`
        // media types must become `%2B`, otherwise standard query-string decoding turns
        // it into a space and the registry filter matches nothing.
        assert_eq!(
            c.to_v2_referrers_url(&image, Some("application/spdx+json")).unwrap(),
            "https://webassembly.azurecr.io/v2/hello-wasm/referrers/sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7?artifactType=application%2Fspdx%2Bjson"
        );
    }

    #[test]
    fn manifest_url_generation_respects_http_protocol() {
        let c = ClientConfig {
            protocol: ClientProtocol::Http,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello:v1".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://webassembly.azurecr.io/v2/hello/manifests/v1",
            c.to_v2_manifest_url(&reference)
        );
    }

    #[test]
    fn blob_url_generation_respects_http_protocol() {
        let c = ClientConfig {
            protocol: ClientProtocol::Http,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://webassembly.azurecr.io/v2/hello/blobs/sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            c.to_v2_blob_url(&reference, reference.digest().unwrap())
        );
    }

    #[test]
    fn manifest_url_generation_uses_https_if_not_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello:v1".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "https://webassembly.azurecr.io/v2/hello/manifests/v1",
            c.to_v2_manifest_url(&reference)
        );
    }

    #[test]
    fn manifest_url_generation_uses_http_if_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("oci.registry.local/hello:v1".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://oci.registry.local/v2/hello/manifests/v1",
            c.to_v2_manifest_url(&reference)
        );
    }

    #[test]
    fn blob_url_generation_uses_https_if_not_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("webassembly.azurecr.io/hello@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "https://webassembly.azurecr.io/v2/hello/blobs/sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            c.to_v2_blob_url(&reference, reference.digest().unwrap())
        );
    }

    #[test]
    fn blob_url_generation_uses_http_if_on_exception_list() {
        let insecure_registries = vec!["localhost".to_owned(), "oci.registry.local".to_owned()];
        let protocol = ClientProtocol::HttpsExcept(insecure_registries);
        let c = ClientConfig {
            protocol,
            ..Default::default()
        };
        let reference = Reference::try_from("oci.registry.local/hello@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned())
            .expect("Could not parse reference");
        assert_eq!(
            "http://oci.registry.local/v2/hello/blobs/sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            c.to_v2_blob_url(&reference, reference.digest().unwrap())
        );
    }

    #[test]
    fn can_generate_valid_digest() {
        let bytes = b"hellobytes";
        let hash = sha256_digest(bytes);

        let combination = vec![b"hello".to_vec(), b"bytes".to_vec()];
        let combination_hash =
            sha256_digest(&combination.into_iter().flatten().collect::<Vec<u8>>());

        assert_eq!(
            hash,
            "sha256:fdbd95aafcbc814a2600fcc54c1e1706f52d2f9bf45cf53254f25bcd7599ce99"
        );
        assert_eq!(
            combination_hash,
            "sha256:fdbd95aafcbc814a2600fcc54c1e1706f52d2f9bf45cf53254f25bcd7599ce99"
        );
    }

    #[test]
    fn test_registry_token_deserialize() {
        // 'token' field, standalone
        let text = r#"{"token": "abc"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // 'access_token' field, standalone
        let text = r#"{"access_token": "xyz"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "xyz");

        // both 'token' and 'access_token' fields, 'token' field takes precedence
        let text = r#"{"access_token": "xyz", "token": "abc"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // both 'token' and 'access_token' fields, 'token' field takes precedence (reverse order)
        let text = r#"{"token": "abc", "access_token": "xyz"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // non-string fields do not break parsing
        let text = r#"{"aaa": 300, "access_token": "xyz", "token": "abc", "zzz": 600}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());

        // Note: tokens should always be strings. The next two tests ensure that if one field
        // is invalid (integer), then parse can still succeed if the other field is a string.
        //
        // numeric 'access_token' field, but string 'token' field does not in parse error
        let text = r#"{"access_token": 300, "token": "abc"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "abc");

        // numeric 'token' field, but string 'accesss_token' field does not in parse error
        let text = r#"{"access_token": "xyz", "token": 300}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_ok());
        let rt = res.unwrap();
        assert_eq!(rt.token(), "xyz");

        // numeric 'token' field results in parse error
        let text = r#"{"token": 300}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // numeric 'access_token' field results in parse error
        let text = r#"{"access_token": 300}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // object 'token' field results in parse error
        let text = r#"{"token": {"some": "thing"}}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // object 'access_token' field results in parse error
        let text = r#"{"access_token": {"some": "thing"}}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // missing fields results in parse error
        let text = r#"{"some": "thing"}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // bad JSON results in parse error
        let text = r#"{"token": "abc""#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());

        // worse JSON results in parse error
        let text = r#"_ _ _ kjbwef??98{9898 }} }}"#;
        let res: Result<RegistryToken, serde_json::Error> = serde_json::from_str(text);
        assert!(res.is_err());
    }

    fn check_auth_token(token: &str) {
        // We test that the token is longer than a minimal hash.
        assert!(token.len() > 64);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_auth(#[case] kind: ClientKind) {
        let _ = tracing_subscriber::fmt::try_init();
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            let token = c
                .auth(
                    &reference,
                    &RegistryAuth::Anonymous,
                    RegistryOperation::Pull,
                )
                .await
                .expect("result from auth request");

            assert!(token.is_some());
            check_auth_token(token.unwrap().as_ref());

            let tok = c
                .cached_token(&reference, RegistryOperation::Pull)
                .await
                .expect("token is available");
            // We test that the token is longer than a minimal hash.
            if let RegistryTokenType::Bearer(tok) = tok {
                check_auth_token(tok.token());
            } else {
                panic!("Unexpeted Basic Auth Token");
            }
        }
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_list_tags(#[case] kind: ClientKind) {
        let test_container = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");
        let auth =
            RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

        let client = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        client
            .auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _digest) = client
            .pull_image_manifest_stored_auth(&image)
            .await
            .expect("failed to pull manifest");

        let image_data = client
            .pull(&image, &auth, vec![manifest::WASM_LAYER_MEDIA_TYPE])
            .await
            .expect("failed to pull image");

        for i in 0..=3 {
            let push_image: Reference = format!("localhost:{port}/hello-wasm:1.0.{i}")
                .parse()
                .unwrap();
            client
                .auth(&push_image, &auth, RegistryOperation::Push)
                .await
                .expect("authenticated");
            client
                .push(
                    &push_image,
                    &image_data.layers,
                    image_data.config.clone(),
                    &auth,
                    Some(manifest.clone()),
                )
                .await
                .expect("Failed to push Image");
        }

        let image: Reference = format!("localhost:{port}/hello-wasm:1.0.1")
            .parse()
            .unwrap();
        let response = client
            .list_tags(&image, &RegistryAuth::Anonymous, Some(2), Some("1.0.1"))
            .await
            .expect("Cannot list Tags");
        assert_eq!(response.tags, vec!["1.0.2", "1.0.3"])
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_catalog(#[case] kind: ClientKind) {
        let test_container = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");
        let auth =
            RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

        let client = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        client
            .auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _digest) = client
            .pull_image_manifest_stored_auth(&image)
            .await
            .expect("failed to pull manifest");

        let image_data = client
            .pull(&image, &auth, vec![manifest::WASM_LAYER_MEDIA_TYPE])
            .await
            .expect("failed to pull image");

        // Push to two different repositories
        for repo in &["hello-catalog-a", "hello-catalog-b"] {
            let push_image: Reference = format!("localhost:{port}/{repo}:latest").parse().unwrap();
            client
                .auth(&push_image, &auth, RegistryOperation::Push)
                .await
                .expect("authenticated");
            client
                .push(
                    &push_image,
                    &image_data.layers,
                    image_data.config.clone(),
                    &auth,
                    Some(manifest.clone()),
                )
                .await
                .expect("Failed to push Image");
        }

        // Use any valid reference for the same registry to call catalog
        let catalog_ref: Reference = format!("localhost:{port}/hello-catalog-a:latest")
            .parse()
            .unwrap();
        let response = client
            .catalog(&catalog_ref, &RegistryAuth::Anonymous, None, None)
            .await
            .expect("Cannot list catalog");
        assert!(response
            .repositories
            .contains(&"hello-catalog-a".to_string()));
        assert!(response
            .repositories
            .contains(&"hello-catalog-b".to_string()));

        // Test pagination: request 1 result at a time
        let page1 = client
            .catalog(&catalog_ref, &RegistryAuth::Anonymous, Some(1), None)
            .await
            .expect("Cannot list catalog page 1");
        assert_eq!(page1.repositories.len(), 1);

        let page2 = client
            .catalog(
                &catalog_ref,
                &RegistryAuth::Anonymous,
                Some(1),
                Some(&page1.repositories[0]),
            )
            .await
            .expect("Cannot list catalog page 2");
        assert_eq!(page2.repositories.len(), 1);
        assert_ne!(page1.repositories[0], page2.repositories[0]);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_manifest_private(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            // Currently, pull_manifest does not perform Authz, so this will fail.
            let c = TestClient::with_default_config(kind).await;
            c.pull_image_manifest_stored_auth(&reference)
                .await
                .expect_err("pull manifest should fail");

            // But this should pass
            let c = TestClient::with_default_config(kind).await;
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                .pull_image_manifest_stored_auth(&reference)
                .await
                .expect("pull manifest should not fail");

            // The test on the manifest checks all fields. This is just a brief sanity check.
            assert_eq!(manifest.schema_version, 2);
            assert!(!manifest.layers.is_empty());
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_manifest_public(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            let (manifest, _) = c
                .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest should not fail");

            // The test on the manifest checks all fields. This is just a brief sanity check.
            assert_eq!(manifest.schema_version, 2);
            assert!(!manifest.layers.is_empty());
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn pull_manifest_and_config_public(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            let (manifest, _, config) = c
                .pull_manifest_and_config(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest and config should not fail");

            // The test on the manifest checks all fields. This is just a brief sanity check.
            assert_eq!(manifest.schema_version, 2);
            assert!(!manifest.layers.is_empty());
            assert!(!config.is_empty());
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_fetch_digest(#[case] kind: ClientKind) {
        let c = TestClient::with_default_config(kind).await;

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.fetch_manifest_digest(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest should not fail");

            // This should pass
            let reference = Reference::try_from(image).expect("failed to parse reference");
            let c = TestClient::with_default_config(kind).await;
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let digest = c
                .fetch_manifest_digest(&reference, &RegistryAuth::Anonymous)
                .await
                .expect("pull manifest should not fail");

            assert_eq!(
                digest,
                "sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7"
            );
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_blob(#[case] kind: ClientKind) {
        let c = TestClient::with_default_config(kind).await;

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                .pull_image_manifest_stored_auth(&reference)
                .await
                .expect("failed to pull manifest");

            // Pull one specific layer
            let layer0 = &manifest.layers[0];

            // This call likes to flake, so we try it at least 5 times
            let mut file = None;
            let mut last_error = None;
            for i in 1..6 {
                match c.pull_blob(&reference, layer0).await {
                    Ok(data) => {
                        file = Some(data);
                        last_error = None;
                        break;
                    }
                    Err(e) => {
                        println!(
                            "Got error on pull_blob call attempt {i}. Will retry in 1s: {e:?}"
                        );
                        last_error.replace(e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    }
                }
            }

            if let Some(e) = last_error {
                panic!("Unable to pull layer: {e:?}");
            }

            // The manifest says how many bytes we should expect.
            assert_eq!(file.expect("layer was pulled").len(), layer0.size as usize);
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_blob_stream(#[case] kind: ClientKind) {
        let c = TestClient::with_default_config(kind).await;

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                .pull_image_manifest_stored_auth(&reference)
                .await
                .expect("failed to pull manifest");

            // Pull one specific layer
            let layer0 = &manifest.layers[0];

            let (file, content_length) = c
                .pull_blob_stream(&reference, layer0)
                .await
                .expect("failed to pull blob stream");

            assert_eq!(content_length, Some(layer0.size as u64));

            // The manifest says how many bytes we should expect.
            assert_eq!(file.len(), layer0.size as usize);
        }
    }

    #[tokio::test]
    async fn test_pull_blob_stream_partial() {
        let c = Client::default();

        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            c.auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("authenticated");
            let (manifest, _) = c
                ._pull_image_manifest(&reference)
                .await
                .expect("failed to pull manifest");

            // Pull part of one specific layer
            let mut partial_file: Vec<u8> = Vec::new();
            let layer0 = &manifest.layers[0];
            let (offset, length) = (10, 6);

            let partial_response = c
                .pull_blob_stream_partial(&reference, layer0, offset, Some(length))
                .await
                .expect("failed to pull blob stream");
            let full_response = c
                .pull_blob_stream_partial(&reference, layer0, 0, Some(layer0.size as u64))
                .await
                .expect("failed to pull blob stream");

            let layer_stream_partial = match partial_response {
                BlobResponse::Full(_stream) => panic!("expected partial response"),
                BlobResponse::Partial(stream) => stream,
            };
            assert_eq!(layer_stream_partial.content_length, Some(length));
            AsyncReadExt::read_to_end(
                &mut StreamReader::new(layer_stream_partial.stream),
                &mut partial_file,
            )
            .await
            .unwrap();

            // Also pull the full layer into a separate file to compare with the partial.
            let mut full_file: Vec<u8> = Vec::new();
            let layer_stream_full = match full_response {
                BlobResponse::Full(_stream) => panic!("expected partial response"),
                BlobResponse::Partial(stream) => stream,
            };
            assert_eq!(layer_stream_full.content_length, Some(layer0.size as u64));
            AsyncReadExt::read_to_end(
                &mut StreamReader::new(layer_stream_full.stream),
                &mut full_file,
            )
            .await
            .unwrap();

            // The partial read length says how many bytes we should expect.
            assert_eq!(partial_file.len(), length as usize);
            // The manifest says how many bytes we should expect on a full read.
            assert_eq!(full_file.len(), layer0.size as usize);
            // Check that the partial read retrieved the correct bytes.
            let end: usize = (offset + length) as usize;
            assert_eq!(partial_file, full_file[offset as usize..end]);
        }
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");

            // This call likes to flake, so we try it at least 5 times
            let mut last_error = None;
            let mut image_data = None;
            for i in 1..6 {
                match TestClient::with_default_config(kind)
                    .await
                    .pull(
                        &reference,
                        &RegistryAuth::Anonymous,
                        vec![manifest::WASM_LAYER_MEDIA_TYPE],
                    )
                    .await
                {
                    Ok(data) => {
                        image_data = Some(data);
                        last_error = None;
                        break;
                    }
                    Err(e) => {
                        println!("Got error on pull call attempt {i}. Will retry in 1s: {e:?}");
                        last_error.replace(e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    }
                }
            }

            if let Some(e) = last_error {
                panic!("Unable to pull layer: {e:?}");
            }

            assert!(image_data.is_some());
            let image_data = image_data.unwrap();
            assert!(!image_data.layers.is_empty());
            assert!(image_data.digest.is_some());
        }
    }

    /// Attempting to pull an image without any layer validation should fail.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_without_layer_validation(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            assert!(TestClient::with_default_config(kind)
                .await
                .pull(&reference, &RegistryAuth::Anonymous, vec![],)
                .await
                .is_err());
        }
    }

    /// Attempting to pull an image with the wrong list of layer validations should fail.
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_wrong_layer_validation(#[case] kind: ClientKind) {
        for &image in TEST_IMAGES {
            let reference = Reference::try_from(image).expect("failed to parse reference");
            assert!(TestClient::with_default_config(kind)
                .await
                .pull(&reference, &RegistryAuth::Anonymous, vec!["text/plain"],)
                .await
                .is_err());
        }
    }

    // This is the latest build of distribution/distribution from the `main` branch
    // Until distribution v3 is relased, this is the only way to have this fix
    // https://github.com/distribution/distribution/pull/3143
    //
    // We require this fix only when testing the capability to list tags
    #[cfg(feature = "test-registry")]
    fn registry_image_edge() -> GenericImage {
        GenericImage::new("distribution/distribution", "edge")
            .with_wait_for(WaitFor::message_on_stderr("listening on "))
    }

    #[cfg(feature = "test-registry")]
    fn registry_image() -> GenericImage {
        GenericImage::new("docker.io/library/registry", "2")
            .with_wait_for(WaitFor::message_on_stderr("listening on "))
    }

    #[cfg(feature = "test-registry")]
    fn registry_image_basic_auth() -> ContainerRequest<GenericImage> {
        GenericImage::new("docker.io/library/registry", "2")
            .with_wait_for(WaitFor::message_on_stderr("listening on "))
            .with_env_var("REGISTRY_AUTH", "htpasswd")
            .with_env_var("REGISTRY_AUTH_HTPASSWD_REALM", "Registry Realm")
            .with_env_var("REGISTRY_AUTH_HTPASSWD_PATH", "/auth/htpasswd")
            .with_copy_to(
                CopyTargetOptions::new("/auth/htpasswd").with_mode(0o644),
                HTPASSWD.as_bytes().to_vec(),
            )
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn can_push_chunk(#[case] kind: ClientKind) {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
        )
        .await;
        let url = format!("localhost:{port}/hello-wasm:v1");
        let image: Reference = url.parse().unwrap();

        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Push)
            .await
            .expect("result from auth request");

        let location = c
            .begin_push_chunked_session(&image)
            .await
            .expect("failed to begin push session");

        let image_data = b"iamawebassemblymodule".to_vec();
        let (next_location, next_byte) = c
            .push_chunk(&location, &image, image_data.clone(), 0)
            .await
            .expect("failed to push layer");

        // Location should include original URL with at session ID appended
        assert!(next_location.len() >= url.len() + "6987887f-0196-45ee-91a1-2dfad901bea0".len());
        assert_eq!(next_byte, image_data.len());

        let layer_location = c
            .end_push_chunked_session(&next_location, &image, &sha256_digest(&image_data))
            .await
            .expect("failed to end push session");

        assert_eq!(layer_location, format!("http://localhost:{port}/v2/hello-wasm/blobs/sha256:6165c4ad43c0803798b6f2e49d6348c915d52c999a5f890846cee77ea65d230b"));
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn can_push_multiple_chunks(#[case] kind: ClientKind) {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let mut c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::Http,
                ..Default::default()
            },
        )
        .await;
        // set a super small chunk size - done to force multiple pushes
        c.set_push_chunk_size(3);
        let url = format!("localhost:{port}/hello-wasm:v1");
        let image: Reference = url.parse().unwrap();

        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Push)
            .await
            .expect("result from auth request");

        let image_data: Vec<u8> =
            b"i am a big webassembly mode that needs chunked uploads".to_vec();
        let image_digest = sha256_digest(&image_data);

        let location = c
            .push_blob_chunked(&image, image_data, &image_digest)
            .await
            .expect("failed to begin push session");

        assert_eq!(
            location,
            format!("http://localhost:{port}/v2/hello-wasm/blobs/{image_digest}")
        );
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_image_roundtrip_anon_auth(#[case] kind: ClientKind) {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");

        test_image_roundtrip(kind, &RegistryAuth::Anonymous, &test_container).await;
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_image_roundtrip_basic_auth(#[case] kind: ClientKind) {
        let image = registry_image_basic_auth();
        let test_container = image.start().await.expect("cannot registry container");

        let auth =
            RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

        test_image_roundtrip(kind, &auth, &test_container).await;
    }

    #[cfg(feature = "test-registry")]
    async fn test_image_roundtrip(
        kind: ClientKind,
        registry_auth: &RegistryAuth,
        test_container: &testcontainers::ContainerAsync<GenericImage>,
    ) {
        let _ = tracing_subscriber::fmt::try_init();
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        // pulling webassembly.azurecr.io/hello-wasm:v1
        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _digest) = c
            .pull_image_manifest_stored_auth(&image)
            .await
            .expect("failed to pull manifest");

        let image_data = c
            .pull(&image, registry_auth, vec![manifest::WASM_LAYER_MEDIA_TYPE])
            .await
            .expect("failed to pull image");

        let push_image: Reference = format!("localhost:{port}/hello-wasm:v1").parse().unwrap();
        c.auth(&push_image, registry_auth, RegistryOperation::Push)
            .await
            .expect("authenticated");

        let push_response = c
            .push(
                &push_image,
                &image_data.layers,
                image_data.config.clone(),
                registry_auth,
                Some(manifest.clone()),
            )
            .await
            .expect("failed to push image");

        let pulled_image_data = c
            .pull(
                &push_image,
                registry_auth,
                vec![manifest::WASM_LAYER_MEDIA_TYPE],
            )
            .await
            .expect("failed to pull pushed image");

        let (pulled_manifest, pulled_manifest_digest) = c
            .pull_image_manifest_stored_auth(&push_image)
            .await
            .expect("failed to pull pushed image manifest");

        // The digest computed locally at push time must match the digest the registry reports
        // for the same manifest: https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md#pushing-manifests
        assert_eq!(push_response.manifest_digest, pulled_manifest_digest);

        assert!(image_data.layers.len() == 1);
        assert!(pulled_image_data.layers.len() == 1);
        assert_eq!(
            image_data.layers[0].data.len(),
            pulled_image_data.layers[0].data.len()
        );
        assert_eq!(image_data.layers[0].data, pulled_image_data.layers[0].data);

        assert_eq!(manifest.media_type, pulled_manifest.media_type);
        assert_eq!(manifest.schema_version, pulled_manifest.schema_version);
        assert_eq!(manifest.config.digest, pulled_manifest.config.digest);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_raw_manifest_digest(#[case] kind: ClientKind) {
        let _ = tracing_subscriber::fmt::try_init();

        let c = TestClient::with_default_config(kind).await;

        // pulling webassembly.azurecr.io/hello-wasm:v1@sha256:51d9b231d5129e3ffc267c9d455c49d789bf3167b611a07ab6e4b3304c96b0e7
        let image: Reference = HELLO_IMAGE_TAG_AND_DIGEST.parse().unwrap();
        c.auth(&image, &RegistryAuth::Anonymous, RegistryOperation::Pull)
            .await
            .expect("cannot authenticate against registry for pull operation");

        let (manifest, _) = c
            .pull_manifest_raw(
                &image,
                &RegistryAuth::Anonymous,
                MIME_TYPES_DISTRIBUTION_MANIFEST,
            )
            .await
            .expect("failed to pull manifest");

        // Compute the digest of the returned manifest text.
        let digest = sha2::Sha256::digest(manifest);
        let hex = format!("sha256:{}", hex::encode(digest));

        // Validate that the computed digest and the digest in the pulled reference match.
        assert_eq!(image.digest().unwrap(), hex);
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_mount(#[case] kind: ClientKind) {
        // initialize the registry
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", port)]),
                ..Default::default()
            },
        )
        .await;

        // Create a dummy layer and push it to `layer-repository`
        let layer_reference: Reference = format!("localhost:{port}/layer-repository")
            .parse()
            .unwrap();
        let layer_data = vec![1u8, 2, 3, 4];
        let layer = OciDescriptor {
            digest: sha256_digest(&layer_data),
            ..Default::default()
        };
        c.push_blob(&layer_reference, layer_data.clone(), &layer.digest)
            .await
            .expect("Failed to push");

        // Mount the layer at `image-repository`
        let image_reference: Reference = format!("localhost:{port}/image-repository")
            .parse()
            .unwrap();
        c.mount_blob(&image_reference, &layer_reference, &layer.digest)
            .await
            .expect("Failed to mount");

        // Pull the layer from `image-repository`
        let buf = c
            .pull_blob(&image_reference, &layer)
            .await
            .expect("Failed to pull");

        assert_eq!(layer_data, buf);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_platform_resolution(#[case] kind: ClientKind) {
        // test that we get an error when we pull a manifest list
        let reference = Reference::try_from(DOCKER_IO_IMAGE).expect("failed to parse reference");
        let mut c = TestClient::new(
            kind,
            ClientConfig {
                platform_resolver: None,
                ..Default::default()
            },
        )
        .await;
        let err = c
            .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
            .await
            .unwrap_err();
        assert_eq!(
            format!("{err}"),
            "Received Image Index/Manifest List, but platform_resolver was not defined on the client config. Consider setting platform_resolver"
        );

        c = TestClient::new(
            kind,
            ClientConfig {
                platform_resolver: Some(Box::new(linux_amd64_resolver)),
                ..Default::default()
            },
        )
        .await;
        let (_manifest, digest) = c
            .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
            .await
            .expect("Couldn't pull manifest");
        assert_eq!(
            digest,
            "sha256:f54a58bc1aac5ea1a25d796ae155dc228b3f0e11d046ae276b39c4bf2f13d8c4"
        );
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_pull_ghcr_io(#[case] kind: ClientKind) {
        let reference = Reference::try_from(GHCR_IO_IMAGE).expect("failed to parse reference");
        let c = TestClient::with_default_config(kind).await;
        let (manifest, _manifest_str) = c
            .pull_image_manifest(&reference, &RegistryAuth::Anonymous)
            .await
            .unwrap();
        assert_eq!(manifest.config.media_type, manifest::WASM_CONFIG_MEDIA_TYPE);
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_list_all_tags_ghcr_io(#[case] kind: ClientKind) {
        const MAX_TAGS_PER_LIST: usize = 100;
        const MAX_TAG_REQUESTS: usize = 10;

        let reference = Reference::try_from(GHCR_IO_IMAGE).expect("failed to parse reference");
        let c = TestClient::with_default_config(kind).await;

        // When listing beyond the last tag in the repository, ghcr.io has been observed to emit
        // a JSON `null` for the "tags" field rather than an empty array. This must be handled
        // to paginate through tags using the `last` parameter.
        let mut last_tag = None;
        for _ in 0..MAX_TAG_REQUESTS {
            let mut response = c
                .list_tags(
                    &reference,
                    &RegistryAuth::Anonymous,
                    Some(MAX_TAGS_PER_LIST),
                    last_tag.as_deref(),
                )
                .await
                .expect("failed to list tags in registry");

            if let Some(tag) = response.tags.pop() {
                last_tag = Some(tag);
            } else {
                return;
            }
        }

        panic!("failed to list all tags for {GHCR_IO_IMAGE} in {MAX_TAG_REQUESTS} requests");
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[ignore]
    async fn test_roundtrip_multiple_layers(#[case] kind: ClientKind) {
        let _ = tracing_subscriber::fmt::try_init();
        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec!["oci.registry.local".to_string()]),
                ..Default::default()
            },
        )
        .await;
        let src_image = Reference::try_from("registry:2.7.1").expect("failed to parse reference");
        let dest_image = Reference::try_from("oci.registry.local/registry:roundtrip-test")
            .expect("failed to parse reference");

        let image = c
            .pull(
                &src_image,
                &RegistryAuth::Anonymous,
                vec![IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE],
            )
            .await
            .expect("Failed to pull manifest");
        assert!(image.layers.len() > 1);

        let ImageData {
            layers,
            config,
            manifest,
            ..
        } = image;
        c.push(
            &dest_image,
            &layers,
            config,
            &RegistryAuth::Anonymous,
            manifest,
        )
        .await
        .expect("Failed to pull manifest");

        c.pull_image_manifest(&dest_image, &RegistryAuth::Anonymous)
            .await
            .expect("Failed to pull manifest");
    }

    #[tokio::test]
    async fn test_hashable_image_layer() {
        use itertools::Itertools;

        // First two should be identical; others differ
        let image_layers = Vec::from([
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("0".to_owned(), "1".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("2".to_owned(), "3".to_owned()),
                    ("0".to_owned(), "1".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "different_media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("0".to_owned(), "1".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("0".to_owned(), "1".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
            ImageLayer {
                data: Bytes::from_static(&[0, 1, 2, 3]),
                media_type: "media_type".to_owned(),
                annotations: Some(BTreeMap::from([
                    ("1".to_owned(), "0".to_owned()),
                    ("2".to_owned(), "3".to_owned()),
                ])),
            },
        ]);

        assert_eq!(
            &image_layers[0], &image_layers[1],
            "image_layers[0] should equal image_layers[1]"
        );
        assert_ne!(
            &image_layers[0], &image_layers[2],
            "image_layers[0] should not equal image_layers[2]"
        );
        assert_ne!(
            &image_layers[0], &image_layers[3],
            "image_layers[0] should not equal image_layers[3]"
        );
        assert_ne!(
            &image_layers[0], &image_layers[4],
            "image_layers[0] should not equal image_layers[4]"
        );
        assert_ne!(
            &image_layers[2], &image_layers[3],
            "image_layers[2] should not equal image_layers[3]"
        );
        assert_ne!(
            &image_layers[2], &image_layers[4],
            "image_layers[2] should not equal image_layers[4]"
        );
        assert_ne!(
            &image_layers[3], &image_layers[4],
            "image_layers[3] should not equal image_layers[4]"
        );

        let deduped: Vec<ImageLayer> = image_layers.clone().into_iter().unique().collect();
        assert_eq!(
            image_layers.len() - 1,
            deduped.len(),
            "after deduplication, there should be one less image layer"
        );
    }

    #[cfg(feature = "test-registry")]
    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    async fn test_blob_exists(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let client = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                ..Default::default()
            },
        )
        .await;

        let reference = Reference::try_from(format!("localhost:{server_port}/empty"))
            .expect("failed to parse reference");

        assert!(!client
            .blob_exists(&reference, EMPTY_JSON_DIGEST)
            .await
            .expect("failed to check blob existence"));
        client
            .push_blob(
                &reference,
                EMPTY_JSON_BLOB.as_bytes().to_vec(),
                EMPTY_JSON_DIGEST,
            )
            .await
            .expect("failed to push empty json blob");
        assert!(client
            .blob_exists(&reference, EMPTY_JSON_DIGEST)
            .await
            .expect("failed to check blob existence"));
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream(
        #[case] kind: ClientKind,
        #[values(false, true)] use_monolithic_push: bool,
    ) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let mut c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                use_monolithic_push,
                ..Default::default()
            },
        )
        .await;
        c.set_push_chunk_size(253);

        // hash for a byte array counting 16 times from 0 to 255 ([0, 1, 2, ..., 255] * 16)
        let data_hash = "sha256:c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193";
        let repeat = 16usize;
        let block: Vec<u8> = (0u8..=255).collect();
        let size = Some((repeat * block.len()) as u64);

        let reference = Reference::try_from(format!("localhost:{server_port}/test-push-stream"))
            .expect("failed to parse reference");

        // Sanity check: verify that the server rejects the push if the blob has a mismatched digest
        c.push_blob_stream(&reference, block.clone(), data_hash, None)
            .await
            .expect_err("expected push to fail with mismatched digest");

        // Now push the stream with the correct digest
        c.push_blob_stream(&reference, block.repeat(repeat), data_hash, size)
            .await
            .expect("failed to push stream");

        assert!(c
            .blob_exists(&reference, data_hash)
            .await
            .expect("failed to check blob existence"));
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream_monolithic_requires_size(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                use_monolithic_push: true,
                ..Default::default()
            },
        )
        .await;

        let data_hash = "sha256:c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193";
        let data: Vec<u8> = (0u8..=255).collect::<Vec<u8>>().repeat(16);

        let reference = Reference::try_from(format!("localhost:{server_port}/test-push-stream"))
            .expect("failed to parse reference");

        c.push_blob_stream(&reference, data, data_hash, None)
            .await
            .expect_err("expected error when use_monolithic_push is true but size is None");
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream_chunked_without_digest(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let mut c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                use_monolithic_push: true,
                ..Default::default()
            },
        )
        .await;
        c.set_push_chunk_size(253);

        // hash for a byte array counting 16 times from 0 to 255 ([0, 1, 2, ..., 255] * 16)
        let data_hash = "sha256:c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193";
        let repeat = 16usize;
        let data: Vec<u8> = (0u8..=255).collect::<Vec<u8>>().repeat(repeat);

        let reference =
            Reference::try_from(format!("localhost:{server_port}/test-push-stream-chunked"))
                .expect("failed to parse reference");

        let response = c
            .push_blob_stream_chunked(&reference, data)
            .await
            .expect("failed to push stream with chunked-only API");

        assert_eq!(response.blob_digest, data_hash);
        assert_eq!(response.size, (repeat * 256) as u64);
        assert!(response.blob_url.ends_with(data_hash));

        assert!(c
            .blob_exists(&reference, data_hash)
            .await
            .expect("failed to check blob existence"));
    }

    #[rstest]
    #[case::async_client(ClientKind::Async)]
    #[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_push_stream_chunked_empty_stream(#[case] kind: ClientKind) {
        let real_registry = registry_image_edge()
            .start()
            .await
            .expect("Failed to start registry container");

        let server_port = real_registry
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let c = TestClient::new(
            kind,
            ClientConfig {
                protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{}", server_port)]),
                ..Default::default()
            },
        )
        .await;

        let reference = Reference::try_from(format!(
            "localhost:{server_port}/test-push-stream-chunked-empty"
        ))
        .expect("failed to parse reference");

        let err = c
            .push_blob_stream_chunked(&reference, Vec::new())
            .await
            .expect_err("expected error when pushing an empty stream");

        assert!(matches!(err, OciDistributionError::PushNoDataError));
    }

    /// Push a minimal OCI image manifest (empty config blob, no layers) to the registry and
    /// return its digest.
    ///
    /// The manifest is pushed under the given `reference`.  The caller is responsible for
    /// authenticating the client for push operations beforehand.
    #[cfg(feature = "test-registry")]
    async fn push_minimal_manifest(
        client: &Client,
        reference: &Reference,
        artifact_type: Option<&str>,
    ) -> String {
        // Empty config blob.
        let config_data = b"{}";
        let config_digest = sha256_digest(config_data);
        client
            .push_blob(reference, config_data.as_slice(), &config_digest)
            .await
            .expect("failed to push config blob");

        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(manifest::OCI_IMAGE_MEDIA_TYPE.to_string()),
            artifact_type: artifact_type.map(str::to_string),
            config: OciDescriptor {
                media_type: manifest::IMAGE_CONFIG_MEDIA_TYPE.to_string(),
                digest: config_digest.clone(),
                size: config_data.len() as i64,
                ..Default::default()
            },
            layers: vec![],
            subject: None,
            annotations: None,
        };

        let oci_manifest = OciManifest::Image(manifest);
        client
            .push_manifest(reference, &oci_manifest)
            .await
            .expect("failed to push manifest")
            .digest
    }

    /// `distribution/distribution` does not implement the native OCI referrers API — it returns 404 for
    /// `/v2/<name>/referrers/<digest>`.  These tests verify that `pull_referrers` correctly
    /// falls back to the referrers tag schema in that situation.
    ///
    /// Referrers support is being tracked upstream by this issue: https://github.com/distribution/distribution/issues/3716
    ///
    /// Setup overview:
    ///   1. Push a "target" image manifest to get its digest.
    ///   2. Manually build and push an `OciImageIndex` as the referrers tag
    ///      (`sha256-<target-digest>`), containing descriptor entries for two
    ///      hypothetical referrers with different `artifact_type` values.
    ///   3. Call `pull_referrers` and verify that the fallback is used and the
    ///      returned index contains the expected entries (both unfiltered and filtered).
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_pull_referrers_with_tag_schema_fallback() {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let client = Client::new(ClientConfig {
            protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{port}")]),
            ..Default::default()
        });

        let repo = format!("localhost:{port}/referrers-test");

        // --- Step 1: push the target manifest ---
        let target_ref: Reference = format!("{repo}:target").parse().unwrap();
        client
            .auth(
                &target_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Push,
            )
            .await
            .expect("failed to authenticate for push");
        let target_digest = push_minimal_manifest(&client, &target_ref, None).await;

        // --- Step 2: push a referrers tag index ---
        //
        // The tag is the target digest with ':' replaced by '-'.
        // We include two descriptors so we can also test artifact_type filtering:
        //   - one with artifact_type "application/vnd.test.sig"
        //   - one with artifact_type "application/vnd.test.sbom"
        const SIG_ARTIFACT_TYPE: &str = "application/vnd.test.sig";
        const SBOM_ARTIFACT_TYPE: &str = "application/vnd.test.sbom";

        // Push two real minimal manifests to use as referrer entries.
        let sig_ref: Reference = format!("{repo}:sig").parse().unwrap();
        let sig_digest = push_minimal_manifest(&client, &sig_ref, Some(SIG_ARTIFACT_TYPE)).await;

        let sbom_ref: Reference = format!("{repo}:sbom").parse().unwrap();
        let sbom_digest = push_minimal_manifest(&client, &sbom_ref, Some(SBOM_ARTIFACT_TYPE)).await;

        // Pull the manifests back to get the accurate serialised sizes.
        let (sig_raw, _) = client
            .pull_manifest_raw(
                &sig_ref,
                &RegistryAuth::Anonymous,
                MIME_TYPES_DISTRIBUTION_MANIFEST,
            )
            .await
            .expect("failed to pull sig manifest raw");
        let sig_size = sig_raw.len() as i64;

        let (sbom_raw, _) = client
            .pull_manifest_raw(
                &sbom_ref,
                &RegistryAuth::Anonymous,
                MIME_TYPES_DISTRIBUTION_MANIFEST,
            )
            .await
            .expect("failed to pull sbom manifest raw");
        let sbom_size = sbom_raw.len() as i64;

        let referrers_index = OciImageIndex {
            schema_version: 2,
            media_type: Some(manifest::OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
            artifact_type: None,
            annotations: None,
            manifests: vec![
                ImageIndexEntry {
                    media_type: manifest::OCI_IMAGE_MEDIA_TYPE.to_string(),
                    digest: sig_digest,
                    size: sig_size,
                    artifact_type: Some(SIG_ARTIFACT_TYPE.to_string()),
                    platform: None,
                    annotations: None,
                },
                ImageIndexEntry {
                    media_type: manifest::OCI_IMAGE_MEDIA_TYPE.to_string(),
                    digest: sbom_digest,
                    size: sbom_size,
                    artifact_type: Some(SBOM_ARTIFACT_TYPE.to_string()),
                    platform: None,
                    annotations: None,
                },
            ],
        };

        let fallback_tag = target_digest.replace(':', "-");
        let tag_ref: Reference = format!("{repo}:{fallback_tag}").parse().unwrap();
        client
            .push_manifest(&tag_ref, &OciManifest::ImageIndex(referrers_index))
            .await
            .expect("failed to push referrers tag index");

        // --- Step 3: pull_referrers — no filter, expect both entries ---
        let digest_ref = Reference::with_digest(
            format!("localhost:{port}"),
            "referrers-test".to_string(),
            target_digest.clone(),
        );
        client
            .auth(
                &digest_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("failed to authenticate for pull");

        let index = client
            .pull_referrers(&digest_ref, None)
            .await
            .expect("pull_referrers failed");
        assert_eq!(
            index.manifests.len(),
            2,
            "expected 2 referrers (unfiltered), got {:?}",
            index.manifests
        );

        // --- Step 4: pull_referrers — filtered by SIG_ARTIFACT_TYPE ---
        let index_filtered = client
            .pull_referrers(&digest_ref, Some(SIG_ARTIFACT_TYPE))
            .await
            .expect("pull_referrers with artifact_type filter failed");
        assert_eq!(
            index_filtered.manifests.len(),
            1,
            "expected 1 referrer after filtering by {SIG_ARTIFACT_TYPE}, got {:?}",
            index_filtered.manifests
        );
        assert_eq!(
            index_filtered.manifests[0].artifact_type.as_deref(),
            Some(SIG_ARTIFACT_TYPE),
        );
    }

    /// Verify that `pull_referrers` returns an empty index when neither the native referrers
    /// API nor the referrers tag schema returns anything — i.e. the target image exists but
    /// has no referrers at all.
    #[tokio::test]
    #[cfg(feature = "test-registry")]
    async fn test_pull_referrers_no_tag_schema() {
        let test_container = registry_image()
            .start()
            .await
            .expect("Failed to start registry container");
        let port = test_container
            .get_host_port_ipv4(5000)
            .await
            .expect("Failed to get port");

        let client = Client::new(ClientConfig {
            protocol: ClientProtocol::HttpsExcept(vec![format!("localhost:{port}")]),
            ..Default::default()
        });

        let repo = format!("localhost:{port}/referrers-none-test");

        // Push a target manifest — but do NOT push any referrers tag.
        let target_ref: Reference = format!("{repo}:target").parse().unwrap();
        client
            .auth(
                &target_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Push,
            )
            .await
            .expect("failed to authenticate for push");
        let target_digest = push_minimal_manifest(&client, &target_ref, None).await;

        let digest_ref = Reference::with_digest(
            format!("localhost:{port}"),
            "referrers-none-test".to_string(),
            target_digest,
        );
        client
            .auth(
                &digest_ref,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("failed to authenticate for pull");

        let index = client
            .pull_referrers(&digest_ref, None)
            .await
            .expect("pull_referrers should succeed (returning empty index)");
        assert!(
            index.manifests.is_empty(),
            "expected empty referrers index, got {:?}",
            index.manifests
        );
    }
}
