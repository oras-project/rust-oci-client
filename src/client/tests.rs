//! Shared fixtures and dispatch for asynchronous and blocking client tests.

#[cfg(feature = "blocking")]
use std::collections::VecDeque;
use std::{
    convert::{Infallible, TryFrom},
    result::Result,
};

use bytes::Bytes;
use http::{
    header::{HeaderMap, LOCATION},
    StatusCode,
};
use rstest::rstest;
#[cfg(feature = "test-registry")]
use testcontainers::{
    core::WaitFor, runners::AsyncRunner, ContainerRequest, CopyTargetOptions, GenericImage,
    ImageExt,
};
use tokio::io::AsyncReadExt;
use tokio_util::io::StreamReader;

use super::{manifests::MIME_TYPES_DISTRIBUTION_MANIFEST, *};
#[cfg(feature = "test-registry")]
use crate::manifest::OciManifest;
use crate::{
    digest::sha256_digest,
    manifest::{self, OciDescriptor, OciImageManifest, IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE},
    token_cache::{RegistryOperation, RegistryTokenType},
    Reference,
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
#[cfg(feature = "test-registry")]
const HTPASSWD: &str = "testuser:$2y$05$8/q2bfRcX74EuxGf0qOcSuhWDQJXrgWiy6Fi73/JM2tKC66qSrLve";
#[cfg(feature = "test-registry")]
const HTPASSWD_USERNAME: &str = "testuser";
#[cfg(feature = "test-registry")]
const HTPASSWD_PASSWORD: &str = "testpassword";

#[cfg(feature = "test-registry")]
const EMPTY_JSON_BLOB: &str = "{}";
#[cfg(feature = "test-registry")]
const EMPTY_JSON_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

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

/// The `RequestBuilder` operation exercised by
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
    async fn new_with_transport<T, E>(kind: ClientKind, config: ClientConfig, transport: T) -> Self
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
            ClientKind::Async => TestClient::Async(Client::new_with_transport(config, transport)),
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
            TestClient::Async(c) => c.set_push_chunk_size(size),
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
    /// (`Client::pull_image_manifest_stored_auth`).
    async fn pull_image_manifest_stored_auth(
        &self,
        image: &Reference,
    ) -> crate::errors::Result<(OciImageManifest, String)> {
        let image = image.clone();
        dispatch!(self, |c| c.pull_image_manifest_stored_auth(&image), |b| b
            .pull_image_manifest_stored_auth(&image))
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

    async fn blob_exists(&self, image: &Reference, digest: &str) -> crate::errors::Result<bool> {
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

    async fn begin_push_chunked_session(&self, image: &Reference) -> crate::errors::Result<String> {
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
        let (location, image, digest) = (location.to_string(), image.clone(), digest.to_string());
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

    /// Builds a request through the client's `RequestBuilder`,
    /// applies `apply` to it and returns the resulting headers.
    async fn request_headers(
        &self,
        method: Method,
        url: &str,
        apply: Apply,
    ) -> anyhow::Result<HeaderMap> {
        match self {
            TestClient::Async(c) => {
                let wrapper = RequestBuilder::from_client(c, method, url)?;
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
                        let wrapper = RequestBuilder::from_client(&inner, method, url)?;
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

fn check_auth_token(token: &str) {
    // We test that the token is longer than a minimal hash.
    assert!(token.len() > 64);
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

mod auth;
mod blobs;
mod config;
mod discovery;
mod image;
mod manifests;
mod request;
mod response_limits;
mod uploads;
