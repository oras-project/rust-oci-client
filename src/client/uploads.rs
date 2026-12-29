//! Monolithic and chunked uploads and blob mounts (`/v2/<name>/blobs/uploads/`).

use std::pin::pin;

use futures_util::{Stream, StreamExt};
use http::{
    header::{CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE},
    Method, StatusCode,
};
use sha2::Digest as _;
use tracing::{debug, warn};
use url::Url;

use super::{types::PushBlobStreamChunkedResponse, Client};
use crate::{
    digest::Digester,
    errors::*,
    token_cache::{scopes_for_mount, RegistryOperation},
    transport, Reference,
};

/// Maximum size of a single chunk when pushing a blob in chunks
pub(super) const PUSH_CHUNK_MAX_SIZE: usize = 4096 * 1024;

/// How the client sends a blob. [`Client::push_mode`] selects it from
/// the client configuration.
pub(crate) enum PushMode {
    /// One PUT request with a `Content-Length` header of `size`.
    Monolithic { size: u64 },
    /// A series of PATCH requests. The size is not needed up front.
    Chunked,
}

impl Client {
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

    /// Mounts a blob to the provided reference, from the given source.
    ///
    /// The token request asks for `pull` on the source repository as well as
    /// `pull,push` on the destination repository, which registries such as
    /// Docker Hub require for a mount.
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
            .apply_auth_for_scopes(image, scopes_for_mount(image, source))
            .await?
            .send()
            .await?;

        self.extract_location_header(image, res, url.as_str(), &StatusCode::CREATED)
            .await?;

        Ok(())
    }
}
