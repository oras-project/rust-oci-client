//! Blob downloads, range requests and digest verification (`/v2/<name>/blobs/<digest>`).

use std::{pin::pin, task::Poll};

use futures_util::stream::{BoxStream, Stream, StreamExt, TryStreamExt};
use http::{header::RANGE, Method, StatusCode};
use http_body::Body as _;
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use url::Url;

use super::{
    manifests::MIME_TYPES_DISTRIBUTION_MANIFEST,
    request::{
        content_length_header, registry_error, response_url, unfollowed_redirect_error,
        RequestBuilder,
    },
    types::AsLayerDescriptor,
    Client,
};
use crate::{
    digest::{digest_header_value, Digester},
    errors::*,
    token_cache::RegistryOperation,
    transport, Reference,
};

impl RequestBuilder<'_> {
    /// Sends a blob request without exposing its URL in reqwest errors.
    ///
    /// The body of a successful response is a blob, which the caller streams and
    /// [`ClientConfig::max_response_bytes`] does not limit. The body of any other
    /// response is limited.
    async fn send_blob(self) -> Result<transport::Response> {
        let client = self.client();
        let response = self.send_unlimited().await.map_err(redact_blob_error_url)?;
        Ok(if response.status().is_success() {
            response
        } else {
            client.limit_response(response)
        })
    }
}

/// Stream response of a blob with optional content length if available
pub struct SizedStream {
    /// The length of the stream, taken from the body of the response or from
    /// the `Content-Length` header. If the client cannot find the length,
    /// this field is `None`.
    pub content_length: Option<u64>,
    /// The digest header value if the upstream registry sent a `Digest` header. This should be used
    /// (in addition to the layer digest) for validation when using partial requests as the library
    /// can't validate against the full response.
    pub digest_header_value: Option<String>,
    /// The stream of bytes
    pub stream: BoxStream<'static, std::io::Result<bytes::Bytes>>,
}

impl Stream for SizedStream {
    type Item = std::io::Result<bytes::Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.stream.try_poll_next_unpin(cx)
    }
}

/// The response of a partial blob request
pub enum BlobResponse {
    /// The response is a full blob (for example when partial requests aren't supported)
    Full(SizedStream),
    /// The response is a partial blob as requested
    Partial(SizedStream),
}

/// Passes each chunk to the caller and computes a digest of the full blob.
/// If the registry sends a different digest in the response header, the
/// stream also compares the blob against that digest.
struct VerifyingStream {
    stream: BoxStream<'static, std::io::Result<bytes::Bytes>>,
    layer_digester: Digester,
    expected_layer_digest: String,
    header_digester: Option<(Digester, String)>,
    /// Each `Digester` resets after it returns a digest. This flag prevents
    /// the next poll from computing a new digest for an empty blob.
    done: bool,
}

impl VerifyingStream {
    pub fn new(
        stream: BoxStream<'static, std::io::Result<bytes::Bytes>>,
        layer_digester: Digester,
        expected_layer_digest: String,
        header_digester_and_digest: Option<(Digester, String)>,
    ) -> Self {
        Self {
            stream,
            layer_digester,
            expected_layer_digest,
            header_digester: header_digester_and_digest,
            done: false,
        }
    }
}

impl Stream for VerifyingStream {
    type Item = std::io::Result<bytes::Bytes>;

    /// Returns each chunk before the final digest comparison. The caller must
    /// read past the last chunk to learn whether the digests match.
    /// If a digest differs, the stream returns one error. Later polls return `None`.
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        match futures_util::ready!(this.stream.as_mut().poll_next(cx)) {
            Some(Ok(bytes)) => {
                this.layer_digester.update(&bytes);
                if let Some((digester, _)) = this.header_digester.as_mut() {
                    digester.update(&bytes);
                }
                Poll::Ready(Some(Ok(bytes)))
            }
            Some(Err(e)) => Poll::Ready(Some(Err(e))),
            None => {
                // Mark the stream complete even if a digest differs.
                this.done = true;
                match this.header_digester.as_mut() {
                    Some((digester, expected)) => {
                        // Check the header digester and then the layer digester before returning
                        let digest = digester.finalize();
                        if digest != *expected {
                            return Poll::Ready(Some(Err(std::io::Error::other(
                                DigestError::VerificationError {
                                    expected: expected.clone(),
                                    actual: digest,
                                },
                            ))));
                        }
                        let digest = this.layer_digester.finalize();
                        if digest == this.expected_layer_digest {
                            Poll::Ready(None)
                        } else {
                            Poll::Ready(Some(Err(std::io::Error::other(
                                DigestError::VerificationError {
                                    expected: this.expected_layer_digest.clone(),
                                    actual: digest,
                                },
                            ))))
                        }
                    }
                    None => {
                        let digest = this.layer_digester.finalize();
                        if digest == this.expected_layer_digest {
                            Poll::Ready(None)
                        } else {
                            Poll::Ready(Some(Err(std::io::Error::other(
                                DigestError::VerificationError {
                                    expected: this.expected_layer_digest.clone(),
                                    actual: digest,
                                },
                            ))))
                        }
                    }
                }
            }
        }
    }
}

impl futures_util::stream::FusedStream for VerifyingStream {
    fn is_terminated(&self) -> bool {
        self.done
    }
}

impl Client {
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
            .url()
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
}

/// Returns a successful blob response or builds an error based on its source.
pub(super) async fn validate_blob_response(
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

/// Removes the URL from request errors. After a redirect, the URL can
/// contain a signature that grants access to the blob.
fn redact_blob_error_url(error: OciDistributionError) -> OciDistributionError {
    match error {
        OciDistributionError::RequestError(err) => {
            OciDistributionError::RequestError(err.without_url())
        }
        other => other,
    }
}

/// Removes the URL from reqwest errors that occur as the caller reads the body.
/// Leaves errors from other transports unchanged.
fn redact_blob_body_error_url(error: transport::BoxError) -> transport::BoxError {
    match error.downcast::<reqwest::Error>() {
        Ok(err) => Box::new(err.without_url()),
        Err(other) => other,
    }
}

/// Converts a successful blob response into a stream. For a partial response,
/// callers set `verify` to `false` because the digest covers the entire blob.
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

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use futures_util::TryStreamExt;
    use sha2::Digest as _;

    use super::*;

    #[tokio::test]
    async fn test_verifying_stream() {
        // Test with correct SHA
        let data = b"Hello, world!";
        let correct_sha = format!("sha256:{}", hex::encode(sha2::Sha256::digest(data)));
        let stream = VerifyingStream::new(
            Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                data,
            ))])),
            Digester::new(&correct_sha).unwrap(),
            correct_sha.clone(),
            None,
        );
        stream
            .try_collect::<Vec<_>>()
            .await
            .expect("Should not error with valid data");

        // Test with incorrect SHA
        let incorrect_sha = "sha256:incorrect_hash";
        let stream = VerifyingStream::new(
            Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                data,
            ))])),
            Digester::new(incorrect_sha).unwrap(),
            incorrect_sha.to_string(),
            None,
        );

        let err = stream
            .try_collect::<Vec<_>>()
            .await
            .expect_err("Should error with invalid sha");

        let err = err
            .into_inner()
            .expect("Should have inner error")
            .downcast::<DigestError>()
            .expect("Should be a DigestError");
        assert!(
            matches!(*err, DigestError::VerificationError { .. }),
            "Error should be a verification error"
        );

        // Test with correct SHA and header
        let correct_header_sha = format!("sha512:{}", hex::encode(sha2::Sha512::digest(data)));
        let stream = VerifyingStream::new(
            Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                data,
            ))])),
            Digester::new(&correct_sha).unwrap(),
            correct_sha.clone(),
            Some((
                Digester::new(&correct_header_sha).unwrap(),
                correct_header_sha.clone(),
            )),
        );
        stream
            .try_collect::<Vec<_>>()
            .await
            .expect("Should not error with valid data");

        // Test with correct layer sha and wrong header sha
        let incorrect_header_sha = "sha512:incorrect_hash";
        let stream = VerifyingStream::new(
            Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                data,
            ))])),
            Digester::new(&correct_sha).unwrap(),
            correct_sha.clone(),
            Some((
                Digester::new(incorrect_header_sha).unwrap(),
                incorrect_header_sha.to_string(),
            )),
        );

        let err = stream
            .try_collect::<Vec<_>>()
            .await
            .expect_err("Should error with invalid sha");

        let err = err
            .into_inner()
            .expect("Should have inner error")
            .downcast::<DigestError>()
            .expect("Should be a DigestError");
        assert!(
            matches!(*err, DigestError::VerificationError { .. }),
            "Error should be a verification error"
        );
    }

    /// A poll after `VerifyingStream` has already returned `None`
    /// returns `None` again. It must not run the digest check a second
    /// time. `Digester::finalize` resets its state, so a second run
    /// would check the blob's digest against the digest of an empty
    /// body, and report a mismatch for a blob that already verified.
    #[tokio::test]
    async fn verifying_stream_returns_none_again_after_a_clean_end() {
        use futures_util::StreamExt;

        let data = b"Hello, world!";
        let correct_sha = format!("sha256:{}", hex::encode(sha2::Sha256::digest(data)));
        let mut stream = VerifyingStream::new(
            Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                data,
            ))])),
            Digester::new(&correct_sha).unwrap(),
            correct_sha,
            None,
        );

        assert!(stream.next().await.unwrap().is_ok());
        assert!(stream.next().await.is_none());
        assert!(
            stream.next().await.is_none(),
            "a second poll after a clean end must not run the digest check again"
        );
    }

    /// A poll after `VerifyingStream` has already reported a digest
    /// mismatch returns `None`, not a second, different error. The
    /// first poll past the end of the data is the one that runs the
    /// digest check and reports the mismatch; every poll after that
    /// must leave the check alone.
    #[tokio::test]
    async fn verifying_stream_returns_none_after_it_reported_a_mismatch() {
        use futures_util::StreamExt;

        let data = b"Hello, world!";
        let incorrect_sha = "sha256:incorrect_hash";
        let mut stream = VerifyingStream::new(
            Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                data,
            ))])),
            Digester::new(incorrect_sha).unwrap(),
            incorrect_sha.to_string(),
            None,
        );

        assert!(stream.next().await.unwrap().is_ok());
        let err = stream
            .next()
            .await
            .expect("expected the mismatch error")
            .expect_err("expected an error");
        let err = err
            .into_inner()
            .expect("Should have inner error")
            .downcast::<DigestError>()
            .expect("Should be a DigestError");
        assert!(
            matches!(*err, DigestError::VerificationError { .. }),
            "Error should be a verification error"
        );

        assert!(
            stream.next().await.is_none(),
            "a poll after the mismatch must not report a second, different error"
        );
    }

    /// When the header digest matches but the layer digest does not,
    /// the error must report the layer's own expected digest, not the
    /// header's. The two can use different algorithms, so reporting
    /// the wrong one is misleading on its own, on top of naming the
    /// wrong digest.
    #[tokio::test]
    async fn verifying_stream_reports_the_layer_digest_when_only_the_layer_mismatches() {
        let data = b"Hello, world!";
        let header_sha = format!("sha512:{}", hex::encode(sha2::Sha512::digest(data)));
        let wrong_layer_sha = "sha256:incorrect_hash";
        let stream = VerifyingStream::new(
            Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                data,
            ))])),
            Digester::new(wrong_layer_sha).unwrap(),
            wrong_layer_sha.to_string(),
            Some((Digester::new(&header_sha).unwrap(), header_sha.clone())),
        );

        let err = stream
            .try_collect::<Vec<_>>()
            .await
            .expect_err("Should error with invalid layer sha");
        let err = err
            .into_inner()
            .expect("Should have inner error")
            .downcast::<DigestError>()
            .expect("Should be a DigestError");
        match *err {
            DigestError::VerificationError { expected, .. } => {
                assert_eq!(
                    expected, wrong_layer_sha,
                    "the error must report the layer digest, not the header digest, \
                     as the expected value"
                );
            }
            other => panic!("unexpected error {other:?}"),
        }
    }
}
