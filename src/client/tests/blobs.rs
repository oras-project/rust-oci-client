//! Tests for blobs.

use super::*;
use crate::client::blobs::validate_blob_response;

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
    let unreadable =
        futures_util::stream::poll_fn(|_| -> std::task::Poll<Option<Result<Bytes, Infallible>>> {
            panic!("a blob redirect body must not be read")
        });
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
                    println!("Got error on pull_blob call attempt {i}. Will retry in 1s: {e:?}");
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
            .pull_image_manifest_stored_auth(&reference)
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
