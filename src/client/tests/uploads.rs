//! Tests for uploads.

use super::*;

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

    let image_data: Vec<u8> = b"i am a big webassembly mode that needs chunked uploads".to_vec();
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
