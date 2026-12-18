//! Tests for image.

use super::*;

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

    let auth = RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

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
