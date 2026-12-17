//! Tests for manifests.

use sha2::Digest as _;

use super::*;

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
