//! Tests for discovery.

use super::*;
use crate::client::discovery::{is_referrers_filter_applied, ARTIFACT_TYPE_FILTER};
#[cfg(feature = "test-registry")]
use crate::manifest::{ImageIndexEntry, OciImageIndex};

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
    let auth = RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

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
    let auth = RegistryAuth::Basic(HTPASSWD_USERNAME.to_string(), HTPASSWD_PASSWORD.to_string());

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
