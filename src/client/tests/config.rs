//! Tests for config.

use url::Url;

use super::*;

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
#[case::downgraded_to_http("http://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc", false)]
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
fn test_targets_credential_registry_with_mirror(#[case] location: &str, #[case] expected: bool) {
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
