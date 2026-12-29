//! Tests for the limit on the size of registry responses.

use http::header::WWW_AUTHENTICATE;

use super::*;
use crate::manifest::OCI_IMAGE_MEDIA_TYPE;

/// Returns a client with a response limit of `limit` bytes whose transport answers with `handler`.
fn limited_client<F>(limit: usize, handler: F) -> Client
where
    F: Fn(&transport::Request) -> http::Response<transport::Body> + Clone + Send + Sync + 'static,
{
    Client::new_with_transport(
        ClientConfig {
            max_response_bytes: limit,
            ..Default::default()
        },
        tower::service_fn(move |request: transport::Request| {
            let response = handler(&request);
            async move { Ok::<_, Infallible>(response) }
        }),
    )
}

fn reference() -> Reference {
    "registry.example/repo:tag".parse().unwrap()
}

#[tokio::test]
async fn oversized_manifest_is_rejected() {
    let client = limited_client(1024, |_| {
        http::Response::new(transport::Body::from(vec![b' '; 2048]))
    });

    let error = client
        .pull_manifest_raw(
            &reference(),
            &RegistryAuth::Anonymous,
            &[OCI_IMAGE_MEDIA_TYPE],
        )
        .await
        .unwrap_err();

    assert!(
        matches!(
            error,
            OciDistributionError::ResponseTooLarge { limit: 1024 }
        ),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn manifest_of_exactly_the_limit_is_accepted() {
    let client = limited_client(1024, |_| {
        http::Response::new(transport::Body::from(vec![b' '; 1024]))
    });

    let (manifest, _) = client
        .pull_manifest_raw(
            &reference(),
            &RegistryAuth::Anonymous,
            &[OCI_IMAGE_MEDIA_TYPE],
        )
        .await
        .unwrap();

    assert_eq!(manifest.len(), 1024);
}

#[tokio::test]
async fn oversized_auth_response_is_rejected() {
    let client = limited_client(1024, |request| {
        if request.uri().path() == "/token" {
            http::Response::new(transport::Body::from(vec![b' '; 2048]))
        } else {
            http::Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(
                    WWW_AUTHENTICATE,
                    r#"Bearer realm="https://registry.example/token",service="registry.example""#,
                )
                .extension(transport::EffectiveUrl(request.uri().clone()))
                .body(transport::Body::empty())
                .unwrap()
        }
    });

    let error = client
        .auth(
            &reference(),
            &RegistryAuth::Anonymous,
            RegistryOperation::Pull,
        )
        .await
        .unwrap_err();

    assert!(
        matches!(
            error,
            OciDistributionError::ResponseTooLarge { limit: 1024 }
        ),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn oversized_error_body_is_cut_short() {
    let client = limited_client(1024, |_| {
        http::Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(transport::Body::from(vec![b'x'; 2048]))
            .unwrap()
    });

    let error = client
        .pull_manifest_raw(
            &reference(),
            &RegistryAuth::Anonymous,
            &[OCI_IMAGE_MEDIA_TYPE],
        )
        .await
        .unwrap_err();

    match error {
        OciDistributionError::ServerError { code, message, .. } => {
            assert_eq!(code, 500);
            assert_eq!(message, "x".repeat(1024));
        }
        e => panic!("expected ServerError, got {e:?}"),
    }
}

fn blob_layer(data: &[u8]) -> OciDescriptor {
    OciDescriptor {
        digest: sha256_digest(data),
        size: data.len() as i64,
        ..Default::default()
    }
}

#[tokio::test]
async fn oversized_blob_error_body_is_cut_short() {
    let client = limited_client(1024, |request| {
        http::Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .extension(transport::EffectiveUrl(request.uri().clone()))
            .body(transport::Body::from(vec![b'x'; 2048]))
            .unwrap()
    });

    let error = client
        .pull_blob_stream(&reference(), &blob_layer(b"blob"))
        .await
        .map(|_| ())
        .unwrap_err();

    match error {
        OciDistributionError::ServerError { code, message, .. } => {
            assert_eq!(code, 500);
            assert_eq!(message, "x".repeat(1024));
        }
        e => panic!("expected ServerError, got {e:?}"),
    }
}

#[tokio::test]
async fn blob_bytes_are_not_limited() {
    let data = vec![7u8; 4096];
    let body = data.clone();
    let client = limited_client(1024, move |_| {
        http::Response::new(transport::Body::from(body.clone()))
    });

    let stream = client
        .pull_blob_stream(&reference(), &blob_layer(&data))
        .await
        .unwrap();
    let mut received = Vec::new();
    StreamReader::new(stream)
        .read_to_end(&mut received)
        .await
        .unwrap();

    assert_eq!(received, data);
}

#[tokio::test]
async fn oversized_not_found_body_keeps_the_referrers_fallback() {
    let client = limited_client(1024, |_| {
        http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(transport::Body::from(vec![b'x'; 2048]))
            .unwrap()
    });
    let image = reference().clone_with_digest(sha256_digest(b"manifest"));

    let index = client.pull_referrers(&image, None).await.unwrap();

    assert!(index.manifests.is_empty());
}
