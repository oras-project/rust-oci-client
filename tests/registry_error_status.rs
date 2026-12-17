// Tests that the HTTP status code of an error response reaches the caller.
use axum::{
    http::{header::CONTENT_TYPE, StatusCode},
    routing::get,
    Router,
};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    errors::{OciDistributionError, OciErrorCode},
    manifest::OCI_IMAGE_MEDIA_TYPE,
    secrets::RegistryAuth,
    Client, Reference,
};
use rstest::rstest;
use tokio::net::TcpListener;

/// A registry without authentication that answers every request for a
/// manifest with `status` and `body`. Returns its address.
async fn spawn(status: StatusCode, body: &'static str) -> String {
    let app = Router::new()
        .route("/v2/", get(|| async { StatusCode::OK }))
        .fallback(move || async move { (status, [(CONTENT_TYPE, "application/json")], body) });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

async fn pull_manifest_error(address: &str) -> OciDistributionError {
    let client = Client::new(ClientConfig {
        protocol: ClientProtocol::Http,
        ..Default::default()
    });
    let reference = Reference::try_from(format!("{address}/app:v1")).unwrap();
    client
        .pull_manifest_raw(
            &reference,
            &RegistryAuth::Anonymous,
            &[OCI_IMAGE_MEDIA_TYPE],
        )
        .await
        .expect_err("expected the error response to be reported")
}

/// An error response with an OCI error document gives the caller the error
/// codes of the document.
#[rstest]
#[case(
    StatusCode::BAD_REQUEST,
    "MANIFEST_INVALID",
    OciErrorCode::ManifestInvalid
)]
#[case(StatusCode::FORBIDDEN, "DENIED", OciErrorCode::Denied)]
#[case(
    StatusCode::NOT_FOUND,
    "MANIFEST_UNKNOWN",
    OciErrorCode::ManifestUnknown
)]
#[case(
    StatusCode::TOO_MANY_REQUESTS,
    "TOOMANYREQUESTS",
    OciErrorCode::Toomanyrequests
)]
#[tokio::test]
async fn an_error_document_keeps_its_error_codes(
    #[case] status: StatusCode,
    #[case] code: &str,
    #[case] expected: OciErrorCode,
) {
    let body: &'static str =
        format!(r#"{{"errors":[{{"code":"{code}","message":"refused"}}]}}"#).leak();
    let address = spawn(status, body).await;

    let err = pull_manifest_error(&address).await;

    assert!(
        matches!(&err, OciDistributionError::RegistryError { envelope, .. }
            if envelope.errors.len() == 1 && envelope.errors[0].code == expected),
        "expected a RegistryError with the code {expected:?}, got {err:?}"
    );
}

/// An error response with an OCI error document gives the caller the HTTP
/// status code as well.
#[rstest]
#[case(StatusCode::BAD_REQUEST, "MANIFEST_INVALID")]
#[case(StatusCode::FORBIDDEN, "DENIED")]
#[case(StatusCode::NOT_FOUND, "MANIFEST_UNKNOWN")]
#[case(StatusCode::TOO_MANY_REQUESTS, "TOOMANYREQUESTS")]
#[tokio::test]
async fn an_error_document_keeps_the_status_code(#[case] status: StatusCode, #[case] code: &str) {
    let body: &'static str =
        format!(r#"{{"errors":[{{"code":"{code}","message":"refused"}}]}}"#).leak();
    let address = spawn(status, body).await;

    let err = pull_manifest_error(&address).await;

    assert!(
        matches!(&err, OciDistributionError::RegistryError { code, .. } if *code == status.as_u16()),
        "expected a RegistryError with the status code {status}, got {err:?}"
    );
    let expected = format!("code: {}", status.as_u16());
    assert!(
        err.to_string().contains(&expected),
        "expected {expected:?} in the message, got {err}"
    );
}
