// Tests for the errors of the referrers tag schema fallback of `pull_referrers`.
use axum::{
    http::{header::CONTENT_TYPE, Method, StatusCode, Uri},
    response::IntoResponse,
    Router,
};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    errors::OciDistributionError,
    manifest::{OciImageIndex, OCI_IMAGE_INDEX_MEDIA_TYPE},
    Client, Reference,
};
use rstest::rstest;
use tokio::net::TcpListener;

const SUBJECT_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FALLBACK_TAG: &str =
    "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REFERRER_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// A registry without authentication and without the referrers API: the
/// referrers endpoint answers `404`. A request for a manifest, which is how
/// the client reads the fallback tag, gets `status`, `content_type` and `body`.
/// Returns the address of the registry.
async fn spawn(status: StatusCode, content_type: &'static str, body: String) -> String {
    let referrers_path = format!("/v2/app/referrers/{SUBJECT_DIGEST}");
    let manifest_path = format!("/v2/app/manifests/{FALLBACK_TAG}");
    let app = Router::new().fallback(move |method: Method, uri: Uri| async move {
        match (method, uri.path()) {
            (Method::GET, "/v2/") => StatusCode::OK.into_response(),
            (Method::GET, path) if path == referrers_path => StatusCode::NOT_FOUND.into_response(),
            (Method::GET, path) if path == manifest_path => {
                (status, [(CONTENT_TYPE, content_type)], body).into_response()
            }
            (method, _) => (
                StatusCode::NOT_IMPLEMENTED,
                format!("unexpected request: {method} {uri}"),
            )
                .into_response(),
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

async fn pull_referrers(address: &str) -> Result<OciImageIndex, OciDistributionError> {
    let client = Client::new(ClientConfig {
        protocol: ClientProtocol::Http,
        ..Default::default()
    });
    let reference = Reference::try_from(format!("{address}/app@{SUBJECT_DIGEST}")).unwrap();
    client.pull_referrers(&reference, None).await
}

fn error_document(code: &str) -> String {
    format!(r#"{{"errors":[{{"code":"{code}","message":"refused"}}]}}"#)
}

/// An error other than `404` for the fallback tag is returned to the caller,
/// when its body is an OCI error document.
#[rstest]
#[case(StatusCode::BAD_REQUEST, "MANIFEST_INVALID")]
#[case(StatusCode::FORBIDDEN, "DENIED")]
#[case(StatusCode::TOO_MANY_REQUESTS, "TOOMANYREQUESTS")]
#[tokio::test]
async fn an_error_document_for_the_fallback_tag_is_an_error(
    #[case] status: StatusCode,
    #[case] code: &str,
) {
    let address = spawn(status, "application/json", error_document(code)).await;

    let result = pull_referrers(&address).await;

    assert!(
        matches!(&result, Err(OciDistributionError::RegistryError { code, .. })
            if *code == status.as_u16()),
        "expected a RegistryError with the status code {status}, got {result:?}"
    );
}

/// An error for the fallback tag whose body is not an OCI error document is
/// returned to the caller.
#[rstest]
#[case(StatusCode::FORBIDDEN)]
#[case(StatusCode::INTERNAL_SERVER_ERROR)]
#[tokio::test]
async fn a_plain_error_for_the_fallback_tag_is_an_error(#[case] status: StatusCode) {
    let address = spawn(status, "text/plain", "refused".to_string()).await;

    let result = pull_referrers(&address).await;

    assert!(
        matches!(&result, Err(OciDistributionError::ServerError { code, .. })
            if *code == status.as_u16()),
        "expected a ServerError with the status code {status}, got {result:?}"
    );
}

/// A `404` for the fallback tag means that the subject has no referrers.
#[rstest]
#[case("application/json", error_document("MANIFEST_UNKNOWN"))]
#[case("application/json", error_document("NAME_UNKNOWN"))]
#[case("text/plain", "not found".to_string())]
#[tokio::test]
async fn a_missing_fallback_tag_gives_no_referrers(
    #[case] content_type: &'static str,
    #[case] body: String,
) {
    let address = spawn(StatusCode::NOT_FOUND, content_type, body).await;

    let index = pull_referrers(&address)
        .await
        .expect("expected an empty index");

    assert!(index.manifests.is_empty(), "{index:?}");
}

/// The index under the fallback tag is returned.
#[tokio::test]
async fn the_index_under_the_fallback_tag_is_returned() {
    let body = format!(
        r#"{{"schemaVersion":2,"mediaType":"{OCI_IMAGE_INDEX_MEDIA_TYPE}","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{REFERRER_DIGEST}","size":2,"artifactType":"application/vnd.example.sbom"}}]}}"#
    );
    let address = spawn(StatusCode::OK, OCI_IMAGE_INDEX_MEDIA_TYPE, body).await;

    let index = pull_referrers(&address).await.expect("expected the index");

    assert_eq!(1, index.manifests.len(), "{index:?}");
    assert_eq!(REFERRER_DIGEST, index.manifests[0].digest);
}
