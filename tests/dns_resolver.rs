// Tests for `ClientConfig::dns_resolver`: the client must use the configured
// resolver for every hostname lookup it performs, including token requests.
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    manifest::OCI_IMAGE_MEDIA_TYPE,
    secrets::RegistryAuth,
    Client, Reference,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::TcpListener;

/// A hostname that RFC 2606 reserves and that never resolves through DNS. A
/// request to it can only succeed through the custom resolver.
const REGISTRY_HOST: &str = "registry.invalid";
const BEARER_TOKEN: &str = "test-token";
const MANIFEST: &str = r#"{"schemaVersion":2}"#;

/// Resolves every hostname to `address` and records the names it resolved.
struct RecordingResolver {
    address: SocketAddr,
    names: Mutex<Vec<String>>,
}

impl RecordingResolver {
    fn new(address: SocketAddr) -> Self {
        Self {
            address,
            names: Mutex::new(Vec::new()),
        }
    }

    fn names(&self) -> Vec<String> {
        self.names.lock().unwrap().clone()
    }
}

impl Resolve for RecordingResolver {
    fn resolve(&self, name: Name) -> Resolving {
        self.names.lock().unwrap().push(name.as_str().to_owned());
        let addrs: Addrs = Box::new(std::iter::once(self.address));
        Box::pin(async move { Ok(addrs) })
    }
}

fn client_with(resolver: Arc<RecordingResolver>) -> Client {
    Client::new(ClientConfig {
        protocol: ClientProtocol::Http,
        dns_resolver: Some(resolver),
        ..Default::default()
    })
}

fn reference(address: SocketAddr) -> Reference {
    Reference::try_from(format!("{REGISTRY_HOST}:{}/repo:latest", address.port()))
        .expect("the test reference must be valid")
}

/// Starts a registry that answers every request with a manifest.
async fn spawn_anonymous_registry() -> SocketAddr {
    let app = Router::new().fallback(|| async {
        (
            StatusCode::OK,
            [("Content-Type", "application/json")],
            MANIFEST,
        )
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

/// Starts a registry that challenges for a bearer token. The token service has
/// the same hostname as the registry, so the token request must resolve it as
/// well. Returns the `Authorization` header of each manifest request.
async fn spawn_token_registry() -> (SocketAddr, Arc<Mutex<Vec<Option<String>>>>) {
    let authorizations = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&authorizations);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/token",
            get(|| async { format!(r#"{{"token":"{BEARER_TOKEN}"}}"#) }),
        )
        .fallback(move |headers: HeaderMap| {
            let seen = Arc::clone(&seen);
            async move {
                let authorization = headers
                    .get(AUTHORIZATION)
                    .map(|value| value.to_str().unwrap().to_owned());
                seen.lock().unwrap().push(authorization.clone());
                if authorization.as_deref() == Some(&format!("Bearer {BEARER_TOKEN}")) {
                    return (
                        StatusCode::OK,
                        [("Content-Type", "application/json")],
                        MANIFEST,
                    )
                        .into_response();
                }
                (
                    StatusCode::UNAUTHORIZED,
                    [(
                        "WWW-Authenticate",
                        format!(
                            r#"Bearer realm="http://{REGISTRY_HOST}:{}/token",service="registry",scope="repository:repo:pull""#,
                            address.port()
                        ),
                    )],
                    "",
                )
                    .into_response()
            }
        });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (address, authorizations)
}

#[test]
fn the_default_config_uses_the_default_resolver() {
    assert!(ClientConfig::default().dns_resolver.is_none());
}

#[tokio::test]
async fn a_registry_request_uses_the_configured_resolver() {
    let address = spawn_anonymous_registry().await;
    let resolver = Arc::new(RecordingResolver::new(address));
    let client = client_with(Arc::clone(&resolver));

    let (body, _) = client
        .pull_manifest_raw(
            &reference(address),
            &RegistryAuth::Anonymous,
            &[OCI_IMAGE_MEDIA_TYPE],
        )
        .await
        .expect("the client must resolve the registry with the configured resolver");

    assert_eq!(body.as_ref(), MANIFEST.as_bytes());
    let names = resolver.names();
    assert!(!names.is_empty(), "the configured resolver was not called");
    assert!(
        names.iter().all(|name| name == REGISTRY_HOST),
        "unexpected hostnames resolved: {names:?}"
    );
}

#[tokio::test]
async fn a_token_request_uses_the_configured_resolver() {
    let (address, authorizations) = spawn_token_registry().await;
    let resolver = Arc::new(RecordingResolver::new(address));
    let client = client_with(Arc::clone(&resolver));

    let (body, _) = client
        .pull_manifest_raw(
            &reference(address),
            &RegistryAuth::Anonymous,
            &[OCI_IMAGE_MEDIA_TYPE],
        )
        .await
        .expect("the token request must resolve the token service with the configured resolver");

    assert_eq!(body.as_ref(), MANIFEST.as_bytes());
    let names = resolver.names();
    assert!(
        names.iter().any(|name| name == REGISTRY_HOST),
        "the HTTP clients did not resolve {REGISTRY_HOST}: {names:?}"
    );
    let authorizations = authorizations.lock().unwrap().clone();
    assert_eq!(
        authorizations,
        vec![None, Some(format!("Bearer {BEARER_TOKEN}"))],
        "the manifest must be requested anonymously and then with the token"
    );
}
