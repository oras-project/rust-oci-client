// Registries such as Docker Hub require a token that can pull the source
// repository before they allow a cross-repository mount. The client must ask
// for both the destination push scope and the source pull scope.
use std::sync::{Arc, Mutex};

use axum::{
    extract::{Query, State},
    http::{header::AUTHORIZATION, HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    secrets::RegistryAuth,
    Client, Reference,
};
use tokio::net::TcpListener;

const BEARER_TOKEN: &str = "mount-token";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A registry that challenges mount requests for a bearer token and records
/// the scopes requested from its token service.
#[derive(Clone, Default)]
struct Registry {
    /// The `host:port` of the registry, as it appears in the references.
    address: String,
    /// The `scope` query parameters of every token request, in order.
    token_scopes: Arc<Mutex<Vec<String>>>,
    /// The `Authorization` header of every mount request, in order.
    mount_authorizations: Arc<Mutex<Vec<Option<String>>>>,
}

impl Registry {
    fn token_scopes(&self) -> Vec<String> {
        self.token_scopes.lock().unwrap().clone()
    }

    fn mount_authorizations(&self) -> Vec<Option<String>> {
        self.mount_authorizations.lock().unwrap().clone()
    }
}

async fn token(
    State(registry): State<Registry>,
    Query(query): Query<Vec<(String, String)>>,
) -> String {
    registry.token_scopes.lock().unwrap().extend(
        query
            .into_iter()
            .filter(|(name, _)| name == "scope")
            .map(|(_, scope)| scope),
    );
    format!(r#"{{"token":"{BEARER_TOKEN}"}}"#)
}

async fn resource(
    State(registry): State<Registry>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    if method != Method::POST {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(destination) = uri
        .path()
        .strip_prefix("/v2/")
        .and_then(|path| path.strip_suffix("/blobs/uploads/"))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let authorization = headers
        .get(AUTHORIZATION)
        .map(|value| value.to_str().unwrap().to_owned());
    registry
        .mount_authorizations
        .lock()
        .unwrap()
        .push(authorization.clone());

    if authorization.as_deref() == Some(&format!("Bearer {BEARER_TOKEN}")) {
        return (
            StatusCode::CREATED,
            [(
                "Location",
                format!("/v2/{destination}/blobs/uploads/mount-id"),
            )],
            "",
        )
            .into_response();
    }
    (
        StatusCode::UNAUTHORIZED,
        [(
            "WWW-Authenticate",
            format!(
                r#"Bearer realm="http://{}/token",service="registry",scope="repository:{destination}:pull,push""#,
                registry.address
            ),
        )],
        "",
    )
        .into_response()
}

async fn spawn_registry() -> Registry {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let registry = Registry {
        address,
        ..Default::default()
    };
    let app = Router::new()
        .route("/token", get(token))
        .fallback(resource)
        .with_state(registry.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    registry
}

fn client_config() -> ClientConfig {
    ClientConfig {
        protocol: ClientProtocol::Http,
        ..Default::default()
    }
}

#[tokio::test]
async fn a_mount_requests_pull_on_the_source_repository() {
    let registry = spawn_registry().await;
    let client = Client::new(client_config());
    client
        .store_auth_if_needed(&registry.address, &RegistryAuth::Anonymous)
        .await;
    let destination =
        Reference::try_from(format!("{}/dest/repo:latest", registry.address)).unwrap();
    let source = Reference::try_from(format!("{}/source/repo:latest", registry.address)).unwrap();

    client
        .mount_blob(&destination, &source, DIGEST)
        .await
        .expect("the mount should succeed through the token service");

    assert_eq!(
        registry.token_scopes(),
        vec![
            "repository:dest/repo:pull,push".to_string(),
            "repository:source/repo:pull".to_string(),
        ],
        "the token request must cover both repositories"
    );
    assert_eq!(
        registry.mount_authorizations(),
        vec![None, Some(format!("Bearer {BEARER_TOKEN}"))],
        "the mount must be challenged and then retried with the token"
    );
}

#[tokio::test]
async fn a_mount_reuses_the_token_for_the_same_scopes() {
    let registry = spawn_registry().await;
    let client = Client::new(client_config());
    client
        .store_auth_if_needed(&registry.address, &RegistryAuth::Anonymous)
        .await;
    let destination =
        Reference::try_from(format!("{}/dest/repo:latest", registry.address)).unwrap();
    let source = Reference::try_from(format!("{}/source/repo:latest", registry.address)).unwrap();

    client
        .mount_blob(&destination, &source, DIGEST)
        .await
        .expect("the first mount should succeed");
    let scopes = registry.token_scopes();
    registry.mount_authorizations.lock().unwrap().clear();
    client
        .mount_blob(&destination, &source, DIGEST)
        .await
        .expect("the second mount should succeed");

    assert_eq!(
        registry.mount_authorizations(),
        vec![Some(format!("Bearer {BEARER_TOKEN}"))],
        "the second mount must use the cached token on its first attempt"
    );
    assert_eq!(
        registry.token_scopes(),
        scopes,
        "the second mount must not request another token"
    );
}
