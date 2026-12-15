// When the token service of a registry refuses a token request, the client must report that
// refusal. It must not return the `401 Unauthorized` response that the registry gave to the
// request without credentials, which hides the reason (a wrong password, a scope the account
// does not have).
use std::sync::{Arc, Mutex};

use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, Uri},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    errors::OciDistributionError,
    secrets::RegistryAuth,
    Client, Reference,
};
use tokio::net::{TcpListener, TcpSocket};

const TOKEN_SERVICE_REASON: &str = "invalid username or password";
/// A JWT with an empty header and payload. The token cache only reads the payload.
const BEARER_TOKEN: &str = "e30.e30.signature";

/// The path and the `Authorization` header of each request the registry received, in order.
/// The `/v2/` endpoint and the token service are not recorded.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

/// Which token requests the token service refuses.
#[derive(Clone, Copy)]
enum Refuse {
    Every(StatusCode),
    PushScope,
    Redirect,
}

/// What the handlers of the registry share.
#[derive(Clone)]
struct Registry {
    seen: Seen,
    /// The token realm. `None` uses the registry itself.
    token_service: Option<String>,
}

fn challenge(registry: &Registry, headers: &HeaderMap) -> [(&'static str, String); 1] {
    let realm = registry.token_service.clone().unwrap_or_else(|| {
        let host = headers.get("Host").unwrap().to_str().unwrap();
        format!("http://{host}/token")
    });
    [(
        "WWW-Authenticate",
        format!("Bearer realm=\"{realm}\",service=\"registry\""),
    )]
}

/// Records the request. Accepts it when it carries the bearer token, and challenges otherwise.
async fn resource(
    State(registry): State<Registry>,
    uri: Uri,
    headers: HeaderMap,
) -> (StatusCode, [(&'static str, String); 1], &'static str) {
    let authorization = headers
        .get("Authorization")
        .map(|value| value.to_str().unwrap_or("<not utf-8>").to_string());
    let authorized = authorization.as_deref() == Some(&format!("Bearer {BEARER_TOKEN}"));
    registry
        .seen
        .lock()
        .unwrap()
        .push((uri.path().to_string(), authorization));
    if authorized {
        (
            StatusCode::OK,
            [("Content-Type", "application/json".to_string())],
            r#"{"name":"repo","tags":["latest"]}"#,
        )
    } else {
        (StatusCode::UNAUTHORIZED, challenge(&registry, &headers), "")
    }
}

/// A registry with bearer authentication, whose token service refuses the requests that
/// `refuse` selects.
async fn spawn(refuse: Refuse, seen: Seen) -> String {
    spawn_with_token_service(refuse, seen, None).await
}

/// The same registry, which names `token_service` as the address of its token service.
async fn spawn_with_token_service(
    refuse: Refuse,
    seen: Seen,
    token_service: Option<String>,
) -> String {
    let token = move |RawQuery(query): RawQuery| async move {
        let push = query.unwrap_or_default().contains("push");
        match (refuse, push) {
            (Refuse::Redirect, _) => (
                StatusCode::TEMPORARY_REDIRECT,
                [("Location", "/redirected-token")],
                TOKEN_SERVICE_REASON,
            )
                .into_response(),
            (Refuse::Every(status), _) => (status, TOKEN_SERVICE_REASON).into_response(),
            (Refuse::PushScope, true) => {
                (StatusCode::UNAUTHORIZED, TOKEN_SERVICE_REASON).into_response()
            }
            (Refuse::PushScope, false) => {
                (StatusCode::OK, format!(r#"{{"token":"{BEARER_TOKEN}"}}"#)).into_response()
            }
        }
    };
    let router = Router::new()
        .route(
            "/v2/",
            get(
                |State(registry): State<Registry>, headers: HeaderMap| async move {
                    (StatusCode::UNAUTHORIZED, challenge(&registry, &headers))
                },
            ),
        )
        .route("/token", get(token))
        .route(
            "/redirected-token",
            get(|| async { StatusCode::IM_A_TEAPOT }),
        )
        .route("/v2/repo/tags/list", get(resource))
        .route("/v2/repo/blobs/uploads/", post(resource))
        .with_state(Registry {
            seen,
            token_service,
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    address
}

fn client() -> Client {
    Client::new(ClientConfig {
        protocol: ClientProtocol::Http,
        ..Default::default()
    })
}

fn assert_token_service_refusal(err: &OciDistributionError, expected_status: StatusCode) {
    assert!(
        matches!(err, OciDistributionError::AuthenticationFailure { status, reason }
            if *status == expected_status.as_u16() && reason == TOKEN_SERVICE_REASON),
        "expected HTTP {expected_status} from the token service, got {err:?}"
    );
}

#[rstest::rstest]
#[case::unauthorized(StatusCode::UNAUTHORIZED)]
#[case::service_unavailable(StatusCode::SERVICE_UNAVAILABLE)]
#[tokio::test]
async fn a_refused_token_request_is_reported(#[case] status: StatusCode) {
    let seen = Seen::default();
    // Use the same response body for both statuses: callers should not have to parse it.
    let registry = spawn(Refuse::Every(status), seen.clone()).await;
    let image = Reference::try_from(format!("{registry}/repo:latest")).unwrap();
    let auth = RegistryAuth::Basic("user".to_string(), "wrong".to_string());

    let err = client()
        .list_tags(&image, &auth, None, None)
        .await
        .unwrap_err();

    assert_token_service_refusal(&err, status);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("/v2/repo/tags/list".to_string(), None)],
        "the registry should not receive the request again once the token request was refused"
    );
}

#[tokio::test]
async fn a_refused_anonymous_token_request_is_reported() {
    let seen = Seen::default();
    let registry = spawn(Refuse::Every(StatusCode::UNAUTHORIZED), seen.clone()).await;
    let image = Reference::try_from(format!("{registry}/repo:latest")).unwrap();

    let err = client()
        .list_tags(&image, &RegistryAuth::Anonymous, None, None)
        .await
        .unwrap_err();

    assert_token_service_refusal(&err, StatusCode::UNAUTHORIZED);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("/v2/repo/tags/list".to_string(), None)]
    );
}

#[tokio::test]
async fn a_token_request_refused_for_another_scope_is_reported() {
    let seen = Seen::default();
    let registry = spawn(Refuse::PushScope, seen.clone()).await;
    let image = Reference::try_from(format!("{registry}/repo:latest")).unwrap();
    let auth = RegistryAuth::Basic("user".to_string(), "password".to_string());
    let client = client();

    // The pull token is granted, so the client holds working credentials for the registry.
    client.list_tags(&image, &auth, None, None).await.unwrap();

    let err = client
        .push_blob(&image, b"blob".to_vec(), "sha256:unused")
        .await
        .unwrap_err();

    assert_token_service_refusal(&err, StatusCode::UNAUTHORIZED);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("/v2/repo/tags/list".to_string(), None),
            (
                "/v2/repo/tags/list".to_string(),
                Some(format!("Bearer {BEARER_TOKEN}"))
            ),
            ("/v2/repo/blobs/uploads/".to_string(), None),
        ],
        "the registry should not receive the upload request again"
    );
}

#[tokio::test]
async fn an_unreachable_token_service_is_reported() {
    // A socket that is bound and does not listen. Connections to its address are refused, and
    // the registry cannot get the same address, because the socket lives until the test ends.
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let token_service = socket.local_addr().unwrap().to_string();
    let registry = spawn_with_token_service(
        Refuse::Every(StatusCode::UNAUTHORIZED),
        Seen::default(),
        Some(format!("https://{token_service}/token")),
    )
    .await;
    let image = Reference::try_from(format!("{registry}/repo:latest")).unwrap();
    let auth = RegistryAuth::Basic("user".to_string(), "password".to_string());

    let client = Client::new(ClientConfig {
        protocol: ClientProtocol::Http,
        trusted_token_origins: [(
            registry,
            vec![format!("https://{token_service}").parse().unwrap()],
        )]
        .into(),
        ..Default::default()
    });
    let err = client
        .list_tags(&image, &auth, None, None)
        .await
        .unwrap_err();

    assert!(
        matches!(err, OciDistributionError::RequestError(_))
            && err.to_string().contains(&token_service),
        "expected the error of the request to the token service, got {err:?}"
    );
}

#[tokio::test]
async fn token_requests_do_not_follow_even_same_origin_redirects() {
    let seen = Seen::default();
    let registry = spawn(Refuse::Redirect, seen.clone()).await;
    let image = Reference::try_from(format!("{registry}/repo:latest")).unwrap();
    let auth = RegistryAuth::Basic("user".to_string(), "password".to_string());

    let err = client()
        .list_tags(&image, &auth, None, None)
        .await
        .unwrap_err();

    assert_token_service_refusal(&err, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("/v2/repo/tags/list".to_string(), None)]
    );
}
