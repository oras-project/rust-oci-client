//! Tests for request.

use http::header::{AUTHORIZATION, USER_AGENT};

use super::*;
use crate::{
    client::request::validate_registry_response, errors::OciErrorCode, token_cache::RegistryToken,
};

#[test]
fn test_validate_registry_response_server_error_non_utf8_body() {
    let err = validate_registry_response(
        StatusCode::BAD_GATEWAY,
        &[0xff, 0xfe, b'o', b'k'],
        "https://example.com",
    )
    .expect_err("5xx should be an error");
    match err {
        OciDistributionError::ServerError { code, message, .. } => {
            assert_eq!(502, code);
            assert_eq!("\u{fffd}\u{fffd}ok", message);
        }
        e => panic!("expected ServerError, got {e:?}"),
    }
}

#[test]
fn test_validate_registry_response_unknown_error_code() {
    let err = validate_registry_response(
        StatusCode::CONFLICT,
        br#"{"errors":[{"code":"ARTIFACT_LOCKED","message":"artifact is locked"}]}"#,
        "https://example.com",
    )
    .expect_err("4xx should be an error");
    match err {
        OciDistributionError::RegistryError { code, envelope, .. } => {
            assert_eq!(409, code);
            assert_eq!(
                OciErrorCode::Other("ARTIFACT_LOCKED".to_string()),
                envelope.errors[0].code
            );
            assert_eq!("artifact is locked", envelope.errors[0].message);
        }
        e => panic!("expected RegistryError, got {e:?}"),
    }
}

#[test]
fn requests_carry_the_configured_user_agent() -> anyhow::Result<()> {
    let client = Client::new_with_transport(
        ClientConfig {
            user_agent: "configured-agent",
            ..Default::default()
        },
        tower::service_fn(|_: transport::Request| async {
            Ok::<_, Infallible>(http::Response::new(transport::Body::empty()))
        }),
    );

    let request = client
        .request(Method::GET, "https://registry.example/v2/")?
        .build()?;

    assert_eq!(request.headers()[USER_AGENT], "configured-agent");
    Ok(())
}

#[test]
fn user_agent_override_takes_precedence_and_defaults_cleanly() -> anyhow::Result<()> {
    let default_client = Client::new_with_transport(
        ClientConfig::default(),
        tower::service_fn(|_: transport::Request| async {
            Ok::<_, Infallible>(http::Response::new(transport::Body::empty()))
        }),
    );
    let default_req = default_client
        .request(Method::GET, "https://registry.example/v2/")?
        .build()?;
    assert_eq!(
        default_req.headers()[USER_AGENT],
        ClientConfig::default().user_agent
    );

    let override_client = Client::new_with_transport(
        ClientConfig {
            user_agent: "static-agent/1.0",
            user_agent_override: Some("dynamic-agent/2.0".to_string()),
            ..Default::default()
        },
        tower::service_fn(|_: transport::Request| async {
            Ok::<_, Infallible>(http::Response::new(transport::Body::empty()))
        }),
    );
    let override_req = override_client
        .request(Method::GET, "https://registry.example/v2/")?
        .build()?;
    assert_eq!(override_req.headers()[USER_AGENT], "dynamic-agent/2.0");
    Ok(())
}

#[tokio::test]
async fn requests_are_sent_through_the_transport() -> anyhow::Result<()> {
    let client = Client::new_with_transport(
        ClientConfig::default(),
        tower::service_fn(|request: transport::Request| async move {
            let body = format!("{} {}", request.method(), request.uri());
            Ok::<_, Infallible>(http::Response::new(transport::Body::from(body)))
        }),
    );

    let response = client
        .request(Method::GET, "https://registry.example/v2/")?
        .query("n", 10)
        .send()
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        transport::collect(response.into_body()).await?,
        "GET https://registry.example/v2/?n=10"
    );
    Ok(())
}

#[test]
fn unfollowed_redirects_are_reported_as_a_transport_problem() {
    let err = validate_registry_response(
        StatusCode::TEMPORARY_REDIRECT,
        b"",
        "https://registry.example/v2/repo/blobs/sha256:abc",
    )
    .expect_err("3xx should be an error");
    match err {
        OciDistributionError::ServerError { code, message, .. } => {
            assert_eq!(307, code);
            assert!(message.contains("did not follow the redirect"), "{message}");
        }
        e => panic!("expected ServerError, got {e:?}"),
    }
}

/// The blocking client takes a custom transport the same way the
/// async client does. It runs each request through that transport
/// on its background thread.
#[cfg(feature = "blocking")]
#[test]
fn blocking_client_sends_requests_through_a_custom_transport() -> anyhow::Result<()> {
    let client = crate::blocking::Client::new_with_transport(
        ClientConfig {
            user_agent: "configured-agent",
            ..Default::default()
        },
        tower::service_fn(|request: transport::Request| async move {
            assert_eq!(request.headers()[USER_AGENT], "configured-agent");
            let body = br#"{"name":"hello-wasm","tags":["v1","v2"]}"#;
            Ok::<_, Infallible>(http::Response::new(transport::Body::from(body.to_vec())))
        }),
    );

    let image = Reference::try_from(HELLO_IMAGE_TAG)?;
    let response = client.list_tags(&image, &RegistryAuth::Anonymous, None, None)?;

    assert_eq!(response.name, "hello-wasm");
    assert_eq!(response.tags, vec!["v1", "v2"]);
    Ok(())
}

#[rstest]
#[case::async_client(ClientKind::Async)]
#[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
#[tokio::test]
async fn test_apply_accept(#[case] kind: ClientKind) -> anyhow::Result<()> {
    let client = TestClient::with_default_config(kind).await;
    let url = "https://example.com/some/module.wasm";

    assert_eq!(
        client
            .request_headers(Method::GET, url, Apply::Accept(&["*/*"]))
            .await?["Accept"],
        "*/*"
    );

    assert_eq!(
        client
            .request_headers(
                Method::GET,
                url,
                Apply::Accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
            )
            .await?["Accept"],
        MIME_TYPES_DISTRIBUTION_MANIFEST.join(", ")
    );

    Ok(())
}

#[rstest]
#[case::async_client(ClientKind::Async)]
#[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
#[tokio::test]
async fn test_apply_auth_no_token(#[case] kind: ClientKind) -> anyhow::Result<()> {
    let client = TestClient::with_default_config(kind).await;
    let headers = client
        .request_headers(
            Method::GET,
            "https://example.com/some/module.wasm",
            Apply::Auth(
                Reference::try_from(HELLO_IMAGE_TAG)?,
                RegistryOperation::Pull,
            ),
        )
        .await?;
    assert!(!headers.contains_key("Authorization"));

    Ok(())
}

#[rstest]
#[case::async_client(ClientKind::Async)]
#[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
#[tokio::test]
async fn test_apply_auth_bearer_token(#[case] kind: ClientKind) -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt::try_init();
    let client = TestClient::with_default_config(kind).await;
    let image = Reference::try_from(HELLO_IMAGE_TAG)?;
    // The token cache only reads the JWT payload; it never verifies signatures.
    let token = "e30.e30.signature".to_string();

    // we have to have it in the stored auth so we'll get to the token cache check.
    client
        .store_auth(image.resolve_registry(), RegistryAuth::Anonymous)
        .await;

    client
        .insert_token(
            &image,
            RegistryOperation::Pull,
            RegistryTokenType::Bearer(RegistryToken::Token {
                token: token.clone(),
            }),
        )
        .await;

    let authorization = client
        .request_headers(
            Method::GET,
            "https://webassembly.azurecr.io/v2/hello-wasm/blobs/sha256:deadbeef",
            Apply::Auth(image.clone(), RegistryOperation::Pull),
        )
        .await?[AUTHORIZATION]
        .clone();
    assert_eq!(authorization, format!("Bearer {token}"));
    assert!(authorization.is_sensitive());
    assert!(!format!("{authorization:?}").contains(&token));

    // The token must not be sent to a host other than the registry it
    // belongs to.
    let headers = client
        .request_headers(
            Method::GET,
            "https://example.com/some/module.wasm",
            Apply::Auth(image, RegistryOperation::Pull),
        )
        .await?;
    assert!(!headers.contains_key("Authorization"));

    Ok(())
}

#[rstest]
#[case::async_client(ClientKind::Async)]
#[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
#[tokio::test]
async fn test_apply_auth_basic_not_forwarded_cross_host(
    #[case] kind: ClientKind,
) -> anyhow::Result<()> {
    let client = TestClient::with_default_config(kind).await;
    let image = Reference::try_from(HELLO_IMAGE_TAG)?;
    client
        .store_auth(
            image.resolve_registry(),
            RegistryAuth::Basic("user".to_string(), "pass".to_string()),
        )
        .await;
    client
        .insert_token(
            &image,
            RegistryOperation::Push,
            RegistryTokenType::Basic("user".to_string(), "pass".to_string()),
        )
        .await;

    let headers = client
        .request_headers(
            Method::PATCH,
            "https://webassembly.azurecr.io/v2/hello-wasm/blobs/uploads/abc",
            Apply::Auth(image.clone(), RegistryOperation::Push),
        )
        .await?;
    let authorization = &headers[AUTHORIZATION];
    assert!(authorization.is_sensitive());
    assert!(!format!("{authorization:?}").contains("pass"));

    let headers = client
        .request_headers(
            Method::PATCH,
            "https://elsewhere.example.com/upload/abc",
            Apply::Auth(image, RegistryOperation::Push),
        )
        .await?;
    assert!(!headers.contains_key("Authorization"));

    Ok(())
}
