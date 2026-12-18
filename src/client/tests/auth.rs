//! Tests for auth.

use super::*;

#[rstest]
#[case::async_client(ClientKind::Async)]
#[cfg_attr(feature = "blocking", case::blocking_client(ClientKind::Blocking))]
#[tokio::test]
async fn test_auth(#[case] kind: ClientKind) {
    let _ = tracing_subscriber::fmt::try_init();
    for &image in TEST_IMAGES {
        let reference = Reference::try_from(image).expect("failed to parse reference");
        let c = TestClient::with_default_config(kind).await;
        let token = c
            .auth(
                &reference,
                &RegistryAuth::Anonymous,
                RegistryOperation::Pull,
            )
            .await
            .expect("result from auth request");

        assert!(token.is_some());
        check_auth_token(token.unwrap().as_ref());

        let tok = c
            .cached_token(&reference, RegistryOperation::Pull)
            .await
            .expect("token is available");
        // We test that the token is longer than a minimal hash.
        if let RegistryTokenType::Bearer(tok) = tok {
            check_auth_token(tok.token());
        } else {
            panic!("Unexpeted Basic Auth Token");
        }
    }
}
