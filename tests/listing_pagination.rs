// Tests that the listings follow the `Link` header to the next page.
use std::sync::{Arc, Mutex};

use axum::{
    http::{
        header::{CONTENT_TYPE, LINK},
        StatusCode, Uri,
    },
    response::{IntoResponse, Response},
    Router,
};
use oci_client::{
    client::{ClientConfig, ClientProtocol},
    errors::OciDistributionError,
    manifest::OCI_IMAGE_INDEX_MEDIA_TYPE,
    secrets::RegistryAuth,
    Client, Reference,
};
use tokio::net::TcpListener;

const SUBJECT_DIGEST: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A registry without authentication.
struct Registry {
    address: String,
    /// The path and query of each request, other than `/v2/`, in order.
    requests: Arc<Mutex<Vec<String>>>,
}

impl Registry {
    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn reference(&self) -> Reference {
        Reference::try_from(format!("{}/app@{SUBJECT_DIGEST}", self.address)).unwrap()
    }
}

/// Starts a registry that answers each request with `respond`. `respond` gets
/// the path and query of the request and the address of the registry.
async fn spawn(respond: fn(&str, &str) -> Response) -> Registry {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let requests = Arc::new(Mutex::new(Vec::new()));

    let (seen, registry_address) = (requests.clone(), address.clone());
    let app = Router::new().fallback(move |uri: Uri| async move {
        let request = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_default();
        if request == "/v2/" {
            return StatusCode::OK.into_response();
        }
        seen.lock().unwrap().push(request.clone());
        respond(&request, &registry_address)
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    Registry { address, requests }
}

fn client() -> Client {
    client_with_page_limit(ClientConfig::default().max_listing_pages)
}

fn client_with_page_limit(max_listing_pages: usize) -> Client {
    Client::new(ClientConfig {
        protocol: ClientProtocol::Http,
        max_listing_pages,
        ..Default::default()
    })
}

/// A page of a listing. `link` is the value of its `Link` header.
fn page(body: &str, link: Option<String>) -> Response {
    let mut response = (
        StatusCode::OK,
        [(CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response();
    if let Some(link) = link {
        response.headers_mut().insert(LINK, link.parse().unwrap());
    }
    response
}

fn tags(tags: &str, link: Option<&str>) -> Response {
    page(
        &format!(r#"{{"name":"app","tags":[{tags}]}}"#),
        link.map(|link| format!(r#"<{link}>; rel="next""#)),
    )
}

fn unexpected(request: &str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        format!("unexpected request for {request}"),
    )
        .into_response()
}

/// Without a page size, the tag list is every page. The registry sends
/// relative links, as Zot and the distribution registry do.
#[tokio::test]
async fn list_tags_follows_relative_links() {
    let registry = spawn(|request, _| match request {
        "/v2/app/tags/list" => tags(r#""a","b""#, Some("/v2/app/tags/list?n=2&last=b")),
        "/v2/app/tags/list?n=2&last=b" => tags(r#""c","d""#, Some("/v2/app/tags/list?n=2&last=d")),
        "/v2/app/tags/list?n=2&last=d" => tags(r#""e""#, None),
        other => unexpected(other),
    })
    .await;

    let response = client_with_page_limit(3)
        .list_tags(&registry.reference(), &RegistryAuth::Anonymous, None, None)
        .await
        .expect("a listing that ends at the page limit succeeds");

    assert_eq!("app", response.name);
    assert_eq!(vec!["a", "b", "c", "d", "e"], response.tags);
    assert_eq!(
        vec![
            "/v2/app/tags/list",
            "/v2/app/tags/list?n=2&last=b",
            "/v2/app/tags/list?n=2&last=d",
        ],
        registry.requests()
    );
}

#[tokio::test]
async fn list_tags_stops_at_the_page_limit() {
    let registry = spawn(|request, _| match request {
        "/v2/app/tags/list" => tags(r#""a""#, Some("?page=2")),
        "/v2/app/tags/list?page=2" => tags(r#""b""#, Some("?page=3")),
        other => unexpected(other),
    })
    .await;

    let error = client_with_page_limit(2)
        .list_tags(&registry.reference(), &RegistryAuth::Anonymous, None, None)
        .await
        .expect_err("expected the tag listing to exceed the limit");

    assert!(matches!(
        error,
        OciDistributionError::TooManyListingPages { limit: 2 }
    ));
    assert_eq!(
        vec!["/v2/app/tags/list", "/v2/app/tags/list?page=2"],
        registry.requests()
    );
}

/// `last` goes on the first request. The requests after it use the link as
/// the registry sent it.
#[tokio::test]
async fn list_tags_sends_last_on_the_first_request_only() {
    let registry = spawn(|request, _| match request {
        "/v2/app/tags/list?last=a" => tags(r#""b""#, Some("/v2/app/tags/list?page=2")),
        "/v2/app/tags/list?page=2" => tags(r#""c""#, None),
        other => unexpected(other),
    })
    .await;

    let response = client()
        .list_tags(
            &registry.reference(),
            &RegistryAuth::Anonymous,
            None,
            Some("a"),
        )
        .await
        .expect("expected the tag list");

    assert_eq!(vec!["b", "c"], response.tags);
    assert_eq!(
        vec!["/v2/app/tags/list?last=a", "/v2/app/tags/list?page=2"],
        registry.requests()
    );
}

/// With a page size, the tag list is one page, and the link is not followed.
#[tokio::test]
async fn list_tags_with_a_page_size_returns_one_page() {
    let registry = spawn(|request, _| match request {
        "/v2/app/tags/list?n=2" => tags(r#""a","b""#, Some("/v2/app/tags/list?n=2&last=b")),
        other => unexpected(other),
    })
    .await;

    let response = client()
        .list_tags(
            &registry.reference(),
            &RegistryAuth::Anonymous,
            Some(2),
            None,
        )
        .await
        .expect("expected one page");

    assert_eq!(vec!["a", "b"], response.tags);
    assert_eq!(vec!["/v2/app/tags/list?n=2"], registry.requests());
}

/// A response without a `Link` header is the whole list.
#[tokio::test]
async fn list_tags_without_a_link_sends_one_request() {
    let registry = spawn(|request, _| match request {
        "/v2/app/tags/list" => tags(r#""a","b""#, None),
        other => unexpected(other),
    })
    .await;

    let response = client()
        .list_tags(&registry.reference(), &RegistryAuth::Anonymous, None, None)
        .await
        .expect("expected the tag list");

    assert_eq!(vec!["a", "b"], response.tags);
    assert_eq!(vec!["/v2/app/tags/list"], registry.requests());
}

/// A link to another origin is an error, and the client does not follow it.
#[tokio::test]
async fn list_tags_refuses_a_link_to_another_origin() {
    let registry = spawn(|request, _| match request {
        "/v2/app/tags/list" => tags(
            r#""a""#,
            Some("http://other.example/v2/app/tags/list?last=a"),
        ),
        other => unexpected(other),
    })
    .await;

    let err = client()
        .list_tags(&registry.reference(), &RegistryAuth::Anonymous, None, None)
        .await
        .expect_err("expected the link to be refused");

    assert!(
        matches!(&err, OciDistributionError::SpecViolationError(message)
            if message.contains("http://other.example/v2/app/tags/list?last=a")),
        "expected a SpecViolationError that names the link, got {err:?}"
    );
    assert_eq!(vec!["/v2/app/tags/list"], registry.requests());
}

/// A `Link` header that has no `<...>` target is an error.
#[tokio::test]
async fn list_tags_refuses_a_link_without_a_target() {
    let registry = spawn(|request, _| match request {
        "/v2/app/tags/list" => page(
            r#"{"name":"app","tags":["a"]}"#,
            Some("/v2/app/tags/list?last=a".to_string()),
        ),
        other => unexpected(other),
    })
    .await;

    let err = client()
        .list_tags(&registry.reference(), &RegistryAuth::Anonymous, None, None)
        .await
        .expect_err("expected the link to be refused");

    assert!(
        matches!(&err, OciDistributionError::SpecViolationError(_)),
        "expected a SpecViolationError, got {err:?}"
    );
}

/// Without a page size, the catalog is every page. The registry sends an
/// absolute link to itself.
#[tokio::test]
async fn catalog_follows_absolute_links_to_the_registry() {
    let registry = spawn(|request, address| match request {
        "/v2/_catalog" => page(
            r#"{"repositories":["a","b"]}"#,
            Some(format!(
                r#"<http://{address}/v2/_catalog?last=b&n=2>; rel="next""#
            )),
        ),
        "/v2/_catalog?last=b&n=2" => page(r#"{"repositories":["c"]}"#, None),
        other => unexpected(other),
    })
    .await;

    let response = client_with_page_limit(0)
        .catalog(&registry.reference(), &RegistryAuth::Anonymous, None, None)
        .await
        .expect("a zero limit permits pagination");

    assert_eq!(vec!["a", "b", "c"], response.repositories);
    assert_eq!(
        vec!["/v2/_catalog", "/v2/_catalog?last=b&n=2"],
        registry.requests()
    );
}

#[tokio::test]
async fn catalog_stops_at_the_page_limit() {
    let registry = spawn(|request, _| match request {
        "/v2/_catalog" => page(
            r#"{"repositories":["a"]}"#,
            Some(r#"<?page=2>; rel="next""#.to_string()),
        ),
        other => unexpected(other),
    })
    .await;

    let error = client_with_page_limit(1)
        .catalog(&registry.reference(), &RegistryAuth::Anonymous, None, None)
        .await
        .expect_err("expected the catalog listing to exceed the limit");

    assert!(matches!(
        error,
        OciDistributionError::TooManyListingPages { limit: 1 }
    ));
    assert_eq!(vec!["/v2/_catalog"], registry.requests());
}

/// With a page size, the catalog is one page, and the link is not followed.
#[tokio::test]
async fn catalog_with_a_page_size_returns_one_page() {
    let registry = spawn(|request, _| match request {
        "/v2/_catalog?n=2" => page(
            r#"{"repositories":["a","b"]}"#,
            Some(r#"</v2/_catalog?last=b&n=2>; rel="next""#.to_string()),
        ),
        other => unexpected(other),
    })
    .await;

    let response = client()
        .catalog(
            &registry.reference(),
            &RegistryAuth::Anonymous,
            Some(2),
            None,
        )
        .await
        .expect("expected one page");

    assert_eq!(vec!["a", "b"], response.repositories);
    assert_eq!(vec!["/v2/_catalog?n=2"], registry.requests());
}

fn referrers(digests: &[&str], link: Option<&str>) -> Response {
    let manifests: Vec<String> = digests
        .iter()
        .map(|hex| {
            format!(
                r#"{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{}","size":2}}"#,
                hex.repeat(64)
            )
        })
        .collect();
    let mut response = page(
        &format!(
            r#"{{"schemaVersion":2,"mediaType":"{OCI_IMAGE_INDEX_MEDIA_TYPE}","manifests":[{}]}}"#,
            manifests.join(",")
        ),
        link.map(|link| format!(r#"<{link}>; rel="next""#)),
    );
    response
        .headers_mut()
        .insert(CONTENT_TYPE, OCI_IMAGE_INDEX_MEDIA_TYPE.parse().unwrap());
    response
}

/// The referrers of every page are returned in one index.
#[tokio::test]
async fn pull_referrers_follows_links() {
    let registry = spawn(|request, _| {
        let first = format!("/v2/app/referrers/{SUBJECT_DIGEST}");
        let second = format!("{first}?page=2");
        if request == first {
            referrers(&["b", "c"], Some(&second))
        } else if request == second {
            referrers(&["d"], None)
        } else {
            unexpected(request)
        }
    })
    .await;

    let index = client()
        .pull_referrers(&registry.reference(), None)
        .await
        .expect("expected the referrers");

    let digests: Vec<&str> = index.manifests.iter().map(|m| m.digest.as_str()).collect();
    assert_eq!(
        vec![
            format!("sha256:{}", "b".repeat(64)),
            format!("sha256:{}", "c".repeat(64)),
            format!("sha256:{}", "d".repeat(64)),
        ],
        digests
    );
    assert_eq!(2, registry.requests().len(), "{:?}", registry.requests());
}

#[tokio::test]
async fn pull_referrers_stops_at_the_page_limit() {
    let path = format!("/v2/app/referrers/{SUBJECT_DIGEST}");
    let registry = spawn(|request, _| {
        if request == format!("/v2/app/referrers/{SUBJECT_DIGEST}") {
            referrers(&["b"], Some("?page=2"))
        } else {
            unexpected(request)
        }
    })
    .await;

    let error = client_with_page_limit(1)
        .pull_referrers(&registry.reference(), None)
        .await
        .expect_err("expected the referrers listing to exceed the limit");

    assert!(matches!(
        error,
        OciDistributionError::TooManyListingPages { limit: 1 }
    ));
    assert_eq!(vec![path], registry.requests());
}
