//! Build HTTP requests, apply credentials and interpret registry responses.

use base64::Engine as _;
use http::{
    header::{
        HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, LOCATION,
        USER_AGENT,
    },
    Method, StatusCode,
};
use tower::ServiceExt;
use tracing::debug;
use url::Url;

use super::Client;
use crate::{
    errors::*,
    secrets::RegistryAuth,
    token_cache::{scopes_for, RegistryOperation, RegistryTokenType},
    transport, Reference,
};

impl Client {
    /// Applies [`ClientConfig::max_response_bytes`] to the body of `response`.
    ///
    /// Reading a longer body fails if the response is successful. The body of
    /// any other response is cut short instead, so that the caller can still
    /// report, or act on, its status.
    pub(super) fn limit_response(&self, response: transport::Response) -> transport::Response {
        let limit = self.config.max_response_bytes;
        if response.status().is_success() {
            response.map(|body| transport::limit_body(body, limit))
        } else {
            response.map(|body| transport::truncate_body(body, limit))
        }
    }

    /// Sends `request` through the transport of the client. The body of the
    /// response is not limited: see [`Self::limit_response`].
    pub(super) async fn send_request(
        &self,
        request: transport::Request,
    ) -> Result<transport::Response> {
        self.transport
            .clone()
            .oneshot(request)
            .await
            .map_err(transport::into_oci_error)
    }

    /// Returns the `Location` header of a response that has the expected status.
    ///
    /// `url` is the URL that the response came from. The function uses it only
    /// in error messages.
    pub(super) async fn extract_location_header(
        &self,
        image: &Reference,
        res: transport::Response,
        url: &str,
        expected_status: &StatusCode,
    ) -> Result<String> {
        debug!(expected_status_code=?expected_status.as_u16(),
            status_code=?res.status().as_u16(),
            "extract location header");
        if res.status().eq(expected_status) {
            let location_header = res.headers().get(LOCATION);
            debug!(location=?location_header, "Location header");
            match location_header {
                None => Err(OciDistributionError::RegistryNoLocationError),
                Some(lh) => self.config.location_header_to_url(image, lh),
            }
        } else if res.status().is_success() && expected_status.is_success() {
            Err(OciDistributionError::SpecViolationError(format!(
                "Expected HTTP Status {}, got {} instead",
                expected_status,
                res.status(),
            )))
        } else {
            let code = res.status().as_u16();
            let effective_url = response_url(&res, url);
            let message = response_text(res).await?;
            Err(OciDistributionError::ServerError {
                url: effective_url,
                code,
                message,
            })
        }
    }
}

/// Builds the error that corresponds to a non-`200 OK` registry response.
///
/// The OCI spec technically does not allow any codes but 200, 500, 401, and 404.
/// Obviously, HTTP servers are going to send other codes. This tries to catch the
/// obvious ones (4XX, 5XX). Anything else is just treated as an error.
pub(super) fn registry_error(status: StatusCode, body: &[u8], url: &str) -> OciDistributionError {
    match status {
        StatusCode::UNAUTHORIZED => OciDistributionError::UnauthorizedError {
            url: url.to_string(),
        },
        s if s.is_success() => OciDistributionError::SpecViolationError(format!(
            "Expected HTTP Status {}, got {} instead",
            StatusCode::OK,
            status,
        )),
        // The HTTP transport must follow redirects. If a redirect gets to
        // this point, the transport did not follow it.
        s if s.is_redirection() => unfollowed_redirect_error(s, url),
        s if s.is_client_error() => {
            match serde_json::from_slice::<OciEnvelope>(body) {
                // According to the OCI spec, we should see an error in the message body.
                Ok(envelope) => OciDistributionError::RegistryError {
                    code: s.as_u16(),
                    envelope,
                    url: url.to_string(),
                },
                // Fall back to a plain server error if the body isn't a valid `OciEnvelope`
                Err(_) => OciDistributionError::ServerError {
                    code: s.as_u16(),
                    url: url.to_string(),
                    message: String::from_utf8_lossy(body).to_string(),
                },
            }
        }
        // All the other status codes: mostly 5xx, but also 1xx and non-standard codes.
        // Use a lossy conversion so a non UTF-8 body doesn't hide the status code
        s => OciDistributionError::ServerError {
            code: s.as_u16(),
            url: url.to_string(),
            message: String::from_utf8_lossy(body).to_string(),
        },
    }
}

// Blob downloads use this directly so they do not have to read a redirect
// body, which can contain a signed storage URL.
/// Reports a redirect that the transport did not follow. The response body
/// does not need to contain a registry error.
pub(super) fn unfollowed_redirect_error(status: StatusCode, url: &str) -> OciDistributionError {
    OciDistributionError::ServerError {
        code: status.as_u16(),
        url: url.to_string(),
        message: "the registry redirected the request, but the HTTP transport of the client \
                  did not follow the redirect"
            .to_string(),
    }
}

/// Returns `Ok(())` if `status` is `200 OK`, otherwise returns the error built
/// by [`registry_error`].
pub(super) fn validate_registry_response(status: StatusCode, body: &[u8], url: &str) -> Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(registry_error(status, body, url))
    }
}

/// Reads the body of a response as text.
pub(super) async fn response_text(response: transport::Response) -> Result<String> {
    let body = transport::collect(response.into_body()).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Returns the URL that produced `response`.
///
/// A transport that follows a redirect can record the URL it ended on in an
/// [`transport::EffectiveUrl`] extension of the response. If the response
/// carries no such record, the function returns `requested`, the URL of the
/// request.
pub(super) fn response_url(response: &transport::Response, requested: &str) -> String {
    response
        .extensions()
        .get::<transport::EffectiveUrl>()
        .map(|effective| effective.0.to_string())
        .unwrap_or_else(|| requested.to_string())
}

/// Returns the value of the `Content-Length` header of `headers`.
pub(super) fn content_length_header(headers: &HeaderMap) -> Option<u64> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

/// Builds a request that a [`Client`] sends through its transport.
///
/// This type adds to [`http::request::Builder`] the operations that the
/// client needs: query parameters, registry credentials and a transport body.
pub(super) struct RequestBuilder<'a> {
    client: &'a Client,
    url: Url,
    builder: http::request::Builder,
    body: transport::Body,
    /// How to answer a challenge of the registry. `None` for a request that
    /// carries no registry credentials.
    auth: Option<RequestAuth>,
}

/// What a request needs to answer an authentication challenge of the registry.
pub(super) struct RequestAuth {
    pub(super) registry: String,
    /// The scopes that the client expects the request to need.
    pub(super) scopes: Vec<String>,
    /// The credentials that the client holds for the registry.
    pub(super) credentials: RegistryAuth,
}

impl<'a> RequestBuilder<'a> {
    /// Creates a builder for a `method` request to `url`.
    ///
    /// The request has the `User-Agent` header from the client configuration.
    pub(super) fn from_client(
        client: &'a Client,
        method: Method,
        url: impl AsRef<str>,
    ) -> Result<Self> {
        let url = Url::parse(url.as_ref())
            .map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
        let builder = http::Request::builder()
            .method(method)
            .header(USER_AGENT, client.config.user_agent);
        Ok(Self {
            client,
            url,
            builder,
            body: transport::Body::empty(),
            auth: None,
        })
    }

    /// Appends a query parameter to the URL of the request.
    pub(super) fn query(mut self, name: &str, value: impl std::fmt::Display) -> Self {
        self.url
            .query_pairs_mut()
            .append_pair(name, &value.to_string());
        self
    }

    /// Sets a header of the request.
    ///
    /// If the name or the value is not valid, [`Self::build`] returns an error.
    /// [`http::request::Builder::header`] works in the same way.
    pub(super) fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.builder = self.builder.header(key, value);
        self
    }

    /// Sets the body of the request.
    pub(super) fn body(mut self, body: impl Into<transport::Body>) -> Self {
        self.body = body.into();
        self
    }

    /// Sets the `Accept` header of the request.
    pub(super) fn apply_accept(self, accept: &[&str]) -> Self {
        self.header(ACCEPT, accept.join(", "))
    }

    /// Returns whether the request being built is addressed to the registry the
    /// credentials of `image` belong to.
    ///
    /// The upload `Location` returned by a registry may be absolute and point at
    /// another host (e.g. a signed URL of a cloud storage provider), which the
    /// distribution specification permits. Sending the `Authorization` header
    /// there is what it does not permit: clients "MUST NOT forward Authorization
    /// headers across host boundaries unless explicitly configured to do so".
    /// See also CVE-2020-15157.
    ///
    /// A same-host location that drops back from https to http is treated the
    /// same way, since the credentials would otherwise go out in the clear.
    fn targets_credential_registry(&self, image: &Reference) -> Result<bool> {
        self.client
            .config
            .targets_credential_registry(&self.url, image)
    }

    /// Adds the credentials that the caller gives to the request.
    pub(super) fn apply_credentials(self, auth: &RegistryAuth) -> Result<Self> {
        let authorization = match auth {
            RegistryAuth::Anonymous => return Ok(self),
            RegistryAuth::Basic(username, password) => basic_authorization(username, password)?,
            RegistryAuth::Bearer(token) => bearer_authorization(token)?,
        };
        Ok(self.header(AUTHORIZATION, authorization))
    }

    /// Updates request as necessary for authentication.
    ///
    /// If the client has a bearer token for `image` and `op`, this function
    /// puts the token in an `Authorization` header. If the client has HTTP
    /// Basic Auth credentials that the registry accepted before, this function
    /// puts them in that header. Otherwise the request goes out without
    /// credentials, and [`Self::send`] answers the challenge of the registry.
    ///
    /// If the request goes to a host that is not the registry of the
    /// credentials, this function does not add credentials. Refer to
    /// [`Self::targets_credential_registry`].
    pub(super) async fn apply_auth(self, image: &Reference, op: RegistryOperation) -> Result<Self> {
        self.apply_auth_for_scopes(image, scopes_for(image, op))
            .await
    }

    /// Like [`Self::apply_auth`], for a request that is expected to need `scopes`.
    pub(super) async fn apply_auth_for_scopes(
        mut self,
        image: &Reference,
        scopes: Vec<String>,
    ) -> Result<Self> {
        // NOTE: we must not authenticate requests addressed outside of the
        // registry, as those can be abused to leak credentials or tokens.
        // Please refer to CVE-2020-15157 for more information.
        if !self.targets_credential_registry(image)? {
            debug!(
                registry = image.resolve_registry(),
                "Not authenticating a request addressed outside of the registry"
            );
            return Ok(self);
        }

        let registry = image.resolve_registry();
        let Some(credentials) = self.client.auth_store.read().await.get(registry).cloned() else {
            return Ok(self);
        };
        let authorization = match &credentials {
            RegistryAuth::Bearer(token) => Some(bearer_authorization(token)?),
            _ => match self.client.cached_token(registry, &scopes).await {
                Some(token) => Some(token_authorization(&token)?),
                None => None,
            },
        };
        self.auth = Some(RequestAuth {
            registry: registry.to_string(),
            scopes,
            credentials,
        });
        Ok(match authorization {
            Some(authorization) => self.header(AUTHORIZATION, authorization),
            None => self,
        })
    }

    /// Builds the request.
    pub(super) fn build(self) -> Result<transport::Request> {
        self.builder
            .uri(self.url.as_str())
            .body(self.body)
            .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))
    }

    /// Sends the request through the transport of the client.
    ///
    /// If the registry answers a request that [`Self::apply_auth`] prepared with
    /// `401 Unauthorized`, this function answers the challenge of the registry and
    /// sends the request one more time. A request with a streamed body cannot be
    /// sent again: the function then returns the `401 Unauthorized` response.
    ///
    /// The body of the response is subject to [`ClientConfig::max_response_bytes`]:
    /// see [`Client::limit_response`].
    pub(super) async fn send(self) -> Result<transport::Response> {
        let client = self.client;
        Ok(client.limit_response(self.send_unlimited().await?))
    }

    /// Like [`Self::send`], but does not limit the body of the response. Use it
    /// for a body that the caller streams, and limit the other bodies with
    /// [`Client::limit_response`].
    pub(super) async fn send_unlimited(mut self) -> Result<transport::Response> {
        let Some(auth) = self.auth.take() else {
            return self.send_once().await;
        };
        let client = self.client;
        let (parts, body) = self.build()?.into_parts();
        let again = body.try_clone();

        let response = client.send_request(request_from(&parts, body)).await?;
        if response.status() != StatusCode::UNAUTHORIZED
            || !client
                .config
                .is_registry_response(&response, &auth.registry)?
        {
            return Ok(response);
        }
        let sent = parts.headers.get(AUTHORIZATION);
        let Some(authorization) = client
            .answer_challenge(&auth, response.headers(), sent)
            .await?
        else {
            return Ok(response);
        };
        let Some(body) = again else {
            debug!("Not sending a request with a streamed body again");
            return Ok(response);
        };

        let mut request = request_from(&parts, body);
        request.headers_mut().insert(AUTHORIZATION, authorization);
        client.send_request(request).await
    }

    pub(super) fn client(&self) -> &'a Client {
        self.client
    }

    pub(super) fn url(&self) -> &Url {
        &self.url
    }

    /// Sends the request through the transport of the client, and returns the
    /// response whatever its status is.
    async fn send_once(self) -> Result<transport::Response> {
        let client = self.client;
        client.send_request(self.build()?).await
    }
}

/// Builds a request with `body` from the parts of another request.
fn request_from(parts: &http::request::Parts, body: transport::Body) -> transport::Request {
    let mut request = http::Request::new(body);
    *request.method_mut() = parts.method.clone();
    *request.uri_mut() = parts.uri.clone();
    *request.version_mut() = parts.version;
    *request.headers_mut() = parts.headers.clone();
    request
}

/// Builds the value of an `Authorization` header for a token of the token cache.
pub(super) fn token_authorization(token: &RegistryTokenType) -> Result<HeaderValue> {
    match token {
        RegistryTokenType::Bearer(token) => {
            debug!("Using bearer token authentication.");
            bearer_authorization(token.token())
        }
        RegistryTokenType::Basic(username, password) => {
            debug!("Using HTTP basic authentication.");
            basic_authorization(username, password)
        }
    }
}

/// Builds the value of an `Authorization` header for HTTP Basic Auth.
pub(super) fn basic_authorization(username: &str, password: &str) -> Result<HeaderValue> {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    authorization_header_value(format!("Basic {credentials}"))
}

/// Builds the value of an `Authorization` header for a bearer token.
fn bearer_authorization(token: &str) -> Result<HeaderValue> {
    authorization_header_value(format!("Bearer {token}"))
}

/// Builds the value of an `Authorization` header. The function marks the value
/// as sensitive, so the debug output does not show the credentials.
fn authorization_header_value(value: String) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(&value)
        .map_err(|e| OciDistributionError::GenericError(Some(e.to_string())))?;
    value.set_sensitive(true);
    Ok(value)
}
