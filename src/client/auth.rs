//! Registry credentials, bearer challenges and token requests.

use http::{
    header::{HeaderValue, WWW_AUTHENTICATE},
    HeaderMap, Method, StatusCode,
};
use http_auth::{parser::ChallengeParser, ChallengeRef};
use tracing::debug;
use url::Url;

use super::{
    request::{basic_authorization, response_text, token_authorization, RequestAuth},
    Client,
};
use crate::{
    errors::*,
    secrets::RegistryAuth,
    token_cache::{merge_scopes, scopes_for, RegistryOperation, RegistryToken, RegistryTokenType},
    transport, Reference,
};

impl Client {
    pub(crate) async fn store_auth(&self, registry: &str, auth: RegistryAuth) {
        self.auth_store
            .write()
            .await
            .insert(registry.to_string(), auth);
    }

    async fn is_stored_auth(&self, registry: &str) -> bool {
        self.auth_store.read().await.contains_key(registry)
    }

    /// Store the authentication information for this registry if it's not already stored in the client.
    ///
    /// Most of the time, you don't need to call this method directly. It's called by other
    /// methods (where you have to provide the authentication information as parameter).
    ///
    /// But if you want to pull/push a blob without calling any of the other methods first, which would
    /// store the authentication information, you can call this method to store the authentication
    /// information manually.
    pub async fn store_auth_if_needed(&self, registry: &str, auth: &RegistryAuth) {
        if !self.is_stored_auth(registry).await {
            self.store_auth(registry, auth.clone()).await;
        }
    }

    /// Returns what the client already holds to authenticate a request that needs
    /// `scopes` at `registry`: a bearer token for these scopes, or the HTTP Basic
    /// credentials that the registry accepted before.
    pub(super) async fn cached_token(
        &self,
        registry: &str,
        scopes: &[String],
    ) -> Option<RegistryTokenType> {
        match self.tokens.get_for_scopes(registry, scopes).await {
            Some(token) => Some(token),
            None => self.tokens.get_for_scopes(registry, &[]).await,
        }
    }

    /// Answers the challenge in `headers`, the headers of a `401 Unauthorized`
    /// response to a request that carried the `sent` `Authorization` header.
    ///
    /// Returns the `Authorization` header to send the request again with. Returns
    /// `None` if the client has nothing more to offer than what it sent.
    ///
    /// For a bearer challenge, the token covers the scopes that the client expected
    /// the request to need and the scopes that the registry names in the challenge.
    /// Returns an error if the token service refuses the token.
    pub(super) async fn answer_challenge(
        &self,
        auth: &RequestAuth,
        headers: &HeaderMap,
        sent: Option<&HeaderValue>,
    ) -> Result<Option<HeaderValue>> {
        // A token that the caller supplied cannot be exchanged for another one.
        if let RegistryAuth::Bearer(_) = auth.credentials {
            return Ok(None);
        }
        let Some(header) = headers.get(WWW_AUTHENTICATE) else {
            return Ok(None);
        };

        let challenge = match BearerChallenge::try_from(header) {
            Ok(challenge) => challenge,
            Err(e) => {
                debug!(error = ?e, "Falling back to HTTP Basic Auth");
                let RegistryAuth::Basic(username, password) = &auth.credentials else {
                    return Ok(None);
                };
                let authorization = basic_authorization(username, password)?;
                if sent == Some(&authorization) {
                    // The registry refused these credentials.
                    return Ok(None);
                }
                let token = RegistryTokenType::Basic(username.clone(), password.clone());
                self.tokens
                    .insert_for_scopes(&auth.registry, &[], token)
                    .await;
                return Ok(Some(authorization));
            }
        };

        let realm = self.config.token_realm(&auth.registry, &challenge.realm)?;
        let challenged = challenge
            .scope
            .iter()
            .flat_map(|scope| scope.split_whitespace())
            .map(String::from);
        let scopes = merge_scopes(auth.scopes.iter().cloned().chain(challenged));

        // If the registry requires more than the client expected, the client did not
        // look for a token under these scopes before it sent the request.
        let cached = if scopes == auth.scopes {
            None
        } else {
            self.tokens.get_for_scopes(&auth.registry, &scopes).await
        };
        let token = match cached {
            Some(token) => token,
            None => {
                let token = self
                    .fetch_token(&realm, &challenge, &scopes, &auth.credentials)
                    .await?;
                self.tokens
                    .insert_for_scopes(&auth.registry, &scopes, token.clone())
                    .await;
                token
            }
        };
        token_authorization(&token).map(Some)
    }

    /// Perform an OAuth v2 auth request if necessary.
    ///
    /// This performs authorization and then stores the token internally to be used
    /// on other requests.
    pub async fn auth(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<Option<String>> {
        self.store_auth_if_needed(image.resolve_registry(), authentication)
            .await;
        // preserve old caching behavior
        match self
            .authenticate_registry(image, authentication, operation)
            .await
        {
            Ok(Some(RegistryTokenType::Bearer(token))) => {
                self.tokens
                    .insert(image, operation, RegistryTokenType::Bearer(token.clone()))
                    .await;
                Ok(Some(token.token().to_string()))
            }
            Ok(Some(RegistryTokenType::Basic(username, password))) => {
                self.tokens
                    .insert(
                        image,
                        operation,
                        RegistryTokenType::Basic(username, password),
                    )
                    .await;
                Ok(None)
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Internal auth that retrieves token.
    async fn authenticate_registry(
        &self,
        image: &Reference,
        authentication: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<Option<RegistryTokenType>> {
        debug!("Authorizing for image: {:?}", image);
        // The version request will tell us where to go.
        let url = format!(
            "{}://{}/v2/",
            self.config.protocol.scheme_for(image.resolve_registry()),
            image.resolve_registry()
        );
        debug!(?url);

        if let RegistryAuth::Bearer(token) = authentication {
            return Ok(Some(RegistryTokenType::Bearer(RegistryToken::Token {
                token: token.clone(),
            })));
        }

        let res = self.request(Method::GET, &url)?.send().await?;
        // Only answer a 401 from the registry. A redirect can end at another server.
        if res.status() != StatusCode::UNAUTHORIZED
            || !self
                .config
                .is_registry_response(&res, image.resolve_registry())?
        {
            return Ok(None);
        }
        let dist_hdr = match res.headers().get(WWW_AUTHENTICATE) {
            Some(h) => h,
            None => return Ok(None),
        };

        let challenge = match BearerChallenge::try_from(dist_hdr) {
            Ok(c) => c,
            Err(e) => {
                debug!(error = ?e, "Falling back to HTTP Basic Auth");
                if let RegistryAuth::Basic(username, password) = authentication {
                    return Ok(Some(RegistryTokenType::Basic(
                        username.to_string(),
                        password.to_string(),
                    )));
                }
                return Ok(None);
            }
        };

        let realm = self
            .config
            .token_realm(image.resolve_registry(), &challenge.realm)?;
        let scopes = scopes_for(image, operation);
        let token = self
            .fetch_token(&realm, &challenge, &scopes, authentication)
            .await?;
        debug!("Successfully authorized for image '{:?}'", image);
        Ok(Some(token))
    }

    /// Requests a token for `scopes` from the URL returned by [`super::ClientConfig::token_realm`].
    async fn fetch_token(
        &self,
        realm: &Url,
        challenge: &BearerChallenge,
        scopes: &[String],
        authentication: &RegistryAuth,
    ) -> Result<RegistryTokenType> {
        let service = challenge.service.as_ref();
        debug!(origin = %realm.origin().ascii_serialization(), ?service, ?scopes, "Making authentication call");

        let mut request_builder = self.request(Method::GET, realm.as_str())?;
        for scope in scopes {
            request_builder = request_builder.query("scope", scope);
        }
        if let Some(service) = service {
            request_builder = request_builder.query("service", service);
        }
        let mut request = request_builder.apply_credentials(authentication)?.build()?;
        request.extensions_mut().insert(transport::NoRedirect);
        let auth_res = self.limit_response(self.send_request(request).await?);

        match auth_res.status() {
            StatusCode::OK => {
                let text = response_text(auth_res).await?;
                debug!("Received response from auth request");
                let token: RegistryToken = serde_json::from_str(&text)
                    .map_err(|e| OciDistributionError::RegistryTokenDecodeError(e.to_string()))?;
                Ok(RegistryTokenType::Bearer(token))
            }
            status => {
                let reason = response_text(auth_res).await?;
                debug!(?scopes, "Failed to authenticate: {}", reason);
                Err(OciDistributionError::AuthenticationFailure {
                    status: status.as_u16(),
                    reason,
                })
            }
        }
    }
}

/// The registry uses the `WWW-Authenticate` header to tell the client
/// where to request a bearer token and which permissions to request.
#[derive(Clone, Debug)]
struct BearerChallenge {
    /// The URL of the token service.
    realm: Box<str>,
    /// The name of the service that will accept the token.
    service: Option<String>,
    /// The scopes that the registry requires, separated by spaces.
    scope: Option<String>,
}

impl TryFrom<&HeaderValue> for BearerChallenge {
    type Error = String;

    /// Selects the first bearer challenge with a `realm` in the header.
    fn try_from(value: &HeaderValue) -> std::result::Result<Self, Self::Error> {
        let parser = ChallengeParser::new(
            value
                .to_str()
                .map_err(|e| format!("cannot convert header value to string: {e:?}"))?,
        );
        parser
            .filter_map(|parser_res| {
                if let Ok(chalenge_ref) = parser_res {
                    let bearer_challenge = BearerChallenge::try_from(&chalenge_ref);
                    bearer_challenge.ok()
                } else {
                    None
                }
            })
            .next()
            .ok_or_else(|| "Cannot find Bearer challenge".to_string())
    }
}

impl TryFrom<&ChallengeRef<'_>> for BearerChallenge {
    type Error = String;

    fn try_from(value: &ChallengeRef<'_>) -> std::result::Result<Self, Self::Error> {
        if !value.scheme.eq_ignore_ascii_case("Bearer") {
            return Err(format!(
                "BearerChallenge doesn't support challenge scheme {:?}",
                value.scheme
            ));
        }
        let mut realm = None;
        let mut service = None;
        let mut scope = None;
        for (k, v) in &value.params {
            if k.eq_ignore_ascii_case("realm") {
                realm = Some(v.to_unescaped());
            }

            if k.eq_ignore_ascii_case("service") {
                service = Some(v.to_unescaped());
            }

            if k.eq_ignore_ascii_case("scope") {
                scope = Some(v.to_unescaped());
            }
        }

        let realm = realm.ok_or("missing required parameter realm")?;

        Ok(BearerChallenge {
            realm: realm.into_boxed_str(),
            service,
            scope,
        })
    }
}
