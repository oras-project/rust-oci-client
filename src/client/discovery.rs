//! Paginated listings (`/v2/<name>/tags/list`, `/v2/_catalog` and
//! `/v2/<name>/referrers/<digest>`) and the referrers tag fallback.

use http::{
    header::{HeaderValue, LINK},
    Method, StatusCode,
};
use tracing::debug;
use url::Url;

#[cfg(doc)]
use super::ClientConfig;
use super::{
    manifests::MIME_TYPES_DISTRIBUTION_MANIFEST,
    request::{response_url, validate_registry_response, RequestBuilder},
    types::{CatalogResponse, TagResponse},
    Client,
};
use crate::{
    errors::*,
    manifest::{OciImageIndex, OciManifest},
    secrets::RegistryAuth,
    token_cache::{scopes_for, RegistryOperation},
    transport, Reference,
};

impl Client {
    /// Sends `request` for one page of a listing.
    ///
    /// Returns the page, and the URL of the next page if the registry gave
    /// one in the `Link` header.
    async fn get_listing_page<T: serde::de::DeserializeOwned>(
        &self,
        image: &Reference,
        scopes: &[String],
        request: RequestBuilder<'_>,
        url: &str,
    ) -> Result<(T, Option<String>)> {
        let res = request
            .apply_auth_for_scopes(image, scopes.to_vec())
            .await?
            .send()
            .await?;
        let status = res.status();
        let effective_url = response_url(&res, url);
        let link = res.headers().get(LINK).cloned();
        let body = transport::collect(res.into_body()).await?;

        validate_registry_response(status, &body, &effective_url)?;

        let page = serde_json::from_str(std::str::from_utf8(&body)?)?;
        let next = next_page_url(link.as_ref(), &effective_url)?;
        Ok((page, next))
    }

    /// Fetches the available Tags for the given Reference
    ///
    /// The client will check if it's already been authenticated and if
    /// not will attempt to do.
    ///
    /// A registry can answer with one page of the tags and a `Link` header
    /// for the next page:
    ///
    /// - If `n` is `None`, the client follows the `Link` headers and returns
    ///   the tags of every page.
    /// - If `n` is `Some`, it is the page size, and the client returns one
    ///   page. To get the next page, call again with `last` set to the last
    ///   tag of this page.
    ///
    /// The response starts after the tag `last`, if it is given. A `Link`
    /// header that points to another origin is an error. Automatic pagination
    /// is subject to [`ClientConfig::max_listing_pages`].
    pub async fn list_tags(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<TagResponse> {
        let op = RegistryOperation::Pull;
        let url = self.config.to_list_tags_url(image);

        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let mut request = self.request(Method::GET, &url)?;
        if let Some(num) = n {
            request = request.query("n", num);
        }
        if let Some(last) = last {
            request = request.query("last", last);
        }
        let scopes = scopes_for(image, op);
        let mut limit = ListingPageLimit::new(self.config.max_listing_pages);
        limit.reserve_page()?;
        let (mut response, mut next): (TagResponse, _) =
            self.get_listing_page(image, &scopes, request, &url).await?;

        // A caller that gives a page size asks for one page.
        if n.is_none() {
            while let Some(url) = next {
                limit.reserve_page()?;
                let request = self.request(Method::GET, &url)?;
                let (page, link): (TagResponse, _) =
                    self.get_listing_page(image, &scopes, request, &url).await?;
                response.tags.extend(page.tags);
                next = link;
            }
        }

        Ok(response)
    }

    /// Pulls the referrers for the given image filtering by the optionally provided artifact type.
    ///
    /// The referrers API is defined on the digest of a manifest, so `image` must be a
    /// reference by digest. For a reference by tag, this function returns
    /// [`OciDistributionError::DigestRequired`] and sends no request. To get the
    /// referrers of a tag, resolve the tag with [`Client::fetch_manifest_digest`] and
    /// build the reference by digest with [`Reference::clone_with_digest`].
    ///
    /// Implements the [OCI Distribution Spec referrers API][oci-referrers] with an automatic
    /// fallback to the [referrers tag schema][oci-tag-schema] when the registry returns a
    /// `404 Not Found` for the native endpoint (as required by the spec).
    ///
    /// Many registries (e.g. ghcr.io) do not implement the native
    /// `/v2/<name>/referrers/<digest>` endpoint and return 404 instead. The OCI spec
    /// defines a fallback: the referrers index is stored as a regular OCI Image Index
    /// under a tag derived from the subject digest by replacing `:` with `-`
    /// (e.g. `sha256:abc…` → tag `sha256-abc…`).
    ///
    /// A registry may ignore the `artifact_type` filter. It reports a filter that it
    /// applied in the `OCI-Filters-Applied` header of the response. When the registry
    /// does not report the filter, it is applied client-side.
    ///
    /// When the fallback is used, `artifact_type` filtering is applied client-side,
    /// since the tag schema stores a single unfiltered index with no query-parameter
    /// support.
    ///
    /// If the native API answers `404` and the fallback tag does not exist, an empty
    /// `OciImageIndex` is returned, as per the spec recommendation. Any other error
    /// for the fallback tag, such as a `403` or a `429`, is returned.
    ///
    /// If the native API answers with a `Link` header for a next page, the client
    /// follows it, and the returned index has the referrers of every page. A `Link`
    /// header that points to another origin is an error. Automatic pagination
    /// is subject to [`ClientConfig::max_listing_pages`].
    ///
    /// [oci-referrers]: https://github.com/opencontainers/distribution-spec/blob/main/spec.md#listing-referrers
    /// [oci-tag-schema]: https://github.com/opencontainers/distribution-spec/blob/main/spec.md#referrers-tag-schema
    pub async fn pull_referrers(
        &self,
        image: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<OciImageIndex> {
        let mut url = self.config.to_v2_referrers_url(image, artifact_type)?;
        debug!("Pulling referrers from {}", url);

        // The index of the first page, with the referrers of the later pages added to it.
        let mut index: Option<OciImageIndex> = None;
        let mut limit = ListingPageLimit::new(self.config.max_listing_pages);
        loop {
            limit.reserve_page()?;
            let res = self
                .request(Method::GET, &url)?
                .apply_accept(MIME_TYPES_DISTRIBUTION_MANIFEST)
                .apply_auth(image, RegistryOperation::Pull)
                .await?
                .send()
                .await?;
            let status = res.status();
            let effective_url = response_url(&res, &url);
            let link = res.headers().get(LINK).cloned();
            let filters_header = res
                .headers()
                .get(OCI_FILTERS_APPLIED_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let body = transport::collect(res.into_body()).await?;

            // Per the OCI Distribution Spec, a 404 on the native referrers endpoint means the
            // registry does not support it; fall back to the referrers tag schema.
            if index.is_none() && status == StatusCode::NOT_FOUND {
                debug!(
                    url = %url,
                    "Native referrers API returned 404; falling back to OCI referrers tag schema"
                );
                return self
                    .pull_referrers_via_tag_schema(image, artifact_type)
                    .await;
            }

            validate_registry_response(status, &body, &effective_url)?;
            let mut page: OciImageIndex = serde_json::from_slice(&body)
                .map_err(|e| OciDistributionError::ManifestParsingError(e.to_string()))?;
            let next = next_page_url(link.as_ref(), &effective_url)?;

            // The registry may ignore the filter. It reports a filter that it applied in a
            // header (spec v1.1.1), or in an annotation of the index (spec v1.1.0-rc1).
            // Each page says for itself whether it is filtered.
            if let Some(at) = artifact_type {
                let filters_annotation = page
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.get(REFERRERS_FILTERS_APPLIED_ANNOTATION))
                    .map(String::as_str);
                if !is_referrers_filter_applied(filters_header.as_deref(), ARTIFACT_TYPE_FILTER)
                    && !is_referrers_filter_applied(filters_annotation, ARTIFACT_TYPE_FILTER)
                {
                    page.manifests
                        .retain(|entry| entry.artifact_type.as_deref() == Some(at));
                }
            }

            let merged = match index.take() {
                Some(mut index) => {
                    index.manifests.extend(page.manifests);
                    index
                }
                None => page,
            };
            match next {
                Some(next) => {
                    url = next;
                    index = Some(merged);
                }
                None => return Ok(merged),
            }
        }
    }

    /// Pulls the referrers index using the OCI referrers tag schema fallback.
    ///
    /// The tag is the subject digest with `:` replaced by `-`
    /// (e.g. `sha256:abc…` → `sha256-abc…`).
    ///
    /// If `artifact_type` is provided, the returned index is filtered client-side
    /// to include only entries whose `artifact_type` matches.
    ///
    /// If the tag does not exist, an empty `OciImageIndex` is returned as per the OCI
    /// spec recommendation. Any other error is returned.
    async fn pull_referrers_via_tag_schema(
        &self,
        image: &Reference,
        artifact_type: Option<&str>,
    ) -> Result<OciImageIndex> {
        let digest = image
            .digest()
            .ok_or_else(|| OciDistributionError::DigestRequired(image.whole()))?;

        let fallback_tag = digest.replace(':', "-");
        let fallback_ref = Reference::with_tag(
            image.resolve_registry().to_string(),
            image.repository().to_string(),
            fallback_tag.clone(),
        );

        debug!(
            tag = %fallback_tag,
            "Pulling referrers via tag schema"
        );

        let manifest = match self.pull_manifest_stored_auth(&fallback_ref).await {
            Ok((manifest, _digest)) => manifest,
            Err(e) => match &e {
                // Only "not found" means that there are no referrers. Any other
                // error, such as a 403 or a 429, is returned to the caller.
                OciDistributionError::ImageManifestNotFoundError(_)
                | OciDistributionError::RegistryError { code: 404, .. }
                | OciDistributionError::ServerError { code: 404, .. } => {
                    debug!(
                        error = ?e,
                        "Referrers tag schema not found; assuming no referrers"
                    );
                    return Ok(empty_image_index());
                }
                _ => return Err(e),
            },
        };

        let mut index = match manifest {
            OciManifest::ImageIndex(idx) => idx,
            OciManifest::Image(_) => {
                return Err(OciDistributionError::SpecViolationError(format!(
                    "referrers tag schema: tag '{fallback_tag}' contains an Image manifest; \
                     expected an OCI Image Index"
                )));
            }
        };

        // Apply client-side artifact_type filtering when requested, since the tag
        // schema stores a single unfiltered index.
        if let Some(at) = artifact_type {
            index.manifests.retain(|entry| {
                entry
                    .artifact_type
                    .as_deref()
                    .map(|t| t == at)
                    .unwrap_or(false)
            });
        }

        Ok(index)
    }

    /// Lists available repositories in the registry.
    ///
    /// Implements the OCI Distribution Spec catalog endpoint (`/v2/_catalog`).
    ///
    /// A registry can answer with one page of the repositories and a `Link`
    /// header for the next page:
    ///
    /// - If `n` is `None`, the client follows the `Link` headers and returns
    ///   the repositories of every page.
    /// - If `n` is `Some`, it is the page size, and the client returns one
    ///   page. To get the next page, call again with `last` set to the last
    ///   repository of this page.
    ///
    /// The response starts after the repository `last`, if it is given. A
    /// `Link` header that points to another origin is an error. Automatic
    /// pagination is subject to [`ClientConfig::max_listing_pages`].
    pub async fn catalog(
        &self,
        image: &Reference,
        auth: &RegistryAuth,
        n: Option<usize>,
        last: Option<&str>,
    ) -> Result<CatalogResponse> {
        let url = self.config.to_catalog_url(image);

        self.store_auth_if_needed(image.resolve_registry(), auth)
            .await;

        let mut request = self.request(Method::GET, &url)?;
        if let Some(num) = n {
            request = request.query("n", num);
        }
        if let Some(last) = last {
            request = request.query("last", last);
        }
        let scopes = [CATALOG_SCOPE.to_string()];
        let mut limit = ListingPageLimit::new(self.config.max_listing_pages);
        limit.reserve_page()?;
        let (mut response, mut next): (CatalogResponse, _) =
            self.get_listing_page(image, &scopes, request, &url).await?;

        // A caller that gives a page size asks for one page.
        if n.is_none() {
            while let Some(url) = next {
                limit.reserve_page()?;
                let request = self.request(Method::GET, &url)?;
                let (page, link): (CatalogResponse, _) =
                    self.get_listing_page(image, &scopes, request, &url).await?;
                response.repositories.extend(page.repositories);
                next = link;
            }
        }

        Ok(response)
    }
}

/// Counts each page request, including the first, against a per-listing limit.
struct ListingPageLimit {
    max_pages: usize,
    pages: usize,
}

impl ListingPageLimit {
    fn new(max_pages: usize) -> Self {
        Self {
            max_pages,
            pages: 0,
        }
    }

    /// Reserves one page before the client sends the request.
    fn reserve_page(&mut self) -> Result<()> {
        if self.max_pages != 0 {
            if self.pages == self.max_pages {
                return Err(OciDistributionError::TooManyListingPages {
                    limit: self.max_pages,
                });
            }
            self.pages += 1;
        }
        Ok(())
    }
}

/// Returns the URL of the next page of a listing.
///
/// `link` is the `Link` header of the response for the current page, and
/// `page_url` is the URL of that page. A response without the header is the
/// last page, and the function returns `None`.
///
/// The URL is the first `<...>` target of the header, resolved against
/// `page_url`, because registries send relative links. A link to another
/// origin is an error: the registry controls the header, and it must not be
/// able to send the client to another host.
fn next_page_url(link: Option<&HeaderValue>, page_url: &str) -> Result<Option<String>> {
    let Some(link) = link.filter(|link| !link.is_empty()) else {
        return Ok(None);
    };
    let invalid = |reason: String| {
        OciDistributionError::SpecViolationError(format!("invalid next link {link:?}: {reason}"))
    };

    let target = link
        .to_str()
        .ok()
        .and_then(|link| link.strip_prefix('<'))
        .and_then(|rest| rest.split_once('>'))
        .map(|(target, _)| target)
        .ok_or_else(|| invalid("expected a `<...>` target".to_string()))?;

    let page_url =
        Url::parse(page_url).map_err(|e| OciDistributionError::UrlParseError(e.to_string()))?;
    let next = page_url.join(target).map_err(|e| invalid(e.to_string()))?;
    if next.origin() != page_url.origin() {
        return Err(invalid(format!("not the same origin as {page_url}")));
    }
    Ok(Some(next.into()))
}

/// The header in which a registry lists the filters it applied to a referrers response.
const OCI_FILTERS_APPLIED_HEADER: &str = "OCI-Filters-Applied";
/// The index annotation which had the role of [`OCI_FILTERS_APPLIED_HEADER`] in version
/// 1.1.0-rc1 of the distribution specification.
const REFERRERS_FILTERS_APPLIED_ANNOTATION: &str = "org.opencontainers.referrers.filtersApplied";
/// The name of the `artifactType` filter in the list of applied filters.
const ARTIFACT_TYPE_FILTER: &str = "artifactType";

/// Returns whether `requested` is in `applied`, the comma-separated list of the filters
/// that a registry applied to a referrers response.
fn is_referrers_filter_applied(applied: Option<&str>, requested: &str) -> bool {
    applied.is_some_and(|applied| applied.split(',').any(|filter| filter == requested))
}

#[cfg(test)]
mod tests {
    use super::{is_referrers_filter_applied, ARTIFACT_TYPE_FILTER};

    #[test]
    fn test_is_referrers_filter_applied() {
        let cases = [
            (None, false),
            (Some(""), false),
            (Some("artifactType"), true),
            (Some("digest,artifactType,mediaType"), true),
            (Some("digest"), false),
            (Some("artifactTypeSuffix"), false),
            (Some("artifacttype"), false),
        ];

        for (applied, expected) in cases {
            assert_eq!(
                is_referrers_filter_applied(applied, ARTIFACT_TYPE_FILTER),
                expected,
                "applied filters: {applied:?}"
            );
        }
    }
}

/// The scope that the client expects the catalog to need. Registries do not agree on
/// the scope of the catalog, so the challenge of the registry can name another one.
const CATALOG_SCOPE: &str = "registry:catalog:*";

/// Returns an empty OCI Image Index, as used when no referrers exist.
fn empty_image_index() -> OciImageIndex {
    OciImageIndex {
        schema_version: 2,
        media_type: Some(crate::manifest::OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
        artifact_type: None,
        annotations: None,
        manifests: vec![],
    }
}
