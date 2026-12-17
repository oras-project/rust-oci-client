use std::collections::BTreeMap;

use oci_client::{
    client::{Config, ImageLayer},
    manifest,
    secrets::RegistryAuth,
    Client, Reference,
};
use tracing::info;

pub(crate) async fn push_wasm(
    client: &mut Client,
    auth: &RegistryAuth,
    reference: &Reference,
    module: &str,
    annotations: Option<BTreeMap<String, String>>,
) {
    info!(?reference, ?module, "pushing wasm module");

    let data = tokio::fs::read(module)
        .await
        .expect("Cannot read Wasm module from disk");

    let layers = vec![ImageLayer::new(
        data,
        manifest::WASM_LAYER_MEDIA_TYPE.to_string(),
        None,
    )];

    let config = Config {
        data: bytes::Bytes::from_static(b"{}"),
        media_type: manifest::WASM_CONFIG_MEDIA_TYPE.to_string(),
        annotations: None,
    };

    let image_manifest = manifest::OciImageManifest::build(&layers, &config, annotations);

    let response = client
        .push(reference, &layers, config, auth, Some(image_manifest))
        .await
        .expect("Cannot push Wasm module");

    println!(
        "Wasm module successfully pushed {} (digest {})",
        response.manifest_url, response.manifest_digest
    );
}
