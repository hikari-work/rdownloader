use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{
    AccountId, AccountType, Availability, CrawledLink, DownloadLink, FixedClock, LinkId, PackageId,
    PluginId,
};
use rd_http::testkit::FixtureResponse;
use rd_http::Method;
use rd_plugin_api::testkit::{
    assert_matcher_table, assert_matcher_table_json, matched_plugin_id, validate_manifest_json,
    CrawlHarness, MockHttp, MockPluginContext, PluginTestHarness,
};
use rd_plugin_api::{
    AccountHandle, AccountLogin, AccountLoginResult, ContainerInput, ContainerPlugin, CrawlContext,
    CryptedLink, DecrypterPlugin, DownloadableSpec, HostPlugin, ManifestError, PluginContext,
    PluginEnvironment, PluginError, PluginFeatures, PluginKind, PluginManifest,
    PluginRegistryBuilder, RawLink,
};
use serde_json::json;
use url::Url;

use PluginId as ApiPluginId;

fn manifest_json(
    id: &str,
    kind: &str,
    name: &str,
    version: &str,
    hosts: &[&str],
    patterns: &[&str],
    features: &[&str],
) -> String {
    json!({
        "id": id,
        "type": kind,
        "name": name,
        "version": version,
        "api_version": 1,
        "entry": { "kind": "native" },
        "hosts": hosts,
        "url_patterns": patterns,
        "features": features,
    })
    .to_string()
}

fn manifest(
    id: &str,
    kind: &str,
    name: &str,
    version: &str,
    hosts: &[&str],
    patterns: &[&str],
    features: &[&str],
) -> PluginManifest {
    validate_manifest_json(&manifest_json(
        id, kind, name, version, hosts, patterns, features,
    ))
    .expect("valid manifest fixture")
    .manifest
}

#[derive(Clone)]
struct StubHost {
    id: PluginId,
    features: PluginFeatures,
    rewrite: Option<String>,
    multihost: bool,
}

impl StubHost {
    fn new(id: &str, features: PluginFeatures) -> Self {
        Self {
            id: PluginId::parse(id).expect("valid test id"),
            features,
            rewrite: None,
            multihost: false,
        }
    }

    fn rewriting(id: &str, target: impl Into<String>) -> Self {
        let mut stub = Self::new(id, PluginFeatures::REWRITE_HOST);
        stub.rewrite = Some(target.into());
        stub
    }
}

#[async_trait]
impl HostPlugin for StubHost {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        self.features
    }

    async fn check_link(
        &self,
        _link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Ok(DownloadableSpec::new(link.url.clone()))
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Ok(DownloadableSpec::new(link.url.clone()).with_filename("premium.bin"))
    }

    async fn fetch_account_info(
        &self,
        login: AccountLogin,
        _cx: &PluginContext,
    ) -> Result<AccountLoginResult, PluginError> {
        let info = rd_core::AccountInfo {
            valid: login.account.valid,
            ..Default::default()
        };
        Ok(AccountLoginResult {
            info,
            ..Default::default()
        })
    }

    fn rewrite_host(&self, _host: &str) -> Option<String> {
        self.rewrite.clone()
    }

    fn limits(&self, _account: Option<&AccountHandle>) -> rd_plugin_api::HostLimits {
        if self.multihost {
            rd_plugin_api::HostLimits {
                free_slots: 2,
                premium_slots: Some(4),
                timegap: Duration::from_millis(50),
            }
        } else {
            rd_plugin_api::HostLimits::default()
        }
    }
}

struct StubDecrypter {
    id: PluginId,
    features: PluginFeatures,
    emitted: usize,
}

#[async_trait]
impl DecrypterPlugin for StubDecrypter {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        self.features
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        let mut links = Vec::new();
        for index in 0..self.emitted {
            let mut link = CrawledLink::new(
                LinkId((index + 1) as u64),
                format!("{}#{index}", input.url),
                PluginId::hoster("example.com"),
                0,
            );
            link.url_container = input.container_url.clone();
            links.push(link);
        }
        cx.distribute(links);
        Ok(())
    }
}

struct StubContainer {
    id: PluginId,
}

#[async_trait]
impl ContainerPlugin for StubContainer {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".dlc"]
    }

    fn can_handle(&self, input: &ContainerInput) -> bool {
        input.extension().as_deref() == Some("dlc") || input.bytes.starts_with(b"DLC")
    }

    async fn decrypt(
        &self,
        _input: ContainerInput,
        _cx: &CrawlContext,
    ) -> Result<Vec<RawLink>, PluginError> {
        Ok(vec![RawLink::new("https://example.com/file/1")])
    }
}

#[test]
fn registry_host_lookup_wildcard_ordering_and_generic() {
    let builder = PluginRegistryBuilder::new()
        .add_host(
            manifest(
                "hoster:example.com",
                "host",
                "Zeta",
                "1.0.0",
                &["example.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new("hoster:example.com", PluginFeatures::empty())),
        )
        .expect("add exact")
        .add_host(
            manifest(
                "hoster:wild.example.com",
                "host",
                "Wild",
                "1.0.0",
                &["*.example.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new(
                "hoster:wild.example.com",
                PluginFeatures::empty(),
            )),
        )
        .expect("add wildcard")
        .add_host(
            manifest(
                "hoster:deep.example.com",
                "host",
                "DeepWild",
                "1.0.0",
                &["*.sub.example.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new(
                "hoster:deep.example.com",
                PluginFeatures::empty(),
            )),
        )
        .expect("add deep wildcard")
        .add_host(
            manifest(
                "hoster:generic",
                "host",
                "AlphaGeneric",
                "1.0.0",
                &["*.generic"],
                &["https?://generic\\.test/.*"],
                &["GENERIC", "INTERNAL"],
            ),
            Arc::new(StubHost::new(
                "hoster:generic",
                PluginFeatures::GENERIC | PluginFeatures::INTERNAL,
            )),
        )
        .expect("add generic");
    let registry = builder.build();

    let example = Url::parse("https://example.com/file/a").expect("url");
    assert_eq!(
        registry
            .host_plugin_for(&example)
            .map(|p| p.id().to_string()),
        Some("hoster:example.com".to_string())
    );
    let wild = Url::parse("https://www.example.com/file/a").expect("url");
    assert_eq!(
        registry.host_plugin_for(&wild).map(|p| p.id().to_string()),
        Some("hoster:wild.example.com".to_string())
    );
    let deep = Url::parse("https://a.sub.example.com/file/a").expect("url");
    assert_eq!(
        registry.host_plugin_for(&deep).map(|p| p.id().to_string()),
        Some("hoster:deep.example.com".to_string()),
        "longest wildcard suffix wins"
    );
    let unknown = Url::parse("https://unhandled.invalid/x").expect("url");
    assert!(registry.host_plugin_for(&unknown).is_none());
    let generic = Url::parse("https://generic.test/x").expect("url");
    assert_eq!(
        registry
            .host_plugin_for(&generic)
            .map(|p| p.id().to_string()),
        Some("hoster:generic".to_string())
    );
    assert_eq!(
        registry
            .host_index()
            .lookup("www.example.com")
            .map(|p| p.id().to_string()),
        Some("hoster:wild.example.com".to_string())
    );

    let names: Vec<String> = registry
        .descriptors()
        .iter()
        .map(|d| d.manifest.name.clone())
        .collect();
    assert_eq!(names, vec!["AlphaGeneric", "DeepWild", "Wild", "Zeta"]);
    assert!(registry.plugin_by_name("alphaGeneric").is_some());
    assert_eq!(
        registry
            .host_plugin_by_id(&PluginId::hoster("example.com"))
            .map(|p| p.id().to_string()),
        Some("hoster:example.com".to_string())
    );
    assert_matcher_table(
        &registry,
        &[
            ("https://example.com/file/a", "hoster:example.com"),
            (
                "https://a.sub.example.com/file/a",
                "hoster:deep.example.com",
            ),
            ("https://unhandled.invalid/x", "unhandled"),
        ],
    );
    assert_matcher_table_json(
        &registry,
        r#"{ "cases": [
            { "url": "https://www.example.com/x", "expected_plugin_id": "hoster:wild.example.com" },
            { "url": "https://nothing.invalid/x", "expected_plugin_id": "unhandled" }
        ] }"#,
    );
    let _ = matched_plugin_id(&registry, &example);
}

#[test]
fn registry_dedupes_keeping_highest_version_and_api() {
    let builder = PluginRegistryBuilder::new()
        .add_host(
            manifest(
                "hoster:dup-old.com",
                "host",
                "Dup",
                "1.0.0",
                &["old.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new("hoster:dup-old.com", PluginFeatures::empty())),
        )
        .expect("add old")
        .add_host(
            manifest(
                "hoster:dup-new.com",
                "host",
                "dup",
                "2.0.0",
                &["new.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new("hoster:dup-new.com", PluginFeatures::empty())),
        )
        .expect("add new")
        .add_host(
            manifest(
                "hoster:exact-dup.com",
                "host",
                "Exact",
                "1.0.0",
                &["exact.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new(
                "hoster:exact-dup.com",
                PluginFeatures::empty(),
            )),
        )
        .expect("add exact")
        .add_host(
            manifest(
                "hoster:exact-dup.com",
                "host",
                "ExactOther",
                "1.5.0",
                &["exact.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new(
                "hoster:exact-dup.com",
                PluginFeatures::empty(),
            )),
        )
        .expect("add exact duplicate id");
    let registry = builder.build();
    let descriptors = registry.descriptors();
    let names: Vec<&str> = descriptors
        .iter()
        .map(|d| d.manifest.name.as_str())
        .collect();
    assert!(names.contains(&"dup"));
    assert!(!names.contains(&"Dup"), "loser removed: {names:?}");
    assert!(
        !names.contains(&"Exact"),
        "lower version of duplicate id removed: {names:?}"
    );
    assert!(names.contains(&"ExactOther"));
    let kept = registry.plugin_by_name("dup").expect("kept dup");
    assert_eq!(kept.manifest.version, "2.0.0");
    let kept_exact = registry
        .plugin_by_name("ExactOther")
        .expect("kept duplicate id");
    assert_eq!(kept_exact.manifest.version, "1.5.0");
    assert_eq!(registry.diagnostics().len(), 2);
    assert!(registry.plugin_by_name("Exact").is_none());
}

#[test]
fn registry_rewrite_chain_guards_cycles_and_depth() {
    let registry = PluginRegistryBuilder::new()
        .add_host(
            manifest(
                "hoster:alias.com",
                "host",
                "Alias",
                "1.0.0",
                &["alias.com"],
                &[],
                &["REWRITE_HOST"],
            ),
            Arc::new(StubHost::rewriting("hoster:alias.com", "real.com")),
        )
        .expect("alias")
        .add_host(
            manifest(
                "hoster:real.com",
                "host",
                "Real",
                "1.0.0",
                &["real.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new("hoster:real.com", PluginFeatures::empty())),
        )
        .expect("real")
        .add_host(
            manifest(
                "hoster:loop.com",
                "host",
                "Loop",
                "1.0.0",
                &["loop.com"],
                &[],
                &["REWRITE_HOST"],
            ),
            Arc::new(StubHost::rewriting("hoster:loop.com", "loop.com")),
        )
        .expect("loop")
        .build();

    let alias = Url::parse("https://alias.com/file").expect("url");
    assert_eq!(
        registry.host_plugin_for(&alias).map(|p| p.id().to_string()),
        Some("hoster:real.com".to_string())
    );
    let loopy = Url::parse("https://loop.com/file").expect("url");
    assert!(registry.host_plugin_for(&loopy).is_none());

    let mut builder = PluginRegistryBuilder::new();
    for index in 0..10 {
        let id = format!("hoster:h{index}.com");
        let host = format!("h{index}.com");
        let manifest = manifest(
            &id,
            "host",
            &format!("H{index}"),
            "1.0.0",
            &[host.as_str()],
            &[],
            &["REWRITE_HOST"],
        );
        let next = format!("h{}.com", index + 1);
        builder = builder
            .add_host(manifest, Arc::new(StubHost::rewriting(&id, next)))
            .expect("chain add");
    }
    let chain = builder.build();
    let start = Url::parse("https://h0.com/file").expect("url");
    assert!(
        chain.host_plugin_for(&start).is_none(),
        "depth > 8 must stop"
    );

    let mut builder = PluginRegistryBuilder::new();
    for index in 0..8 {
        let id = format!("hoster:h{index}.com");
        let host = format!("h{index}.com");
        let manifest = manifest(
            &id,
            "host",
            &format!("H{index}"),
            "1.0.0",
            &[host.as_str()],
            &[],
            &["REWRITE_HOST"],
        );
        let next = format!("h{}.com", index + 1);
        builder = builder
            .add_host(manifest, Arc::new(StubHost::rewriting(&id, next)))
            .expect("chain add");
    }
    builder = builder
        .add_host(
            manifest(
                "hoster:h8.com",
                "host",
                "H8",
                "1.0.0",
                &["h8.com"],
                &[],
                &[],
            ),
            Arc::new(StubHost::new("hoster:h8.com", PluginFeatures::empty())),
        )
        .expect("target");
    let ok = builder.build();
    assert_eq!(
        ok.host_plugin_for(&start).map(|p| p.id().to_string()),
        Some("hoster:h8.com".to_string())
    );
}

#[test]
fn decrypter_chain_and_container_lookup_valid() {
    let container_manifest = validate_manifest_json(
        &json!({
            "id": "container:Dlc",
            "type": "container",
            "name": "Dlc",
            "version": "1.0.0",
            "api_version": 1,
            "entry": { "kind": "native" },
            "extensions": [".dlc"]
        })
        .to_string(),
    )
    .expect("valid container manifest")
    .manifest;
    let registry = PluginRegistryBuilder::new()
        .add_decrypter(
            manifest(
                "decrypter:Zeta",
                "decrypter",
                "Zeta",
                "1.0.0",
                &[],
                &["https?://example\\.com/.*"],
                &[],
            ),
            Arc::new(StubDecrypter {
                id: ApiPluginId::decrypter("Zeta"),
                features: PluginFeatures::empty(),
                emitted: 2,
            }),
        )
        .expect("zeta")
        .add_decrypter(
            manifest(
                "decrypter:Alpha",
                "decrypter",
                "Alpha",
                "1.0.0",
                &[],
                &["https?://example\\.com/folder/.*"],
                &[],
            ),
            Arc::new(StubDecrypter {
                id: ApiPluginId::decrypter("Alpha"),
                features: PluginFeatures::empty(),
                emitted: 1,
            }),
        )
        .expect("alpha")
        .add_decrypter(
            manifest(
                "decrypter:Generic",
                "decrypter",
                "Generic",
                "1.0.0",
                &[],
                &["https?://.*"],
                &["GENERIC"],
            ),
            Arc::new(StubDecrypter {
                id: ApiPluginId::decrypter("Generic"),
                features: PluginFeatures::GENERIC,
                emitted: 1,
            }),
        )
        .expect("generic")
        .add_container(
            container_manifest,
            Arc::new(StubContainer {
                id: ApiPluginId::container("Dlc"),
            }),
        )
        .expect("container")
        .build();

    let url = Url::parse("https://example.com/folder/abc").expect("url");
    let chain: Vec<String> = registry
        .decrypter_chain(&url)
        .into_iter()
        .map(|p| p.id().to_string())
        .collect();
    assert_eq!(
        chain,
        vec!["decrypter:Alpha", "decrypter:Zeta", "decrypter:Generic"]
    );
    assert!(registry
        .decrypter_by_id(&ApiPluginId::decrypter("Alpha"))
        .is_some());

    let input = ContainerInput::new(b"payload".to_vec()).with_path("/tmp/file.DLC");
    let matched = registry
        .container_for(&input)
        .expect("container by extension");
    assert_eq!(matched.id().to_string(), "container:Dlc");
    assert!(!matched.hides_links());
    assert!(registry.container_for_extension("dlc").is_some());
    assert!(registry
        .container_by_id(&ApiPluginId::container("Dlc"))
        .is_some());

    let kind_order: Vec<PluginKind> = registry.descriptors().iter().map(|d| d.kind).collect();
    assert_eq!(
        kind_order,
        vec![
            PluginKind::Decrypter,
            PluginKind::Decrypter,
            PluginKind::Decrypter,
            PluginKind::Container
        ]
    );

    // Decrypter harness streams links through CrawlContext::distribute.
    let harness = CrawlHarness::new(ApiPluginId::decrypter("Alpha"));
    let decrypter = StubDecrypter {
        id: ApiPluginId::decrypter("Alpha"),
        features: PluginFeatures::empty(),
        emitted: 2,
    };
    let mut cx = harness.context();
    let mut input = CryptedLink::new("https://example.com/folder/abc");
    input.container_url = Some("https://example.com/folder/abc".to_string());
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime
        .block_on(decrypter.decrypt(input, &mut cx))
        .expect("decrypt");
    let links = harness.take_links();
    assert_eq!(links.len(), 2);
    assert_eq!(
        links[0].url_container.as_deref(),
        Some("https://example.com/folder/abc")
    );
    let mut input = ContainerInput::new(b"DLC-data".to_vec());
    input.password = Some("pw".to_string());
    let container = StubContainer {
        id: ApiPluginId::container("Dlc"),
    };
    let raw = runtime
        .block_on(container.decrypt(input, &cx))
        .expect("container decrypt");
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].url, "https://example.com/file/1");
}

#[test]
fn multihost_and_assign_plugins_are_indexed_separately() {
    let mut multihost_manifest = manifest(
        "hoster:realdebrid.com",
        "host",
        "RealDebrid",
        "1.0.0",
        &["realdebrid.com"],
        &[],
        &["MULTIHOST"],
    );
    multihost_manifest.features = PluginFeatures::MULTIHOST;
    let registry = PluginRegistryBuilder::new()
        .add_host(
            multihost_manifest,
            Arc::new(StubHost::new(
                "hoster:realdebrid.com",
                PluginFeatures::MULTIHOST,
            )),
        )
        .expect("multihost")
        .add_host(
            manifest(
                "hoster:assigner",
                "host",
                "Assigner",
                "1.0.0",
                &["assigner.test"],
                &[],
                &["ASSIGN_PLUGIN"],
            ),
            Arc::new(StubHost::new(
                "hoster:assigner",
                PluginFeatures::ASSIGN_PLUGIN,
            )),
        )
        .expect("assign")
        .build();
    assert_eq!(registry.multihost_plugins().len(), 1);
    assert_eq!(
        registry.multihost_plugins()[0].id().to_string(),
        "hoster:realdebrid.com"
    );
    assert_eq!(registry.assign_plugins().len(), 1);
    let url = Url::parse("https://realdebrid.com/x").expect("url");
    assert!(
        registry.host_plugin_for(&url).is_none(),
        "multihost matched by account type, not host"
    );
    assert_eq!(
        registry
            .host_plugin_by_id(&ApiPluginId::hoster("realdebrid.com"))
            .map(|p| p.id().to_string()),
        Some("hoster:realdebrid.com".to_string())
    );
}

struct MockHttpPlugin {
    id: PluginId,
}

#[async_trait]
impl HostPlugin for MockHttpPlugin {
    fn id(&self) -> &PluginId {
        &self.id
    }

    fn features(&self) -> PluginFeatures {
        PluginFeatures::INTERNAL
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        assert_eq!(cx.env, PluginEnvironment::LinkCheck);
        let url = Url::parse(&link.url).map_err(|e| PluginError::defect(e.to_string()))?;
        let response = cx
            .http
            .request(
                &mut rd_http::BrowserProfile::new(),
                rd_http::RequestSpec::get(url),
            )
            .await
            .map_err(|e| PluginError::retry(e.to_string(), Duration::from_secs(5)))?;
        if response.status != 200 {
            return Ok(Availability::Offline);
        }
        link.size = response.content_length().map(|n| n as i64);
        Ok(Availability::Online)
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let url = Url::parse(&link.url).map_err(|e| PluginError::defect(e.to_string()))?;
        let response = cx
            .http
            .request(
                &mut rd_http::BrowserProfile::new(),
                rd_http::RequestSpec::get(url),
            )
            .await
            .map_err(|e| PluginError::defect(e.to_string()))?;
        let body = response
            .body
            .text()
            .await
            .map_err(|e| PluginError::defect(e.to_string()))?;
        assert_eq!(body, "final-page");
        Ok(DownloadableSpec {
            url: response.url.to_string(),
            headers: vec![("Referer".to_string(), "https://mock.example/".to_string())],
            filename: Some("movie.mp4".to_string()),
            size: Some(2048),
            resumeable: true,
            max_chunks: 4,
            hash_info: None,
            range_supported: Some(true),
            traffic_required: None,
        })
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        let mut spec = self.handle_free(link, cx).await?;
        spec.filename = Some("premium.bin".to_string());
        Ok(spec)
    }
}

#[test]
fn harness_runs_mock_host_plugin_against_fixture_http() {
    let plugin_id = ApiPluginId::hoster("mock.example");
    let harness = PluginTestHarness::new(plugin_id.clone(), PluginEnvironment::LinkCheck);
    harness.expect(
        Method::Get,
        "https://mock.example/file/abc",
        FixtureResponse::ok()
            .header("content-length", "1234")
            .text("page"),
    );
    harness.expect(
        Method::Get,
        "https://mock.example/download/abc",
        FixtureResponse::ok().text("final-page"),
    );
    let plugin = MockHttpPlugin {
        id: plugin_id.clone(),
    };

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let mut link = harness.link("https://mock.example/file/abc");
    let availability = runtime
        .block_on(harness.check_link(&plugin, &mut link, None))
        .expect("check_link");
    assert_eq!(availability, Availability::Online);
    assert_eq!(link.size, Some(1234));

    let mut link = harness.link("https://mock.example/download/abc");
    let spec = runtime
        .block_on(harness.handle(&plugin, &mut link, None))
        .expect("handle");
    assert_eq!(spec.url, "https://mock.example/download/abc");
    assert_eq!(spec.filename.as_deref(), Some("movie.mp4"));
    assert_eq!(spec.size, Some(2048));
    assert!(spec.resumeable);
    assert_eq!(spec.max_chunks, 4);
    assert_eq!(
        spec.headers,
        vec![("Referer".to_string(), "https://mock.example/".to_string())]
    );
    harness.assert_all_consumed();
    assert_eq!(harness.recorded().len(), 2);

    // Direct wrapper context + mock HTTP is usable without the harness.
    let mock_http = MockHttp::new();
    mock_http.expect(
        Method::Get,
        "https://mock.example/file/abc",
        FixtureResponse::ok()
            .header("content-length", "42")
            .text("x"),
    );
    let ctx = MockPluginContext::new(plugin_id.clone())
        .env(PluginEnvironment::LinkCheck)
        .http(mock_http.client())
        .clock(FixedClock::shared(1_700_000_000_000))
        .build();
    let mut link = DownloadLink::new(
        LinkId(9),
        PackageId(1),
        "https://mock.example/file/abc",
        plugin_id,
        0,
    );
    let check = rd_plugin_api::LinkCheckCtx::new(&mut link, None, &ctx);
    let availability = runtime
        .block_on(check.check_link(&plugin))
        .expect("wrapper check");
    assert_eq!(availability, Availability::Online);
    assert_eq!(link.size, Some(42));
    mock_http.assert_all_consumed();
}

#[test]
fn account_dispatch_uses_premium_for_host_account_and_defect_for_multihost() {
    let plugin_id = ApiPluginId::hoster("mock.example");
    let plugin = MockHttpPlugin {
        id: plugin_id.clone(),
    };
    let harness = PluginTestHarness::new(plugin_id, PluginEnvironment::Download);
    harness.expect(
        Method::Get,
        "https://mock.example/download/abc",
        FixtureResponse::ok().text("final-page"),
    );
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let mut link = harness.link("https://mock.example/download/abc");
    let account = harness.account("mock.example", AccountType::Premium);
    let spec = runtime
        .block_on(harness.handle(&plugin, &mut link, Some(&account)))
        .expect("premium handle");
    assert_eq!(spec.filename.as_deref(), Some("premium.bin"));
    assert!(account.is_premium());

    let multihost = AccountHandle::new(AccountId(2), "other-host", "user", AccountType::Premium)
        .with_multihost();
    let err = runtime
        .block_on(harness.handle(&plugin, &mut link, Some(&multihost)))
        .expect_err("multihost unsupported");
    assert!(matches!(
        err.kind,
        rd_plugin_api::PluginErrorKind::PluginDefect
    ));
    assert_eq!(err.status, rd_core::LinkStatus::ERROR_PLUGIN_DEFECT);
}

#[test]
fn manifest_validation_and_feature_errors_are_fail_closed() {
    let valid = validate_manifest_json(&manifest_json(
        "hoster:example.com",
        "host",
        "Example",
        "1.0.0",
        &["example.com"],
        &[],
        &["GENERIC"],
    ))
    .expect("valid");
    assert_eq!(valid.features, PluginFeatures::GENERIC);

    let bad_id = validate_manifest_json(&manifest_json(
        "hoster:BadId.com",
        "host",
        "Bad",
        "1.0.0",
        &["bad.com"],
        &[],
        &[],
    ));
    assert!(matches!(bad_id, Err(ManifestError::InvalidId(_))));

    let bad_version = validate_manifest_json(&manifest_json(
        "hoster:example.com",
        "host",
        "Example",
        "not-semver",
        &["example.com"],
        &[],
        &[],
    ));
    assert!(matches!(bad_version, Err(ManifestError::InvalidVersion(_))));
}

#[test]
fn loaded_plugin_kind_and_id_must_match_runtime() {
    let host_manifest = manifest(
        "hoster:example.com",
        "host",
        "Example",
        "1.0.0",
        &["example.com"],
        &[],
        &[],
    );
    let plugin = Arc::new(StubHost::new("hoster:other.com", PluginFeatures::empty()));
    let err = rd_plugin_api::LoadedPlugin::host(host_manifest, plugin).expect_err("id mismatch");
    assert!(matches!(
        err,
        rd_plugin_api::PluginLoadError::IdMismatch { .. }
    ));

    let decrypter_manifest = manifest(
        "decrypter:X",
        "decrypter",
        "X",
        "1.0.0",
        &[],
        &["https?://example\\.com/.*"],
        &[],
    );
    let host_runtime = Arc::new(StubHost::new("decrypter:X", PluginFeatures::empty()));
    let err = rd_plugin_api::LoadedPlugin::host(decrypter_manifest, host_runtime)
        .expect_err("kind mismatch");
    assert!(matches!(
        err,
        rd_plugin_api::PluginLoadError::KindMismatch { .. }
    ));
    assert_eq!(PluginKind::Host.id_prefix(), "hoster");
}
