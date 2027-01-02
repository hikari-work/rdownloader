//! Decrypter migration ledger: one entry per scanned `@DecrypterPlugin` class.
//!
//! Honesty rules: `native`/`declarative`/`wasm` only for plugins actually registered in this
//! tree; every other class is `unsupported` with either a `pending:` reason naming its planned
//! slice, or a permanent evidenced unsupported reason (helper classes, non-URL-addressable).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::inventory::{Inventory, PluginRecord};

/// Schema version of `crawler-ledger.json`.
pub const LEDGER_SCHEMA: u32 = 1;

/// Top-level decrypter migration ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub schema: u32,
    /// Totals by state, tier and pending count.
    pub totals: LedgerTotals,
    /// One entry per scanned decrypter class.
    pub entries: Vec<LedgerEntry>,
}

/// Aggregate ledger counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerTotals {
    /// Total scanned decrypter classes.
    pub classes: usize,
    /// Native implemented/registered decrypters.
    pub native: usize,
    /// Declarative implemented/registered decrypters.
    pub declarative: usize,
    /// WASM implemented/registered decrypters.
    pub wasm: usize,
    /// Unsupported (pending or permanent) decrypters.
    pub unsupported: usize,
    /// Entries whose reason starts with `pending:`.
    pub pending: usize,
    /// Count per tier (`"0"`..`"4"`).
    pub by_tier: BTreeMap<String, usize>,
}

/// One decrypter ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// Fully qualified legacy class name.
    pub class: String,
    /// `decrypter:<ClassName>`.
    pub plugin_id: String,
    /// Migration tier 0..=4.
    pub tier: u8,
    /// `native`, `declarative`, `wasm`, or `unsupported`.
    pub state: String,
    /// Concrete reason; `pending:` prefix for not-yet-implemented work.
    pub reason: String,
    /// Legacy source evidence path and line.
    pub evidence: String,
    /// Inventory `url_source` (`annotation`, `generated`, `unresolved`).
    pub url_source: String,
    /// Planned slice for pending entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_slice: Option<String>,
}

/// Errors writing the ledger.
#[derive(Debug, Error)]
pub enum LedgerError {
    /// Failed writing ledger JSON.
    #[error("failed writing ledger to {path}: {source}")]
    Write {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// Failed serializing the ledger.
    #[error("failed serializing ledger: {0}")]
    Json(#[from] serde_json::Error),
}

/// Decrypters implemented and registered as native built-ins in this tree.
const NATIVE_DECRYPTERS: &[(&str, &str)] = &[
    (
        "jd.plugins.decrypter.GenericRedirectors",
        "native built-in decrypter:GenericRedirectors; full legacy 90-pattern table merged within manifest limits plus iframe/meta/JS/bit.ly redirect handling",
    ),
    (
        "jd.plugins.decrypter.GenericBase64Decrypter",
        "native built-in decrypter:GenericBase64Decrypter; 8 legacy patterns and nested base64 decoding",
    ),
    (
        "jd.plugins.decrypter.GenericAutoContainer",
        "native built-in decrypter:GenericAutoContainer; extension matching/config gate plus rd-crawler remote-container import hook implemented",
    ),
    (
        "jd.plugins.decrypter.GenericHTTPDirectoryIndexCrawler",
        "native built-in decrypter:GenericHTTPDirectoryIndexCrawler; implements legacy generic directory index crawler and abstractGenericHTTPDirectoryIndexCrawler behavior",
    ),
    (
        "jd.plugins.decrypter.GenericNZBDecrypter",
        "native built-in decrypter:GenericNZBDecrypter; NZB URL handling, subject extraction and password filename rule",
    ),
    (
        "jd.plugins.decrypter.GenericM3u8Decrypter",
        "native built-in decrypter:GenericM3u8Decrypter; m3u8:// referer decoding and HLS playlist parsing into child links",
    ),
    (
        "jd.plugins.decrypter.GenericXFileShareProFolder",
        "native built-in decrypter:GenericXFileShareProFolder; full legacy domains/specialDomains/Takefile virtual/nelion tables with classic and XFS5 folder crawling",
    ),
    (
        "jd.plugins.decrypter.GenericYetiShareFolder",
        "native built-in decrypter:GenericYetiShareFolder; all 22 legacy domain groups, old/new/shared folder flows",
    ),
    (
        "jd.plugins.decrypter.KeepLinksMe",
        "native built-in decrypter:KeepLinksMe on the shared abstractSafeLinking engine; concrete legacy hosts covered",
    ),
    (
        "jd.plugins.decrypter.PornEmbedParser",
        "native shared family engine (abstract base; legacy emits zero instances); registered in rd-plugins for family overlays",
    ),
    (
        "jd.plugins.decrypter.MightyScriptAdLinkFly",
        "native shared family engine (abstract base; legacy emits zero instances; captcha gates return typed reasons, no solver); registered in rd-plugins for overlays",
    ),
    (
        "jd.plugins.decrypter.AbstractPastebinCrawler",
        "native shared family engine (abstract base; legacy emits zero instances); registered in rd-plugins for overlays",
    ),
    (
        "jd.plugins.decrypter.ArchiveOrgCrawler",
        "native built-in decrypter:ArchiveOrgCrawler; archive.org metadata/listing parsing with offline fixture tests; book-reader/playlist enrichment remains a reported gap",
    ),
    (
        "jd.plugins.decrypter.WebArchiveOrg",
        "native built-in decrypter:WebArchiveOrg; web.archive.org /web/ iframe fetch and direct-link handling with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.RedditComCrawler",
        "native built-in decrypter:RedditComCrawler; public JSON media extraction; 401/403 map to NoAccount",
    ),
    (
        "jd.plugins.decrypter.RedditComCrawlerRedditMedia",
        "native built-in decrypter:RedditComCrawlerRedditMedia; mediaembed iframe/preview/HLS extraction with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.SoundCloudComDecrypter",
        "native built-in decrypter:SoundCloudComDecrypter; public API/client_id flow with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.SoundCloudComDecrypterShorturls",
        "native built-in decrypter:SoundCloudComDecrypterShorturls; snd.sc redirect resolution with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.BilibiliComDecrypter",
        "native built-in decrypter:BilibiliComDecrypter; public API JSON flow and legacy hash handling with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.TwitterComShorturls",
        "native built-in decrypter:TwitterComShorturls; t.co no-follow Location/meta-refresh resolution with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.VKontakteRuShorturls",
        "native built-in decrypter:VKontakteRuShorturls; vk.cc redirect chain decoding with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.MegaNzFolder",
        "native built-in decrypter:MegaNzFolder; AES node key/attribute chain with crypto vectors, folder API pagination and fixture tests",
    ),
    (
        "jd.plugins.decrypter.MegaEncDecrypter",
        "native built-in decrypter:MegaEncDecrypter; AES-CBC mega://enc link decryption with crypto vectors",
    ),
    (
        "jd.plugins.decrypter.GoogleDriveCrawler",
        "native built-in decrypter:GoogleDriveCrawler; public API v3/website folder flows with fixture tests; login-only paths map to NoAccount",
    ),
    (
        "jd.plugins.decrypter.GoogleDriveDirectoryIndexCrawler",
        "native built-in decrypter:GoogleDriveDirectoryIndexCrawler; native directory-index codec plus public folder flow with fixture tests",
    ),
    (
        "jd.plugins.decrypter.OneFichierComFolder",
        "native built-in decrypter:OneFichierComFolder; JSON/HTML folder parsing and password form with fixture tests",
    ),
    (
        "jd.plugins.decrypter.Keep2ShareCcDecrypter",
        "native built-in decrypter:Keep2ShareCcDecrypter; single-file passthrough and v1/v2 folder API flows with fixture tests",
    ),
    (
        "jd.plugins.decrypter.MediafireComFolder",
        "native built-in decrypter:MediafireComFolder; folder/get_info/get_content pagination and legacy sharekey parsing with fixture tests",
    ),
    (
        "jd.plugins.decrypter.ZopharNetCrawler",
        "native built-in decrypter:ZopharNetCrawler; legacy page regex download_file extraction with filename/size parsing and offline fixture tests",
    ),
    ("jd.plugins.decrypter.AdshortCo", "native family overlay decrypter:AdshortCo; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.AmateurMasturbationsCom", "native family overlay decrypter:AmateurMasturbationsCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.AnotepadComCrawler", "native family overlay decrypter:AnotepadComCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.BadJoJoComDecrypter", "native family overlay decrypter:BadJoJoComDecrypter; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.Bestcash2020Com", "native family overlay decrypter:Bestcash2020Com; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.BoysfoodComCrawler", "native family overlay decrypter:BoysfoodComCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.CamVideosOrgCrawler", "native family overlay decrypter:CamVideosOrgCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.CaminspectorNet", "native family overlay decrypter:CaminspectorNet; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.CamwhoresTvCrawler", "native family overlay decrypter:CamwhoresTvCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.ClicksflyCom", "native family overlay decrypter:ClicksflyCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.CrazypornXxxCrawler", "native family overlay decrypter:CrazypornXxxCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.DefinebabeComDecrypter", "native family overlay decrypter:DefinebabeComDecrypter; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.DonkPartyComCrawler", "native family overlay decrypter:DonkPartyComCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.FapboxComCrawler", "native family overlay decrypter:FapboxComCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.FullpornerCom", "native family overlay decrypter:FullpornerCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.HqpornerCom", "native family overlay decrypter:HqpornerCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.JustPasteIt", "native family overlay decrypter:JustPasteIt; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.KamababaComCrawler", "native family overlay decrypter:KamababaComCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.LinkjustCom", "native family overlay decrypter:LinkjustCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.LnkAcbIm", "native family overlay decrypter:LnkAcbIm; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.Loan2hostCom", "native family overlay decrypter:Loan2hostCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.MightyScriptAdLinkFlyDefault", "native family overlay decrypter:MightyScriptAdLinkFlyDefault; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.Paste2OrgCrawler", "native family overlay decrypter:Paste2OrgCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.PastebinComCrawler", "native family overlay decrypter:PastebinComCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.PastehillCom", "native family overlay decrypter:PastehillCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.PornadoCo", "native family overlay decrypter:PornadoCo; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.PornozavrNetCrawler", "native family overlay decrypter:PornozavrNetCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.PornzogCom", "native family overlay decrypter:PornzogCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.PrivateRecordsCom", "native family overlay decrypter:PrivateRecordsCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.RashaPornoCom", "native family overlay decrypter:RashaPornoCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.ShortEs", "native family overlay decrypter:ShortEs; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.ShortJamboInk", "native family overlay decrypter:ShortJamboInk; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.ShortpayOrg", "native family overlay decrypter:ShortpayOrg; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.ShrinkeMe", "native family overlay decrypter:ShrinkeMe; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.ShrtflyVip", "native family overlay decrypter:ShrtflyVip; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.StileProjectComDecrypter", "native family overlay decrypter:StileProjectComDecrypter; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.TextupFr", "native family overlay decrypter:TextupFr; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.UiiIo", "native family overlay decrypter:UiiIo; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.UnknownPornScript1Crawler", "native family overlay decrypter:UnknownPornScript1Crawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.UnknownPornScript8Crawler", "native family overlay decrypter:UnknownPornScript8Crawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.WildPornstarsComCrawler", "native family overlay decrypter:WildPornstarsComCrawler; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.XxxBunkerCom", "native family overlay decrypter:XxxBunkerCom; generated config/hook over shared Tier 1 engine with matcher and fixture handler tests"),
    ("jd.plugins.decrypter.AbstractChan", "native built-in decrypter:AbstractChan shared family engine (abstract base; legacy emits zero instances); engine backs UboachanNet"),
    ("jd.plugins.decrypter.UboachanNet", "native built-in decrypter:UboachanNet on shared AbstractChan engine; /res single-page and /index multi-page thread extraction, Next form pagination, deleted-post skip, directhttp links"),
    (
        "jd.plugins.decrypter.ImdbComCrawler",
        "native built-in decrypter:ImdbComCrawler; IMDb videogallery/media index crawling with video/photo extraction, pagination and offline fixture tests",
    ),
    ("jd.plugins.decrypter.ComicWalkerCom", "native built-in decrypter:ComicWalkerCom; contents/detail viewer links and viewer frames API image enumeration with offline fixture tests"),
    ("jd.plugins.decrypter.Gta5ModsCom", "native built-in decrypter:Gta5ModsCom; 31-host legacy URL matcher, file-size/direct-link extraction, wait retry and offline fixture tests"),
    (
        "jd.plugins.decrypter.BooruOrgCrawler",
        "native built-in decrypter:BooruOrgCrawler; tag-listing post ID pagination for tbib.org/booru.org/safebooru.org with offline fixture tests",
    ),
    (
        "jd.plugins.decrypter.ModDbComDecrypter",
        "native built-in decrypter:ModDbComDecrypter; moddb.com game/mod/engine/group page and single-item flows with legacy mirror-page lookup and offline fixture tests",
    ),
];

/// Decrypters explicitly unsupported after source evidence review (not pending).
const UNSUPPORTED_DECRYPTERS: &[(&str, &str)] = &[
    (
        "jd.plugins.decrypter.TwitterComCrawler",
        "unsupported: legacy crawler depends on Twitter guest-token/GraphQL auth flows and login state; decrypter-side port not completed and no offline-honest native path exists without those flows",
    ),
    (
        "jd.plugins.decrypter.InstaGramComDecrypter",
        "unsupported: legacy crawler requires Instagram login/cookie session and private API endpoints; no honest native port without account/JS flow",
    ),
    (
        "jd.plugins.decrypter.TiktokComCrawler",
        "unsupported: legacy crawler requires signed TikTok API parameters and bot-protection flows; no JS engine in Rust",
    ),
    (
        "jd.plugins.decrypter.VKontakteRu",
        "unsupported: legacy VK crawler spans login/cookie flows and multiple service APIs; not ported in Slice D2",
    ),
    (
        "jd.plugins.decrypter.EroVideoNet",
        "unsupported: legacy family subclass downloads evplayer.swf and derives an MD5 delimiter plus HLS quality selection; no SWF decompressor/JS engine in rd-plugins",
    ),
    (
        "jd.plugins.decrypter.SexComCrawler",
        "unsupported: legacy family subclass implements user-profile pagination, shorts.sex.com JSON API, pin/gif extraction and direct-http headers beyond config/hook seam",
    ),
];

/// Decrypters implemented as embedded declarative built-ins in this tree.
const DECLARATIVE_DECRYPTERS: &[(&str, &str)] = &[
    ("jd.plugins.decrypter.TinyurlCom", "TinyurlCom"),
    ("jd.plugins.decrypter.GoogleShortURL", "GoogleShortURL"),
    ("jd.plugins.decrypter.GoogleShortURL2", "GoogleShortURL2"),
    (
        "jd.plugins.decrypter.TumblrComShorturls",
        "TumblrComShorturls",
    ),
    (
        "jd.plugins.decrypter.FacebookVideoShortURLs",
        "FacebookVideoShortURLs",
    ),
    (
        "jd.plugins.decrypter.ArdMediathekRedirector",
        "ArdMediathekRedirector",
    ),
    (
        "jd.plugins.decrypter.GigafileNuShorturlCrawler",
        "GigafileNuShorturlCrawler",
    ),
    ("jd.plugins.decrypter.StayonlinePro", "StayonlinePro"),
    (
        "jd.plugins.decrypter.TopDocumentaryFilmsCom",
        "TopDocumentaryFilmsCom",
    ),
    ("jd.plugins.decrypter.ClickaCc", "ClickaCc"),
    ("jd.plugins.decrypter.DwnldNet", "DwnldNet"),
    (
        "jd.plugins.decrypter.MicrosoftComShorturlCrawler",
        "MicrosoftComShorturlCrawler",
    ),
    (
        "jd.plugins.decrypter.TeraboxUrlShortener",
        "TeraboxUrlShortener",
    ),
    (
        "jd.plugins.decrypter.ZDFMediathekShorturlsKurzZdf",
        "ZDFMediathekShorturlsKurzZdf",
    ),
    (
        "jd.plugins.decrypter.ZDFMediathekShorturlsMaithinkx",
        "ZDFMediathekShorturlsMaithinkx",
    ),
    (
        "jd.plugins.decrypter.PinterestComShorturl",
        "PinterestComShorturl",
    ),
    (
        "jd.plugins.decrypter.DeviantartShortlinks",
        "DeviantartShortlinks",
    ),
    ("jd.plugins.decrypter.NfileCc", "NfileCc"),
    ("jd.plugins.decrypter.TinyCc", "TinyCc"),
    ("jd.plugins.decrypter.Sex3ComCrawler", "Sex3ComCrawler"),
    (
        "jd.plugins.decrypter.XhamsterShorturls",
        "XhamsterShorturls",
    ),
    (
        "jd.plugins.decrypter.SwrMediathekDeDecrypter",
        "SwrMediathekDeDecrypter",
    ),
    ("jd.plugins.decrypter.ClictuneCom", "ClictuneCom"),
    ("jd.plugins.decrypter.LinkinporkCom", "LinkinporkCom"),
    ("jd.plugins.decrypter.VideofloppyCom", "VideofloppyCom"),
    (
        "jd.plugins.decrypter.GirlswithmuscleCom",
        "GirlswithmuscleCom",
    ),
    ("jd.plugins.decrypter.PrntSc", "PrntSc"),
    ("jd.plugins.decrypter.ReddxxxCom", "ReddxxxCom"),
    (
        "jd.plugins.decrypter.SexComShortsCrawler",
        "SexComShortsCrawler",
    ),
    ("jd.plugins.decrypter.LezlezlezCom", "LezlezlezCom"),
    (
        "jd.plugins.decrypter.VimeoComDecrypterPlay",
        "VimeoComDecrypterPlay",
    ),
    (
        "jd.plugins.decrypter.LinkboxToCrawlerShorturls",
        "LinkboxToCrawlerShorturls",
    ),
    ("jd.plugins.decrypter.HooktubeCom", "HooktubeCom"),
    ("jd.plugins.decrypter.Invidious", "Invidious"),
    (
        "jd.plugins.decrypter.GermanTVChannelMediathek",
        "GermanTVChannelMediathek",
    ),
];

/// Tier 0 generic/core decrypters.
const TIER0: &[&str] = &[
    "GenericRedirectors",
    "GenericBase64Decrypter",
    "GenericNZBDecrypter",
    "GenericHTTPDirectoryIndexCrawler",
    "GenericAutoContainer",
    "GenericXFileShareProFolder",
    "GenericYetiShareFolder",
    "PornEmbedParser",
    "GenericM3u8Decrypter",
    "KeepLinksMe",
];

/// Tier 1 family bases and their direct subclasses.
const TIER1_FAMILY_BASES: &[&str] = &[
    "PornEmbedParser",
    "MightyScriptAdLinkFly",
    "AbstractPastebinCrawler",
    "AbstractChan",
    "abstractSafeLinking",
    "abstractGenericHTTPDirectoryIndexCrawler",
];

/// Tier 2 first-wave hand-port backlog decrypters (docs/rust-gpui/09-plugin-migration.md §6.2).
const TIER2: &[&str] = &[
    "MegaNzFolder",
    "MegaEncDecrypter",
    "GoogleDriveCrawler",
    "GoogleDriveDirectoryIndexCrawler",
    "OneFichierComFolder",
    "MediafireComFolder",
    "TwitterComCrawler",
    "TwitterComShorturls",
    "InstaGramComDecrypter",
    "TiktokComCrawler",
    "VKontakteRu",
    "VKontakteRuShorturls",
    "BilibiliComDecrypter",
    "SoundCloudComDecrypter",
    "SoundCloudComDecrypterShorturls",
    "ArchiveOrgCrawler",
    "WebArchiveOrg",
    "Keep2ShareCcDecrypter",
    "HighWayMeFolder",
];

/// Builds the ledger from a scanned inventory and optional fixture notes keyed by class.
pub fn build_ledger(inventory: &Inventory, fixture_notes: &BTreeMap<String, String>) -> Ledger {
    let mut entries = Vec::with_capacity(inventory.decrypters.len());
    for record in &inventory.decrypters {
        entries.push(classify(record, fixture_notes));
    }
    let mut by_tier = BTreeMap::new();
    for tier in 0..=4 {
        by_tier.insert(tier.to_string(), 0usize);
    }
    let mut native = 0usize;
    let mut declarative = 0usize;
    let mut wasm = 0usize;
    let mut unsupported = 0usize;
    let mut pending = 0usize;
    for entry in &entries {
        *by_tier.entry(entry.tier.to_string()).or_insert(0) += 1;
        match entry.state.as_str() {
            "native" => native += 1,
            "declarative" => declarative += 1,
            "wasm" => wasm += 1,
            _ => unsupported += 1,
        }
        if entry.reason.starts_with("pending:") {
            pending += 1;
        }
    }
    Ledger {
        schema: LEDGER_SCHEMA,
        totals: LedgerTotals {
            classes: entries.len(),
            native,
            declarative,
            wasm,
            unsupported,
            pending,
            by_tier,
        },
        entries,
    }
}

fn classify(record: &PluginRecord, fixture_notes: &BTreeMap<String, String>) -> LedgerEntry {
    let simple = record
        .class
        .rsplit('.')
        .next()
        .unwrap_or(&record.class)
        .to_string();
    let plugin_id = format!("decrypter:{simple}");
    let extends = record.extends.as_deref().unwrap_or("");
    let mut evidence = format!("jd/plugins/{}:{}", record.file, record.annotation_line);
    if !extends.is_empty() {
        evidence.push_str(&format!("; extends {extends}"));
    }
    if !record.dependencies.is_empty() {
        evidence.push_str(&format!("; dependencies={:?}", record.dependencies));
    }
    if record.uses_br_get_page {
        evidence.push_str("; br.getPage=true");
    }
    if !record.script_indicators.is_empty() {
        evidence.push_str(&format!("; script={:?}", record.script_indicators));
    }
    if !record.captcha_indicators.is_empty() {
        evidence.push_str(&format!("; captcha={:?}", record.captcha_indicators));
    }
    if !record.login_indicators.is_empty() {
        evidence.push_str(&format!("; login={:?}", record.login_indicators));
    }
    if !record.drm_indicators.is_empty() {
        evidence.push_str(&format!("; drm={:?}", record.drm_indicators));
    }
    if !record.password_indicators.is_empty() {
        evidence.push_str(&format!("; password={:?}", record.password_indicators));
    }

    let tier;
    let mut state = "unsupported".to_string();
    let mut reason;
    let planned_slice: Option<String> = None;

    if let Some((_, native_reason)) = NATIVE_DECRYPTERS
        .iter()
        .find(|(class, _)| *class == record.class)
    {
        tier = if TIER0.contains(&simple.as_str()) {
            0
        } else if TIER2.contains(&simple.as_str()) {
            2
        } else {
            1
        };
        state = "native".to_string();
        reason = (*native_reason).to_string();
    } else if let Some((_, unsupported_reason)) = UNSUPPORTED_DECRYPTERS
        .iter()
        .find(|(class, _)| *class == record.class)
    {
        tier = 2;
        state = "unsupported".to_string();
        reason = (*unsupported_reason).to_string();
    } else if DECLARATIVE_DECRYPTERS
        .iter()
        .any(|(class, _)| *class == record.class)
    {
        tier = 3;
        state = "declarative".to_string();
        reason = format!(
            "embedded declarative built-in decrypter:{simple}; generated manifest/program from legacy source with matcher + fixture handler tests"
        );
    } else if record.class == "jd.plugins.decrypter.BrightcoveDecrypter" {
        tier = 4;
        reason = "unsupported: empty annotation URL pattern (urls = { \"\" }); class is a static Brightcove helper invoked by other plugins, not URL-addressable".to_string();
    } else if record.class == "jd.plugins.decrypter.LinkCrawlerDeepHelper" {
        tier = 4;
        reason = "unsupported: internal deep-decrypt helper fetched by fixed lazy name linkcrawlerdeephelper; decryptIt always throws ERROR_PLUGIN_DEFECT; empty annotation URL pattern".to_string();
    } else if record.abstract_class && record.urls.is_empty() {
        tier = 1;
        reason = format!(
            "unsupported: abstract family base {simple} has no shared engine port in rd-plugins; legacy emits zero LazyCrawlerPlugin instances"
        );
    } else if TIER1_FAMILY_BASES.contains(&simple.as_str())
        || TIER1_FAMILY_BASES
            .iter()
            .any(|base| extends == *base || extends.ends_with(&format!(".{base}")))
    {
        tier = 1;
        reason = format!(
            "unsupported: tier 1 family subclass {simple} ({extends}) lacks a ported config/hook; legacy flow requires bespoke implementation"
        );
    } else if TIER0.contains(&simple.as_str()) {
        tier = 0;
        reason = format!(
            "unsupported: tier 0 generic engine class {simple} is not registered in this build"
        );
    } else if TIER2.contains(&simple.as_str()) {
        tier = 2;
        reason = format!(
            "unsupported: tier 2 hand-port class {simple} not completed; requires account/usenet/JS-dependent flow outside current implementation"
        );
    } else {
        tier = 3;
        reason = long_tail_reason(record);
    }

    if let Some(note) = record
        .fixture_note
        .as_deref()
        .or_else(|| fixture_notes.get(&record.class).map(String::as_str))
    {
        if !reason.contains(note) {
            reason.push_str(&format!("; fixture: {note}"));
        }
    }
    LedgerEntry {
        class: record.class.clone(),
        plugin_id,
        tier,
        state,
        reason,
        evidence,
        url_source: record.url_source.clone(),
        planned_slice,
    }
}

fn long_tail_reason(record: &PluginRecord) -> String {
    if !record.drm_indicators.is_empty() {
        return format!(
            "unsupported: legacy decrypter explicitly references DRM/livestream restriction ({:?}); out of scope",
            record.drm_indicators
        );
    }
    if !record.script_indicators.is_empty() {
        return format!(
            "unsupported: legacy decrypter executes JavaScript/ScriptEngine ({:?}); Rust build has no JS engine; WASM tier only on concrete demand",
            record.script_indicators
        );
    }
    if !record.captcha_indicators.is_empty() {
        return format!(
            "unsupported: legacy decrypter uses captcha helpers ({:?}); no captcha solver code in plugins; Turnstile-only solver separate",
            record.captcha_indicators
        );
    }
    if !record.login_indicators.is_empty() {
        return format!(
            "unsupported: legacy decrypter depends on account/login/cookie flow ({:?}); tier 3 long-tail, not ported",
            record.login_indicators
        );
    }
    if !record.password_indicators.is_empty() {
        return format!(
            "unsupported: legacy decrypter requires interactive password/user input ({:?}); tier 3 long-tail, not ported",
            record.password_indicators
        );
    }
    if record.uses_br_get_page {
        return "unsupported: tier 3 long-tail site-specific legacy decrypter using br.getPage for bespoke HTML/JSON parsing; no declarative-only flow verified; WASM tier on demand".to_string();
    }
    "unsupported: tier 3 long-tail legacy decrypter requires a bespoke site parser not ported in this pass; WASM tier on demand".to_string()
}

/// Serializes and writes the ledger, creating parent directories.
pub fn write_ledger(ledger: &Ledger, path: &Path) -> Result<(), LedgerError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| LedgerError::Write {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let mut json = serde_json::to_string_pretty(ledger)?;
    json.push('\n');
    fs::write(path, json).map_err(|source| LedgerError::Write {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Inventory, InventoryCounts, PluginRecord, SourceInfo};

    fn record(class: &str, abstract_class: bool, urls: Vec<String>, extends: &str) -> PluginRecord {
        PluginRecord {
            class: class.to_string(),
            file: format!("decrypter/{}.java", class.rsplit('.').next().unwrap()),
            names: vec!["example.com".to_string()],
            domains: vec!["example.com".to_string()],
            interface_version: Some(3),
            revision: Some(1),
            extends: Some(extends.to_string()),
            annotation_line: 10,
            abstract_class,
            urls,
            url_source: "generated".to_string(),
            url_builder: Some("getAnnotationUrls".to_string()),
            dependencies: Vec::new(),
            script_indicators: Vec::new(),
            captcha_indicators: Vec::new(),
            login_indicators: Vec::new(),
            drm_indicators: Vec::new(),
            password_indicators: Vec::new(),
            uses_br_get_page: false,
            instance_count: 1,
            fixture_note: None,
            family: None,
            url_rewrites: Vec::new(),
        }
    }

    #[test]
    fn classifies_only_registered_plugins_as_native() {
        let inventory = Inventory {
            schema: crate::inventory::CATALOG_SCHEMA,
            source: SourceInfo {
                root: "fixture".to_string(),
                file_count: 4,
                plugin_file_count: 4,
                revision_min: Some(1),
                revision_max: Some(1),
            },
            counts: InventoryCounts {
                hosters: 0,
                decrypters: 4,
                decrypter_instances: 4,
            },
            hosters: Vec::new(),
            decrypters: vec![
                record(
                    "jd.plugins.decrypter.GenericRedirectors",
                    false,
                    vec!["https?://example\\.com/.+".to_string()],
                    "PluginForDecrypt",
                ),
                record(
                    "jd.plugins.decrypter.BrightcoveDecrypter",
                    false,
                    vec![String::new()],
                    "PluginForDecrypt",
                ),
                record(
                    "jd.plugins.decrypter.SampleEmbed",
                    false,
                    vec!["https?://example\\.com/.+".to_string()],
                    "PornEmbedParser",
                ),
                record(
                    "jd.plugins.decrypter.Unported",
                    false,
                    vec!["https?://example\\.com/.+".to_string()],
                    "PluginForDecrypt",
                ),
            ],
            decrypter_instances: Vec::new(),
        };
        let mut notes = BTreeMap::new();
        notes.insert(
            "jd.plugins.decrypter.BrightcoveDecrypter".to_string(),
            "empty pattern".to_string(),
        );
        let ledger = build_ledger(&inventory, &notes);
        assert_eq!(ledger.totals.classes, 4);
        assert_eq!(ledger.totals.native, 1);
        assert_eq!(ledger.totals.unsupported, 3);
        let native = ledger
            .entries
            .iter()
            .find(|entry| entry.class.ends_with("GenericRedirectors"))
            .unwrap();
        assert_eq!(native.state, "native");
        assert!(native.planned_slice.is_none());
        let permanent = ledger
            .entries
            .iter()
            .find(|entry| entry.class.ends_with("BrightcoveDecrypter"))
            .unwrap();
        assert_eq!(permanent.tier, 4);
        assert_eq!(permanent.state, "unsupported");
        assert!(permanent.reason.starts_with("unsupported:"));
        assert!(
            permanent.reason.contains("fixture: empty pattern"),
            "{}",
            permanent.reason
        );
        let family = ledger
            .entries
            .iter()
            .find(|entry| entry.class.ends_with("SampleEmbed"))
            .unwrap();
        assert_eq!(family.tier, 1);
        assert_eq!(family.state, "unsupported");
        assert!(family
            .reason
            .starts_with("unsupported: tier 1 family subclass"));
        assert!(family.planned_slice.is_none());
        let long_tail = ledger
            .entries
            .iter()
            .find(|entry| entry.class.ends_with("Unported"))
            .unwrap();
        assert_eq!(long_tail.tier, 3);
        assert_eq!(long_tail.state, "unsupported");
        assert!(long_tail.reason.starts_with("unsupported:"));
        assert!(long_tail.planned_slice.is_none());
    }
}
