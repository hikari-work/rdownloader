//! rd-i18n tests over public API: parsing, fallback chain, placeholders, missing keys.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use rd_i18n::{
    builtin_english, format_placeholders, parse_json_map, parse_lng, I18n, LanguagePack,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rd-i18n-test-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn parses_lng_format() {
    let text = "// comment line\n\nHello=Hello World\nWithEquals=a=b=c\nEmpty=\nNoSeparator\n  // indented comment=ignored\nUrl=https://example.com/x\n";
    let map = parse_lng(text);
    assert_eq!(map.get("Hello").map(String::as_str), Some("Hello World"));
    assert_eq!(map.get("WithEquals").map(String::as_str), Some("a=b=c"));
    assert_eq!(map.get("Empty").map(String::as_str), Some(""));
    assert!(!map.contains_key("NoSeparator"));
    assert!(!map.contains_key("// indented comment"));
    assert_eq!(
        map.get("Url").map(String::as_str),
        Some("https://example.com/x")
    );
    assert_eq!(map.len(), 4);
}

#[test]
fn parses_crlf_lines() {
    let map = parse_lng("A=one\r\nB=two\r\n");
    assert_eq!(map.get("A").map(String::as_str), Some("one"));
    assert_eq!(map.get("B").map(String::as_str), Some("two"));
}

#[test]
fn parses_json_map_tolerantly() {
    let map = parse_json_map(r#"{"a":"one","b":2,"c":"three","d":null}"#).expect("valid json");
    assert_eq!(map.len(), 2);
    assert_eq!(map.get("a").map(String::as_str), Some("one"));
    assert_eq!(map.get("c").map(String::as_str), Some("three"));
    assert!(parse_json_map("[1,2]").is_err());
    assert!(parse_json_map("not json").is_err());
}

#[test]
fn language_pack_parses_entries() {
    let pack = LanguagePack::parse("de", "A=eins\nB=zwei\n");
    assert_eq!(pack.language(), "de");
    assert_eq!(pack.len(), 2);
    assert_eq!(pack.get("B"), Some("zwei"));
    assert_eq!(pack.get("missing"), None);
    assert!(!pack.is_empty());
    assert!(LanguagePack::new("fr").is_empty());
}

#[test]
fn fallback_chain_custom_selected_en_key() {
    let dir = TempDir::new("fallback");
    let custom = TempDir::new("fallback-custom");
    fs::write(
        dir.path().join("GuiTranslation.en.lng"),
        "greeting=Hello\nonly_en=English only\nbase=Base\n",
    )
    .expect("write en");
    fs::write(
        dir.path().join("GuiTranslation.de.lng"),
        "greeting=Hallo\nbase=Deutsch\n",
    )
    .expect("write de");
    fs::write(
        custom.path().join("GuiTranslation.de.lng"),
        "base=Benutzerdefiniert\n",
    )
    .expect("write custom");

    let mut i18n = I18n::with_language("de");
    // Built-in English keys still resolve for a language with no pack loaded.
    assert_eq!(i18n.t("tab.downloads"), "Downloads");
    assert_eq!(i18n.load_from_dir(dir.path()).expect("load"), 2);
    assert_eq!(i18n.load_custom_dir(custom.path()).expect("load custom"), 1);

    // custom override > selected > en > key
    assert_eq!(i18n.t("base"), "Benutzerdefiniert");
    assert_eq!(i18n.t("greeting"), "Hallo");
    assert_eq!(i18n.t("only_en"), "English only");
    assert_eq!(i18n.t("not_a_key"), "not_a_key");
}

#[test]
fn unknown_language_falls_back_to_english_then_key() {
    let mut i18n = I18n::new();
    i18n.set_language("tlh");
    assert_eq!(i18n.language(), "tlh");
    assert_eq!(i18n.t("tab.linkgrabber"), "Linkgrabber");
    assert_eq!(i18n.t("missing.key"), "missing.key");
}

#[test]
fn load_dir_merges_files_and_reads_lang_subdirectory() {
    let dir = TempDir::new("langdir");
    fs::write(dir.path().join("GuiTranslation.fr.lng"), "one=un\n").expect("write");
    fs::create_dir_all(dir.path().join("es")).expect("mkdir");
    fs::write(dir.path().join("es/GuiTranslation.lng"), "one=uno\n").expect("write nested");
    fs::create_dir_all(dir.path().join("en")).expect("mkdir en");
    fs::write(dir.path().join("en/Other.lng"), "extra=Extra\n").expect("write en");

    let mut i18n = I18n::new();
    assert_eq!(i18n.load_from_dir(dir.path()).expect("load"), 3);
    i18n.set_language("fr");
    assert_eq!(i18n.t("one"), "un");
    i18n.set_language("es");
    assert_eq!(i18n.t("one"), "uno");
    assert_eq!(i18n.t("extra"), "Extra");
}

#[test]
fn missing_dir_loads_zero_files() {
    let mut i18n = I18n::new();
    let missing = std::env::temp_dir().join("rd-i18n-does-not-exist-xyz");
    assert_eq!(i18n.load_from_dir(&missing).expect("missing dir ok"), 0);
    assert_eq!(i18n.t("action.ok"), "OK");
}

#[test]
fn format_placeholders_positional_and_ordered() {
    assert_eq!(
        format_placeholders("Searching in %s1...", &["folder"]),
        "Searching in folder..."
    );
    assert_eq!(
        format_placeholders("%s1 and %s2 and %s1", &["A", "B"]),
        "A and B and A"
    );
    assert_eq!(
        format_placeholders("Found: %s, next %s", &["one", "two"]),
        "Found: one, next two"
    );
    assert_eq!(format_placeholders("100% done", &[]), "100% done");
    assert_eq!(format_placeholders("%x %d", &["a"]), "%x %d");
}

#[test]
fn missing_placeholders_stay_literal() {
    assert_eq!(
        format_placeholders("Hello %s1 and %s2", &["only"]),
        "Hello only and %s2"
    );
    assert_eq!(
        format_placeholders("First %s second %s", &["a"]),
        "First a second %s"
    );
    assert_eq!(format_placeholders("%s0 %s10", &["a"]), "%s0 %s10");
}

#[test]
fn service_format_uses_resolved_template() {
    let i18n = I18n::new();
    assert_eq!(
        i18n.format("dialog.add_links.analysing", &["example.com"]),
        "Searching for Downloads in example.com..."
    );
    assert_eq!(i18n.format("missing.key", &["x"]), "missing.key");
}

#[test]
fn builtin_english_has_core_ui_keys() {
    let pack = builtin_english();
    assert_eq!(pack.language(), "en");
    for key in [
        "tab.downloads",
        "tab.linkgrabber",
        "tab.settings",
        "tab.myjd",
        "toolbar.start",
        "toolbar.pause",
        "toolbar.stop",
        "action.add_links",
        "action.add_container",
        "action.paste_links",
        "action.continue_with_all",
        "action.confirm",
        "action.delete",
        "action.cancel",
        "action.ok",
        "settings.section.general",
        "settings.section.gui",
        "settings.section.myjd",
        "status.downloading",
        "status.finished",
        "status.error",
        "dialog.add_links.title",
        "menu.delete",
        "menu.copy_url",
        "error.network",
        "error.unknown",
    ] {
        let value = pack.get(key).unwrap_or("");
        assert!(!value.is_empty(), "builtin key {key} missing or empty");
    }
    assert_eq!(pack.get("tab.downloads"), Some("Downloads"));
    assert_eq!(pack.get("tab.linkgrabber"), Some("Linkgrabber"));
    assert_eq!(
        pack.get("action.continue_with_all"),
        Some("Continue with all")
    );
}

#[test]
fn register_pack_overrides_builtin_and_merges() {
    let mut i18n = I18n::new();
    let mut de = LanguagePack::new("de");
    de.insert("tab.downloads", "Downloads (DE)");
    i18n.register_pack(de);
    let mut de2 = LanguagePack::new("de");
    de2.insert("tab.settings", "Einstellungen");
    i18n.register_pack(de2);
    i18n.set_language("de");
    assert_eq!(i18n.t("tab.downloads"), "Downloads (DE)");
    assert_eq!(i18n.t("tab.settings"), "Einstellungen");
    assert_eq!(i18n.t("tab.myjd"), "MyJD");
}

#[test]
fn custom_override_does_not_leak_to_other_language() {
    let custom = TempDir::new("custom-only");
    fs::write(
        custom.path().join("GuiTranslation.de.lng"),
        "greeting=Moin\n",
    )
    .expect("write");
    let mut i18n = I18n::new();
    i18n.load_custom_dir(custom.path()).expect("load");
    i18n.set_language("de");
    assert_eq!(i18n.t("greeting"), "Moin");
    i18n.set_language("en");
    assert_eq!(i18n.t("greeting"), "greeting");
}
