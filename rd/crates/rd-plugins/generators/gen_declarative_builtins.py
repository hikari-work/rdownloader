#!/usr/bin/env python3
"""Generate embedded declarative decrypter plugins from curated legacy Java classes.

Reads the read-only legacy JDownloader sources only to verify class presence, revision and
mapped implementation evidence. Emits deterministic manifest/program JSON under
`rd/crates/rd-plugins/declarative/<ClassName>/` and the Rust include table in
`rd/crates/rd-plugins/src/declarative_builtins_embedded.rs`.

Run from anywhere:
    python3 rd/crates/rd-plugins/generators/gen_declarative_builtins.py
"""

import argparse
import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
CRATE_DIR = HERE.parent
DECLARATIVE_DIR = CRATE_DIR / "declarative"
GENERATED_RUST = CRATE_DIR / "src" / "declarative_builtins_embedded.rs"
DEFAULT_LEGACY_SRC = Path("/root/RDownloader/JDownloader/src")


def redirect_steps(url_template="${url}", http_to_https=False, tinyurl_preview=False):
    steps = []
    target = url_template
    if tinyurl_preview:
        steps.append({
            "op": "regex_replace",
            "source": url_template,
            "pattern": r"(?i)preview\.tinyurl\.com",
            "replacement": "tinyurl.com",
            "field": "target_url",
        })
        target = "${target_url}"
    if http_to_https:
        steps.append({
            "op": "regex_replace",
            "source": target,
            "pattern": r"(?i)^http://",
            "replacement": "https://",
            "field": "target_url",
        })
        target = "${target_url}"
    steps.append({
        "op": "request",
        "method": "GET",
        "url": target,
        "follow_redirects": False,
    })
    return steps, {"url": "${header.location}"}


def redirect_program(http_to_https=False, tinyurl_preview=False):
    steps, output = redirect_steps(http_to_https=http_to_https, tinyurl_preview=tinyurl_preview)
    return {"schema_version": 1, "steps": steps, "output": output}


STAYONLINE_PROGRAM = {
    "schema_version": 1,
    "steps": [
        {
            "op": "extract_regex",
            "pattern": r"^https?://(?:www\.)?stayonline\.pro/l/([a-z0-9]+)",
            "group": 1,
            "field": "id",
            "source": "${url}",
        },
        {
            "op": "request",
            "method": "POST",
            "url": "https://stayonline.pro/ajax/linkView.php",
            "headers": {"x-reuested-with": "XMLHttpRequest"},
            "form": {"id": "${id}", "ref": ""},
        },
        {"op": "extract_json", "pointer": "/value", "field": "target"},
    ],
    "output": {"url": "${target}"},
}

TOP_DOCUMENTARY_PROGRAM = {
    "schema_version": 1,
    "steps": [
        {"op": "request", "method": "GET", "url": "${url}", "follow_redirects": True},
        {
            "op": "extract_regex",
            "pattern": r'itemprop="embedUrl"\s*content="([^"]+)"',
            "group": 1,
            "field": "embed",
        },
        {
            "op": "regex_replace",
            "source": "${embed}",
            "pattern": "&amp;",
            "replacement": "&",
            "field": "target",
        },
    ],
    "output": {"url": "${target}"},
}


SPECS = [
    {
        "class": "TinyurlCom",
        "patterns": [r"https?://(?:www\.)?tinyurl\.com/[a-z0-9]+(?:/[^/]+)*"],
        "program": redirect_program(tinyurl_preview=True),
        "evidence": ['"tinyurl.com"', 'preview', 'setFollowRedirects(false)', 'getRedirectLocation'],
    },
    {
        "class": "GoogleShortURL",
        "patterns": [r"https?://[\w.]*goo\.gl/(?:photos/)?[A-Za-z0-9]+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"goo.gl"', 'getPluginDomains', 'replaceFirst("(?i)http://", "https://")'],
    },
    {
        "class": "GoogleShortURL2",
        "patterns": [
            r"https?://[\w.]*share\.google/[A-Za-z0-9]+",
            r"https?://(?:www\.)?google\.com/share\.google\?q=[A-Za-z0-9]+",
        ],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"share.google"', 'google', 'setFollowRedirects(false)', 'getRedirectLocation'],
    },
    {
        "class": "TumblrComShorturls",
        "patterns": [r"https?://(?:www\.)?tmblr\.co/[A-Za-z0-9]+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"tmblr.co"', 'replaceFirst("(?i)http://", "https://")', 'getRedirectLocation'],
    },
    {
        "class": "FacebookVideoShortURLs",
        "patterns": [r"https?://(?:www\.)?fb\.watch/[A-Za-z0-9_-]+/?"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"fb.watch"', 'setFollowRedirects(false)', 'getRedirectLocation'],
    },
    {
        "class": "ArdMediathekRedirector",
        "patterns": [r"https?://\w+\.ard\.de/\w+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"ard.de"', 'setFollowRedirects(false)', 'getRedirectLocation'],
    },
    {
        "class": "GigafileNuShorturlCrawler",
        "patterns": [r"https?://(?:www\.)?xgf\.nu/[A-Za-z0-9]+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"xgf.nu"', 'setFollowRedirects(false)', 'getRedirectLocation'],
    },
    {
        "class": "StayonlinePro",
        "patterns": [r"https?://(?:www\.)?stayonline\.pro/l/([a-z0-9]+)"],
        "program": STAYONLINE_PROGRAM,
        "evidence": ['"stayonline.pro"', 'ajax/linkView.php', 'x-reuested-with', 'getJson(br, "value")'],
    },
    {
        "class": "TopDocumentaryFilmsCom",
        "patterns": [r"https?://(?:www\.)?topdocumentaryfilms\.com/([^/]+)/"],
        "program": TOP_DOCUMENTARY_PROGRAM,
        "evidence": ['"topdocumentaryfilms.com"', 'embedUrl', 'Encoding.htmlDecode'],
    },
    {
        "class": "ClickaCc",
        "patterns": [r"https?://(?:www\.)?clicka\.cc/.+"],
        "program": redirect_program(),
        "evidence": ['"clicka.cc"', 'setFollowRedirects(false)', 'getRedirectLocation'],
    },
    {
        "class": "DwnldNet",
        "patterns": [r"https?://(?:\w+\.)?(?:d-ld\.net|dwnld\.net)/[a-f0-9]+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"d-ld.net"', '"dwnld.net"', 'setFollowRedirects(false)', 'getRedirectLocation'],
    },
    {
        "class": "MicrosoftComShorturlCrawler",
        "patterns": [r"https?://go\.microsoft\.com/fwlink/\?linkid=\d+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"microsoft.com"', 'fwlink/', 'setFollowRedirects(false)'],
    },
    {
        "class": "TeraboxUrlShortener",
        "patterns": [r"https?://(?:www\.)?(?:terabox\.fun|terastream\.fun)/sl/[a-zA-Z0-9]{8,}"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"terabox.fun"', '"terastream.fun"', '/sl/', 'setFollowRedirects(false)'],
    },
    {
        "class": "ZDFMediathekShorturlsKurzZdf",
        "patterns": [r"https?://kurz\.zdf\.de/\w+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"kurz.zdf.de"', 'getRedirectLocation'],
    },
    {
        "class": "ZDFMediathekShorturlsMaithinkx",
        "patterns": [r"https?://(?:www\.)?maithinkx\.de/\w+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"maithinkx.de"', 'getRedirectLocation'],
    },
    {
        "class": "PinterestComShorturl",
        "patterns": [
            r"https?://pin\.it/[a-z0-9]+",
            r"https?://api\.pinterest\.com/url_shortener/[a-z0-9]+/redirect/",
        ],
        "program": redirect_program(),
        "evidence": ['"pin.it"', 'url_shortener', 'setFollowRedirects(false)'],
    },
    {
        "class": "DeviantartShortlinks",
        "patterns": [r"https?://(?:www\.)?fav\.me/[a-z0-9]+"],
        "program": redirect_program(),
        "evidence": ['"fav.me"', 'getPluginDomains', 'getRedirectLocation'],
    },
    {
        "class": "NfileCc",
        "patterns": [r"https?://(?:www\.)?nfile\.cc/[A-Za-z0-9]+(?:/[^/]*)?"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"nfile.cc"', 'getPluginDomains', 'setFollowRedirects(false)'],
    },
]


def extract_revision(source: str) -> int:
    match = re.search(r"\$Revision:\s*(\d+)\s*\$", source)
    if not match:
        raise SystemExit("missing legacy $Revision$ marker")
    return int(match.group(1))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--legacy-src", type=Path, default=DEFAULT_LEGACY_SRC)
    args = parser.parse_args()

    seen = set()
    for spec in SPECS:
        cls = spec["class"]
        if cls in seen:
            raise SystemExit(f"duplicate class {cls}")
        seen.add(cls)
        java_path = args.legacy_src / "jd" / "plugins" / "decrypter" / f"{cls}.java"
        source = java_path.read_text(encoding="utf-8")
        if f"public class {cls} extends PluginForDecrypt" not in source:
            raise SystemExit(f"{java_path}: not a direct PluginForDecrypt class")
        for marker in spec["evidence"]:
            if marker not in source:
                raise SystemExit(f"{java_path}: missing legacy evidence marker {marker!r}")
        revision = extract_revision(source)
        program_text = json.dumps(spec["program"], indent=2) + "\n"
        program_sha = hashlib.sha256(program_text.encode("utf-8")).hexdigest()
        manifest = {
            "id": f"decrypter:{cls}",
            "type": "decrypter",
            "name": cls,
            "display_name": cls,
            "version": "1.0.0",
            "api_version": 1,
            "entry": {
                "kind": "declarative",
                "file": "plugin.decl.json",
                "sha256": program_sha,
            },
            "url_patterns": spec["patterns"],
            "features": [],
            "x-legacy-class": f"jd.plugins.decrypter.{cls}",
            "x-legacy-revision": revision,
        }
        out_dir = DECLARATIVE_DIR / cls
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        (out_dir / "plugin.decl.json").write_text(program_text, encoding="utf-8")

    rust_lines = [
        "// @generated by generators/gen_declarative_builtins.py from legacy JDownloader Java sources.",
        "// Do not edit by hand; rerun the generator under rd/crates/rd-plugins/generators/.",
        "",
        "pub struct EmbeddedDeclarative {",
        "    pub class: &'static str,",
        "    pub manifest_json: &'static str,",
        "    pub program_json: &'static str,",
        "}",
        "",
        "pub const EMBEDDED_DECLARATIVES: &[EmbeddedDeclarative] = &[",
    ]
    for spec in SPECS:
        cls = spec["class"]
        rust_lines.extend([
            "    EmbeddedDeclarative {",
            f'        class: "{cls}",',
            f'        manifest_json: include_str!("../declarative/{cls}/manifest.json"),',
            f'        program_json: include_str!("../declarative/{cls}/plugin.decl.json"),',
            "    },",
        ])
    rust_lines.append("];")
    rust_lines.append("")
    GENERATED_RUST.write_text("\n".join(rust_lines), encoding="utf-8")
    print(f"generated {len(SPECS)} embedded declarative decrypters")


if __name__ == "__main__":
    main()
