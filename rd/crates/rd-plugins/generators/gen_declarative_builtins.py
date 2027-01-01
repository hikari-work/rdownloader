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


ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _alnum_class(chars: str) -> str:
    """Render sorted ASCII alnum chars as a regex character class."""
    if not chars:
        raise ValueError("empty character class")
    ordered = sorted(chars)
    parts = []
    start = prev = ordered[0]
    for char in ordered[1:]:
        if ord(char) == ord(prev) + 1:
            prev = char
            continue
        parts.append(start if start == prev else f"{start}-{prev}")
        start = prev = char
    parts.append(start if start == prev else f"{start}-{prev}")
    return "[" + "".join(parts) + "]"


def _avoid_prefix_node(node: dict) -> str:
    """Build a Rust-regex pattern for alnum tokens not prefixed by any trie word."""
    branches = []
    child_chars = set(node)
    rest = "".join(char for char in ALNUM if char not in child_chars)
    if rest:
        branches.append(_alnum_class(rest) + "[A-Za-z0-9]*")
    for char, child in sorted(node.items()):
        if child.get("terminal"):
            continue
        branches.append(
            re.escape(char) + "(?:$|[^A-Za-z0-9]|" + _avoid_prefix_node(child) + ")"
        )
    return "(?:" + "|".join(branches) + ")"


def alnum_not_starting_with(words) -> str:
    """Expand a legacy alnum negative lookahead `(?!w1|w2)` without lookaround."""
    root = {}
    for word in words:
        node = root
        for char in word:
            node = node.setdefault(char, {})
        node["terminal"] = True
    return _avoid_prefix_node(root)


# Rust-regex rewrite: PrntSc legacy annotation uses `(?!gallery|mailto|manifest)`.
# The lookahead is expanded into an equivalent alnum token pattern by
# `alnum_not_starting_with`, keeping matches identical without lookaround.
PRNT_SC_PATH = alnum_not_starting_with(["gallery", "mailto", "manifest"])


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
    {
        "class": "TinyCc",
        "patterns": [r"https?://(www\.)?tiny\.cc/[0-9a-zA-Z]+"],
        "program": redirect_program(),
        "evidence": ['"tiny.cc"', "INVALIDLINKS", "setFollowRedirects(false)", "getRedirectLocation"],
    },
    {
        "class": "Sex3ComCrawler",
        "patterns": [r"https?://(?:www\.)?sex3\.com/go\?vx=[a-zA-Z0-9]+"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"sex3.com"', "setFollowRedirects(false)", 'replaceFirst("(?i)http://", "https://")', "getRedirectLocation"],
    },
    {
        "class": "XhamsterShorturls",
        "patterns": [r"https?://(?:www\.)?xh\.video/(embed/[a-zA-Z0-9]+|[A-Za-z]/[A-Za-z0-9]+)"],
        "program": redirect_program(http_to_https=True),
        "evidence": ['"xh.video"', "setFollowRedirects(false)", 'replaceFirst("^http://", "https://")', "getRedirectLocation"],
    },
    {
        "class": "SwrMediathekDeDecrypter",
        "patterns": [r"https?://(?:www\.)?swrmediathek\.de/player\.htm\?show=[a-f0-9-]+"],
        "program": {
            "schema_version": 1,
            "steps": [
                {"op": "request", "method": "GET", "url": "${url}", "follow_redirects": True},
            ],
            "output": {"url": "${response_url}"},
        },
        "evidence": ['"swrmediathek.de"', "setFollowRedirects(true)", "createDownloadlink(this.br.getURL())"],
    },
    {
        "class": "ClictuneCom",
        "patterns": [r"https?://(?:www\.)?(?:clictune\.com|mylinks\.xyz|dlink4\.com|dlink8\.com)/([A-Za-z0-9]+)"],
        "program": {
            "schema_version": 1,
            "steps": [
                {"op": "request", "method": "GET", "url": "${url}", "follow_redirects": True},
                {
                    "op": "extract_regex",
                    "pattern": r'redirect/\?url=(http[^"]+)"',
                    "group": 1,
                    "field": "target",
                },
            ],
            "output": {"url": "${target}"},
        },
        "evidence": ['"clictune.com"', "redirect/", "setFollowRedirects(true)"],
    },
    {
        "class": "LinkinporkCom",
        "patterns": [r"https?://(?:www\.)?linkinpork\.com/\?s=.+"],
        "program": {
            "schema_version": 1,
            "steps": [
                {"op": "request", "method": "GET", "url": "${url}", "follow_redirects": True},
                {
                    "op": "extract_regex",
                    "pattern": r'class="dwnl-btn"[^>]*href="(https?://[^"]+)',
                    "group": 1,
                    "field": "target",
                },
            ],
            "output": {"url": "${target}"},
        },
        "evidence": ['"linkinpork.com"', "dwnl-btn", "setFollowRedirects(true)"],
    },
    {
        "class": "VideofloppyCom",
        "patterns": [r"https?://(?:www\.)?videofloppy\.com/Video/([a-f0-9-]+)"],
        "program": {
            "schema_version": 1,
            "steps": [
                {"op": "request", "method": "GET", "url": "${url}", "follow_redirects": True},
                {
                    "op": "extract_regex",
                    "pattern": r'src="(https?://[^"]+)"[^>]*>\s*</iframe>',
                    "group": 1,
                    "field": "embed",
                },
                {
                    "op": "regex_replace",
                    "source": "${embed}",
                    "pattern": "/e//",
                    "replacement": "/e/",
                    "field": "target",
                },
            ],
            "output": {"url": "${target}"},
        },
        "evidence": ['"videofloppy.com"', "/Video/", "/e//", "setAllowedResponseCodes(500)"],
    },
    {
        "class": "GirlswithmuscleCom",
        "patterns": [r"https?://(www.)?girlswithmuscle\.com/[0-9]+/?"],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "regex_replace",
                    "source": "${url}",
                    "pattern": "([^/])$",
                    "replacement": "$1/",
                    "field": "url_slash",
                },
                {
                    "op": "extract_regex",
                    "pattern": "([0-9+]+)/?$",
                    "group": 1,
                    "field": "fuid",
                    "source": "${url}",
                },
                {
                    "op": "request",
                    "method": "GET",
                    "url": "${url_slash}",
                    "follow_redirects": True,
                },
                {
                    "op": "extract_regex",
                    "pattern": r'<a href="([^"]+)">Link to full-size',
                    "group": 1,
                    "field": "raw",
                },
                {
                    "op": "extract_regex",
                    "pattern": r"(\.[a-z0-9]+$)",
                    "group": 1,
                    "field": "ext",
                    "source": "${raw}",
                },
                {
                    "op": "extract_regex",
                    "pattern": r"<title>([^<>]+)</title>",
                    "group": 1,
                    "field": "title",
                },
                {
                    "op": "regex_replace",
                    "source": "${raw}",
                    "pattern": "&amp;",
                    "replacement": "&",
                    "field": "target",
                },
                {
                    "op": "regex_replace",
                    "source": "${title}",
                    "pattern": "&amp;",
                    "replacement": "&",
                    "field": "title_decoded",
                },
            ],
            "output": {"url": "${target}", "filename": "${fuid} ${title_decoded}${ext}"},
        },
        "evidence": ["girlswithmuscle.com", "Link to full-size", "setFollowRedirects(true)", "DirectHTTP.createURLForThisPlugin"],
    },
    {
        "class": "PrntSc",
        "patterns": [r"https?://(?:www\.)?prnt\.sc/" + PRNT_SC_PATH],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "regex_replace",
                    "source": "${url}",
                    "pattern": "(?i)^http://",
                    "replacement": "https://",
                    "field": "target_url",
                },
                {
                    "op": "request",
                    "method": "GET",
                    "url": "${target_url}",
                    "follow_redirects": True,
                },
                {
                    "op": "extract_regex",
                    "pattern": r'name="twitter:image:src"\s*content="(https?://[^"]+)"',
                    "group": 1,
                    "field": "target",
                },
            ],
            "output": {"url": "${target}"},
        },
        "evidence": ['"prnt.sc"', "twitter:image:src", "setFollowRedirects(true)", "gallery|mailto|manifest"],
    },
    {
        "class": "ReddxxxCom",
        "patterns": [r"https?://(?:www\.)?reddxxx\.com/.+"],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "regex_replace",
                    "source": "${url}",
                    "pattern": r"^(https?://(?:www\.)?)reddxxx\.com",
                    "replacement": "${1}reddit.com",
                    "field": "target",
                },
            ],
            "output": {"url": "${target}"},
        },
        "evidence": ['"reddxxx.com"', 'replaceFirst(Pattern.quote(getHost()), "reddit.com")'],
    },
    {
        "class": "SexComShortsCrawler",
        "patterns": [r"https?://shorts\.sex\.com(?i)/([A-Za-z0-9_-]+/video/[A-Za-z0-9_-]+)"],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "extract_regex",
                    "pattern": r"(?i)/([A-Za-z0-9_-]+/video/[A-Za-z0-9_-]+)",
                    "group": 1,
                    "field": "relative",
                    "source": "${url}",
                },
            ],
            "output": {"url": "https://www.sex.com/en/shorts/${relative}"},
        },
        "evidence": ['"shorts.sex.com"', "PATTERN_RELATIVE_SHORT", "https://www.sex.com/en/shorts/"],
    },
    {
        "class": "LezlezlezCom",
        "patterns": [r'https?://(?:www\.)?lezlezlez\.com/mediaswf\.php\?type=vid&name=[^<>"/]+\.flv'],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "extract_regex",
                    "pattern": r'[?&]name=([^&<>"/]+)',
                    "group": 1,
                    "field": "name",
                    "source": "${url}",
                },
                {
                    "op": "regex_replace",
                    "source": "${name}",
                    "pattern": r"\.flv",
                    "replacement": ".mp4",
                    "field": "url_name",
                },
                {
                    "op": "regex_replace",
                    "source": "${name}",
                    "pattern": r"\.flv$",
                    "replacement": ".mp4",
                    "field": "file_name",
                },
            ],
            "output": {"url": "https://www.lezlezlez.com/vidz/${url_name}", "filename": "${file_name}"},
        },
        "evidence": ['"lezlezlez.com"', 'replace(".flv", ".mp4")', "applyFilenameExtension"],
    },
    {
        "class": "VimeoComDecrypterPlay",
        "patterns": [r"https?://player\.vimeo\.com/play/[0-9]+\?s=[0-9]+(_[0-9]+_[a-f0-9]+)?"],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "extract_regex",
                    "pattern": r"https?://[^/]+/play/[0-9]+\?s=([0-9]+)",
                    "group": 1,
                    "field": "video_id",
                    "source": "${url}",
                },
            ],
            "output": {"url": "https://vimeo.com/${video_id}"},
        },
        "evidence": ['"vimeo.com"', "getVideoidFromURL", "https://vimeo.com/"],
    },
    {
        "class": "LinkboxToCrawlerShorturls",
        "patterns": [r"https?://(?:www\.)?(?:lbx\.to|lbx\.so)/(d|f|i|s)/([A-Za-z0-9]+)"],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "extract_regex",
                    "pattern": r"https?://(?:www\.)?(?:lbx\.to|lbx\.so)/(d|f|i|s)/([A-Za-z0-9]+)",
                    "group": 1,
                    "field": "info",
                    "source": "${url}",
                },
            ],
            "output": {"url": "https://www.linkbox.to/a/${info:1}/${info:2}"},
        },
        "evidence": ['"lbx.to"', '"lbx.so"', "createFolderURL", "/a/f/"],
    },
    {
        "class": "HooktubeCom",
        "patterns": [r"https?://(?:www\.)?(?:hooktube\.com|cinemaphile\.com)/watch\?v=[A-Za-z0-9_-]+"],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "extract_regex",
                    "pattern": r"watch\?v=([A-Za-z0-9_-]{11})(?:[^A-Za-z0-9_-]|$)",
                    "group": 1,
                    "field": "video_id",
                    "source": "${url}",
                },
            ],
            "output": {"url": "https://www.youtube.com/watch?v=${video_id}"},
        },
        "evidence": ['"hooktube.com"', '"cinemaphile.com"', "isValidVideoID", "generateSingleVideoContentURL"],
    },
    {
        "class": "Invidious",
        "patterns": [r"https?://(?:[a-z0-9.-]+\.)?(?:invidious\.snopyta\.org|invidious\.kavin\.rocks|invidious\.zapashcanon\.fr|invidious\.fdn\.fr|yewtu\.be|invidious\.tube|invidious\.xyz|invidiou\.site|invidious\.site|invidious\.mservice\.ru\.com|tube\.connect\.cafe|vid\.mint\.lgbt)/watch\?v=[A-Za-z0-9_-]+"],
        "program": {
            "schema_version": 1,
            "steps": [
                {
                    "op": "extract_regex",
                    "pattern": r"[?&]v=([A-Za-z0-9_-]+)",
                    "group": 1,
                    "field": "video_id",
                    "source": "${url}",
                },
            ],
            "output": {"url": "https://www.youtube.com/watch?v=${video_id}"},
        },
        "evidence": ['"yewtu.be"', "UrlQuery.parse", "generateSingleVideoContentURL"],
    },
    {
        "class": "GermanTVChannelMediathek",
        "patterns": [
            r"https?://(?:[a-z0-9]+\.)?frankenfernsehen\.tv/mediathek/video/([^/]*-[0-9]{2}-[0-9]{2}-[0-9]{4}|[^/]*-[0-9]+|[^/]+$|[^/]+/)",
            r"https?://(?:[a-z0-9]+\.)?baden-tv\.com/mediathek/video/([^/]*-[0-9]{2}-[0-9]{2}-[0-9]{4}|[^/]*-[0-9]+|[^/]+$|[^/]+/)",
            r"https?://(?:[a-z0-9]+\.)?muenchen\.tv/mediathek/video/([^/]*-[0-9]{2}-[0-9]{2}-[0-9]{4}|[^/]*-[0-9]+|[^/]+$|[^/]+/)",
            r"https?://(?:[a-z0-9]+\.)?tvingolstadt\.de/mediathek/video/([^/]*-[0-9]{2}-[0-9]{2}-[0-9]{4}|[^/]*-[0-9]+|[^/]+$|[^/]+/)",
            r"https?://(?:[a-z0-9]+\.)?niederbayerntv\.de/mediathek/video/([^/]*-[0-9]{2}-[0-9]{2}-[0-9]{4}|[^/]*-[0-9]+|[^/]+$|[^/]+/)",
        ],
        "program": {
            "schema_version": 1,
            "steps": [
                {"op": "request", "method": "GET", "url": "${url}", "follow_redirects": True},
                {
                    "op": "extract_regex",
                    "pattern": r'"application/ld\+json"\s*>\s*(\{.*?\})\s*</script>',
                    "group": 1,
                    "field": "json",
                },
                {
                    "op": "extract_json",
                    "pointer": "/contentUrl",
                    "field": "target",
                    "source": "${json}",
                },
                {
                    "op": "extract_json",
                    "pointer": "/name",
                    "field": "raw_name",
                    "source": "${json}",
                },
                {
                    "op": "regex_replace",
                    "source": "${raw_name}",
                    "pattern": "&amp;",
                    "replacement": "&",
                    "field": "name_decoded",
                },
                {
                    "op": "regex_replace",
                    "source": "${name_decoded}",
                    "pattern": r"^\s+|\s+$",
                    "replacement": "",
                    "field": "title",
                },
                {
                    "op": "extract_regex",
                    "pattern": r"(?i)^https?://(?:www\.)?([^/:?#]+)",
                    "group": 1,
                    "field": "custom_host",
                    "source": "${response_url}",
                },
                {
                    "op": "set_property",
                    "name": "PROPERTY_CUSTOM_HOST",
                    "value": "${custom_host}",
                },
                {
                    "op": "set_property",
                    "name": "requestType",
                    "value": "HEAD",
                },
            ],
            "output": {"url": "${target}", "filename": "${title}.mp4"},
        },
        "evidence": ["application/ld", "contentUrl", "PROPERTY_CUSTOM_HOST", "PROPERTY_REQUEST_TYPE", "setFollowRedirects(true)"],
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
