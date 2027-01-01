CREATE TABLE download_packages (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, download_folder TEXT, comment TEXT,
  priority INTEGER NOT NULL DEFAULT 0 CHECK (priority BETWEEN -3 AND 3),
  expanded INTEGER NOT NULL DEFAULT 1 CHECK (expanded IN (0,1)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  position INTEGER NOT NULL, created INTEGER NOT NULL, modified INTEGER NOT NULL,
  properties TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_download_packages_position ON download_packages(position);

CREATE TABLE download_links (
  id INTEGER PRIMARY KEY,
  package_id INTEGER NOT NULL REFERENCES download_packages(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  url TEXT NOT NULL,
  url_protection TEXT NOT NULL DEFAULT 'unset'
    CHECK (url_protection IN ('unset','container','decrypter')),
  url_origin TEXT, url_container TEXT,
  name TEXT NOT NULL, final_filename TEXT, hoster TEXT, plugin_id TEXT,
  bytes_total INTEGER NOT NULL DEFAULT -1, bytes_loaded INTEGER NOT NULL DEFAULT 0,
  status INTEGER NOT NULL DEFAULT 0,
  final_state TEXT,
  availability INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 0 CHECK (priority BETWEEN -3 AND 3),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  resumeable INTEGER NOT NULL DEFAULT 1 CHECK (resumeable IN (0,1)),
  chunks INTEGER NOT NULL DEFAULT 0,
  speed_limit INTEGER NOT NULL DEFAULT -1,
  hash_info TEXT,
  archive TEXT,
  comment TEXT, download_password TEXT,
  resume_ranges TEXT,
  properties TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL, modified INTEGER NOT NULL, finished_at INTEGER);
CREATE INDEX idx_download_links_package ON download_links(package_id, position);
CREATE INDEX idx_download_links_status  ON download_links(status);
CREATE INDEX idx_download_links_hoster  ON download_links(hoster);

CREATE TABLE crawled_packages (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, comment TEXT, download_folder TEXT,
  type TEXT NOT NULL DEFAULT 'normal'
    CHECK (type IN ('normal','offline','poffline','various')),
  priority INTEGER NOT NULL DEFAULT 0,
  expanded INTEGER NOT NULL DEFAULT 1 CHECK (expanded IN (0,1)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  position INTEGER NOT NULL, sorter_id TEXT,
  created INTEGER NOT NULL, modified INTEGER NOT NULL,
  properties TEXT NOT NULL DEFAULT '{}');
CREATE INDEX idx_crawled_packages_position ON crawled_packages(position);

CREATE TABLE crawled_links (
  id INTEGER PRIMARY KEY,
  package_id INTEGER NOT NULL REFERENCES crawled_packages(id) ON DELETE CASCADE,
  position INTEGER NOT NULL, url TEXT NOT NULL,
  url_protection TEXT NOT NULL DEFAULT 'unset',
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  availability INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT -1,
  hoster TEXT, plugin_id TEXT, origin TEXT, origin_details TEXT,
  archive TEXT,
  properties TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL, modified INTEGER NOT NULL);
CREATE INDEX idx_crawled_links_package ON crawled_links(package_id, position);

CREATE TABLE accounts (
  id INTEGER PRIMARY KEY, hoster TEXT NOT NULL, username TEXT NOT NULL,
  password TEXT NOT NULL,
  account_type TEXT NOT NULL DEFAULT 'unknown'
    CHECK (account_type IN ('free','premium','lifetime','unknown')),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  valid INTEGER NOT NULL DEFAULT 1 CHECK (valid IN (0,1)),
  error_type TEXT, error_string TEXT, status_string TEXT,
  traffic_left INTEGER NOT NULL DEFAULT -1, traffic_max INTEGER NOT NULL DEFAULT -1,
  traffic_refill INTEGER NOT NULL DEFAULT 1, traffic_unlimited INTEGER NOT NULL DEFAULT 0,
  traffic_reset_time INTEGER, valid_until INTEGER, tmp_disabled_until INTEGER,
  max_simultaneous_downloads INTEGER,
  concurrent_use_possible INTEGER NOT NULL DEFAULT 1,
  account_balance REAL, balance_currency TEXT,
  cookies TEXT,
  properties TEXT NOT NULL DEFAULT '{}', info_properties TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL, modified INTEGER NOT NULL, last_checked INTEGER);
CREATE UNIQUE INDEX idx_accounts_hoster_user ON accounts(hoster, username);

CREATE TABLE hoster_rules (
  id INTEGER PRIMARY KEY, hoster TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  groups TEXT NOT NULL DEFAULT '[]',
  modified INTEGER NOT NULL);
CREATE INDEX idx_hoster_rules_hoster ON hoster_rules(hoster);

CREATE TABLE packagizer_rules (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  position INTEGER NOT NULL, rule TEXT NOT NULL,
  modified INTEGER NOT NULL);

CREATE TABLE link_filters (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  position INTEGER NOT NULL, rule TEXT NOT NULL,
  modified INTEGER NOT NULL);

CREATE TABLE domain_rules (
  id INTEGER PRIMARY KEY, domain_pattern TEXT NOT NULL, account_pattern TEXT,
  plugin_pattern TEXT, filename_pattern TEXT,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  max_simultaneous_downloads INTEGER NOT NULL DEFAULT 0,
  max_chunks INTEGER,
  allow_exceed_global_limit INTEGER NOT NULL DEFAULT 0,
  position INTEGER NOT NULL, modified INTEGER NOT NULL);

CREATE TABLE schedule_entries (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  action TEXT NOT NULL, position INTEGER NOT NULL,
  entry TEXT NOT NULL,
  modified INTEGER NOT NULL);

CREATE TABLE scripts (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  trigger TEXT NOT NULL, trigger_settings TEXT NOT NULL DEFAULT '{}',
  source TEXT NOT NULL, position INTEGER NOT NULL, modified INTEGER NOT NULL);

CREATE TABLE crawler_rules (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  position INTEGER NOT NULL, rule TEXT NOT NULL,
  modified INTEGER NOT NULL);

CREATE TABLE captcha_stats (
  hoster TEXT NOT NULL, solver TEXT NOT NULL,
  solved INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
  timed_out INTEGER NOT NULL DEFAULT 0, total_ms INTEGER NOT NULL DEFAULT 0,
  last_attempt INTEGER, PRIMARY KEY (hoster, solver));

CREATE TABLE search_history (
  id INTEGER PRIMARY KEY, scope TEXT NOT NULL,
  query TEXT NOT NULL, last_used INTEGER NOT NULL,
  hits INTEGER NOT NULL DEFAULT 1, UNIQUE (scope, query));

CREATE TABLE download_history (
  id INTEGER PRIMARY KEY, link_id INTEGER,
  package_name TEXT, name TEXT NOT NULL, url TEXT,
  hoster TEXT, size INTEGER, bytes_loaded INTEGER,
  final_state TEXT NOT NULL, duration_ms INTEGER, finished_at INTEGER NOT NULL);
CREATE INDEX idx_download_history_finished ON download_history(finished_at DESC);
CREATE INDEX idx_download_history_name     ON download_history(name);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated INTEGER NOT NULL);
