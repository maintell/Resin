CREATE TABLE IF NOT EXISTS ur_accounts (
	network_id                 TEXT PRIMARY KEY,
	network_name               TEXT NOT NULL,
	seedphrase                 TEXT NOT NULL,
	by_jwt                     TEXT NOT NULL DEFAULT '',
	api_key                    TEXT NOT NULL DEFAULT '',
	enabled                    INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	created_at_ns              INTEGER NOT NULL,
	updated_at_ns              INTEGER NOT NULL,
	last_login_at_ns           INTEGER NOT NULL DEFAULT 0,
	last_quota_at_ns           INTEGER NOT NULL DEFAULT 0,
	quota_start_bytes          INTEGER NOT NULL DEFAULT 0,
	quota_balance_bytes        INTEGER NOT NULL DEFAULT 0,
	quota_open_transfer_bytes  INTEGER NOT NULL DEFAULT 0,
	quota_reset_at_ns          INTEGER NOT NULL DEFAULT 0,
	plan_label                 TEXT NOT NULL DEFAULT '',
	status                     TEXT NOT NULL DEFAULT 'active',
	last_error                 TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ur_proxies (
	client_id             TEXT PRIMARY KEY,
	network_id            TEXT NOT NULL,
	https_proxy_url       TEXT NOT NULL,
	http_proxy_url        TEXT NOT NULL DEFAULT '',
	proxy_host            TEXT NOT NULL DEFAULT '',
	https_proxy_port      INTEGER NOT NULL DEFAULT 0,
	auth_token            TEXT NOT NULL DEFAULT '',
	description           TEXT NOT NULL DEFAULT '',
	location_id           TEXT NOT NULL DEFAULT '',
	location_name         TEXT NOT NULL DEFAULT '',
	location_type         TEXT NOT NULL DEFAULT '',
	country_code          TEXT NOT NULL DEFAULT '',
	pinned_provider_id    TEXT NOT NULL DEFAULT '',
	exit_ips_json         TEXT NOT NULL DEFAULT '[]',
	node_hash             TEXT NOT NULL DEFAULT '',
	status                TEXT NOT NULL DEFAULT 'testing',
	created_at_ns         INTEGER NOT NULL,
	accepted_at_ns        INTEGER NOT NULL DEFAULT 0,
	last_tested_at_ns     INTEGER NOT NULL DEFAULT 0,
	last_test_ok          INTEGER NOT NULL DEFAULT 0 CHECK (last_test_ok IN (0, 1)),
	last_test_error       TEXT NOT NULL DEFAULT '',
	consecutive_failures  INTEGER NOT NULL DEFAULT 0,
	replaced_at_ns        INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ur_proxies_network_id ON ur_proxies(network_id);
CREATE INDEX IF NOT EXISTS idx_ur_proxies_replaced_at ON ur_proxies(replaced_at_ns);

CREATE TABLE IF NOT EXISTS ur_settings (
	id             INTEGER PRIMARY KEY CHECK (id = 1),
	config_json    TEXT NOT NULL,
	updated_at_ns  INTEGER NOT NULL
);
