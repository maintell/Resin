package state

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/Resinat/Resin/internal/model"
)

// UpsertURNetworkAccount inserts or updates a URnetwork account. The caller
// owns every mutable field; created_at_ns is preserved on conflict.
func (r *StateRepo) UpsertURNetworkAccount(a model.URNetworkAccount) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`
		INSERT INTO ur_accounts (
			network_id, network_name, seedphrase, by_jwt, api_key, enabled,
			created_at_ns, updated_at_ns, last_login_at_ns, last_quota_at_ns,
			quota_start_bytes, quota_balance_bytes, quota_open_transfer_bytes,
			quota_reset_at_ns, plan_label, status, last_error
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(network_id) DO UPDATE SET
			network_name = excluded.network_name,
			seedphrase = excluded.seedphrase,
			by_jwt = excluded.by_jwt,
			api_key = excluded.api_key,
			enabled = excluded.enabled,
			updated_at_ns = excluded.updated_at_ns,
			last_login_at_ns = excluded.last_login_at_ns,
			last_quota_at_ns = excluded.last_quota_at_ns,
			quota_start_bytes = excluded.quota_start_bytes,
			quota_balance_bytes = excluded.quota_balance_bytes,
			quota_open_transfer_bytes = excluded.quota_open_transfer_bytes,
			quota_reset_at_ns = excluded.quota_reset_at_ns,
			plan_label = excluded.plan_label,
			status = excluded.status,
			last_error = excluded.last_error
	`, a.NetworkID, a.NetworkName, a.Seedphrase, a.ByJWT, a.APIKey, a.Enabled,
		a.CreatedAtNs, a.UpdatedAtNs, a.LastLoginAtNs, a.LastQuotaAtNs,
		a.QuotaStartBytes, a.QuotaBalanceBytes, a.QuotaOpenTransferBytes,
		a.QuotaResetAtNs, a.PlanLabel, a.Status, a.LastError)
	if err != nil {
		return fmt.Errorf("upsert ur_accounts %s: %w", a.NetworkID, err)
	}
	return nil
}

func (r *StateRepo) DeleteURNetworkAccount(networkID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec("DELETE FROM ur_accounts WHERE network_id = ?", networkID)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *StateRepo) ListURNetworkAccounts() ([]model.URNetworkAccount, error) {
	rows, err := r.db.Query(`
		SELECT network_id, network_name, seedphrase, by_jwt, api_key, enabled,
			created_at_ns, updated_at_ns, last_login_at_ns, last_quota_at_ns,
			quota_start_bytes, quota_balance_bytes, quota_open_transfer_bytes,
			quota_reset_at_ns, plan_label, status, last_error
		FROM ur_accounts ORDER BY created_at_ns ASC, network_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []model.URNetworkAccount
	for rows.Next() {
		var a model.URNetworkAccount
		if err := rows.Scan(
			&a.NetworkID, &a.NetworkName, &a.Seedphrase, &a.ByJWT, &a.APIKey, &a.Enabled,
			&a.CreatedAtNs, &a.UpdatedAtNs, &a.LastLoginAtNs, &a.LastQuotaAtNs,
			&a.QuotaStartBytes, &a.QuotaBalanceBytes, &a.QuotaOpenTransferBytes,
			&a.QuotaResetAtNs, &a.PlanLabel, &a.Status, &a.LastError,
		); err != nil {
			return nil, err
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

func (r *StateRepo) UpsertURNetworkProxy(p model.URNetworkProxy) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`
		INSERT INTO ur_proxies (
			client_id, network_id, https_proxy_url, http_proxy_url, proxy_host,
			https_proxy_port, auth_token, description, location_id, location_name,
			location_type, country_code, pinned_provider_id, exit_ips_json, node_hash,
			status, created_at_ns, accepted_at_ns, last_tested_at_ns, last_test_ok,
			last_test_error, consecutive_failures, replaced_at_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(client_id) DO UPDATE SET
			network_id = excluded.network_id,
			https_proxy_url = excluded.https_proxy_url,
			http_proxy_url = excluded.http_proxy_url,
			proxy_host = excluded.proxy_host,
			https_proxy_port = excluded.https_proxy_port,
			auth_token = excluded.auth_token,
			description = excluded.description,
			location_id = excluded.location_id,
			location_name = excluded.location_name,
			location_type = excluded.location_type,
			country_code = excluded.country_code,
			pinned_provider_id = excluded.pinned_provider_id,
			exit_ips_json = excluded.exit_ips_json,
			node_hash = excluded.node_hash,
			status = excluded.status,
			accepted_at_ns = excluded.accepted_at_ns,
			last_tested_at_ns = excluded.last_tested_at_ns,
			last_test_ok = excluded.last_test_ok,
			last_test_error = excluded.last_test_error,
			consecutive_failures = excluded.consecutive_failures,
			replaced_at_ns = excluded.replaced_at_ns
	`, p.ClientID, p.NetworkID, p.HTTPSProxyURL, p.HTTPProxyURL, p.ProxyHost,
		p.HTTPSProxyPort, p.AuthToken, p.Description, p.LocationID, p.LocationName,
		p.LocationType, p.CountryCode, p.PinnedProviderID, p.ExitIPsJSON, p.NodeHash,
		p.Status, p.CreatedAtNs, p.AcceptedAtNs, p.LastTestedAtNs, p.LastTestOK,
		p.LastTestError, p.ConsecutiveFailures, p.ReplacedAtNs)
	if err != nil {
		return fmt.Errorf("upsert ur_proxies %s: %w", p.ClientID, err)
	}
	return nil
}

func (r *StateRepo) DeleteURNetworkProxy(clientID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	result, err := r.db.Exec("DELETE FROM ur_proxies WHERE client_id = ?", clientID)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *StateRepo) DeleteURNetworkProxiesByNetwork(networkID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec("DELETE FROM ur_proxies WHERE network_id = ?", networkID)
	return err
}

func (r *StateRepo) ListURNetworkProxies() ([]model.URNetworkProxy, error) {
	rows, err := r.db.Query(`
		SELECT client_id, network_id, https_proxy_url, http_proxy_url, proxy_host,
			https_proxy_port, auth_token, description, location_id, location_name,
			location_type, country_code, pinned_provider_id, exit_ips_json, node_hash,
			status, created_at_ns, accepted_at_ns, last_tested_at_ns, last_test_ok,
			last_test_error, consecutive_failures, replaced_at_ns
		FROM ur_proxies ORDER BY created_at_ns ASC, client_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []model.URNetworkProxy
	for rows.Next() {
		var p model.URNetworkProxy
		if err := rows.Scan(
			&p.ClientID, &p.NetworkID, &p.HTTPSProxyURL, &p.HTTPProxyURL, &p.ProxyHost,
			&p.HTTPSProxyPort, &p.AuthToken, &p.Description, &p.LocationID, &p.LocationName,
			&p.LocationType, &p.CountryCode, &p.PinnedProviderID, &p.ExitIPsJSON, &p.NodeHash,
			&p.Status, &p.CreatedAtNs, &p.AcceptedAtNs, &p.LastTestedAtNs, &p.LastTestOK,
			&p.LastTestError, &p.ConsecutiveFailures, &p.ReplacedAtNs,
		); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func (r *StateRepo) GetURNetworkSettings() (string, error) {
	row := r.db.QueryRow("SELECT config_json FROM ur_settings WHERE id = 1")
	var raw string
	if err := row.Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return raw, nil
}

func (r *StateRepo) SaveURNetworkSettings(raw string, updatedAtNs int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.db.Exec(`
		INSERT INTO ur_settings (id, config_json, updated_at_ns)
		VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			config_json = excluded.config_json,
			updated_at_ns = excluded.updated_at_ns
	`, raw, updatedAtNs)
	if err != nil {
		return fmt.Errorf("save ur_settings: %w", err)
	}
	return nil
}
