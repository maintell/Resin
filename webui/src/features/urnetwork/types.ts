export type URExitObservation = {
  probe: string;
  ip: string;
  org?: string;
  isp?: string;
  asn?: string;
  country?: string;
  region?: string;
  city?: string;
  hosting?: boolean;
  ipapi_proxy?: boolean;
  mobile?: boolean;
  scamalytics_datacenter?: string[];
  scamalytics_residential_proxy?: string;
  scamalytics_score?: number;
  scamalytics_isp?: string;
  idc: boolean;
  verified: boolean;
  reasons?: string[];
  lookup_errors?: string[];
};

export type URProxy = {
  client_id: string;
  status: string;
  description?: string;
  location_id?: string;
  location_name?: string;
  location_type?: string;
  country_code?: string;
  pinned_provider_id?: string;
  node_hash?: string;
  exit_ips: URExitObservation[];
  created_at?: string;
  accepted_at?: string;
  last_tested_at?: string;
  last_test_ok: boolean;
  last_test_error?: string;
  consecutive_failures: number;
  node_in_pool: boolean;
  node_healthy: boolean;
  node_circuit_open: boolean;
  node_egress_ip?: string;
  node_last_error?: string;
};

export type URAccount = {
  network_id: string;
  network_name: string;
  enabled: boolean;
  status: string;
  last_error?: string;
  created_at?: string;
  updated_at?: string;
  last_login_at?: string;
  last_quota_at?: string;
  quota_start_bytes: number;
  quota_balance_bytes: number;
  quota_open_transfer_bytes: number;
  quota_reset_at?: string;
  plan_label?: string;
  has_seedphrase: boolean;
  has_jwt: boolean;
  has_api_key: boolean;
  proxy?: URProxy;
};

export type URNetworkConfig = {
  enabled: boolean;
  location_id: string;
  location_name: string;
  location_type: string;
  country_code: string;
  pin_provider: boolean;
  test_interval: string;
  quota_refresh_interval: string;
  login_refresh_interval: string;
  failure_threshold: number;
  min_quota_bytes: number;
  max_attempts_per_rotation: number;
  probe_timeout: string;
  probes: string;
  use_scamalytics: boolean;
  idc_keywords: string[];
  idc_asns: number[];
  signup_proxy: string;
};

export type URLocation = {
  location_id: string;
  name: string;
  location_type: string;
  country_code: string;
  provider_count: number;
  country?: string;
  region?: string;
  city?: string;
};

export type URCreateAccountsResponse = {
  requested: number;
  created: URAccount[];
  error?: string;
  retry_after_seconds?: number;
};

export type URCredentials = {
  network_id: string;
  network_name: string;
  seedphrase: string;
  by_jwt: string;
  api_key: string;
  proxy_url?: string;
  proxy_client_id?: string;
};

export type URAction = "rotate" | "test" | "refresh_login";
