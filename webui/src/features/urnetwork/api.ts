import { apiRequest } from "../../lib/api-client";
import type {
  URAccount,
  URAction,
  URCreateAccountsResponse,
  URCredentials,
  URNetworkConfig,
  URLocation,
} from "./types";

const basePath = "/api/v1/urnetwork";

export function getURNetworkConfig(): Promise<URNetworkConfig> {
  return apiRequest<URNetworkConfig>(`${basePath}/config`);
}

export function updateURNetworkConfig(config: URNetworkConfig): Promise<URNetworkConfig> {
  return apiRequest<URNetworkConfig>(`${basePath}/config`, {
    method: "PUT",
    body: config,
  });
}

export function listURNetworkAccounts(): Promise<URAccount[]> {
  return apiRequest<URAccount[]>(`${basePath}/accounts`);
}

export function createURNetworkAccounts(count: number): Promise<URCreateAccountsResponse> {
  return apiRequest<URCreateAccountsResponse>(`${basePath}/accounts`, {
    method: "POST",
    body: { count },
  });
}

export function getURNetworkCredentials(networkId: string): Promise<URCredentials> {
  return apiRequest<URCredentials>(`${basePath}/accounts/${encodeURIComponent(networkId)}/credentials`);
}

export function deleteURNetworkAccount(networkId: string): Promise<void> {
  return apiRequest<void>(`${basePath}/accounts/${encodeURIComponent(networkId)}`, {
    method: "DELETE",
  });
}

export function triggerURNetworkAction(networkId: string, action: URAction): Promise<{ status: string }> {
  return apiRequest<{ status: string }>(
    `${basePath}/accounts/${encodeURIComponent(networkId)}/actions/${action}`,
    { method: "POST" },
  );
}

export function findURNetworkLocations(query: string, signal?: AbortSignal): Promise<URLocation[]> {
  const q = encodeURIComponent(query);
  return apiRequest<URLocation[]>(`${basePath}/locations?query=${q}`, { signal });
}
