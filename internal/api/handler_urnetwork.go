package api

import (
	"net/http"
	"strings"

	"github.com/Resinat/Resin/internal/service"
	"github.com/Resinat/Resin/internal/urnetwork"
)

// HandleGetURNetworkConfig handles GET /api/v1/urnetwork/config.
func HandleGetURNetworkConfig(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg, err := cp.GetURConfig()
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, cfg)
	}
}

// HandleUpdateURNetworkConfig handles PUT /api/v1/urnetwork/config.
func HandleUpdateURNetworkConfig(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var cfg urnetwork.Config
		if err := DecodeBody(r, &cfg); err != nil {
			writeDecodeBodyError(w, err)
			return
		}
		updated, err := cp.UpdateURConfig(cfg)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, updated)
	}
}

// HandleFindURNetworkLocations handles GET /api/v1/urnetwork/locations.
func HandleFindURNetworkLocations(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		locs, err := cp.FindURLocations(r.Context(), r.URL.Query().Get("query"))
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, locs)
	}
}

// HandleListURNetworkAccounts handles GET /api/v1/urnetwork/accounts.
func HandleListURNetworkAccounts(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		accounts, err := cp.ListURAccounts()
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, accounts)
	}
}

// HandleCreateURNetworkAccounts handles POST /api/v1/urnetwork/accounts.
func HandleCreateURNetworkAccounts(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Count int `json:"count"`
		}
		if err := DecodeBody(r, &req); err != nil {
			writeDecodeBodyError(w, err)
			return
		}
		result, err := cp.CreateURAccounts(r.Context(), req.Count)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusCreated, result)
	}
}

// HandleGetURNetworkCredentials handles
// GET /api/v1/urnetwork/accounts/{network_id}/credentials.
func HandleGetURNetworkCredentials(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		networkID := strings.TrimSpace(PathParam(r, "network_id"))
		if networkID == "" {
			writeInvalidArgument(w, "network_id is required")
			return
		}
		creds, err := cp.GetURCredentials(networkID)
		if err != nil {
			writeServiceError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		WriteJSON(w, http.StatusOK, creds)
	}
}

// HandleDeleteURNetworkAccount handles DELETE /api/v1/urnetwork/accounts/{network_id}.
func HandleDeleteURNetworkAccount(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		networkID := strings.TrimSpace(PathParam(r, "network_id"))
		if networkID == "" {
			writeInvalidArgument(w, "network_id is required")
			return
		}
		if err := cp.DeleteURAccount(r.Context(), networkID); err != nil {
			writeServiceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// HandleTriggerURNetworkAccountAction handles
// POST /api/v1/urnetwork/accounts/{network_id}/actions/{action}.
func HandleTriggerURNetworkAccountAction(cp *service.ControlPlaneService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		networkID := strings.TrimSpace(PathParam(r, "network_id"))
		action := strings.TrimSpace(PathParam(r, "action"))
		if networkID == "" {
			writeInvalidArgument(w, "network_id is required")
			return
		}
		if err := cp.TriggerURAccountAction(networkID, action); err != nil {
			writeServiceError(w, err)
			return
		}
		WriteJSON(w, http.StatusAccepted, map[string]string{
			"status":     "accepted",
			"network_id": networkID,
			"action":     action,
		})
	}
}
