package api

import (
	"net/http"
	"testing"
)

// The fork's pacing and upstream-quota endpoints live only under
// /v8/management/credentials; upstream retires /v0/management on 2027-01-01.
func TestForkManagementRoutesAreV8Only(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "test-management-key")
	server := newTestServer(t)

	routes := make(map[string]bool)
	for _, route := range server.engine.Routes() {
		routes[route.Method+" "+route.Path] = true
	}
	for _, want := range []string{
		http.MethodGet + " /v8/management/credentials/pacing",
		http.MethodPost + " /v8/management/credentials/pacing/refresh",
		http.MethodPatch + " /v8/management/credentials/pacing/config",
		http.MethodGet + " /v8/management/credentials/upstream-quotas",
		http.MethodPost + " /v8/management/credentials/upstream-quotas/refresh",
	} {
		if !routes[want] {
			t.Errorf("missing route %s", want)
		}
	}
	for _, gone := range []string{
		http.MethodGet + " /v0/management/pacing",
		http.MethodPost + " /v0/management/pacing/refresh",
		http.MethodPatch + " /v0/management/pacing/config",
		http.MethodGet + " /v0/management/upstream-quotas",
		http.MethodPost + " /v0/management/upstream-quotas/refresh",
	} {
		if routes[gone] {
			t.Errorf("fork route %s should not be registered under v0", gone)
		}
	}
}
