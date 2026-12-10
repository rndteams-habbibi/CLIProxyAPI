package pluginhost

import (
	"context"
	"testing"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

func TestHostAuthListIncludesChainedProxyCredentials(t *testing.T) {
	host := New()
	host.SetAuthManager(coreauth.NewManager(nil, nil, nil))
	for _, a := range []*coreauth.Auth{
		{ID: "claude:apikey:phone", Provider: "claude", Prefix: "s22", Status: coreauth.StatusActive, Attributes: map[string]string{
			"api_key": "sk-phone", "source": "config:claude[a]", "base_url": "http://phone.invalid:8317", "priority": "3",
			coreauth.AttributeQuotaSourceURL: "http://phone.invalid:8317", coreauth.AttributeQuotaSourceKey: "m",
			coreauth.AttributeQuotaSourceEmail: "far@example.com",
		}},
		{ID: "claude:apikey:off", Provider: "claude", Status: coreauth.StatusActive, Attributes: map[string]string{
			"api_key": "sk-off", "source": "config:claude[b]", "base_url": "http://other.invalid:8317", "excluded_models": "*",
		}},
		{ID: "claude:apikey:direct", Provider: "claude", Status: coreauth.StatusActive, Attributes: map[string]string{
			"api_key": "sk-direct", "source": "config:claude[c]",
		}},
	} {
		if _, err := host.currentAuthManager().Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := host.callFromPlugin(context.Background(), pluginabi.MethodHostAuthList, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := decodeRPCEnvelope[rpcHostAuthListResponse](raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Files) != 2 {
		t.Fatalf("files = %+v, want the two chained credentials only", resp.Files)
	}
	byID := map[string]int{}
	for i, f := range resp.Files {
		byID[f.ID] = i
	}
	phone := resp.Files[byID["claude:apikey:phone"]]
	if phone.AccountType != "chained" || phone.Source != "api-key" || phone.Email != "far@example.com" || phone.Priority != 3 ||
		phone.BaseURL != "http://phone.invalid:8317" || phone.AuthIndex == "" || phone.Disabled || phone.Label != "s22" {
		t.Fatalf("phone entry = %+v", phone)
	}
	if off := resp.Files[byID["claude:apikey:off"]]; !off.Disabled || off.Status != string(coreauth.StatusDisabled) {
		t.Fatalf("disabled entry = %+v", off)
	}
}
