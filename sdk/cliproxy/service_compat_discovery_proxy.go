package cliproxy

import (
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

// applyDiscoveryProxy sends a listing read through the same proxy-url as the provider's requests.
func applyDiscoveryProxy(transport *http.Transport, proxyURL string) error {
	if strings.TrimSpace(proxyURL) == "" {
		return nil
	}
	built, _, err := proxyutil.BuildHTTPTransport(proxyURL)
	if err != nil {
		return err
	}
	if built != nil {
		built.DisableKeepAlives = true
		*transport = *built
	}
	return nil
}
