package cliproxy

import (
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

// discoveryTransport returns the transport of a listing read, which goes through the same proxy-url as the provider's requests. Without a proxy-url it is base.
func discoveryTransport(base *http.Transport, proxyURL string) (*http.Transport, error) {
	if strings.TrimSpace(proxyURL) == "" {
		return base, nil
	}
	built, _, err := proxyutil.BuildHTTPTransport(proxyURL)
	if err != nil {
		return nil, err
	}
	if built == nil {
		return base, nil
	}
	built.DisableKeepAlives = true
	return built, nil
}
