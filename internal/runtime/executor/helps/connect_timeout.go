package helps

import (
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

var connectTimeoutTransports sync.Map // time.Duration to *http.Transport

// connectTimeoutTransport returns the transport of a credential that sets a connect timeout, or nil.
func connectTimeoutTransport(auth *cliproxyauth.Auth) *http.Transport {
	if auth == nil {
		return nil
	}
	seconds, err := strconv.Atoi(auth.Attributes[cliproxyauth.AttributeConnectTimeoutSeconds])
	if err != nil || seconds <= 0 {
		return nil
	}
	timeout := time.Duration(seconds) * time.Second
	if transport, ok := connectTimeoutTransports.Load(timeout); ok {
		return transport.(*http.Transport)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: timeout}).DialContext
	transport.DisableKeepAlives = true
	shared, _ := connectTimeoutTransports.LoadOrStore(timeout, transport)
	return shared.(*http.Transport)
}
