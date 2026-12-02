package main

import (
	"fmt"
	"os"
	"strings"
)

// instanceHostName names this instance in the keys it writes to the shared object store: the machine's host name without its domain, in lower case.
func instanceHostName() (string, error) {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("cannot name this host: %v", err)
	}
	return strings.ToLower(strings.SplitN(host, ".", 2)[0]), nil
}
