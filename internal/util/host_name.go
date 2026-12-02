package util

import (
	"fmt"
	"os"
	"strings"
)

// InstanceHostName names this instance wherever it identifies itself to others, in object keys and in log lines: the machine's host name without its domain, in lower case.
func InstanceHostName() (string, error) {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("cannot name this host: %v", err)
	}
	return strings.ToLower(strings.SplitN(host, ".", 2)[0]), nil
}
