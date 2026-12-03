package util

import (
	"fmt"
	"os"
	"strings"
)

// InstanceHostNameEnv names the environment variable that gives this instance its name, so a deployment can make it the name its own inventory uses for the machine.
const InstanceHostNameEnv = "INSTANCE_HOST_NAME"

// InstanceHostName names this instance wherever it identifies itself to others, in object keys and in log lines.
//
// When INSTANCE_HOST_NAME is set, the name is its value in lower case; a value that is not one object key segment (empty, or holding anything but ASCII letters, digits, '-' and '_', or starting with '-' or '_') is an error, never replaced by another name.
// When the variable is not set, the name is the machine's host name without its domain, in lower case; that is the only fallback.
func InstanceHostName() (string, error) {
	if given, ok := os.LookupEnv(InstanceHostNameEnv); ok {
		name := strings.ToLower(given)
		if !isKeySegment(name) {
			return "", fmt.Errorf("%s=%q is not a host name of ASCII letters, digits, '-' and '_' starting with a letter or digit", InstanceHostNameEnv, given)
		}
		return name, nil
	}
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("cannot name this host: %v", err)
	}
	return strings.ToLower(strings.SplitN(host, ".", 2)[0]), nil
}

// isKeySegment reports whether name is safe as one segment of an object key: non-empty lower-case ASCII letters, digits, '-' and '_', starting with a letter or digit, so it can never hold a separator or a relative path element.
func isKeySegment(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '-' || r == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}
