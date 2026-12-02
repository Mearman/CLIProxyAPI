package main

import "github.com/router-for-me/CLIProxyAPI/v8/internal/util"

// instanceHostName names this instance in the keys it writes to the shared object store. It is the name that application log lines carry too.
func instanceHostName() (string, error) { return util.InstanceHostName() }
