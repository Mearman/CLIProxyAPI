package oauthcapabilities

// Access classifies what a capability can change on the upstream account.
type Access string

const (
	// AccessRead only reads data.
	AccessRead Access = "read"
	// AccessWrite creates or changes data and can be undone.
	AccessWrite Access = "write"
	// AccessDestructive deletes, archives or otherwise cannot be undone.
	AccessDestructive Access = "destructive"
)

// Capability describes one grantable capability of an upstream account.
type Capability struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	Summary  string `json:"summary"`
	Access   Access `json:"access"`
}

// Pattern describes a family of grants whose names are only known at run time, such as one tool of one connector.
// A client holding the Prefix without a suffix is granted every member of the family that the proxy allows.
type Pattern struct {
	Prefix   string `json:"prefix"`
	Provider string `json:"provider"`
	Summary  string `json:"summary"`
	Access   Access `json:"access"`
}
