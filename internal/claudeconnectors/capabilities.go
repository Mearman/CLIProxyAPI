package claudeconnectors

import (
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/oauthcapabilities"
)

// Capabilities lists every capability a client can be granted on a Claude account, for the management API.
// Capabilities derives the cloud and account entries from the tool catalogue, so a tool added there is listed here automatically.
func Capabilities() []oauthcapabilities.Capability {
	capabilities := make([]oauthcapabilities.Capability, 0, len(accountToolsCatalog)+len(artifactCapabilities)+1)
	for _, tool := range accountToolsCatalog {
		capabilities = append(capabilities, oauthcapabilities.Capability{
			ID: tool.grant, Provider: "claude", Summary: tool.description, Access: tool.access(),
		})
	}
	capabilities = append(capabilities, artifactCapabilities...)
	return append(capabilities, oauthcapabilities.Capability{
		ID: voiceCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite,
		Summary: "Stream speech to the selected Claude account's transcription service",
	})
}

// CapabilityPatterns lists the grant families whose members are discovered from the account at run time.
func CapabilityPatterns() []oauthcapabilities.Pattern {
	return []oauthcapabilities.Pattern{
		{Prefix: "claude.connectors", Provider: "claude", Access: oauthcapabilities.AccessWrite,
			Summary: "Connector tools of the account. Grant the bare name for every read-only connector tool, or claude.connectors/<connector id>/<tool> for one"},
		{Prefix: artifactInspectCapability, Provider: "claude", Access: oauthcapabilities.AccessRead,
			Summary: "Read-only Artifact tools. Grant the bare name for all of them, or claude.artifacts.inspect/<tool> for one"},
	}
}

// access derives what the tool can change from the annotations the gateway publishes for it.
func (t accountTool) access() oauthcapabilities.Access {
	if t.cloud == 0 {
		return oauthcapabilities.AccessRead
	}
	annotations := ojson.ParseBytes(accountToolAnnotations(t.cloud))
	switch {
	case annotations.Get("readOnlyHint").Bool():
		return oauthcapabilities.AccessRead
	case annotations.Get("destructiveHint").Bool():
		return oauthcapabilities.AccessDestructive
	default:
		return oauthcapabilities.AccessWrite
	}
}

var artifactCapabilities = []oauthcapabilities.Capability{
	{ID: "claude.artifacts.read", Provider: "claude", Access: oauthcapabilities.AccessRead, Summary: "List and read Artifacts, their files and versions"},
	{ID: artifactInspectCapability, Provider: "claude", Access: oauthcapabilities.AccessRead, Summary: "Use every read-only Artifact tool the provider offers"},
	{ID: "claude.artifacts.edit", Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Edit an existing Artifact version"},
	{ID: "claude.artifacts.create", Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Create a private Artifact from a template"},
	{ID: artifactCreateContentCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Publish inline HTML content as an Artifact version"},
	{ID: artifactFilesCreateCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Create an Artifact from several files"},
	{ID: artifactFilesUpdateCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Publish a new multi-file version of an Artifact"},
	{ID: artifactFileCopyCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Copy a file between Artifacts of the same account"},
	{ID: artifactImportCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Copy files into this account's Artifact from another granted account"},
	{ID: artifactAssetsUploadCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Upload assets to an Artifact"},
	{ID: artifactAssetsCopyCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Copy assets between Artifacts of the same account"},
	{ID: artifactAssetImportCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Copy assets into this account's Artifact from another granted account"},
	{ID: artifactAssetsDeleteCapability, Provider: "claude", Access: oauthcapabilities.AccessDestructive, Summary: "Delete assets from an Artifact"},
	{ID: artifactCommentReplyCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Reply to a comment thread on an Artifact"},
	{ID: artifactCommentResolveCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Resolve a comment thread on an Artifact"},
	{ID: artifactDeclarationWriteCapability, Provider: "claude", Access: oauthcapabilities.AccessWrite, Summary: "Change an Artifact's declared capabilities"},
}
