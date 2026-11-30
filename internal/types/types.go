package types

import (
	"fmt"
	"strings"
	"time"
)

const (
	LabelRollout  = "treeward.ai/rollout"
	RolloutCanary = "canary"

	LabelRecipe = "treeward.ai/recipe"

	LabelTPMNvWriter           = "treeward.ai/tpm-nv-writer"
	TPMNvWriterRSA2048Fallback = "rsa2048-fallback"
	TPMNvWriterRSA3072         = "rsa3072"
)

const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleApprover = "approver"
	RoleAdmin    = "admin"
)

// NormalizeRole validates and normalizes a token role.
// An empty role defaults to RoleAdmin for backwards compatibility.
func NormalizeRole(role string) (string, error) {
	r := strings.ToLower(strings.TrimSpace(role))
	if r == "" {
		return RoleAdmin, nil
	}
	switch r {
	case RoleViewer, RoleOperator, RoleApprover, RoleAdmin:
		return r, nil
	default:
		return "", fmt.Errorf("invalid role %q (expected viewer, operator, approver, or admin)", role)
	}
}

type ShieldHitStat struct {
	Blocked       int64  `json:"blocked"`
	LastBlockedAt string `json:"lastBlockedAt,omitempty"`
	LastDetail    string `json:"lastDetail,omitempty"`
}

// CloneShieldHits returns a deep copy of a ShieldHits map (or nil when empty).
func CloneShieldHits(src map[string]ShieldHitStat) map[string]ShieldHitStat {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]ShieldHitStat, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

type Node struct {
	ID           string                   `json:"id"`
	Hostname     string                   `json:"hostname"`
	Arch         string                   `json:"arch"`
	Kernel       string                   `json:"kernel"`
	Labels       map[string]string        `json:"labels"`
	Loaded       []string                 `json:"loaded"` // digests
	ShieldHits   map[string]ShieldHitStat `json:"shieldHits,omitempty"`
	LastSeen     time.Time                `json:"lastSeen"`
	ClusterID    string                   `json:"clusterId"`
	AttestStatus string                   `json:"attestStatus,omitempty"` // pass|fail|unknown
}

type Artifact struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Digest string   `json:"digest"`
	Type   string   `json:"type"` // bpf|java
	Fixes  []string `json:"fixes,omitempty"`
	// UpatchSHA256 / UnloadSHA256 are set for artifacts registered with bytes
	// (POST /v1/artifacts with upatchB64). Digest is then "<name>@sha256:<UpatchSHA256>".
	UpatchSHA256 string     `json:"upatchSha256,omitempty"`
	UnloadSHA256 string     `json:"unloadSha256,omitempty"`
	Archived     bool       `json:"archived,omitempty"`
	ArchivedAt   *time.Time `json:"archivedAt,omitempty"`
	ArchivedBy   string     `json:"archivedBy,omitempty"`
	ValidatedAt  *time.Time `json:"validatedAt,omitempty"`
	Lifecycle    string     `json:"lifecycle,omitempty"`
}

type Selector struct {
	Labels map[string]string `json:"labels,omitempty"`
}

type Binding struct {
	ID             string    `json:"id"`
	ArtifactDigest string    `json:"artifactDigest"`
	Selector       Selector  `json:"selector"`
	TreeRef        string    `json:"treeRef"`
	Status         string    `json:"status"` // draft|approved|canary|promoted|reverted|paused
	CreatedBy      string    `json:"createdBy,omitempty"`
	ApprovedBy     string    `json:"approvedBy,omitempty"`
	ApprovedAt     time.Time `json:"approvedAt,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

type AuditEvent struct {
	ID        string    `json:"id"`
	Action    string    `json:"action"`
	Actor     string    `json:"actor"`
	BindingID string    `json:"bindingId,omitempty"`
	Digest    string    `json:"digest,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	At        time.Time `json:"at"`
}

type TreeOp struct {
	Seq       int64             `json:"seq"`
	PrevHash  string            `json:"prevHash,omitempty"`
	Op        string            `json:"op"` // add|delete
	Digest    string            `json:"digest"`
	Selector  map[string]string `json:"selector"`
	Signature string            `json:"signature"`
	BindingID string            `json:"bindingId"`
	At        time.Time         `json:"at"`
}

type DesiredState struct {
	TreeSeq    int64               `json:"treeSeq"`
	TreePubKey string              `json:"treePubKey,omitempty"`
	TreeKeyAlg string              `json:"treeKeyAlg,omitempty"`
	Ops        []TreeOp            `json:"ops"`
	Nodes      map[string][]string `json:"nodes"` // nodeID -> digests that should be loaded
}

type Connector struct {
	ID        string    `json:"id"`
	ClusterID string    `json:"clusterId"`
	Token     string    `json:"-"`
	TokenHash string    `json:"tokenHash,omitempty"`
	Enrolled  time.Time `json:"enrolledAt"`
}

type AttestResult struct {
	NodeID   string `json:"nodeId"`
	Nonce    string `json:"nonce"`
	Quote    string `json:"quote"`
	Pass     bool   `json:"pass"`
	Verified bool   `json:"verified,omitempty"`
}

type AttestCampaign struct {
	ID      string         `json:"id"`
	Nonce   string         `json:"nonce"`
	Status  string         `json:"status"` // open|complete
	Results []AttestResult `json:"results"`
	Created time.Time      `json:"createdAt"`
}

// PendingAttest is what connectors/agents poll for.
type PendingAttest struct {
	ID    string   `json:"id"`
	Nonce string   `json:"nonce"`
	Nodes []string `json:"nodes,omitempty"`
}

type EnrollRequest struct {
	BootstrapToken string `json:"bootstrapToken"`
	ClusterName    string `json:"clusterName"`
}

type EnrollResponse struct {
	ConnectorID      string `json:"connectorId"`
	ClusterID        string `json:"clusterId"`
	Token            string `json:"token"`
	ExpiresAt        string `json:"expiresAt,omitempty"`
	TreePubKey       string `json:"treePubKey,omitempty"`
	TreeKeyAlg       string `json:"treeKeyAlg,omitempty"`
	TreePubKeySHA256 string `json:"treePubKeySha256,omitempty"`
}

type InventoryUpsert struct {
	ClusterID string `json:"clusterId"`
	Nodes     []Node `json:"nodes"`
}

type ApproveRequest struct {
	Actor string `json:"actor"`
}

type AgentReport struct {
	Node       Node                     `json:"node"`
	Loaded     []string                 `json:"loaded"`
	ShieldHits map[string]ShieldHitStat `json:"shieldHits,omitempty"`
	Errors     []string                 `json:"errors,omitempty"`
}

type APIToken struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Role      string     `json:"role"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	Revoked   bool       `json:"revoked"`
}

type CreateTokenRequest struct {
	Name      string     `json:"name"`
	Role      string     `json:"role,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

type CreateTokenResponse struct {
	APIToken
	Token string `json:"token"`
}
