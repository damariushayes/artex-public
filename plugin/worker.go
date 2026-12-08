package plugin

import (
	"context"
	"encoding/json"
)

const (
	ContractName    = "artex.worker_provider.uds"
	ContractVersion = "1.0.0"
	ContractDigest  = "c66615073bf3c37a1d7103e9f8bbb3b7b81a6c32cf9b48f3b079d7727ac77515"
	MaxFrameBytes   = 16 * 1024 * 1024
)

type SteeringParams struct {
	Rigidity       int     `json:"rigidity"`
	FuzzIterations int     `json:"fuzz_iterations"`
	TimeoutFloorS  float64 `json:"timeout_floor_sec"`
}

type IntentClaimRequest struct {
	RunID         int64          `json:"run_id"`
	ExplorationID int64          `json:"exploration_id"`
	IntentID      int64          `json:"intent_id"`
	NodeID        string         `json:"node_id"`
	ToolName      string         `json:"tool_name"`
	TargetFile    string         `json:"target_file,omitempty"`
	Arguments     map[string]any `json:"arguments"`
	CanonicalHash string         `json:"canonical_hash"`
	Anchors       []int64        `json:"anchors"`
	ScopeDigest   string         `json:"scope_digest"`
	DeadlineMs    int64          `json:"deadline_ms"`
	Steering      SteeringParams `json:"steering"`
}

type IntentClaimResult struct {
	Passed        bool           `json:"passed"`
	State         string         `json:"state"`
	VetoCode      string         `json:"veto_code,omitempty"`
	VetoReason    string         `json:"veto_reason,omitempty"`
	CanonicalHash string         `json:"canonical_hash"`
	MerkleRoot    string         `json:"merkle_root,omitempty"`
	TxID          int64          `json:"tx_id,omitempty"`
	ExecutionMs   int64          `json:"execution_ms"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

type PreemptiveVetoRequest struct {
	RunID         int64          `json:"run_id"`
	IntentID      int64          `json:"intent_id"`
	ToolName      string         `json:"tool_name"`
	TargetFile    string         `json:"target_file,omitempty"`
	Arguments     map[string]any `json:"arguments"`
	CanonicalHash string         `json:"canonical_hash"`
	RigidityLevel int            `json:"rigidity_level"`
	WorkspaceRef  string         `json:"workspace_ref,omitempty"`
}

type PreemptiveVetoResult struct {
	Allowed        bool   `json:"allowed"`
	CheckStage     string `json:"check_stage"`
	VetoCode       string `json:"veto_code,omitempty"`
	VetoReason     string `json:"veto_reason,omitempty"`
	EscalationDiff string `json:"escalation_diff,omitempty"`
	ExecutionMs    int64  `json:"execution_ms"`
	RollbackMs     int64  `json:"rollback_ms"`
}

type TraceSearchRequest struct {
	RunID         int64  `json:"run_id"`
	ExplorationID int64  `json:"exploration_id"`
	Query         string `json:"query"`
	Limit         int    `json:"limit"`
	WorkerFilter  string `json:"worker_filter,omitempty"`
}

type TraceHit struct {
	TxID        int64   `json:"tx_id"`
	IntentID    int64   `json:"intent_id"`
	WorkerID    string  `json:"worker_id"`
	ToolName    string  `json:"tool_name"`
	Snippet     string  `json:"snippet"`
	BM25Score   float64 `json:"bm25_score"`
	MerkleRoot  string  `json:"merkle_root"`
	TimestampMS int64   `json:"timestamp_ms"`
}

type TraceSearchResult struct {
	Hits         []TraceHit `json:"hits"`
	TotalMatches int        `json:"total_matches"`
	Truncated    bool       `json:"truncated"`
}

type LedgerCheckpointRequest struct {
	ExplorationID  int64  `json:"exploration_id"`
	LastTxID       int64  `json:"last_tx_id"`
	PGAnchorDigest string `json:"pg_anchor_digest"`
	PGNodeCount    int64  `json:"pg_node_count"`
}

type LedgerCheckpointResult struct {
	SyncedTxID   int64  `json:"synced_tx_id"`
	LeafHash     string `json:"leaf_hash"`
	MerkleRoot   string `json:"merkle_root"`
	CheckpointTS int64  `json:"checkpoint_ts"`
	Verified     bool   `json:"verified"`
}

type HealthStatus struct {
	Ready            bool    `json:"ready"`
	Degraded         bool    `json:"degraded"`
	QueueDepth       int     `json:"queue_depth"`
	TimeoutBudgetSec float64 `json:"timeout_budget_sec"`
}

type WorkerProvider interface {
	ClaimAndExecute(ctx context.Context, req *IntentClaimRequest) (*IntentClaimResult, error)
	PreemptiveVeto(ctx context.Context, req *PreemptiveVetoRequest) (*PreemptiveVetoResult, error)
	SearchAllWorkerTraces(ctx context.Context, req *TraceSearchRequest) (*TraceSearchResult, error)
	SyncLedgerCheckpoint(ctx context.Context, req *LedgerCheckpointRequest) (*LedgerCheckpointResult, error)
	Health(ctx context.Context) (*HealthStatus, error)
	Close() error
}

type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}
