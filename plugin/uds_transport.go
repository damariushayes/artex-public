package plugin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type UDSClientConfig struct {
	SocketPath      string
	BootSecret      []byte
	ExpectedPeerPID int
	AllowedBinaries []string
	DialTimeout     time.Duration
	IOTimeout       time.Duration
}

type UDSWorkerClient struct {
	cfg       UDSClientConfig
	mu        sync.Mutex
	conn      *net.UnixConn
	sessionID string
	reqID     atomic.Uint64
}

func checkAllowedBinary(realPath string, allowedBinaries []string) error {
	if len(allowedBinaries) == 0 {
		return nil
	}
	for _, allowed := range allowedBinaries {
		resolved, err := filepath.EvalSymlinks(allowed)
		if err == nil && realPath == resolved {
			return nil
		}
	}
	return fmt.Errorf("peercred: binary %q not in allowlist", realPath)
}

func NewUDSWorkerClient(cfg UDSClientConfig) (*UDSWorkerClient, error) {
	if len(cfg.BootSecret) < 32 {
		return nil, errors.New("uds client: boot secret must be >= 32 bytes")
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 2 * time.Second
	}
	if cfg.IOTimeout == 0 {
		cfg.IOTimeout = 65 * time.Second
	}
	return &UDSWorkerClient{cfg: cfg}, nil
}

func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxFrameBytes {
		return fmt.Errorf("uds frame length %d out of bounds", len(payload))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrameBytes {
		return nil, fmt.Errorf("uds invalid frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func computeHandshakeMAC(secret []byte, tag string, pid int, nonceMaterial, contractHash string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(fmt.Sprintf("%s|%d|%s|%s", tag, pid, nonceMaterial, contractHash)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (c *UDSWorkerClient) ensureConnectedLocked(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}
	d := net.Dialer{Timeout: c.cfg.DialTimeout}
	rawConn, err := d.DialContext(ctx, "unix", c.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("uds dial %s: %w", c.cfg.SocketPath, err)
	}
	uconn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return errors.New("uds dial did not yield *net.UnixConn")
	}
	peer, err := VerifyUDSPeer(uconn, c.cfg.ExpectedPeerPID, c.cfg.AllowedBinaries)
	if err != nil {
		_ = uconn.Close()
		return fmt.Errorf("factor-1 peer auth failed: %w", err)
	}
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		_ = uconn.Close()
		return err
	}
	clientNonce := hex.EncodeToString(nonceBytes)
	myPID := os.Getpid()
	clientHMAC := computeHandshakeMAC(c.cfg.BootSecret, "CLIENT_HANDSHAKE", myPID, clientNonce, ContractDigest)

	var hsResp struct {
		Accepted     bool     `json:"accepted"`
		Capabilities []string `json:"capabilities"`
		ServerNonce  string   `json:"server_nonce"`
		ServerPID    int      `json:"server_pid"`
		SessionID    string   `json:"session_id"`
		ServerHMAC   string   `json:"server_hmac,omitempty"`
	}
	hsParams := map[string]any{
		"client_nonce":     clientNonce,
		"client_pid":       myPID,
		"contract_hash":    ContractDigest,
		"protocol_version": ContractVersion,
		"session_hmac":     clientHMAC,
	}
	if err := c.callOnConn(ctx, uconn, "worker.handshake", hsParams, &hsResp); err != nil {
		_ = uconn.Close()
		return fmt.Errorf("factor-2 handshake rpc failed: %w", err)
	}
	if !hsResp.Accepted || hsResp.ServerPID != peer.PID {
		_ = uconn.Close()
		return errors.New("factor-2 handshake rejected")
	}
	if hsResp.ServerHMAC != "" {
		want := computeHandshakeMAC(c.cfg.BootSecret, "SERVER_HANDSHAKE", peer.PID, clientNonce+"|"+hsResp.ServerNonce, ContractDigest)
		if !hmac.Equal([]byte(hsResp.ServerHMAC), []byte(want)) {
			_ = uconn.Close()
			return errors.New("factor-2 mutual server HMAC mismatch")
		}
	}
	c.conn = uconn
	c.sessionID = hsResp.SessionID
	return nil
}

func (c *UDSWorkerClient) callOnConn(ctx context.Context, conn *net.UnixConn, method string, params any, out any) error {
	deadline := time.Now().Add(c.cfg.IOTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	id := c.reqID.Add(1)
	reqBytes, err := json.Marshal(RPCRequest{JSONRPC: "2.0", ID: id, Method: method, Params: rawParams})
	if err != nil {
		return err
	}
	if err := writeFrame(conn, reqBytes); err != nil {
		return err
	}
	respBytes, err := readFrame(conn)
	if err != nil {
		return err
	}
	var resp RPCResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return err
	}
	if resp.ID != id {
		return fmt.Errorf("rpc id mismatch got=%d want=%d", resp.ID, id)
	}
	if resp.Error != nil {
		return fmt.Errorf("rpc error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	if out != nil && len(resp.Result) > 0 {
		return json.Unmarshal(resp.Result, out)
	}
	return nil
}

func (c *UDSWorkerClient) invoke(ctx context.Context, method string, params any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureConnectedLocked(ctx); err != nil {
		return err
	}
	if err := c.callOnConn(ctx, c.conn, method, params, out); err != nil {
		_ = c.conn.Close()
		c.conn = nil
		return err
	}
	return nil
}

func (c *UDSWorkerClient) ClaimAndExecute(ctx context.Context, req *IntentClaimRequest) (*IntentClaimResult, error) {
	var res IntentClaimResult
	return &res, c.invoke(ctx, "worker.claim_intent", req, &res)
}

func (c *UDSWorkerClient) PreemptiveVeto(ctx context.Context, req *PreemptiveVetoRequest) (*PreemptiveVetoResult, error) {
	var res PreemptiveVetoResult
	return &res, c.invoke(ctx, "worker.preemptive_veto", req, &res)
}

func (c *UDSWorkerClient) SearchAllWorkerTraces(ctx context.Context, req *TraceSearchRequest) (*TraceSearchResult, error) {
	var res TraceSearchResult
	return &res, c.invoke(ctx, "worker.search_all_worker_traces", req, &res)
}

func (c *UDSWorkerClient) SyncLedgerCheckpoint(ctx context.Context, req *LedgerCheckpointRequest) (*LedgerCheckpointResult, error) {
	var res LedgerCheckpointResult
	return &res, c.invoke(ctx, "worker.sync_ledger_checkpoint", req, &res)
}

func (c *UDSWorkerClient) Health(ctx context.Context) (*HealthStatus, error) {
	var res HealthStatus
	return &res, c.invoke(ctx, "worker.health", struct{}{}, &res)
}

func (c *UDSWorkerClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		err := c.conn.Close()
		c.conn = nil
		return err
	}
	return nil
}
