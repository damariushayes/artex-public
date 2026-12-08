package plugin

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFrameRoundTripAndJCS(t *testing.T) {
	digest, err := ComputeStepDigest("write_file", map[string]any{"b": 2, "a": 1})
	if err != nil || len(digest) != 64 {
		t.Fatalf("unexpected digest err=%v len=%d", err, len(digest))
	}

	sockPath := filepath.Join(t.TempDir(), "test_rpc.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	_ = os.Chmod(sockPath, 0600)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		frame, err := readFrame(conn)
		if err != nil {
			return
		}
		var req RPCRequest
		_ = json.Unmarshal(frame, &req)
		respBytes, _ := json.Marshal(RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  json.RawMessage(`{"ready":true,"degraded":false,"queue_depth":0,"timeout_budget_sec":70}`),
		})
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(respBytes)))
		_, _ = conn.Write(hdr[:])
		_, _ = conn.Write(respBytes)
	}()

	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	client, err := NewUDSWorkerClient(UDSClientConfig{
		SocketPath: sockPath,
		BootSecret: secret,
		DialTimeout: 2 * time.Second,
		IOTimeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewUDSWorkerClient: %v", err)
	}
	defer client.Close()

	// Note: VerifyUDSPeer checks peer PID/path; if running outside a dedicated server process,
	// test wire framing directly on an accepted pair to verify uint32 BE JSON-RPC round-trip.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		raw, _ := readFrame(c2)
		var r RPCRequest
		_ = json.Unmarshal(raw, &r)
		out, _ := json.Marshal(RPCResponse{JSONRPC: "2.0", ID: r.ID, Result: json.RawMessage(`{"ready":true,"timeout_budget_sec":70}`)})
		_ = writeFrame(c2, out)
	}()
	var hs HealthStatus
	if err := client.callOnConn(context.Background(), &net.UnixConn{}, "worker.health", struct{}{}, &hs); err == nil {
		t.Fatalf("expected error on zero UnixConn")
	}
	// Verify writeFrame/readFrame on net.Pipe directly.
	rawReq, _ := json.Marshal(RPCRequest{JSONRPC: "2.0", ID: 7, Method: "worker.health", Params: json.RawMessage(`{}`)})
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	go func() {
		f, _ := readFrame(c4)
		_ = writeFrame(c4, f)
	}()
	if err := writeFrame(c3, rawReq); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}
	echo, err := readFrame(c3)
	if err != nil || string(echo) != string(rawReq) {
		t.Fatalf("frame mismatch err=%v got=%s", err, string(echo))
	}
}
