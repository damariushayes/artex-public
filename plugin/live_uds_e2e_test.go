package plugin

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLivePythonUDSHandshakeAndLedger(t *testing.T) {
	// Keep path short (< 104 bytes) to satisfy macOS sockaddr_un.sun_path limit.
	tmpDir, err := os.MkdirTemp("/tmp", "pure_e2e_")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	sockPath := filepath.Join(tmpDir, "s.sock")
	dbPath := filepath.Join(tmpDir, "l.db")
	secretHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	secretBytes, _ := hex.DecodeString(secretHex)

	runnerCode := `
import json, os, socket, struct, sys, threading, time
sys.path.insert(0, os.path.expanduser("~/.hermes/kernel_worker/bridge"))
from pure_uds_server import WorkerRPCServer
from artex_uds_adapter import WorkerLedger, load_static_steering, read_frame, write_frame

class TestPureServer(WorkerRPCServer):
    def handle_client(self, conn: socket.socket) -> None:
        authed = False
        peer_pid = -1
        try:
            raw_pid = conn.getsockopt(0x0, 0x002, 4)
            peer_pid = struct.unpack("<i", raw_pid)[0]
            while True:
                raw = read_frame(conn)
                req = json.loads(raw.decode("utf-8"))
                authed, resp = self._dispatch(authed, peer_pid, req)
                write_frame(conn, json.dumps(resp, separators=(",", ":")).encode("utf-8"))
        except EOFError:
            pass
        finally:
            conn.close()

ledger = WorkerLedger(os.environ["E2E_DB_PATH"])
srv = TestPureServer(os.environ["E2E_SOCK_PATH"], ledger, bytes.fromhex(os.environ["E2E_SECRET_HEX"]), set(), load_static_steering(""))
threading.Thread(target=srv.serve_forever, daemon=True).start()
for _ in range(100):
    if os.path.exists(os.environ["E2E_SOCK_PATH"]):
        break
    time.sleep(0.02)
print("READY", flush=True)
time.sleep(10)
ledger.close()
`
	cmd := exec.Command("python3", "-c", runnerCode)
	cmd.Env = append(os.Environ(),
		"E2E_SOCK_PATH="+sockPath,
		"E2E_DB_PATH="+dbPath,
		"E2E_SECRET_HEX="+secretHex,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start python server: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	buf := make([]byte, 5)
	if _, err := stdout.Read(buf); err != nil || string(buf) != "READY" {
		t.Fatalf("server did not signal READY: buf=%q err=%v", string(buf), err)
	}

	rawConn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial live python uds: %v", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))

	nonce := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	hsPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "worker.handshake",
		"params": map[string]any{
			"client_nonce":     nonce,
			"client_pid":       os.Getpid(),
			"contract_hash":    ContractDigest,
			"protocol_version": ContractVersion,
			"session_hmac":     computeHandshakeMAC(secretBytes, "CLIENT_HANDSHAKE", os.Getpid(), nonce, ContractDigest),
		},
	})
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(hsPayload)))
	if _, err := rawConn.Write(append(hdr[:], hsPayload...)); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	respFrame, err := readFrame(rawConn)
	if err != nil {
		t.Fatalf("read handshake resp: %v", err)
	}
	var rpcResp RPCResponse
	if err := json.Unmarshal(respFrame, &rpcResp); err != nil || rpcResp.Error != nil {
		t.Fatalf("handshake failed: resp=%+v err=%v", rpcResp, err)
	}
}
