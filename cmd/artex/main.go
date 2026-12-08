package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/plugin"
	"github.com/Autumn-27/artex/server"
	"github.com/Autumn-27/artex/traffic"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "Control-plane listen address (loopback default)")
	proxyAddr := flag.String("proxy", "127.0.0.1:8788", "Recording proxy listen address (loopback default)")
	scopeFile := flag.String("scope-manifest", "", "Path to Ed25519-signed scope manifest JSON")
	scopePubHex := flag.String("scope-pubkey", "", "Hex-encoded Ed25519 public key (32 bytes)")
	workerUDS := flag.String("worker-uds", "", "Optional generic WorkerProvider UDS socket path")
	bootSecretHex := flag.String("worker-boot-secret", "", "Hex-encoded >=32-byte per-boot UDS secret")
	allowNonLoopback := flag.Bool("allow-non-loopback", false, "Explicit break-glass flag for non-loopback bind")
	adminReady := flag.Bool("admin-password-active", false, "Confirm admin credential initialization before non-loopback")
	flag.Parse()

	var enforcer *guard.ScopeEnforcer
	if *scopeFile != "" || *scopePubHex != "" {
		if *scopeFile == "" || *scopePubHex == "" {
			log.Fatal("scope: both --scope-manifest and --scope-pubkey are required when enabling scope enforcement")
		}
		rawPub, err := hex.DecodeString(*scopePubHex)
		if err != nil {
			log.Fatalf("scope: decode pubkey: %v", err)
		}
		rawEnv, err := os.ReadFile(*scopeFile)
		if err != nil {
			log.Fatalf("scope: read manifest: %v", err)
		}
		enforcer, err = guard.LoadVerifiedScope(rawEnv, ed25519.PublicKey(rawPub))
		if err != nil {
			log.Fatalf("scope: verify failed: %v", err)
		}
	}

	var workerClient plugin.WorkerProvider
	if *workerUDS != "" {
		secret, err := hex.DecodeString(*bootSecretHex)
		if err != nil || len(secret) < 32 {
			log.Fatal("worker-uds: --worker-boot-secret must be valid hex of at least 32 bytes")
		}
		workerClient, err = plugin.NewUDSWorkerClient(plugin.UDSClientConfig{
			SocketPath: *workerUDS,
			BootSecret: secret,
		})
		if err != nil {
			log.Fatalf("worker-uds: init failed: %v", err)
		}
		defer workerClient.Close()
	}

	proxyStore := traffic.NewEphemeralProxyAuthStore()
	_ = proxyStore
	_ = proxyAddr

	mux := http.NewServeMux()
	if err := server.MountWebUI(mux); err != nil {
		log.Fatalf("webui: mount failed: %v", err)
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"ok","headless":%v,"scope_active":%v,"worker_uds_configured":%v}`,
			server.IsHeadlessBuild(), enforcer != nil, workerClient != nil)
	})

	ln, err := server.ListenLoopbackHardened(server.ListenerPolicy{
		BindAddr:            *addr,
		AllowNonLoopback:    *allowNonLoopback,
		AdminPasswordActive: *adminReady,
	})
	if err != nil {
		log.Fatalf("listener: %v", err)
	}

	srv := server.NewHardenedHTTPServer(mux)
	srv.BaseContext = func(net.Listener) context.Context { return context.Background() }

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("artex listening on %s (headless=%v)", ln.Addr().String(), server.IsHeadlessBuild())
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server serve: %v", err)
		}
	}()

	<-ctx.Done()
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shCtx)
}
