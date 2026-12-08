//go:build darwin

package plugin

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type PeerIdentity struct {
	UID        uint32
	PID        int
	BinaryPath string
}

func VerifyUDSPeer(conn *net.UnixConn, expectedPID int, allowedBinaries []string) (*PeerIdentity, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("peercred: syscall conn: %w", err)
	}
	var (
		xucred  *unix.Xucred
		peerPID int
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		xucred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if sockErr != nil {
			return
		}
		peerPID, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return nil, fmt.Errorf("peercred: control: %w", err)
	}
	if sockErr != nil {
		return nil, fmt.Errorf("peercred: getsockopt: %w", sockErr)
	}
	myUID := uint32(os.Geteuid())
	if xucred.Uid != myUID {
		return nil, fmt.Errorf("peercred: uid mismatch got=%d want=%d", xucred.Uid, myUID)
	}
	if peerPID <= 1 {
		return nil, fmt.Errorf("peercred: invalid peer pid=%d", peerPID)
	}
	if expectedPID > 0 && peerPID != expectedPID {
		return nil, fmt.Errorf("peercred: pid mismatch got=%d want=%d", peerPID, expectedPID)
	}
	binPath, err := resolveDarwinPIDPath(peerPID)
	if err != nil {
		return nil, fmt.Errorf("peercred: resolve pid path: %w", err)
	}
	realPath, err := filepath.EvalSymlinks(binPath)
	if err != nil {
		return nil, fmt.Errorf("peercred: eval symlinks %q: %w", binPath, err)
	}
	if err := checkAllowedBinary(realPath, allowedBinaries); err != nil {
		return nil, err
	}
	return &PeerIdentity{UID: xucred.Uid, PID: peerPID, BinaryPath: realPath}, nil
}

func resolveDarwinPIDPath(pid int) (string, error) {
	out, err := exec.Command("/bin/ps", "-p", fmt.Sprintf("%d", pid), "-ww", "-o", "comm=").Output()
	if err != nil {
		return "", err
	}
	path := strings.TrimSpace(string(bytes.TrimRight(out, "\x00")))
	if path == "" || !filepath.IsAbs(path) {
		return "", fmt.Errorf("non-absolute process path %q for pid=%d", path, pid)
	}
	return path, nil
}
