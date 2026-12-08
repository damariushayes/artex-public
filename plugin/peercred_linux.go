//go:build linux

package plugin

import (
	"fmt"
	"net"
	"os"
	"path/filepath"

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
		ucred   *unix.Ucred
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, fmt.Errorf("peercred: control: %w", err)
	}
	if sockErr != nil {
		return nil, fmt.Errorf("peercred: SO_PEERCRED: %w", sockErr)
	}
	if ucred.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("peercred: uid mismatch got=%d want=%d", ucred.Uid, os.Geteuid())
	}
	peerPID := int(ucred.Pid)
	if peerPID <= 1 || (expectedPID > 0 && peerPID != expectedPID) {
		return nil, fmt.Errorf("peercred: pid mismatch got=%d want=%d", peerPID, expectedPID)
	}
	realPath, err := filepath.EvalSymlinks(fmt.Sprintf("/proc/%d/exe", peerPID))
	if err != nil {
		return nil, fmt.Errorf("peercred: read /proc/%d/exe: %w", peerPID, err)
	}
	if err := checkAllowedBinary(realPath, allowedBinaries); err != nil {
		return nil, err
	}
	return &PeerIdentity{UID: ucred.Uid, PID: peerPID, BinaryPath: realPath}, nil
}
