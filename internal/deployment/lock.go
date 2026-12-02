package deployment

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

const lockFile = "op.lock"

// ErrOperationInProgress indicates an exclusive deployment lock is already held.
var ErrOperationInProgress = errors.New("another VaultOps operation is already in progress for this deployment")

// AcquireLock takes a non-blocking exclusive advisory lock for a deployment
// root so concurrent lifecycle, enrollment, repair, or backup commands cannot
// mutate the same deployment simultaneously.
func AcquireLock(root string) (func(), error) {
	for _, path := range []string{root, StateDir(root)} {
		if err := privateDir(path); err != nil {
			return nil, err
		}
	}
	path := filepath.Join(StateDir(root), lockFile)
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || owner.Uid != uint32(os.Geteuid()) {
		file.Close()
		return nil, errors.New("operation lock file is unsafe")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrOperationInProgress
		}
		return nil, err
	}
	release := func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = file.Close()
	}
	return release, nil
}
