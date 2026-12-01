package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"vaultops.local/foundation/internal/compose"
)

func validOwnedPerm(perm os.FileMode, allowGroupRead bool) bool {
	if perm == 0600 {
		return true
	}
	return allowGroupRead && perm == 0640 && perm&0007 == 0
}

func readOwnedFile(path string, allowGroupRead bool) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() ||
		!validOwnedPerm(info.Mode().Perm(), allowGroupRead) || info.Size() > 1<<20 {
		return nil, errors.New("owned file is unsafe")
	}
	return io.ReadAll(file)
}

func writeOwnedFile(path, content string) error {
	return writeOwnedFileMode(path, content, false)
}

func writeOwnedFileMode(path, content string, groupRead bool) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(err) {
		return os.ErrExist
	}
	if err != nil {
		return err
	}
	if _, err := io.WriteString(file, content); err != nil {
		file.Close()
		return err
	}
	if groupRead && os.Geteuid() == 0 {
		if err := file.Chown(0, compose.ServiceGID); err != nil {
			file.Close()
			return err
		}
		if err := file.Chmod(0640); err != nil {
			file.Close()
			return err
		}
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func replaceOwnedFile(path, content, unsafeMsg string, allowGroupRead bool) error {
	if _, err := readOwnedFile(path, allowGroupRead); err != nil {
		if os.IsNotExist(err) {
			return err
		}
		return errors.New(unsafeMsg)
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".owned-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	mode := os.FileMode(0600)
	if allowGroupRead && os.Geteuid() == 0 {
		if err := temp.Chown(0, compose.ServiceGID); err != nil {
			temp.Close()
			return err
		}
		mode = 0640
	}
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := io.WriteString(temp, content); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func ensureServiceDataOwnership(root string) error {
	for _, name := range []string{"data", "caddy-data"} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		if err := chownServiceTree(dir, os.Geteuid() == 0); err != nil {
			return err
		}
	}
	return nil
}

func chownServiceTree(dir string, chown bool) error {
	return filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("service data directory contains a symlink")
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return errors.New("service data directory contains a special file")
		}
		if !chown {
			return nil
		}
		return os.Lchown(path, compose.ServiceUID, compose.ServiceGID)
	})
}
