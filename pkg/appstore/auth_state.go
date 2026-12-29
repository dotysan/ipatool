package appstore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// lockAuthState protects a complete read-modify-write, including proof generation.
func (t *appstore) lockAuthState(ctx context.Context) (func(), error) {
	return t.lockState(ctx, &t.authStateMu, "auth.lock")
}

func (t *appstore) tryLockAuthState() (func(), error) {
	return t.tryLockState(&t.authStateMu, "auth.lock")
}

func (t *appstore) lockState(ctx context.Context, mu *sync.Mutex, name string) (func(), error) {
	for ctx.Err() == nil {
		unlock, err := t.tryLockState(mu, name)
		if err != nil || unlock != nil {
			return unlock, err
		}

		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Millisecond):
		}
	}

	return nil, fmt.Errorf("lock authentication state: %w", ctx.Err())
}

// tryLockState returns a nil unlock function on contention. Leave the file
// in place so all processes lock the same inode, even after an unclean exit.
func (t *appstore) tryLockState(mu *sync.Mutex, name string) (func(), error) {
	if !mu.TryLock() {
		return nil, nil
	}

	if t.stateDirectory == "" {
		return mu.Unlock, nil
	}

	file, err := os.OpenFile(filepath.Join(t.stateDirectory, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		mu.Unlock()

		return nil, fmt.Errorf("open authentication lock: %w", err)
	}

	locked, err := tryLockFile(file)
	if !locked {
		_ = file.Close()
		mu.Unlock()

		return nil, err
	}

	return func() {
		_ = file.Close()
		mu.Unlock()
	}, nil
}
