//go:build !linux && !darwin && !windows

package node

import "context"

type noopNetChangeSource struct{}

func newOSNetChangeSource() NetChangeSource {
	return &noopNetChangeSource{}
}

func (s *noopNetChangeSource) Events(ctx context.Context) (<-chan struct{}, error) {
	out := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(out)
	}()
	return out, nil
}
