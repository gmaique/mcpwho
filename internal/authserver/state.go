package authserver

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

const stateVersion = 1

// stateFile is the persisted part of the server: what a restart must not
// lose. Refresh tokens appear as hashes only. Pending authorizations,
// provider states, codes and the metadata cache are short-lived and stay in
// memory.
type stateFile struct {
	Version       int             `json:"version"`
	Clients       []client        `json:"clients"`
	RefreshTokens []refreshRecord `json:"refresh_tokens"`
}

// load reads the state file. A missing file is a first start; a file that
// cannot be understood is an error, because starting empty over it would
// silently discard every registration and session at the next save.
func (s *Server) load() error {
	if s.statePath == "" {
		return nil
	}
	data, err := os.ReadFile(s.statePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("authserver: read state file %s: %w", s.statePath, err)
	}
	var state stateFile
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("authserver: state file %s is corrupt: %w", s.statePath, err)
	}
	if state.Version != stateVersion {
		return fmt.Errorf("authserver: state file %s has version %d, this build reads version %d", s.statePath, state.Version, stateVersion)
	}
	now := s.now()
	for _, c := range state.Clients {
		if c.ID == "" || len(c.RedirectURIs) == 0 {
			return fmt.Errorf("authserver: state file %s is corrupt: client without id or redirect URIs", s.statePath)
		}
		s.clients[c.ID] = &c
	}
	for _, rec := range state.RefreshTokens {
		if rec.Hash == "" || rec.Family == "" {
			return fmt.Errorf("authserver: state file %s is corrupt: refresh token without hash or family", s.statePath)
		}
		if now.Before(rec.Expires) {
			s.refresh[rec.Hash] = &rec
		}
	}
	return nil
}

// save writes the current state. It never fails the request that caused it:
// the in-memory state is still right, and the next save retries.
func (s *Server) save() {
	// saveMu is held across snapshot and write, so two saves cannot write
	// their snapshots in the opposite order they were taken.
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	now := s.now()
	state := stateFile{Version: stateVersion, Clients: []client{}, RefreshTokens: []refreshRecord{}}
	s.mu.Lock()
	for hash, rec := range s.refresh {
		if !now.Before(rec.Expires) {
			delete(s.refresh, hash)
			continue
		}
		state.RefreshTokens = append(state.RefreshTokens, *rec)
	}
	if s.statePath != "" {
		for _, c := range s.clients {
			state.Clients = append(state.Clients, *c)
		}
	}
	s.mu.Unlock()
	if s.statePath == "" {
		return
	}
	// A stable order keeps the file diffable.
	slices.SortFunc(state.Clients, func(a, b client) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(state.RefreshTokens, func(a, b refreshRecord) int { return cmp.Compare(a.Hash, b.Hash) })

	if err := writeStateFile(s.statePath, state); err != nil {
		s.log.Error("save authorization server state", "path", s.statePath, "error", err)
	}
}

// writeStateFile replaces path atomically: a crash leaves either the old
// file or the new one, never a truncated mix.
func writeStateFile(path string, state stateFile) error {
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}
	dir := filepath.Dir(path)
	// CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(dir, ".authserver-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("rename: %w", err)
	}
	// Best effort: makes the rename itself durable where the platform
	// supports syncing a directory.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
