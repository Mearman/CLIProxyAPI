package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"
)

const postgresAuthSyncBackend = "postgres store"

// SyncAuth brings the local spool in line with the database in one pass. It lists every credential with a digest of its stored content and reads only those whose digest differs from the version this instance last saw. Nothing is deleted unless the whole listing succeeded.
func (s *PostgresStore) SyncAuth(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("postgres store: not initialized")
	}
	s.mu.Lock()
	since := s.mirror.sequence()
	s.mu.Unlock()

	errPass := s.syncAuthPass(ctx, since)
	s.mu.Lock()
	s.mirror.observe(postgresAuthSyncBackend, errPass)
	s.mu.Unlock()
	return errPass
}

func (s *PostgresStore) syncAuthPass(ctx context.Context, since uint64) error {
	if errReady := s.ensureStoreReady(ctx); errReady != nil {
		return errReady
	}
	listed, errList := s.listAuthVersions(ctx)
	if errList != nil {
		return errList
	}
	read := s.readAuthRecord
	if s.readAuthRecordFn != nil {
		read = s.readAuthRecordFn
	}
	present := make(map[string]struct{}, len(listed))
	for relID, version := range listed {
		path, errPath := s.absoluteAuthPath(relID)
		if errPath != nil {
			log.WithError(errPath).Warnf("postgres store: skipping auth %s outside spool", relID)
			continue
		}
		present[relID] = struct{}{}
		s.mu.Lock()
		baseline, known := s.mirror.baseline(relID)
		s.mu.Unlock()
		if known && baseline.version != "" && baseline.version == version {
			continue
		}
		stored, errRead := read(ctx, relID)
		if errRead != nil {
			return fmt.Errorf("postgres store: read auth %s: %w", relID, errRead)
		}
		if stored == nil {
			// Removed since the listing; the next pass sees the removal.
			continue
		}
		s.mu.Lock()
		_, errApply := s.mirror.applyRemote(relID, path, stored.data, stored.etag, since)
		s.mu.Unlock()
		if errApply != nil {
			return fmt.Errorf("postgres store: %w", errApply)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if errRemove := s.mirror.removeVanished(present, since, s.absoluteAuthPath); errRemove != nil {
		return fmt.Errorf("postgres store: %w", errRemove)
	}
	return nil
}

// listAuthVersions returns every stored credential ID with the MD5 digest of its stored text, which changes whenever the content does.
func (s *PostgresStore) listAuthVersions(ctx context.Context) (_ map[string]string, err error) {
	rows, errQuery := s.db.QueryContext(ctx, fmt.Sprintf("SELECT id, md5(content::text) FROM %s", s.fullTableName(s.cfg.AuthTable)))
	if errQuery != nil {
		return nil, fmt.Errorf("postgres store: list auth versions: %w", errQuery)
	}
	defer func() {
		if errClose := rows.Close(); errClose != nil {
			err = errors.Join(err, fmt.Errorf("postgres store: close auth versions: %w", errClose))
		}
	}()
	versions := make(map[string]string)
	for rows.Next() {
		var relID, version string
		if errScan := rows.Scan(&relID, &version); errScan != nil {
			return nil, fmt.Errorf("postgres store: scan auth version: %w", errScan)
		}
		versions[relID] = version
	}
	if errRows := rows.Err(); errRows != nil {
		return nil, fmt.Errorf("postgres store: iterate auth versions: %w", errRows)
	}
	return versions, nil
}

// readAuthRecord returns one stored credential with the digest of its stored text, or nil when no row exists.
func (s *PostgresStore) readAuthRecord(ctx context.Context, relID string) (*remoteConfigVersion, error) {
	var content, version string
	query := fmt.Sprintf("SELECT content, md5(content::text) FROM %s WHERE id = $1", s.fullTableName(s.cfg.AuthTable))
	errQuery := s.db.QueryRowContext(ctx, query, relID).Scan(&content, &version)
	if errors.Is(errQuery, sql.ErrNoRows) {
		return nil, nil
	}
	if errQuery != nil {
		return nil, errQuery
	}
	return &remoteConfigVersion{data: []byte(content), etag: version}, nil
}

// ensureStoreReady completes a start-up that ran from the spool: it creates the schema and adopts the stored config as the baseline for PersistConfig.
func (s *PostgresStore) ensureStoreReady(ctx context.Context) error {
	s.mu.Lock()
	ready := s.storeReady
	s.mu.Unlock()
	if ready {
		return nil
	}
	if errEnsure := s.EnsureSchema(ctx); errEnsure != nil {
		return errEnsure
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if errAdopt := s.configMirror.adopt(ctx, s.configPath, s.readConfigVersion); errAdopt != nil {
		return fmt.Errorf("postgres store: %w", errAdopt)
	}
	s.storeReady = true
	return nil
}
