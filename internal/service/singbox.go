package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"openwrt-parser-go/internal/domain"
	"openwrt-parser-go/internal/openwrt"
)

const MaxSingBoxConfigSize int64 = 1024 * 1024

type SingBoxStore interface {
	SettingsStore
	ListSingBoxBlocked(ctx context.Context, find string) ([]domain.SingBoxBlockedDestination, error)
	GetSingBoxBlockedByID(ctx context.Context, id int64) (domain.SingBoxBlockedDestination, bool, error)
	UpsertSingBoxBlocked(ctx context.Context, destination, kind string, enabled bool, comment string) (domain.SingBoxBlockedDestination, error)
	UpdateSingBoxBlocked(ctx context.Context, id int64, enabled bool, comment *string) (domain.SingBoxBlockedDestination, error)
	DeleteSingBoxBlocked(ctx context.Context, id int64) error
	DeleteSingBoxBlockedByDestination(ctx context.Context, destination string) error
}

type SingBoxService struct {
	openwrt *openwrt.Client
	store   SingBoxStore
	blockMu sync.Mutex
}

func NewSingBoxService(client *openwrt.Client, stores ...SingBoxStore) *SingBoxService {
	var store SingBoxStore
	if len(stores) > 0 {
		store = stores[0]
	}
	return &SingBoxService{openwrt: client, store: store}
}

func (s *SingBoxService) Status(ctx context.Context) (openwrt.SingBoxStatus, error) {
	return s.openwrt.SingBoxStatus(ctx)
}

func (s *SingBoxService) Install(ctx context.Context, contents []byte) (openwrt.SingBoxStatus, error) {
	if len(contents) == 0 {
		return openwrt.SingBoxStatus{}, errors.New("configuration file is empty")
	}
	if int64(len(contents)) > MaxSingBoxConfigSize {
		return openwrt.SingBoxStatus{}, fmt.Errorf("configuration file exceeds %d bytes", MaxSingBoxConfigSize)
	}

	decoder := json.NewDecoder(bytes.NewReader(contents))
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		return openwrt.SingBoxStatus{}, fmt.Errorf("invalid JSON: %w", err)
	}
	if root == nil {
		return openwrt.SingBoxStatus{}, errors.New("sing-box configuration must be a JSON object")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return openwrt.SingBoxStatus{}, errors.New("configuration contains more than one JSON value")
		}
		return openwrt.SingBoxStatus{}, fmt.Errorf("invalid JSON: %w", err)
	}

	s.blockMu.Lock()
	defer s.blockMu.Unlock()

	enabledBlocked := s.enabledBlocked(ctx)
	if len(enabledBlocked) == 0 {
		status, err := s.openwrt.InstallSingBoxConfig(ctx, contents)
		if err != nil {
			return openwrt.SingBoxStatus{}, err
		}
		s.clearBaseConfigCache(ctx)
		return status, nil
	}

	patched, err := PatchSingBoxConfigWithBlocks(contents, enabledBlocked, false)
	if err != nil {
		return openwrt.SingBoxStatus{}, err
	}

	status, err := s.openwrt.InstallSingBoxConfig(ctx, patched)
	if err != nil && isUnknownActionFieldErr(err) {
		patched, err = PatchSingBoxConfigWithBlocks(contents, enabledBlocked, true)
		if err != nil {
			return openwrt.SingBoxStatus{}, err
		}
		status, err = s.openwrt.InstallSingBoxConfig(ctx, patched)
	}
	if err != nil {
		return openwrt.SingBoxStatus{}, err
	}

	// If the apply helper (e.g. lan-mode-vpn-setup) rewrote config.json on disk,
	// re-inject the blocked destinations into the resulting config and reload.
	if live, ok, readErr := s.openwrt.ReadSingBoxConfig(ctx); readErr == nil && ok {
		if sha256Hex(live) != sha256Hex(patched) {
			if reStatus, reErr := s.applyBlocksToBaseLocked(ctx, live, enabledBlocked); reErr == nil {
				return reStatus, nil
			}
		}
	}

	s.saveBaseConfigCache(ctx, contents, patched)
	return status, nil
}
