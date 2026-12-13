package session

import (
	"testing"

	"resigate/core/third_party/minivpn/internal/model"
	"resigate/core/third_party/minivpn/pkg/config"
)

func TestNewManagerInitialKeyID(t *testing.T) {
	for _, want := range []uint8{0, 1, 5, 7} {
		cfg := config.NewConfig(config.WithOpenVPNOptions(&config.OpenVPNOptions{
			InitialKeyID: want,
		}))
		mgr, err := NewManager(cfg)
		if err != nil {
			t.Fatalf("InitialKeyID=%d: NewManager failed: %v", want, err)
		}
		if got := mgr.CurrentKeyID(); got != want {
			t.Fatalf("InitialKeyID=%d: CurrentKeyID=%d", want, got)
		}
		if k, err := mgr.ActiveKey(); err != nil || k == nil {
			t.Fatalf("InitialKeyID=%d: ActiveKey failed: k=%v err=%v", want, k, err)
		}
		hr := mgr.NewHardResetPacket()
		if hr.KeyID != want || hr.ID != 0 || hr.Opcode != model.P_CONTROL_HARD_RESET_CLIENT_V2 {
			t.Fatalf("InitialKeyID=%d: bad hard reset packet: %+v", want, hr)
		}
		raw, err := hr.Bytes()
		if err != nil || len(raw) != 14 || raw[0] != ((7<<3)|want) {
			t.Fatalf("InitialKeyID=%d: unexpected wire reset bytes=%x err=%v", want, raw, err)
		}
		ctrl, err := mgr.NewPacket(model.P_CONTROL_V1, []byte{0x16, 0x03, 0x01})
		if err != nil || ctrl.KeyID != want || ctrl.ID != 1 {
			t.Fatalf("InitialKeyID=%d: bad control packet: %+v err=%v", want, ctrl, err)
		}
	}

	// Out-of-range KeyID values are masked to 3 bits (0..7) safely.
	cfg := config.NewConfig(config.WithOpenVPNOptions(&config.OpenVPNOptions{InitialKeyID: 0xFD}))
	mgr, err := NewManager(cfg)
	if err != nil || mgr.CurrentKeyID() != 5 {
		t.Fatalf("expected masked KeyID=5, got %d err=%v", mgr.CurrentKeyID(), err)
	}
}
