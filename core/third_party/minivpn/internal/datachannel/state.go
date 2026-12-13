package datachannel

import (
	"hash"
	"math"
	"sync"

	"resigate/core/third_party/minivpn/internal/model"
)

// keySlot holds the different local and remote keys.
type keySlot [64]byte

// dataChannelState is the state of the data channel.
type dataChannelState struct {
	dataCipher dataCipher

	// outgoing and incoming nomenclature is probably more adequate here.
	hmacLocal       hash.Hash
	hmacRemote      hash.Hash
	cipherKeyLocal  keySlot
	cipherKeyRemote keySlot
	hmacKeyLocal    keySlot
	hmacKeyRemote   keySlot

	// TODO(ainghazal): we need to keep a local packetID too. It should be separated from the control channel.
	// TODO: move this to sessionManager perhaps?
	remotePacketID model.PacketID
	replayHighest  uint32
	replayBitmap   uint64
	keysReady      bool

	hash func() hash.Hash
	mu   sync.Mutex

	// not used at the moment, paving the way for key rotation.
	// keyID           int
}

// AcceptRemotePacketID enforces a 64-packet sliding-window replay filter for both
// AEAD and non-AEAD data packets, tolerating routine UDP packet reordering on LTE/Wi-Fi
// while rejecting duplicates, zero IDs, and replays older than the window.
func (dcs *dataChannelState) AcceptRemotePacketID(id model.PacketID) error {
	pid := uint32(id)
	if pid == 0 {
		return ErrReplayAttack
	}
	dcs.mu.Lock()
	defer dcs.mu.Unlock()
	if dcs.replayHighest == math.MaxUint32 {
		return ErrExpiredKey
	}
	if dcs.replayHighest == 0 {
		dcs.replayHighest = pid
		dcs.replayBitmap = 1
		dcs.remotePacketID = id
		return nil
	}
	if pid > dcs.replayHighest {
		diff := pid - dcs.replayHighest
		if diff >= 64 {
			dcs.replayBitmap = 1
		} else {
			dcs.replayBitmap = (dcs.replayBitmap << diff) | 1
		}
		dcs.replayHighest = pid
		dcs.remotePacketID = id
		return nil
	}
	diff := dcs.replayHighest - pid
	if diff >= 64 {
		return ErrReplayAttack
	}
	bit := uint64(1) << diff
	if (dcs.replayBitmap & bit) != 0 {
		return ErrReplayAttack
	}
	dcs.replayBitmap |= bit
	return nil
}

// KeysReady reports whether setupKeys has initialized session keys.
func (dcs *dataChannelState) KeysReady() bool {
	dcs.mu.Lock()
	ready := dcs.keysReady
	dcs.mu.Unlock()
	return ready
}

// SetRemotePacketID stores the passed packetID internally.
func (dcs *dataChannelState) SetRemotePacketID(id model.PacketID) {
	dcs.mu.Lock()
	defer dcs.mu.Unlock()
	dcs.remotePacketID = model.PacketID(id)
}

// RemotePacketID returns the last known remote packetID. It returns an error
// if the stored packet id has reached the maximum capacity of the packetID
// type.
func (dcs *dataChannelState) RemotePacketID() (model.PacketID, error) {
	dcs.mu.Lock()
	defer dcs.mu.Unlock()
	pid := dcs.remotePacketID
	if pid == math.MaxUint32 {
		// we reached the max packetID, increment will overflow
		return 0, ErrExpiredKey
	}
	return pid, nil
}
