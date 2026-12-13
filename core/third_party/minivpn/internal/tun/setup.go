package tun

import (
	"resigate/core/third_party/minivpn/internal/controlchannel"
	"resigate/core/third_party/minivpn/internal/datachannel"
	"resigate/core/third_party/minivpn/internal/model"
	"resigate/core/third_party/minivpn/internal/networkio"
	"resigate/core/third_party/minivpn/internal/packetmuxer"
	"resigate/core/third_party/minivpn/internal/reliabletransport"
	"resigate/core/third_party/minivpn/internal/runtimex"
	"resigate/core/third_party/minivpn/internal/session"
	"resigate/core/third_party/minivpn/internal/tlssession"
	"resigate/core/third_party/minivpn/internal/workers"
	"resigate/core/third_party/minivpn/pkg/config"
)

// connectChannel connects an existing channel (a "signal" in Qt terminology)
// to a nil pointer to channel (a "slot" in Qt terminology).
func connectChannel[T any](signal chan T, slot **chan T) {
	runtimex.Assert(signal != nil, "signal is nil")
	runtimex.Assert(slot == nil || *slot == nil, "slot or *slot aren't nil")
	*slot = &signal
}

// startWorkers starts all the workers.  See the [ARCHITECTURE]
// file for more information about the workers.
//
// [ARCHITECTURE]: https://resigate/core/third_party/minivpn/blob/main/ARCHITECTURE.md
func startWorkers(config *config.Config, conn networkio.FramingConn,
	sessionManager *session.Manager, tunDevice *TUN) *workers.Manager {

	// create a workers manager
	workersManager := workers.NewManager(config.Logger())

	// create the networkio service with buffered channels for high-throughput video streaming.
	nio := &networkio.Service{
		MuxerToNetwork: make(chan []byte, 256),
		NetworkToMuxer: nil,
	}

	// create the packetmuxer service.
	muxer := &packetmuxer.Service{
		MuxerToReliable:      nil,
		MuxerToData:          nil,
		NotifyTLS:            nil,
		HardReset:            make(chan any, 1),
		DataOrControlToMuxer: make(chan *model.Packet, 256),
		MuxerToNetwork:       nil,
		NetworkToMuxer:       make(chan []byte, 256),
	}

	// connect networkio and packetmuxer
	connectChannel(nio.MuxerToNetwork, &muxer.MuxerToNetwork)
	connectChannel(muxer.NetworkToMuxer, &nio.NetworkToMuxer)

	// create the datachannel service.
	datach := &datachannel.Service{
		MuxerToData:          make(chan *model.Packet, 256),
		DataOrControlToMuxer: nil,
		KeyReady:             make(chan *session.DataChannelKey, 1),
		TUNToData:            tunDevice.tunDown,
		DataToTUN:            tunDevice.tunUp,
	}

	// connect the packetmuxer and the datachannel
	connectChannel(datach.MuxerToData, &muxer.MuxerToData)
	connectChannel(muxer.DataOrControlToMuxer, &datach.DataOrControlToMuxer)

	// create the reliabletransport service.
	rel := &reliabletransport.Service{
		DataOrControlToMuxer: nil,
		ControlToReliable:    make(chan *model.Packet),
		MuxerToReliable:      make(chan *model.Packet),
		ReliableToControl:    nil,
	}

	// connect reliable service and packetmuxer.
	connectChannel(rel.MuxerToReliable, &muxer.MuxerToReliable)
	connectChannel(muxer.DataOrControlToMuxer, &rel.DataOrControlToMuxer)

	// create the controlchannel service.
	ctrl := &controlchannel.Service{
		NotifyTLS:            nil,
		ControlToReliable:    nil,
		ReliableToControl:    make(chan *model.Packet),
		TLSRecordToControl:   make(chan []byte),
		TLSRecordFromControl: nil,
	}

	// connect the reliable service and the controlchannel service
	connectChannel(rel.ControlToReliable, &ctrl.ControlToReliable)
	connectChannel(ctrl.ReliableToControl, &rel.ReliableToControl)

	// create the tlssession service
	tlsx := &tlssession.Service{
		NotifyTLS:     make(chan *model.Notification, 1),
		KeyUp:         nil,
		TLSRecordUp:   make(chan []byte),
		TLSRecordDown: nil,
	}

	// connect the tlsstate service and the controlchannel service
	connectChannel(tlsx.NotifyTLS, &ctrl.NotifyTLS)
	connectChannel(tlsx.TLSRecordUp, &ctrl.TLSRecordFromControl)
	connectChannel(ctrl.TLSRecordToControl, &tlsx.TLSRecordDown)

	// connect tlsstate service and the datachannel service
	connectChannel(datach.KeyReady, &tlsx.KeyUp)

	// connect the muxer and the tlsstate service
	connectChannel(tlsx.NotifyTLS, &muxer.NotifyTLS)

	// start all the workers
	nio.StartWorkers(config, workersManager, conn)
	muxer.StartWorkers(config, workersManager, sessionManager)
	rel.StartWorkers(config, workersManager, sessionManager)
	ctrl.StartWorkers(config, workersManager, sessionManager)
	datach.StartWorkers(config, workersManager, sessionManager)
	tlsx.StartWorkers(config, workersManager, sessionManager)

	// tell the packetmuxer that it should handshake ASAP
	muxer.HardReset <- true

	return workersManager
}
