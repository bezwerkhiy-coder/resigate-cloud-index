package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"runtime/debug"
	"sync"
	"time"
	"unsafe"

	"resigate/core/internal/catalog"
	"resigate/core/internal/engine"
	"resigate/core/internal/tvremote"
)

func applyAndroidMemoryLimit(lowRAM bool, maxSlots int) {
	if lowRAM {
		// Low-RAM Android TV (<= 2 GB): scale Go soft heap cap with user-selected pool size
		// so 8-slot max mode avoids GC thrashing while still protecting video decoder buffers.
		switch {
		case maxSlots >= 7:
			debug.SetMemoryLimit(80 << 20)
		case maxSlots >= 5:
			debug.SetMemoryLimit(72 << 20)
		default:
			debug.SetMemoryLimit(56 << 20)
		}
		return
	}
	debug.SetMemoryLimit(112 << 20)
}

func init() {
	// Cap Go soft heap memory limit on Android c-shared so streaming buffers stay lively
	// while avoiding LMK kills under heavy 4K YouTube/multi-slot concurrency.
	applyAndroidMemoryLimit(false, 6)
}

var (
	globalMu     sync.Mutex
	globalEngine = engine.New()
	globalTVSrv  = tvremote.New(globalEngine)
)

func okJSON(extra map[string]any) *C.char {
	if extra == nil {
		extra = map[string]any{}
	}
	extra["ok"] = true
	b, _ := json.Marshal(extra)
	return C.CString(string(b))
}

func errJSON(err error) *C.char {
	msg := "unknown error"
	if err != nil {
		msg = err.Error()
	}
	b, _ := json.Marshal(map[string]any{"ok": false, "error": msg})
	return C.CString(string(b))
}

//export RG_Start
func RG_Start(configJSON *C.char) *C.char {
	globalMu.Lock()
	defer globalMu.Unlock()

	cfg := engine.DefaultConfig()
	if configJSON != nil {
		raw := C.GoString(configJSON)
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
				return errJSON(err)
			}
		}
	}
	applyAndroidMemoryLimit(cfg.LowRAMMode, cfg.MaxSlots)
	if err := globalEngine.Start(cfg); err != nil {
		return errJSON(err)
	}
	if cfg.TVRemoteEnabled {
		_, _ = globalTVSrv.Start(cfg.TVRemotePort)
	} else {
		globalTVSrv.Stop()
	}
	return okJSON(nil)
}

//export RG_Stop
func RG_Stop() {
	globalMu.Lock()
	defer globalMu.Unlock()
	globalTVSrv.Stop()
	globalEngine.Stop()
}

//export RG_AttachTun
func RG_AttachTun(tunFD C.int, mtu C.int) *C.char {
	if err := globalEngine.AttachTun(int(tunFD), int(mtu)); err != nil {
		return errJSON(err)
	}
	return okJSON(nil)
}

//export RG_DetachTun
func RG_DetachTun() {
	globalEngine.DetachTun()
}

//export RG_UpdateConfig
func RG_UpdateConfig(configJSON *C.char) *C.char {
	globalMu.Lock()
	defer globalMu.Unlock()

	cfg := globalEngine.GetConfig()
	if configJSON != nil {
		raw := C.GoString(configJSON)
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
				return errJSON(err)
			}
		}
	}
	applyAndroidMemoryLimit(cfg.LowRAMMode, cfg.MaxSlots)
	if err := globalEngine.UpdateConfig(cfg); err != nil {
		return errJSON(err)
	}
	if cfg.TVRemoteEnabled {
		_, _ = globalTVSrv.Start(cfg.TVRemotePort)
	} else {
		globalTVSrv.Stop()
	}
	return okJSON(nil)
}

//export RG_TriggerScan
func RG_TriggerScan() {
	go globalEngine.TriggerScan()
}

//export RG_RefreshSubscriptions
func RG_RefreshSubscriptions() {
	go globalEngine.RefreshSubscriptions()
}

//export RG_RotateSlot
func RG_RotateSlot() *C.char {
	idx, err := globalEngine.RotateSlot()
	if err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]any{"primarySlot": idx})
}

//export RG_SelectSlot
func RG_SelectSlot(slotIdx C.int) *C.char {
	if err := globalEngine.SelectSlot(int(slotIdx)); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]any{"primarySlot": int(slotIdx)})
}

//export RG_ConnectNode
func RG_ConnectNode(nodeID *C.char) *C.char {
	id := ""
	if nodeID != nil {
		id = C.GoString(nodeID)
	}
	if err := globalEngine.ConnectProbedNode(id); err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]any{"nodeId": id})
}

//export RG_BlacklistCurrent
func RG_BlacklistCurrent(reason *C.char, ttlSeconds C.longlong) *C.char {
	r := "blacklisted"
	if reason != nil {
		r = C.GoString(reason)
	}
	ttl := time.Duration(ttlSeconds) * time.Second
	ip, err := globalEngine.BlacklistCurrentNode(r, ttl)
	if err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]any{"blacklistedIp": ip})
}

//export RG_RemoveBlacklist
func RG_RemoveBlacklist(ip *C.char) {
	if ip != nil {
		globalEngine.RemoveBlacklist(C.GoString(ip))
	}
}

//export RG_GetSnapshotJSON
func RG_GetSnapshotJSON() *C.char {
	snap := globalEngine.Snapshot()
	b, _ := json.Marshal(snap)
	return C.CString(string(b))
}

//export RG_GetNotificationSummaryJSON
func RG_GetNotificationSummaryJSON() *C.char {
	sum := globalEngine.NotificationSummary()
	b, _ := json.Marshal(sum)
	return C.CString(string(b))
}

//export RG_RunLeakTestJSON
func RG_RunLeakTestJSON() *C.char {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res := globalEngine.RunLeakTest(ctx)
	b, _ := json.Marshal(res)
	return C.CString(string(b))
}

//export RG_RunSpeedTestJSON
func RG_RunSpeedTestJSON() *C.char {
	ctx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
	defer cancel()
	results := globalEngine.RunSpeedTest(ctx)
	b, _ := json.Marshal(map[string]any{"ok": true, "results": results})
	return C.CString(string(b))
}

//export RG_NotifyNetworkChanged
func RG_NotifyNetworkChanged(networkType *C.char) {
	nt := "other"
	if networkType != nil {
		nt = C.GoString(networkType)
	}
	globalEngine.NotifyNetworkChanged(nt)
}

//export RG_SetPowerState
func RG_SetPowerState(profile *C.char, screenOn C.int) {
	prof := "wifi"
	if profile != nil {
		prof = C.GoString(profile)
	}
	globalEngine.SetPowerState(prof, screenOn != 0)
}

//export RG_NotifyWakeup
func RG_NotifyWakeup() {
	globalEngine.NotifyWakeup()
}

//export RG_SetDeviceOnline
func RG_SetDeviceOnline(online C.int) {
	globalEngine.SetDeviceOnline(online != 0)
}

//export RG_ForceYouTubeHunt
func RG_ForceYouTubeHunt() {
	go globalEngine.ForceYouTubeHunt()
}

//export RG_RotateIdentityJSON
func RG_RotateIdentityJSON() *C.char {
	desc, err := globalEngine.RotateIdentity()
	if err != nil {
		return errJSON(err)
	}
	return okJSON(map[string]any{"identity": desc})
}

//export RG_RunBlockCheckJSON
func RG_RunBlockCheckJSON() *C.char {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rep := globalEngine.RunBlockCheck(ctx)
	b, _ := json.Marshal(rep)
	return C.CString(string(b))
}

//export RG_GetRUBypassConfigJSON
func RG_GetRUBypassConfigJSON() *C.char {
	cfg := catalog.GetActiveRUBypassConfig()
	b, _ := json.Marshal(cfg)
	return C.CString(string(b))
}

//export RG_ExportDiagnosticsJSON
func RG_ExportDiagnosticsJSON() *C.char {
	diag := globalEngine.ExportSanitizedDiagnostics()
	b, _ := json.Marshal(diag)
	return C.CString(string(b))
}

//export RG_StartTurboDownload
func RG_StartTurboDownload(urlC *C.char, destDirC *C.char) *C.char {
	var rawURL, destDir string
	if urlC != nil {
		rawURL = C.GoString(urlC)
	}
	if destDirC != nil {
		destDir = C.GoString(destDirC)
	}
	if err := globalEngine.StartTurboDownload(rawURL, destDir); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export RG_CancelTurboDownload
func RG_CancelTurboDownload() {
	globalEngine.CancelTurboDownload()
}

//export RG_GetDownloadStateJSON
func RG_GetDownloadStateJSON() *C.char {
	st := globalEngine.DownloadState()
	b, _ := json.Marshal(st)
	return C.CString(string(b))
}

//export RG_FreeString
func RG_FreeString(ptr *C.char) {
	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

func main() {}
