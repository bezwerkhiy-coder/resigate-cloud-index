//go:build android

package engine

/*
#cgo LDFLAGS: -llog
#include <stdlib.h>
#include <android/log.h>

static void rg_android_log(int prio, const char* tag, const char* msg) {
	__android_log_write(prio, tag, msg);
}
*/
import "C"
import "unsafe"

func emitPlatformLog(level, component, msg string) {
	prio := C.int(4) // ANDROID_LOG_INFO
	switch level {
	case "ERROR":
		prio = 6 // ANDROID_LOG_ERROR
	case "WARN":
		prio = 5 // ANDROID_LOG_WARN
	}
	line := "[" + component + "] " + msg
	cTag := C.CString("ResiGateCore")
	cMsg := C.CString(line)
	C.rg_android_log(prio, cTag, cMsg)
	C.free(unsafe.Pointer(cTag))
	C.free(unsafe.Pointer(cMsg))
}
