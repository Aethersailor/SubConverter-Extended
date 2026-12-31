package main

/*
#include <stdlib.h>
enum { MRS_OK, MRS_INVALID, MRS_OUTPUT_LIMIT, MRS_DECODE_LIMIT };
*/
import "C"
import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/debug"
	"unsafe"
)

// ConfigureConversionRuntime runs once before preload. Allow the Go heap
// to grow between collections during dedicated-server bursts. Match the
// single conversion lane on routers. Preserve explicit runtime settings.
//
//export ConfigureConversionRuntime
func ConfigureConversionRuntime(dedicated C.int) {
	if dedicated == 0 && os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(1)
	}
	if os.Getenv("GOGC") == "" {
		if dedicated != 0 {
			debug.SetGCPercent(500)
		} else {
			debug.SetGCPercent(50)
		}
	}
}

// ReleaseUnusedMemory forces the embedded Go runtime to return unused heap
// pages after an unusually large subscription parse.
//
//export ReleaseUnusedMemory
func ReleaseUnusedMemory() {
	debug.FreeOSMemory()
}

// ResolveAgeRecipient validates one Age public or secret key and returns a
// canonical public recipient plus a SHA-256 fingerprint. Errors intentionally
// do not include the supplied key.
//
//export ResolveAgeRecipient
func ResolveAgeRecipient(key *C.char) *C.char {
	if key == nil {
		result, _ := json.Marshal(ageRecipientResult{Error: "invalid age key"})
		return C.CString(string(result))
	}

	resolved, err := resolveAgeRecipient(C.GoString(key))
	if err != nil {
		resolved = ageRecipientResult{Error: err.Error()}
	}
	result, _ := json.Marshal(resolved)
	return C.CString(string(result))
}

// EncryptAgeArmored encrypts a successful configuration response using the
// resolved public recipient. The OK/ERROR prefix keeps the C boundary simple;
// valid armored output can never be confused with an error.
//
//export EncryptAgeArmored
func EncryptAgeArmored(data *C.char, recipient *C.char) *C.char {
	if data == nil || recipient == nil {
		return C.CString("ERROR\ninvalid age encryption input")
	}

	encrypted, err := encryptAgeArmored(C.GoString(data), C.GoString(recipient))
	if err != nil {
		return C.CString("ERROR\n" + err.Error())
	}
	return C.CString("OK\n" + encrypted)
}

// ConvertSubscription parses native Mihomo provider YAML or URI subscriptions.
//
//export ConvertSubscription
func ConvertSubscription(data *C.char) *C.char {
	if data == nil {
		return C.CString(`{"error": "null input"}`)
	}

	// Convert C string to Go string
	subscription := C.GoString(data)

	proxies, err := parseSubscriptionWithMihomo(subscription)
	if err != nil {
		errJSON, _ := json.Marshal(map[string]string{
			"error": err.Error(),
		})
		return C.CString(string(errJSON))
	}

	// Marshal result to JSON
	result, err := json.Marshal(proxies)
	if err != nil {
		errJSON, _ := json.Marshal(map[string]string{
			"error": "failed to marshal result: " + err.Error(),
		})
		return C.CString(string(errJSON))
	}

	return C.CString(string(result))
}

//export DecodeMrsRuleset
func DecodeMrsRuleset(data *C.char, size C.size_t, ipcidr C.int, limit C.size_t, result **C.char, resultSize *C.size_t) C.int {
	status := DecodeMrsRulesetWithBudget(data, size, ipcidr, min(limit, defaultMrsDecodeBytes), defaultMrsDecodeBytes, result, resultSize)
	if status == C.MRS_DECODE_LIMIT {
		return C.MRS_OUTPUT_LIMIT
	}
	return status
}

//export DecodeMrsRulesetWithBudget
func DecodeMrsRulesetWithBudget(data *C.char, size C.size_t, ipcidr C.int, textLimit, decodeLimit C.size_t, result **C.char, resultSize *C.size_t) C.int {
	if data == nil || uint64(size) > uint64(^uint(0)>>1) {
		return C.MRS_INVALID
	}
	// The Rust owner keeps this binary buffer alive for the synchronous call.
	input := unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size))
	text, err := decodeMrsRulesetWithBudget(input, ipcidr != 0, uint64(textLimit), uint64(decodeLimit))
	if err == errMrsOutputLimit {
		return C.MRS_OUTPUT_LIMIT
	}
	if err == errMrsDecodeLimit {
		return C.MRS_DECODE_LIMIT
	}
	if err != nil {
		return C.MRS_INVALID
	}
	*result = (*C.char)(C.CBytes(text))
	*resultSize = C.size_t(len(text))
	return C.MRS_OK
}

// FreeString releases a bridge allocation once the caller has consumed it.
//
//export FreeString
func FreeString(s *C.char) {
	C.free(unsafe.Pointer(s))
}

func main() {
	// Required for buildmode=c-archive
}
