package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/cidr"
)

var errInvalidMrs = errors.New("invalid MRS ruleset")
var errMrsOutputLimit = errors.New("MRS expansion exceeds output limit")
var errMrsDecodeLimit = errors.New("MRS exceeds decoder memory budget")

// Standalone bridge callers do not supply the service's measured memory budget.
const defaultMrsDecodeBytes = 64 << 20

func decodeMrsRulesetWithBudget(input []byte, ipcidr bool, textLimit, decodeLimit uint64) ([]byte, error) {
	decodeLimit = min(decodeLimit, uint64(math.MaxInt-1))
	if decodeLimit == 0 {
		return nil, errMrsDecodeLimit
	}
	decoder, err := zstd.NewReader(bytes.NewReader(input),
		zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(max(decodeLimit, zstd.MinWindowSize)))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	// The zstd streaming option bounds the window. The reader bounds the
	// entire serialized MRS across frames, including its extension field.
	plain := &io.LimitedReader{R: decoder, N: int64(decodeLimit) + 1}
	var header [21]byte
	if _, err := io.ReadFull(plain, header[:]); err != nil {
		return nil, mrsReadError(plain, err)
	}
	count := int64(binary.BigEndian.Uint64(header[5:13]))
	extra := int64(binary.BigEndian.Uint64(header[13:]))
	if string(header[:4]) != "MRS\x01" || header[4] > 1 ||
		(header[4] == 1) != ipcidr || count <= 0 || extra < 0 {
		return nil, errInvalidMrs
	}
	if extra >= plain.N {
		return nil, errMrsDecodeLimit
	}
	if extra != 0 {
		if _, err := io.CopyN(io.Discard, plain, extra); err != nil {
			return nil, mrsReadError(plain, err)
		}
	}
	body, err := io.ReadAll(plain)
	if err != nil || plain.N == 0 {
		return nil, mrsReadError(plain, err)
	}
	if len(body) == 0 || body[0] != 1 {
		return nil, errInvalidMrs
	}
	if ipcidr {
		return dumpMrsCIDRs(body, textLimit)
	}
	return dumpMrsDomains(body, textLimit)
}

func mrsReadError(plain *io.LimitedReader, err error) error {
	if plain.N == 0 || errors.Is(err, zstd.ErrDecoderSizeExceeded) ||
		errors.Is(err, zstd.ErrWindowSizeExceeded) {
		return errMrsDecodeLimit
	}
	return errInvalidMrs
}

// Mihomo allocates each array from its declared count before reading it.
// Check that its entries are present in the decoded frame first.
func takeMrsArray(data *[]byte, width int) ([]byte, bool) {
	if len(*data) < 8 {
		return nil, false
	}
	count := binary.BigEndian.Uint64((*data)[:8])
	tail := (*data)[8:]
	if count == 0 || count > uint64(len(tail)/width) {
		return nil, false
	}
	size := int(count) * width
	*data = tail[size:]
	return tail[:size], true
}

func dumpMrsCIDRs(body []byte, limit uint64) ([]byte, error) {
	data := body[1:]
	if _, ok := takeMrsArray(&data, 32); !ok || len(data) != 0 {
		return nil, errInvalidMrs
	}
	set, err := cidr.ReadIpCidrSet(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	var output []byte
	for _, r := range set.ToIPSet().Ranges() {
		if !r.IsValid() {
			return nil, errInvalidMrs
		}
		for _, prefix := range r.Prefixes() {
			line := prefix.String()
			if uint64(len(line)+1) > limit-uint64(len(output)) {
				return nil, errMrsOutputLimit
			}
			output = append(output, line...)
			output = append(output, '\n')
		}
	}
	return output, nil
}

func dumpMrsDomains(body []byte, limit uint64) ([]byte, error) {
	data := body[1:]
	leaves, okLeaves := takeMrsArray(&data, 8)
	bitmap, okBitmap := takeMrsArray(&data, 8)
	labels, okLabels := takeMrsArray(&data, 1)
	if !okLeaves || !okBitmap || !okLabels || len(data) != 0 {
		return nil, errInvalidMrs
	}
	if uint64(len(labels)) > math.MaxUint32 {
		return nil, errMrsDecodeLimit
	}
	parents := mrsDomainParents(leaves, bitmap, labels)
	if parents == nil {
		return nil, errInvalidMrs
	}
	positions := make(map[string]int)
	var keys []string
	var size uint64
	var path []byte
	// Only terminal nodes produce text. Walking their parents avoids a Go
	// call frame per input label and retains Mihomo's rune reversal semantics.
	for node := 0; node <= len(labels); node++ {
		leafWord := binary.BigEndian.Uint64(leaves[(node/64)*8:])
		if leafWord&(uint64(1)<<(node%64)) == 0 {
			continue
		}
		path = path[:0]
		var high byte
		for child := node; child != 0; child = int(parents[child-1]) {
			label := labels[child-1]
			path = append(path, label)
			high |= label
		}
		key := bytes.TrimPrefix(path, []byte("+"))
		var pattern string
		if high < 0x80 {
			pattern = string(key)
		} else {
			slices.Reverse(key)
			pattern = utils.Reverse(string(key))
		}
		domain := strings.TrimPrefix(pattern, ".")
		if domain == "" || strings.ContainsAny(domain, "\x00\r\n") {
			return nil, errInvalidMrs
		}
		// Mihomo emits exact and subdomain-only keys separately.
		if index, found := positions[domain]; found {
			size -= uint64(len(keys[index]))
			keys[index] = "+." + domain
			size += uint64(len(keys[index]))
		} else {
			positions[domain] = len(keys)
			keys = append(keys, pattern)
			size += uint64(len(pattern)) + 1
		}
		if size > limit || size > math.MaxInt {
			return nil, errMrsOutputLimit
		}
	}
	if len(keys) == 0 {
		return nil, errInvalidMrs
	}
	slices.Sort(keys)
	output := make([]byte, 0, int(size))
	for _, key := range keys {
		output = append(output, key...)
		output = append(output, '\n')
	}
	return output, nil
}

// In Mihomo's level-order trie each zero introduces one child label and each
// one terminates a node. The tree ends when every discovered node is visited.
func mrsDomainParents(leaves, bitmap, labels []byte) []uint32 {
	nodes := len(labels) + 1
	if (nodes-1)/64 >= len(leaves)/8 || uint64(len(bitmap))*8 < 2*uint64(len(labels))+1 {
		return nil
	}
	parents := make([]uint32, len(labels))
	seen, children := 0, 0
	for offset := 0; offset < len(bitmap); offset += 8 {
		word := binary.BigEndian.Uint64(bitmap[offset:])
		for i := 0; i < 64; i++ {
			if word&(uint64(1)<<i) == 0 {
				if children >= len(labels) {
					return nil
				}
				parents[children] = uint32(seen)
				children++
				continue
			}
			seen++
			if seen == children+1 {
				if seen == nodes {
					return parents
				}
				return nil
			}
		}
	}
	return nil
}
