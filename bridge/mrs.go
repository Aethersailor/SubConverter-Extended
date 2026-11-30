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
	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/trie"
)

var errInvalidMrs = errors.New("invalid MRS ruleset")
var errMrsOutputLimit = errors.New("MRS expansion exceeds output limit")

func decodeMrsRuleset(input []byte, ipcidr bool, limit uint64) ([]byte, error) {
	decoder, err := zstd.NewReader(bytes.NewReader(input), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	var header struct {
		Magic        [4]byte
		Behavior     byte
		Count, Extra int64
	}
	if binary.Read(decoder, binary.BigEndian, &header) != nil ||
		string(header.Magic[:]) != "MRS\x01" || header.Behavior > 1 ||
		(header.Behavior == 1) != ipcidr || header.Count <= 0 || header.Extra < 0 {
		return nil, errInvalidMrs
	}
	if _, err = io.CopyN(io.Discard, decoder, header.Extra); err != nil {
		return nil, err
	}
	// Even "::/0\n" needs 32 range bytes. The fixed allowance covers the
	// version byte, three array lengths, and bitmap word rounding.
	bodyLimit := int64(math.MaxInt - 1)
	if limit < uint64(bodyLimit-64)/8 {
		bodyLimit = 64 + int64(limit)*8
	}
	body, err := io.ReadAll(io.LimitReader(decoder, bodyLimit+1))
	if int64(len(body)) > bodyLimit {
		return nil, errMrsOutputLimit
	}
	if err != nil || len(body) == 0 || body[0] != 1 {
		return nil, errInvalidMrs
	}
	if ipcidr {
		return dumpMrsCIDRs(body, limit)
	}
	return dumpMrsDomains(body, limit)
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
	if !okLeaves || !okBitmap || !okLabels || len(data) != 0 ||
		!validMrsDomainTree(leaves, bitmap, labels) {
		return nil, errInvalidMrs
	}
	set, err := trie.ReadDomainSetBin(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	// Foreach emits separate exact and subdomain-only keys. Compact the pair
	// back to "+.domain", as Mihomo's native text exporter does.
	positions := make(map[string]int)
	var keys []string
	var size uint64
	set.Foreach(func(pattern string) bool {
		domain := strings.TrimPrefix(pattern, ".")
		if domain == "" || strings.ContainsAny(domain, "\x00\r\n") {
			err = errInvalidMrs
			return false
		}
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
			err = errMrsOutputLimit
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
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
// one terminates a node. Check the traversal indices and depth before giving
// the frame to the official recursive enumerator.
func validMrsDomainTree(leaves, bitmap, labels []byte) bool {
	nodes := len(labels) + 1
	if (nodes-1)/64 >= len(leaves)/8 {
		return false
	}
	seen, levelEnd, children, depth := 0, 1, 0, 0
	for offset := 0; offset < len(bitmap); offset += 8 {
		word := binary.BigEndian.Uint64(bitmap[offset:])
		for i := 0; i < 64; i++ {
			if word&(uint64(1)<<i) == 0 {
				children++
				if children >= nodes {
					return false
				}
				continue
			}
			seen++
			if seen == levelEnd {
				if seen == children+1 {
					return seen == nodes
				}
				// A DNS name fits in 255 wire bytes, including its root.
				depth++
				if depth > 255 {
					return false
				}
				levelEnd = children + 1
			}
		}
	}
	return false
}
