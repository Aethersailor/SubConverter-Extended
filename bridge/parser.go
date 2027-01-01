package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/common/convert"
	"github.com/metacubex/mihomo/common/yaml"
)

type proxySchema struct {
	Proxies []map[string]any `yaml:"proxies"`
}

// A list of unindented URI scalars cannot be a native provider mapping.
// Leave comments, YAML separators and ambiguous input to the YAML parser.
func plainLinks(text string) bool {
	found := false
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		scheme, _, ok := strings.Cut(line, "://")
		if !ok || scheme == "" || strings.HasSuffix(line, ":") ||
			strings.ContainsAny(line, " \t\r\u0085\u2028\u2029") {
			return false
		}
		for i := 0; i < len(scheme); i++ {
			c := scheme[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
				return false
			}
		}
		found = true
	}
	return found
}

func parseSubscriptionWithMihomo(subscription string) ([]map[string]any, error) {
	schema := &proxySchema{}
	fromURI := plainLinks(subscription)
	var err error
	if !fromURI {
		buf := []byte(subscription)
		err = yaml.Unmarshal(buf, schema)
		if err != nil {
			subscription = string(decodeSubscriptionEnvelope(buf))
			fromURI = true
		}
	}
	if fromURI {
		links := expandMieruStandardSubscription(subscription)
		prepared := preprocessSubscription(links)
		proxies, convertErr := convert.ConvertsV2Ray([]byte(prepared))
		if convertErr != nil {
			if err == nil {
				err = yaml.Unmarshal([]byte(subscription), schema)
			}
			return nil, fmt.Errorf("%w, %w", err, convertErr)
		}
		restoreEmptyNames(prepared, proxies)
		schema.Proxies = proxies
	}

	if schema.Proxies == nil {
		return nil, errors.New("file must have a `proxies` field")
	}

	proxies := make([]map[string]any, 0, len(schema.Proxies))
	names := make(map[string]struct{}, len(schema.Proxies))
	for index, mapping := range schema.Proxies {
		name, ok := mapping["name"].(string)
		if !ok || name == "" && !fromURI {
			if fromURI {
				continue
			}
			return nil, fmt.Errorf("proxy %d error: missing name", index)
		}
		if _, exists := names[name]; exists {
			continue
		}

		normalizeProxyServer(mapping)
		if err := validateProxyMapping(mapping); err != nil {
			// URI subscriptions tolerate malformed individual links. Keep native
			// provider YAML strict so configuration errors remain visible.
			if fromURI {
				continue
			}
			return nil, fmt.Errorf("proxy %d error: %w", index, err)
		}

		// Only this bridge may set private metadata. The exporter reserves
		// explicit names across all sources before assigning generated ones.
		delete(mapping, "_sce")
		if name == "" {
			generated, ok := defaultURIName(mapping)
			if !ok {
				continue
			}
			mapping["name"] = generated
			mapping["_sce"] = map[string]bool{"generated_name": true}
		} else {
			names[name] = struct{}{}
		}
		proxies = append(proxies, mapping)
	}

	if len(proxies) == 0 {
		return nil, errors.New("file doesn't have any proxy")
	}
	return proxies, nil
}

// Mihomo shares one name counter across protocols and changes repeated empty
// names to "-01", "-02", etc. These can also be explicit labels. Only for
// ambiguous batches, ask the same parser for the names before deduplication.
func restoreEmptyNames(links string, proxies []map[string]any) {
	if !strings.Contains(links, "\n") {
		return
	}
	last := -1
	for i, proxy := range proxies {
		name, _ := proxy["name"].(string)
		if len(name) >= 3 && name[0] == '-' && strings.Trim(name[1:], "0123456789") == "" {
			last = i
		}
	}
	index := 0
	for line := range strings.SplitSeq(links, "\n") {
		if index > last {
			break
		}
		if !strings.Contains(line, "://") {
			continue
		}
		items, _ := convert.ConvertsV2Ray([]byte(line))
		for _, item := range items {
			if index > last {
				return
			}
			if item["name"] == "" {
				proxies[index]["name"] = ""
			}
			index++
		}
	}
}

func defaultURIName(proxy map[string]any) (string, bool) {
	server, ok := proxy["server"].(string)
	if !ok || isEmptyRequiredValue(proxy["port"]) {
		return "", false
	}
	present := func(key string) bool { return !isEmptyRequiredValue(proxy[key]) }
	var valid bool
	switch proxy["type"] {
	case "vmess", "vless":
		valid = present("uuid")
	case "ss", "ssr":
		valid = present("cipher") && present("password")
	case "trojan":
		valid = present("password")
	case "hysteria2":
		realm, _ := proxy["realm-opts"].(map[string]any)
		valid = present("password") || !isEmptyRequiredValue(realm["token"])
	case "tuic":
		valid = present("token") || present("uuid") && present("password")
	case "hysteria":
		valid = true
	}
	return net.JoinHostPort(server, fmt.Sprint(proxy["port"])), valid
}

func decodeSubscriptionEnvelope(buf []byte) []byte {
	// Plaintext links cannot be a Base64 envelope. Avoid allocating a decode
	// buffer for them, including lists with comments before the first link.
	if bytes.Contains(buf, []byte("://")) {
		return buf
	}
	encoding := base64.RawStdEncoding
	if bytes.ContainsAny(buf, "-_") {
		encoding = base64.RawURLEncoding
	}
	if bytes.HasSuffix(bytes.TrimRight(buf, "\r\n"), []byte("=")) {
		encoding = encoding.WithPadding(base64.StdPadding)
	}
	decoded, err := encoding.DecodeString(string(buf))
	if err != nil {
		return buf
	}
	return decoded
}

func normalizeProxyServer(mapping map[string]any) {
	server, ok := mapping["server"].(string)
	if !ok || !strings.HasPrefix(server, "[") || !strings.HasSuffix(server, "]") {
		return
	}
	address := server[1 : len(server)-1]
	if ip, err := netip.ParseAddr(address); err == nil && ip.Is6() {
		mapping["server"] = address
	}
}

func validateProxyMapping(mapping map[string]any) error {
	// This bridge exports decoded mappings only. Constructing live outbound
	// adapters here would pull Mihomo's complete transport stack into the binary.
	proxyType, ok := mapping["type"].(string)
	if !ok || proxyType == "" {
		return errors.New("missing type")
	}

	rules, ok := generatedProxyRules[proxyType]
	if !ok {
		return fmt.Errorf("unsupported proxy type: %s", proxyType)
	}

	for field, rule := range rules {
		value, exists := mapping[field]
		if rule.required && (!exists || isEmptyRequiredValue(value)) {
			return fmt.Errorf("missing %s", field)
		}
		if exists && !isCompatibleProxyValue(value, rule.kind) {
			return fmt.Errorf("%s must be %s", field, rule.kind)
		}
	}

	if value, exists := mapping["port"]; exists {
		port, ok := proxyInteger(value)
		if !ok || port < 1 || port > 65535 {
			return errors.New("port must be between 1 and 65535")
		}
	}
	if value, exists := mapping["smux"]; exists && !isCompatibleProxyValue(value, "object") {
		return errors.New("smux must be object")
	}
	return nil
}

func isEmptyRequiredValue(value any) bool {
	if value == nil {
		return true
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text) == ""
	}
	return false
}

func isCompatibleProxyValue(value any, kind string) bool {
	if value == nil {
		return false
	}
	switch kind {
	case "any":
		return true
	case "string":
		switch value.(type) {
		case string, bool,
			int, int8, int16, int32, int64,
			uint, uint8, uint16, uint32, uint64,
			float32, float64:
			return true
		default:
			return false
		}
	case "int":
		_, ok := proxyInteger(value)
		return ok
	case "bool":
		switch typed := value.(type) {
		case bool:
			return true
		case string:
			_, err := strconv.ParseBool(typed)
			return err == nil
		case int, int8, int16, int32, int64,
			uint, uint8, uint16, uint32, uint64:
			integer, ok := proxyInteger(value)
			return ok && (integer == 0 || integer == 1)
		default:
			return false
		}
	case "array":
		kind := reflect.TypeOf(value).Kind()
		return kind == reflect.Array || kind == reflect.Slice
	case "object":
		return reflect.TypeOf(value).Kind() == reflect.Map
	default:
		return false
	}
}

func proxyInteger(value any) (int64, bool) {
	switch typed := value.(type) {
	case int:
		return int64(typed), true
	case int8:
		return int64(typed), true
	case int16:
		return int64(typed), true
	case int32:
		return int64(typed), true
	case int64:
		return typed, true
	case uint:
		if uint64(typed) > math.MaxInt64 {
			return 0, false
		}
		return int64(typed), true
	case uint8:
		return int64(typed), true
	case uint16:
		return int64(typed), true
	case uint32:
		return int64(typed), true
	case uint64:
		if typed > math.MaxInt64 {
			return 0, false
		}
		return int64(typed), true
	case float32:
		value := float64(typed)
		if math.Trunc(value) != value || value < math.MinInt64 || value > math.MaxInt64 {
			return 0, false
		}
		return int64(value), true
	case float64:
		if math.Trunc(typed) != typed || typed < math.MinInt64 || typed > math.MaxInt64 {
			return 0, false
		}
		return int64(typed), true
	case string:
		integer, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64)
		return integer, err == nil
	default:
		return 0, false
	}
}
