package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

func JCSCanonicalize(v any) ([]byte, error) {
	var sb strings.Builder
	if err := writeJCS(&sb, v); err != nil {
		return nil, err
	}
	return []byte(sb.String()), nil
}

func ComputeStepDigest(toolName string, args map[string]any) (string, error) {
	canon, err := JCSCanonicalize(args)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(toolName))
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeJCS(sb *strings.Builder, v any) error {
	switch val := v.(type) {
	case nil:
		sb.WriteString("null")
	case bool:
		if val {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case string:
		return writeJCSString(sb, val)
	case int:
		return writeJCSFloat(sb, float64(val))
	case int64:
		if val > -9007199254740992 && val < 9007199254740992 {
			sb.WriteString(strconv.FormatInt(val, 10))
			return nil
		}
		return writeJCSFloat(sb, float64(val))
	case float64:
		return writeJCSFloat(sb, val)
	case json.Number:
		f, err := val.Float64()
		if err != nil {
			return err
		}
		return writeJCSFloat(sb, f)
	case []any:
		sb.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := writeJCS(sb, elem); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return compareUTF16(keys[i], keys[j]) < 0 })
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := writeJCSString(sb, k); err != nil {
				return err
			}
			sb.WriteByte(':')
			if err := writeJCS(sb, val[k]); err != nil {
				return err
			}
		}
		sb.WriteByte('}')
	default:
		raw, err := json.Marshal(val)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return writeJCS(sb, generic)
	}
	return nil
}

func compareUTF16(a, b string) int {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			if ua[i] < ub[i] {
				return -1
			}
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

func writeJCSString(sb *strings.Builder, s string) error {
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == 0x08:
			sb.WriteString(`\b`)
		case r == 0x09:
			sb.WriteString(`\t`)
		case r == 0x0A:
			sb.WriteString(`\n`)
		case r == 0x0C:
			sb.WriteString(`\f`)
		case r == 0x0D:
			sb.WriteString(`\r`)
		case r < 0x20:
			fmt.Fprintf(sb, `\u%04x`, r)
		case r >= 0xD800 && r <= 0xDFFF:
			return fmt.Errorf("rfc8785: lone surrogate U+%04X prohibited", r)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return nil
}

func writeJCSFloat(sb *strings.Builder, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("rfc8785: NaN and Infinity prohibited")
	}
	if f == 0 {
		sb.WriteByte('0')
		return nil
	}
	if f < 0 {
		sb.WriteByte('-')
		f = -f
	}
	raw := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expStr, _ := strings.Cut(raw, "e")
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return err
	}
	digits := strings.ReplaceAll(mant, ".", "")
	k := len(digits)
	n := exp + 1
	switch {
	case k <= n && n <= 21:
		sb.WriteString(digits)
		sb.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		sb.WriteString(digits[:n])
		sb.WriteByte('.')
		sb.WriteString(digits[n:])
	case -6 < n && n <= 0:
		sb.WriteString("0.")
		sb.WriteString(strings.Repeat("0", -n))
		sb.WriteString(digits)
	case k == 1:
		fmt.Fprintf(sb, "%se%+d", digits, n-1)
	default:
		fmt.Fprintf(sb, "%c.%se%+d", digits[0], digits[1:], n-1)
	}
	return nil
}
