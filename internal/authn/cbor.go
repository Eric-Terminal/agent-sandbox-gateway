package authn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	maxCBORInputBytes = 64 * 1024
	maxCBORDepth      = 8
	maxCBORItems      = 128
)

// DecodeCBOR 解码单条确定性 RFC 8949 CBOR 值（覆盖 WebAuthn attestationObject 与 COSE_Key 所需的全部标准类型），
// 返回解码对象与消费的精确字节偏移，支持后续紧跟扩展字段的流式切分。
func DecodeCBOR(data []byte) (any, int, error) {
	if len(data) == 0 {
		return nil, 0, errors.New("CBOR 数据为空")
	}
	if len(data) > maxCBORInputBytes {
		return nil, 0, errors.New("CBOR 数据超过安全大小上限")
	}
	return decodeCBORItem(data, 0, 0)
}

func decodeCBORItem(data []byte, pos int, depth int) (any, int, error) {
	if depth > maxCBORDepth {
		return nil, 0, errors.New("CBOR 嵌套深度超过安全上限")
	}
	if pos >= len(data) {
		return nil, 0, errors.New("CBOR 数据意外截断")
	}

	initial := data[pos]
	pos++
	major := initial >> 5
	addl := initial & 0x1f

	if addl == 31 {
		return nil, 0, errors.New("不支持非规范的不定长 CBOR 编码")
	}

	arg, nextPos, err := readCBORArg(data, pos, addl)
	if err != nil {
		return nil, 0, err
	}
	pos = nextPos

	switch major {
	case 0: // 无符号整数
		if arg <= 1<<63-1 {
			return int64(arg), pos, nil
		}
		return arg, pos, nil

	case 1: // 负整数 (-1 - arg)
		if arg > 1<<63-1 {
			return nil, 0, errors.New("CBOR 负整数超出 int64 范围")
		}
		return -1 - int64(arg), pos, nil

	case 2: // 字节串
		if arg > uint64(len(data)-pos) {
			return nil, 0, errors.New("CBOR 字节串长度越界")
		}
		end := pos + int(arg)
		out := make([]byte, int(arg))
		copy(out, data[pos:end])
		return out, end, nil

	case 3: // UTF-8 文本串
		if arg > uint64(len(data)-pos) {
			return nil, 0, errors.New("CBOR 文本串长度越界")
		}
		end := pos + int(arg)
		raw := data[pos:end]
		if !utf8.Valid(raw) {
			return nil, 0, errors.New("CBOR 文本串包含非法 UTF-8 序列")
		}
		return string(raw), end, nil

	case 4: // 数组
		if arg > maxCBORItems {
			return nil, 0, fmt.Errorf("CBOR 数组元素数 (%d) 超过上限", arg)
		}
		arr := make([]any, int(arg))
		for i := 0; i < int(arg); i++ {
			item, np, err := decodeCBORItem(data, pos, depth+1)
			if err != nil {
				return nil, 0, err
			}
			arr[i] = item
			pos = np
		}
		return arr, pos, nil

	case 5: // 映射 (Map)
		if arg > maxCBORItems {
			return nil, 0, fmt.Errorf("CBOR 映射键值对数 (%d) 超过上限", arg)
		}
		m := make(map[any]any, int(arg))
		for i := 0; i < int(arg); i++ {
			k, np, err := decodeCBORItem(data, pos, depth+1)
			if err != nil {
				return nil, 0, err
			}
			if _, ok := k.([]byte); ok {
				return nil, 0, errors.New("不支持以不可哈希切片作为 CBOR Map 键")
			}
			if _, ok := k.([]any); ok {
				return nil, 0, errors.New("不支持以数组作为 CBOR Map 键")
			}
			if _, ok := k.(map[any]any); ok {
				return nil, 0, errors.New("不支持以映射作为 CBOR Map 键")
			}
			v, np2, err := decodeCBORItem(data, np, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[k] = v
			pos = np2
		}
		return m, pos, nil

	case 7: // 布尔与空值
		switch addl {
		case 20:
			return false, pos, nil
		case 21:
			return true, pos, nil
		case 22, 23:
			return nil, pos, nil
		default:
			return nil, 0, fmt.Errorf("不支持的 CBOR 简单值/浮点附加码 %d", addl)
		}

	default:
		return nil, 0, fmt.Errorf("不支持的 CBOR Major Type %d", major)
	}
}

func readCBORArg(data []byte, pos int, addl byte) (uint64, int, error) {
	if addl < 24 {
		return uint64(addl), pos, nil
	}
	switch addl {
	case 24:
		if pos+1 > len(data) {
			return 0, 0, errors.New("CBOR 1 字节长度截断")
		}
		return uint64(data[pos]), pos + 1, nil
	case 25:
		if pos+2 > len(data) {
			return 0, 0, errors.New("CBOR 2 字节长度截断")
		}
		return uint64(binary.BigEndian.Uint16(data[pos : pos+2])), pos + 2, nil
	case 26:
		if pos+4 > len(data) {
			return 0, 0, errors.New("CBOR 4 字节长度截断")
		}
		return uint64(binary.BigEndian.Uint32(data[pos : pos+4])), pos + 4, nil
	case 27:
		if pos+8 > len(data) {
			return 0, 0, errors.New("CBOR 8 字节长度截断")
		}
		return binary.BigEndian.Uint64(data[pos : pos+8]), pos + 8, nil
	default:
		return 0, 0, fmt.Errorf("非法的 CBOR 附加信息码 %d", addl)
	}
}
