package proxy

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// redactError scrubs secrets from an upstream error (including JSON-RPC
// WireError.Message and WireError.Data) before it is returned to the client
// or recorded in the audit log.
func redactError(r Redactor, err error) (string, int, error) {
	if err == nil {
		return "", 0, nil
	}

	var wireErr *jsonrpc.Error
	if errors.As(err, &wireErr) && wireErr != nil {
		cp := *wireErr
		total := 0

		msg, n := r.Redact(cp.Message)
		cp.Message = msg
		total += n

		if len(cp.Data) > 0 {
			redactedData, dn := redactAny(r, cp.Data)
			if raw, ok := redactedData.(json.RawMessage); ok {
				cp.Data = raw
			}
			total += dn
		}

		if total > 0 {
			return cp.Error(), total, &cp
		}
		return err.Error(), 0, err
	}

	msg, n := r.Redact(err.Error())
	if n > 0 {
		return msg, n, errors.New(msg)
	}
	return msg, 0, err
}

// redactCallToolResult returns a shallowly copied CallToolResult with all
// textual fields, URIs, metadata, and structured content scrubbed through r.
// Binary payloads (image/audio data and resource blobs) are left intact.
func redactCallToolResult(r Redactor, res *mcp.CallToolResult) (*mcp.CallToolResult, int) {
	if res == nil {
		return nil, 0
	}

	out := *res
	total := 0

	if len(res.Content) > 0 {
		content := make([]mcp.Content, len(res.Content))
		for i, item := range res.Content {
			redacted, n := redactContent(r, item)
			content[i] = redacted
			total += n
		}
		out.Content = content
	}

	if res.StructuredContent != nil {
		redacted, n := redactAny(r, res.StructuredContent)
		out.StructuredContent = redacted
		total += n
	}

	if len(res.Meta) > 0 {
		redactedMeta, n := redactMeta(r, res.Meta)
		out.Meta = redactedMeta
		total += n
	}

	return &out, total
}

func redactContent(r Redactor, c mcp.Content) (mcp.Content, int) {
	switch v := c.(type) {
	case *mcp.TextContent:
		if v == nil {
			return nil, 0
		}
		cp := *v
		text, n := r.Redact(cp.Text)
		cp.Text = text
		if len(cp.Meta) > 0 {
			meta, mn := redactMeta(r, cp.Meta)
			cp.Meta = meta
			n += mn
		}
		return &cp, n

	case *mcp.EmbeddedResource:
		if v == nil {
			return nil, 0
		}
		cp := *v
		total := 0
		if v.Resource != nil {
			rc := *v.Resource
			if rc.Text != "" {
				text, n := r.Redact(rc.Text)
				rc.Text = text
				total += n
			}
			if rc.URI != "" {
				uri, n := r.Redact(rc.URI)
				rc.URI = uri
				total += n
			}
			if len(rc.Meta) > 0 {
				meta, n := redactMeta(r, rc.Meta)
				rc.Meta = meta
				total += n
			}
			cp.Resource = &rc
		}
		if len(cp.Meta) > 0 {
			meta, n := redactMeta(r, cp.Meta)
			cp.Meta = meta
			total += n
		}
		return &cp, total

	case *mcp.ResourceLink:
		if v == nil {
			return nil, 0
		}
		cp := *v
		total := 0
		if cp.URI != "" {
			uri, n := r.Redact(cp.URI)
			cp.URI = uri
			total += n
		}
		if cp.Name != "" {
			name, n := r.Redact(cp.Name)
			cp.Name = name
			total += n
		}
		if cp.Title != "" {
			title, n := r.Redact(cp.Title)
			cp.Title = title
			total += n
		}
		if cp.Description != "" {
			desc, n := r.Redact(cp.Description)
			cp.Description = desc
			total += n
		}
		if len(cp.Meta) > 0 {
			meta, n := redactMeta(r, cp.Meta)
			cp.Meta = meta
			total += n
		}
		return &cp, total

	case *mcp.ImageContent:
		if v == nil || len(v.Meta) == 0 {
			return v, 0
		}
		cp := *v
		meta, n := redactMeta(r, cp.Meta)
		cp.Meta = meta
		return &cp, n

	case *mcp.AudioContent:
		if v == nil || len(v.Meta) == 0 {
			return v, 0
		}
		cp := *v
		meta, n := redactMeta(r, cp.Meta)
		cp.Meta = meta
		return &cp, n

	default:
		return c, 0
	}
}

func redactMeta(r Redactor, m mcp.Meta) (mcp.Meta, int) {
	if len(m) == 0 {
		return m, 0
	}
	out := make(mcp.Meta, len(m))
	total := 0
	for k, v := range m {
		rv, n := redactAny(r, v)
		out[k] = rv
		total += n
	}
	return out, total
}

func redactAny(r Redactor, v any) (any, int) {
	switch val := v.(type) {
	case nil, bool, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return val, 0

	case string:
		return r.Redact(val)

	case map[string]any:
		out := make(map[string]any, len(val))
		total := 0
		for k, elem := range val {
			rv, n := redactAny(r, elem)
			out[k] = rv
			total += n
		}
		return out, total

	case mcp.Meta:
		return redactMeta(r, val)

	case []any:
		out := make([]any, len(val))
		total := 0
		for i, elem := range val {
			rv, n := redactAny(r, elem)
			out[i] = rv
			total += n
		}
		return out, total

	case []string:
		out := make([]string, len(val))
		total := 0
		for i, elem := range val {
			rs, n := r.Redact(elem)
			out[i] = rs
			total += n
		}
		return out, total

	case json.RawMessage:
		var decoded any
		dec := json.NewDecoder(bytes.NewReader(val))
		dec.UseNumber()
		if err := dec.Decode(&decoded); err != nil {
			// Fall back to redacting raw bytes as string if malformed JSON.
			rs, n := r.Redact(string(val))
			return json.RawMessage(rs), n
		}
		redacted, n := redactAny(r, decoded)
		if n == 0 {
			return val, 0
		}
		encoded, err := json.Marshal(redacted)
		if err != nil {
			rs, rn := r.Redact(string(val))
			return json.RawMessage(rs), rn
		}
		return json.RawMessage(encoded), n

	default:
		// Normalize arbitrary Go structs/slices/maps via JSON so structured
		// outputs from custom types cannot bypass redaction.
		encoded, err := json.Marshal(val)
		if err != nil {
			return val, 0
		}
		var decoded any
		dec := json.NewDecoder(bytes.NewReader(encoded))
		dec.UseNumber()
		if err := dec.Decode(&decoded); err != nil {
			return val, 0
		}
		return redactAny(r, decoded)
	}
}
