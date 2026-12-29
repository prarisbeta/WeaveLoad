// Revision 2026-07-28 has no initialize handshake: every request names its
// version in params._meta. Requests without it are served as before, so
// older clients keep working.
package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

const (
	modernVersion = "2026-07-28"
	metaPrefix    = "io.modelcontextprotocol/"

	CodeHeaderMismatch     = -32020
	CodeUnsupportedVersion = -32022

	// How long a client may reuse the tool list: an update can change it.
	listTTLMs = 5 * 60 * 1000
)

type requestMeta struct {
	Name string                     `json:"name"`
	Meta map[string]json.RawMessage `json:"_meta"`
}

func parseMeta(req Request) requestMeta {
	var p requestMeta
	_ = json.Unmarshal(req.Params, &p) // no or odd params: no metadata
	return p
}

// version is the revision the request declares, "" for older clients.
func (p requestMeta) version() string {
	var v string
	_ = json.Unmarshal(p.Meta[metaPrefix+"protocolVersion"], &v)
	return v
}

// complete reports whether the required _meta fields are there.
func (p requestMeta) complete() bool {
	return p.version() != "" && p.Meta[metaPrefix+"clientCapabilities"] != nil
}

func isModern(req Request) bool {
	_, declared := parseMeta(req).Meta[metaPrefix+"protocolVersion"]
	return declared || req.Method == "server/discover"
}

func (s *Server) modern(ctx context.Context, req Request) *Response {
	p := parseMeta(req)
	if !p.complete() {
		return errResponse(req.ID, CodeInvalidParams, "Missing required _meta fields")
	}
	if v := p.version(); v != modernVersion {
		r := errResponse(req.ID, CodeUnsupportedVersion, "Unsupported protocol version")
		r.Error.Data = map[string]any{"supported": []string{modernVersion}, "requested": v}
		return r
	}

	var result map[string]any
	switch req.Method {
	case "server/discover":
		result = map[string]any{
			"supportedVersions": []string{modernVersion},
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"instructions":      instructions,
			"ttlMs":             listTTLMs, "cacheScope": "private",
		}
	case "tools/list":
		result = map[string]any{"tools": Tools(), "ttlMs": listTTLMs, "cacheScope": "private"}
	case "tools/call":
		var call CallToolParams
		if err := json.Unmarshal(req.Params, &call); err != nil {
			return errResponse(req.ID, CodeInvalidParams, "Invalid params")
		}
		res, rpcErr := s.callTool(ctx, call)
		if rpcErr != nil {
			return &Response{JSONRPC: "2.0", ID: req.ID, Error: rpcErr}
		}
		b, err := json.Marshal(res)
		if err == nil {
			err = json.Unmarshal(b, &result)
		}
		if err != nil {
			return errResponse(req.ID, CodeInternal, "Internal error")
		}
	default:
		return errResponse(req.ID, CodeMethodNotFound, "Method not found: "+req.Method)
	}
	name, version := s.identity()
	result["resultType"] = "complete"
	result["_meta"] = map[string]any{metaPrefix + "serverInfo": map[string]any{"name": name, "version": version}}
	return &Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

// headerValue decodes the Base64 form clients use for non-ASCII values.
func headerValue(v string) string {
	if enc, ok := strings.CutPrefix(v, "=?base64?"); ok {
		if enc, ok = strings.CutSuffix(enc, "?="); ok {
			if b, err := base64.StdEncoding.DecodeString(enc); err == nil {
				return string(b)
			}
		}
	}
	return v
}

// checkHeaders applies the HTTP rules of 2026-07-28: the headers repeat the
// body, so a proxy and this server can never disagree about a request. It
// returns nil for a request to be handled, else the refusal.
func checkHeaders(h http.Header, req Request) *Response {
	p := parseMeta(req)
	if !p.complete() {
		return errResponse(req.ID, CodeInvalidParams, "Missing required _meta fields")
	}
	mismatch := func(name string) *Response {
		return errResponse(req.ID, CodeHeaderMismatch, "Header mismatch: "+name)
	}
	switch {
	case h.Get("MCP-Protocol-Version") != p.version():
		return mismatch("MCP-Protocol-Version")
	case h.Get("Mcp-Method") != req.Method:
		return mismatch("Mcp-Method")
	case req.Method == "tools/call" && headerValue(h.Get("Mcp-Name")) != p.Name:
		return mismatch("Mcp-Name")
	}
	return nil
}
