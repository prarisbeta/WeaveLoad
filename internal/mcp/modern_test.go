package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

func modernReq(method, params string) string {
	if params != "" {
		params += ","
	}
	return `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{` + params + modernMeta + `}}`
}

func resultMap(t *testing.T, r *Response) map[string]any {
	t.Helper()
	if r.Error != nil {
		t.Fatalf("error %+v", r.Error)
	}
	b, _ := json.Marshal(r.Result)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestModernDiscover(t *testing.T) {
	m := resultMap(t, call(t, &Server{Backend: &fakeBackend{}}, modernReq("server/discover", "")))
	v := m["supportedVersions"].([]any)
	info := m["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)
	if m["resultType"] != "complete" || len(v) != 1 || v[0] != "2026-07-28" || info["name"] != "konsolgw-mcp" ||
		m["cacheScope"] != "private" || m["ttlMs"] == nil || m["capabilities"].(map[string]any)["tools"] == nil {
		t.Fatalf("%v", m)
	}
}

func TestModernToolsListAndCall(t *testing.T) {
	s := &Server{Backend: &fakeBackend{}}
	list := resultMap(t, call(t, s, modernReq("tools/list", "")))
	if list["resultType"] != "complete" || list["ttlMs"] == nil || list["cacheScope"] != "private" || len(list["tools"].([]any)) == 0 {
		t.Fatalf("%v", list)
	}
	res := resultMap(t, call(t, s, modernReq("tools/call", `"name":"get_status"`)))
	if res["resultType"] != "complete" || res["content"] == nil || res["ttlMs"] != nil {
		t.Fatalf("%v", res)
	}
}

func TestModernErrors(t *testing.T) {
	s := &Server{Backend: &fakeBackend{}}
	for body, code := range map[string]int{
		modernReq("ping", ""):       CodeMethodNotFound,
		modernReq("initialize", ""): CodeMethodNotFound,
		strings.Replace(modernReq("tools/list", ""), "2026-07-28", "1900-01-01", 1):                                                  CodeUnsupportedVersion,
		`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`:                                                                        CodeInvalidParams,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`: CodeInvalidParams,
	} {
		if r := call(t, s, body); r.Error == nil || r.Error.Code != code {
			t.Errorf("%s => %+v, want %d", body, r.Error, code)
		}
	}
}

func modernPost(body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	newHTTP(&fakeBackend{}).ServeHTTP(w, r)
	return w
}

func TestModernHTTPHeaders(t *testing.T) {
	body := modernReq("tools/call", `"name":"get_status"`)
	ok := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "get_status"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range ok {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for name, c := range map[string]struct {
		body    string
		headers map[string]string
		status  int
		want    string
	}{
		"ok":             {body, ok, 200, `"resultType":"complete"`},
		"base64 name":    {body, with("Mcp-Name", "=?base64?Z2V0X3N0YXR1cw==?="), 200, `"resultType"`},
		"no version":     {body, with("MCP-Protocol-Version", ""), 400, "-32020"},
		"other method":   {body, with("Mcp-Method", "tools/list"), 400, "-32020"},
		"other name":     {body, with("Mcp-Name", "list_nodes"), 400, "-32020"},
		"unknown method": {modernReq("ping", ""), with("Mcp-Method", "ping"), 404, "-32601"},
		"no meta":        {`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, with("Mcp-Method", "tools/list"), 400, "-32602"},
		"batch":          {"[" + body + "]", ok, 400, "-32600"},
	} {
		w := modernPost(c.body, c.headers)
		if w.Code != c.status || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}
