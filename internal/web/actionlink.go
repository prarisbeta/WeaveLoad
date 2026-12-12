package web

import (
	"fmt"
	"html"
	"net/http"
	"strconv"

	"haproxy-gui/internal/actionlink"
	"haproxy-gui/internal/auth"
)

// ActionLinkPage serves /a/{token}, the page a notification link opens. GET
// only shows what the link will do. POST redeems the link (it works once)
// and runs the decision through the policy engine. Login, role and CSRF are
// enforced by the route chain, not by the link.
type ActionLinkPage struct {
	Links  *actionlink.Links
	Engine PolicyEngine
}

func (h *ActionLinkPage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if r.Method == http.MethodPost {
		h.redeem(w, r, token)
		return
	}
	kind, id, err := h.Links.Peek(token)
	if err != nil {
		writeLinkPage(w, http.StatusGone, "Tautan tidak berlaku", "Tautan ini sudah dipakai, sudah kedaluwarsa, atau salah.", "")
		return
	}
	sess, _ := auth.SessionFromContext(r.Context())
	question := map[string]string{
		actionlink.KindRevert:  "Buka blokir aksi #%s?",
		actionlink.KindApprove: "Setujui usulan #%s?",
		actionlink.KindReject:  "Tolak usulan #%s?",
	}[kind]
	form := `<form method="post" action="/a/` + html.EscapeString(token) + `">` +
		`<input type="hidden" name="csrf_token" value="` + html.EscapeString(sess.CSRFToken) + `">` +
		`<button type="submit">Ya, lanjutkan</button></form>`
	writeLinkPage(w, http.StatusOK, "Konfirmasi tindakan", html.EscapeString(sprintfID(question, id)), form)
}

func (h *ActionLinkPage) redeem(w http.ResponseWriter, r *http.Request, token string) {
	kind, idText, err := h.Links.Redeem(token)
	if err != nil {
		writeLinkPage(w, http.StatusGone, "Tautan tidak berlaku", "Tautan ini sudah dipakai, sudah kedaluwarsa, atau salah.", "")
		return
	}
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil {
		writeLinkPage(w, http.StatusBadRequest, "Tautan rusak", "Nomor aksi tidak valid.", "")
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	switch kind {
	case actionlink.KindRevert:
		err = h.Engine.Revert(id, u.Email)
	case actionlink.KindApprove:
		_, err = h.Engine.Approve(id, u.Email)
	case actionlink.KindReject:
		err = h.Engine.Reject(id, u.Email)
	}
	if err != nil {
		writeLinkPage(w, http.StatusConflict, "Gagal", html.EscapeString(err.Error()), "")
		return
	}
	writeLinkPage(w, http.StatusOK, "Selesai", "Tindakan sudah dijalankan dan dicatat di audit.", "")
}

func sprintfID(format, id string) string {
	return fmt.Sprintf(format, id)
}

func writeLinkPage(w http.ResponseWriter, status int, title, body, form string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>` + html.EscapeString(title) + `</title>` +
		`<h1>` + html.EscapeString(title) + `</h1><p>` + body + `</p>` + form))
}
