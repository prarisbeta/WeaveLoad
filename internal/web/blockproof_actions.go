package web

import (
	"context"
	"log"
	"net/http"
	"strings"
	"sync/atomic"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blockproof"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

// roundLimit is how many targets one "test everything" request covers.
const roundLimit = 200

// ProbeInstall handles POST /api/blocklist/probe/install: it adds the block
// test listener to the public frontends, or removes it when action=remove,
// through the shared validate, backup, reload and rollback pipeline.
type ProbeInstall struct {
	*PoolService
	// After, when set, runs once a new install has been applied.
	After func()
}

func (h *ProbeInstall) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock() // no other change may apply between reading and writing the config
	defer h.mu.Unlock()
	content, err := h.Config.Active()
	if err != nil {
		redirectPolicy(w, r, "Gagal: konfigurasi aktif tidak bisa dibaca: "+err.Error())
		return
	}
	var names []string
	states := haproxycfg.ProbeStates(content, BlocklistFrontends)
	for _, f := range BlocklistFrontends {
		if _, ok := states[f]; ok {
			names = append(names, f)
		}
	}
	if len(names) == 0 {
		redirectPolicy(w, r, "Gagal: tidak ada frontend publik di konfigurasi.")
		return
	}

	remove := r.FormValue("action") == "remove"
	action, line := "blocklist.probe_install", "block probe added to "
	updated, changed := content, names
	if remove {
		action, line = "blocklist.probe_remove", "block probe removed from "
		updated = haproxycfg.RemoveProbe(content)
		if updated == content {
			redirectPolicy(w, r, "Uji blokir belum terpasang.")
			return
		}
	} else {
		updated, changed, err = haproxycfg.EnsureProbe(content, names)
		if err != nil {
			redirectPolicy(w, r, "Gagal: "+err.Error())
			return
		}
		if len(changed) == 0 {
			redirectPolicy(w, r, "Uji blokir sudah terpasang di semua frontend publik.")
			return
		}
	}

	res, ok, fail := h.applyConfig(r, action, strings.Join(changed, ","), line+strings.Join(changed, ", "), updated)
	switch {
	case fail != nil:
		redirectPolicy(w, r, "Gagal: "+fail.msg)
	case !ok:
		redirectPolicy(w, r, "Gagal: "+res.Message+" Konfigurasi dikembalikan, tidak ada yang berubah.")
	case remove:
		redirectPolicy(w, r, "Uji blokir dilepas. Aturan blokir tetap terpasang.")
	default:
		if h.After != nil {
			h.After()
		}
		redirectPolicy(w, r, "Uji blokir terpasang di: "+strings.Join(changed, ", ")+". Semua IP di blocklist sedang diuji.")
	}
}

// BlockProver is the part of blockproof.Prover the GUI drives.
type BlockProver interface {
	TestOne(ctx context.Context, target string) (store.BlockProof, error)
	Round(ctx context.Context, limit int) (int, error)
}

// ProbeRun handles POST /api/blocklist/probe: it tests one blocklist target
// and reports the verdict, or starts a test of all of them.
type ProbeRun struct {
	Prover  BlockProver
	Targets func() ([]string, error)
	Audit   AuditRecorder

	running atomic.Bool // a full round requested here is in progress
}

func (h *ProbeRun) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.FormValue("target"))
	if target != "" {
		listed, err := h.listed(target)
		if err != nil {
			redirectPolicy(w, r, "Gagal: blocklist tidak bisa dibaca: "+err.Error())
			return
		}
		if !listed {
			redirectPolicy(w, r, "Gagal: target tidak ada di blocklist.")
			return
		}
	}

	if target == "" && !h.running.CompareAndSwap(false, true) {
		redirectPolicy(w, r, "Uji masih berjalan. Muat ulang halaman ini sebentar lagi.")
		return
	}

	u, _ := auth.UserFromContext(r.Context())
	name := target
	if name == "" {
		name = "all"
	}
	if err := h.Audit.Record(store.AuditEntry{
		UserEmail: u.Email, RemoteIP: clientIP(r), Action: "blocklist.probe", Target: name, Detail: "block test requested",
	}); err != nil {
		if target == "" {
			h.running.Store(false)
		}
		redirectPolicy(w, r, "Gagal: tidak bisa dicatat di riwayat: "+err.Error())
		return
	}

	if target == "" {
		ctx := context.WithoutCancel(r.Context()) // outlives this request
		go func() {
			defer h.running.Store(false)
			if _, err := h.Prover.Round(ctx, roundLimit); err != nil {
				log.Printf("block test: %v", err)
			}
		}()
		redirectPolicy(w, r, "Uji berjalan. Muat ulang halaman ini sebentar lagi.")
		return
	}

	proof, err := h.Prover.TestOne(r.Context(), target)
	if err != nil {
		redirectPolicy(w, r, "Gagal: uji tidak selesai: "+err.Error())
		return
	}
	notice := target + ": " + label(proofLabels, proof.Status)
	if proof.Detail != "" {
		notice += " (" + proof.Detail + ")"
	}
	if proof.Status == blockproof.Leak {
		notice = "Gagal memblokir " + notice // shown as an error, not a success
	}
	redirectPolicy(w, r, notice)
}

// listed reports whether the blocklist holds the target, however it is spelled.
// Only listed targets are tested, so the form cannot probe arbitrary addresses.
func (h *ProbeRun) listed(target string) (bool, error) {
	key, err := blockproof.Key(target)
	if err != nil {
		return false, nil
	}
	entries, err := h.Targets()
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if k, err := blockproof.Key(e); err == nil && k == key {
			return true, nil
		}
	}
	return false, nil
}
