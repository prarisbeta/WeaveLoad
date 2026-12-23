package auth

import (
	"bytes"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"haproxy-gui/internal/store"
)

// LoginHandler renders the login page (GET /login).
type LoginHandler struct{ Templates *template.Template }

func (h *LoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	errMsg := r.URL.Query().Get("error")
	al := r.Header.Get("Accept-Language")
	lang := "id"
	if len(al) >= 2 && (al[0:2] == "id" || al[0:2] == "en") {
		lang = al[0:2]
	}
	// loginView carries every field login.html reads (RequireTOTP, Username,
	// ...). Render to a buffer first: a template error halfway through would
	// otherwise leave the browser with a page cut off before the form and the
	// SSO button.
	var buf bytes.Buffer
	if err := h.Templates.ExecuteTemplate(&buf, "login.html", loginView{Error: errMsg, Language: lang}); err != nil {
		log.Printf("render login page: %v", err)
		http.Error(w, "gagal menampilkan halaman masuk", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// BeginLoginHandler starts the OIDC flow (GET /auth/login).
type BeginLoginHandler struct {
	Provider     *Provider
	CookieSecure bool
}

func (h *BeginLoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := h.Provider.BeginLogin(w, r, h.CookieSecure); err != nil {
		http.Redirect(w, r, "/login?error=Gagal+memulai+proses+masuk%2C+coba+lagi", http.StatusFound)
	}
}

// CallbackHandler completes the OIDC flow (GET /auth/callback).
type CallbackHandler struct {
	Provider     *Provider
	Store        *store.Store
	CookieSecure bool
}

func (h *CallbackHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	claims, err := h.Provider.HandleCallback(r)
	if err != nil {
		log.Printf("oidc callback failed: %v", err)
		http.Redirect(w, r, "/login?error=Proses+masuk+gagal%2C+coba+lagi", http.StatusFound)
		return
	}
	if _, err := CompleteLogin(w, h.Store, claims, h.CookieSecure); err != nil {
		log.Printf("complete login failed for %s: %v", claims.Email, err)
		http.Redirect(w, r, "/login?error=Akun+ini+nonaktif+atau+tidak+valid", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// LogoutHandler ends the current session (POST /auth/logout).
type LogoutHandler struct {
	Store        *store.Store
	CookieSecure bool
}

func (h *LogoutHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if sess, ok := SessionFromContext(r.Context()); ok {
		_ = h.Store.DeleteSession(sess.ID)
	}
	ClearSessionCookie(w, h.CookieSecure)
	http.Redirect(w, r, "/login", http.StatusFound)
}

// UserAuthenticator is the subset of store needed for username/password login.
type UserAuthenticator interface {
	AuthenticateUser(usernameOrEmail, password string) (store.User, error)
	CreateSession(userID int64, ttl time.Duration) (store.Session, error)
	VerifyAndUseRecoveryCode(userID int64, code string) (bool, error)
}

// PasswordLoginHandler handles username/password login form submission (POST /auth/login-password).
type PasswordLoginHandler struct {
	Auth         UserAuthenticator
	Templates    *template.Template
	CookieSecure bool

	// Audit, when set, records refused attempts. Now defaults to time.Now.
	Audit interface{ Record(store.AuditEntry) error }
	Now   func() time.Time

	tickets  twoFactorTickets // password accepted, waiting for the 2FA code
	throttle loginThrottle
}

func (h *PasswordLoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/login?error=Permintaan+tidak+valid", http.StatusFound)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	totpCode := strings.TrimSpace(r.FormValue("totp_code"))

	al := r.Header.Get("Accept-Language")
	lang := "id"
	if len(al) >= 2 && (al[0:2] == "id" || al[0:2] == "en") {
		lang = al[0:2]
	}

	if ticket := strings.TrimSpace(r.FormValue("ticket")); ticket != "" {
		h.finishTwoFactor(w, r, lang, ticket, totpCode)
		return
	}

	if username == "" || password == "" {
		h.reject(w, r, http.StatusBadRequest, loginView{Error: "Username dan password wajib diisi", Language: lang})
		return
	}

	client := loginClient(r)
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	if wait, ok := h.throttle.take(throttleKeys(client, username), now()); !ok {
		minutes := int(wait.Minutes()) + 1
		log.Printf("password login throttled for %q from %q", username, client)
		if h.Audit != nil {
			_ = h.Audit.Record(store.AuditEntry{UserEmail: username, RemoteIP: client, Action: "auth.login_blocked", Target: username, Detail: "too many attempts"})
		}
		w.Header().Set("Retry-After", strconv.Itoa(minutes*60))
		h.reject(w, r, http.StatusTooManyRequests, loginView{Language: lang, Error: fmt.Sprintf("Terlalu banyak percobaan masuk. Coba lagi dalam %d menit.", minutes)})
		return
	}

	u, err := h.Auth.AuthenticateUser(username, password)
	if err != nil {
		log.Printf("password login failed for %s: %v", username, err)
		h.reject(w, r, http.StatusUnauthorized, loginView{Error: "Username atau password salah", Language: lang})
		return
	}
	if !u.Enabled {
		log.Printf("password login attempt for disabled user %s", username)
		h.reject(w, r, http.StatusForbidden, loginView{Error: "Akun ini nonaktif", Language: lang})
		return
	}

	if u.TOTPEnabled {
		if totpCode == "" {
			// Not an error yet: ask for the code. The page carries a random
			// ticket, never the password. Without templates there is no form to
			// ask on, so the login must fail rather than continue.
			if h.Templates == nil {
				h.reject(w, r, http.StatusUnauthorized, loginView{Error: "Kode 2FA diperlukan", Language: lang})
				return
			}
			ticket, err := h.tickets.issue(u, time.Now())
			if err != nil {
				log.Printf("issue 2FA ticket for %s: %v", username, err)
				h.reject(w, r, http.StatusInternalServerError, loginView{Error: "Gagal memulai verifikasi 2FA", Language: lang})
				return
			}
			w.WriteHeader(http.StatusOK)
			_ = h.Templates.ExecuteTemplate(w, "login.html", loginView{Language: lang, Username: username, Ticket: ticket, RequireTOTP: true})
			return
		}
		if !h.codeValid(u, totpCode) {
			log.Printf("2FA code verification failed for %s", username)
			h.reject(w, r, http.StatusUnauthorized, loginView{Language: lang, Username: username, RequireTOTP: true, Error: "Kode 2FA / Pemulihan tidak valid"})
			return
		}
	}

	sess, err := h.Auth.CreateSession(u.ID, SessionTTL)
	if err != nil {
		log.Printf("create session failed for %s: %v", username, err)
		http.Redirect(w, r, "/login?error=Gagal+membuat+sesi+login", http.StatusFound)
		return
	}

	h.throttle.succeeded(client, username)
	SetSessionCookie(w, sess, h.CookieSecure)
	http.Redirect(w, r, "/", http.StatusFound)
}

// codeValid accepts a current TOTP code or an unused recovery code.
func (h *PasswordLoginHandler) codeValid(u store.User, code string) bool {
	if VerifyTOTPCode(u.TOTPSecret, code, time.Now()) {
		return true
	}
	ok, err := h.Auth.VerifyAndUseRecoveryCode(u.ID, code)
	if err != nil {
		log.Printf("verify recovery code error: %v", err)
	}
	return ok
}

// finishTwoFactor completes a login whose password was accepted in the first
// step: the ticket stands in for the password.
func (h *PasswordLoginHandler) finishTwoFactor(w http.ResponseWriter, r *http.Request, lang, ticket, code string) {
	u, ok := h.tickets.lookup(ticket, time.Now())
	if !ok {
		h.reject(w, r, http.StatusUnauthorized, loginView{Error: "Sesi verifikasi 2FA berakhir, silakan masuk ulang", Language: lang})
		return
	}
	if code == "" || !h.codeValid(u, code) {
		h.tickets.fail(ticket)
		log.Printf("2FA code verification failed for %s", u.Email)
		h.reject(w, r, http.StatusUnauthorized, loginView{Language: lang, Username: u.Email, Ticket: ticket, RequireTOTP: true, Error: "Kode 2FA / Pemulihan tidak valid"})
		return
	}
	h.tickets.drop(ticket)
	sess, err := h.Auth.CreateSession(u.ID, SessionTTL)
	if err != nil {
		log.Printf("create session failed for %s: %v", u.Email, err)
		http.Redirect(w, r, "/login?error=Gagal+membuat+sesi+login", http.StatusFound)
		return
	}
	h.throttle.succeeded(loginClient(r), u.Email, u.Name)
	SetSessionCookie(w, sess, h.CookieSecure)
	http.Redirect(w, r, "/", http.StatusFound)
}

// loginView is the data login.html renders with. Ticket is the random handle
// of a password already accepted, sent with the 2FA code instead of the
// password.
type loginView struct {
	Error, Language, Username, Ticket string
	RequireTOTP                       bool
}

// reject answers a failed login: the login page with the given status when
// templates are available, otherwise a redirect back to /login carrying the
// message. Redirecting after WriteHeader would be ignored, so only one of the
// two ever runs.
func (h *PasswordLoginHandler) reject(w http.ResponseWriter, r *http.Request, status int, v loginView) {
	if h.Templates == nil {
		http.Redirect(w, r, "/login?error="+url.QueryEscape(v.Error), http.StatusFound)
		return
	}
	w.WriteHeader(status)
	_ = h.Templates.ExecuteTemplate(w, "login.html", v)
}
