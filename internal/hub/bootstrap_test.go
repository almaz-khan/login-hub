package hub

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestTelegramOff(t *testing.T) {
	e := setup(t, func(c *Config) { c.ClientID, c.ClientSecret = "", "" })
	b := e.browser()
	// a Telegram-only app: nothing to offer, said plainly
	resp := b.get(e.rp("running-club").start().url)
	if page := body(resp); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(page, "Telegram is off for now") {
		t.Fatalf("telegram-only app: %d %s", resp.StatusCode, page)
	}
	if resp := b.get(e.url + "/login/telegram?next=/"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/login/telegram: %d", resp.StatusCode)
	}
	// an app that takes either goes straight to the passkey login
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if loc, _ := b.get(e.rp("both").start().url).Location(); loc == nil || loc.Path != "/login/passkey" {
		t.Fatalf("both: %v", loc)
	}
	// and passkeys work as ever
	soft := e.enroll("Alice")
	b.CheckRedirect = e.browser().CheckRedirect
	nextOf(t, e.passkey(b, soft, "/"))
	if idt := e.rp("both").login(b); idt.Subject != "Alice" {
		t.Fatal(idt.Subject)
	}
	if e.tg.authCount() != 0 {
		t.Fatal("went to Telegram")
	}
}

func TestTelegramHalfConfigured(t *testing.T) {
	cfg := Config{SessionSecret: strings.Repeat("s", 32), ClientID: "1", PublicURL: "https://login.example", SigningKey: keyA, Store: testStore(t, seedJSON()), Log: log.New(&bytes.Buffer{}, "", 0)}
	a := New(cfg)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://login.example/healthz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("only TG_CLIENT_ID: %d", w.Code)
	}
}

func TestSeedWithoutApps(t *testing.T) {
	var logs bytes.Buffer
	seed := `{"people":{"Admin":{"name":"Admin"}}}`
	cfg := Config{SessionSecret: strings.Repeat("s", 32), PublicURL: "https://login.example", SigningKey: keyA, Store: emptyStore(t), Seed: []byte(seed), Admin: "Admin", Log: log.New(&logs, "", 0)}
	a := New(cfg)
	if len(a.missing) > 0 {
		t.Fatalf("a seed with people and no apps: %v", a.missing)
	}
	// the admin has no passkey and there is no Telegram: the log has the way in
	m := regexp.MustCompile(`Make one here \(single use, 24 h\): https://login\.example/enroll\?t=([\w-]+)`).FindStringSubmatch(logs.String())
	if m == nil {
		t.Fatal(logs.String())
	}
	if who, _ := cfg.Store.Enrollment(m[1]); who != "Admin" {
		t.Fatalf("link for %q", who)
	}
}

func TestAdminLinkOnlyWithoutPasskey(t *testing.T) {
	e := setup(t)
	if !strings.Contains(e.logs.String(), "Alice has no passkey yet") {
		t.Fatal(e.logs.String())
	}
	e.enroll("Alice")
	before := e.logs.String()
	e.reconfigure()
	if strings.Contains(strings.TrimPrefix(e.logs.String(), before), "no passkey yet") {
		t.Fatal("a link for an admin who has a passkey")
	}
	// all passkeys lost: asked for with HUB_ADMIN_LINK, the log has a link again
	before = e.logs.String()
	e.reconfigure(func(c *Config) { c.AdminLink = true })
	m := regexp.MustCompile(`HUB_ADMIN_LINK is set\. .*/enroll\?t=([\w-]+)\. Delete`).FindStringSubmatch(strings.TrimPrefix(e.logs.String(), before))
	if m == nil {
		t.Fatal(e.logs.String())
	}
	ok(t, e.register(e.browser(), newSoftAuthenticator(e.url, "localhost"), m[1], "new phone"))
}

func TestAdminLoginPage(t *testing.T) {
	e := setup(t)
	soft := e.enroll("Alice")
	b := e.browser()
	resp := b.get(e.url + "/admin")
	page := body(resp)
	// the passkey button is on this page: no second "Sign in with a passkey" page
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(page, `id="pk" data-next="/admin"`) || strings.Contains(page, "/login/telegram") ||
		resp.Header.Get("Content-Security-Policy") != passkeyCSP {
		t.Fatalf("admin, nobody logged in: %d %s", resp.StatusCode, page)
	}
	// the passkey login goes back to the admin UI
	if next := nextOf(t, e.passkey(b, soft, "/admin")); next != "/admin" {
		t.Fatalf("next %q", next)
	}
	if resp := b.get(e.url + "/admin"); resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		t.Fatalf("admin after login: %d", resp.StatusCode)
	}
	// someone logged in who isn't the admin: not a login page, a refusal
	e.tg.as(bob, "Bob", "bob")
	bob := e.browser()
	e.rp("stub").login(bob)
	if resp := bob.get(e.url + "/admin"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Bob: %d", resp.StatusCode)
	}
}

func TestAdminNeedsAPasskey(t *testing.T) {
	e := setup(t)
	b := e.browser()
	e.rp("running-club").login(b) // Alice, the admin, by Telegram only
	resp := b.get(e.url + "/admin")
	if page := body(resp); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(page, "Passkey sign-in only") || strings.Contains(page, "/login/telegram") {
		t.Fatalf("admin by Telegram: %d %s", resp.StatusCode, page)
	}
	if status, _ := e.call(b, http.MethodGet, "/admin/api/state", nil); status != http.StatusForbidden {
		t.Fatalf("API by Telegram: %d", status)
	}
	if resp := b.get(e.url+"/admin/backup", "Sec-Fetch-Site", "none"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("backup by Telegram: %d", resp.StatusCode)
	}
	nextOf(t, e.passkey(b, e.enroll("Alice"), "/admin"))
	if status, _ := e.call(b, http.MethodGet, "/admin/api/state", nil); status != http.StatusOK {
		t.Fatalf("API with the passkey: %d", status)
	}
}
