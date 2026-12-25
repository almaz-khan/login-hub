package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
)

// register: the enrollment page's script, with a software authenticator; the verify response
func (e *env) register(b *browser, soft *softAuthenticator, token, label string) *http.Response {
	e.t.Helper()
	resp := b.postJSON(e.url+"/enroll/options", map[string]string{"token": token})
	if resp.StatusCode != http.StatusOK {
		return resp
	}
	var o struct {
		Challenge string                       `json:"challenge"`
		Options   *protocol.CredentialCreation `json:"options"`
	}
	if err := json.Unmarshal([]byte(body(resp)), &o); err != nil {
		e.t.Fatal(err)
	}
	// JSON gives user.id back as a string; the authenticator wants its bytes
	id, _ := b64.DecodeString(o.Options.Response.User.ID.(string))
	o.Options.Response.User.ID = protocol.URLEncodedBase64(id)
	return b.postJSON(e.url+"/enroll/verify", map[string]any{"challenge": o.Challenge, "label": label, "credential": json.RawMessage(soft.register(o.Options))})
}

var linkRe = regexp.MustCompile(`/enroll\?t=([\w-]+)`)

// adminLink: the admin (logged in in b) makes a passkey link for person through the API
func (e *env) adminLink(b *browser, person string) string {
	e.t.Helper()
	status, out := e.call(b, http.MethodPost, "/admin/api/people/"+person+"/enroll", nil)
	m := linkRe.FindStringSubmatch(fmt.Sprint(out["link"]))
	if status != http.StatusOK || m == nil {
		e.t.Fatalf("admin link: %d %v", status, out)
	}
	return m[1]
}

func ok(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body(resp))
	}
}

func TestEnrollByLink(t *testing.T) {
	e := setup(t)
	admin := e.adminBrowser()
	token := e.adminLink(admin, "Bob")

	// Bob, on his own phone, not logged in anywhere
	phone := e.browser()
	resp := phone.get(e.url + "/enroll?t=" + token)
	if page := body(resp); resp.StatusCode != http.StatusOK || !strings.Contains(page, "For <b>Bob</b>") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'sha256-") {
		t.Fatalf("enroll page: %d %s", resp.StatusCode, page)
	}
	soft := newSoftAuthenticator(e.url, "localhost")
	ok(t, e.register(phone, soft, token, "  Bob's   iPhone\n"))

	var label string
	_ = e.cfg.Store.DB().QueryRow(`SELECT label FROM passkeys WHERE person = 'Bob'`).Scan(&label)
	if label != "Bob's iPhone" {
		t.Fatalf("label %q", label)
	}
	e.app.Load().wg.Wait()
	if m := e.bot.messages(); len(m) != 1 || !strings.Contains(m[0]["text"].(string), "New passkey: Bob") || m[0]["chat_id"] != alice {
		t.Fatalf("bot: %v", m)
	}
	// the new passkey already logs him in on that phone, and works for logins later
	if page := body(phone.get(e.url + "/")); !strings.Contains(page, "<b>Bob</b>, with passkey") {
		t.Fatal(page)
	}
	nextOf(t, e.passkey(e.browser(), soft, "/"))

	// the link worked once
	if resp := phone.get(e.url + "/enroll?t=" + token); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("used link page: %d", resp.StatusCode)
	}
	if resp := e.register(e.browser(), newSoftAuthenticator(e.url, "localhost"), token, "x"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("used link: %d", resp.StatusCode)
	}
}

func TestEnrollLinkRaces(t *testing.T) {
	e := setup(t)
	admin := e.adminBrowser()
	token := e.adminLink(admin, "Bob")
	// two devices start with the same link; only the first to finish gets a passkey
	a, b := e.browser(), e.browser()
	optA := a.postJSON(e.url+"/enroll/options", map[string]string{"token": token})
	ok(t, optA)
	ok(t, e.register(b, newSoftAuthenticator(e.url, "localhost"), token, "first"))
	var o struct {
		Challenge string                       `json:"challenge"`
		Options   *protocol.CredentialCreation `json:"options"`
	}
	_ = json.Unmarshal([]byte(body(optA)), &o)
	id, _ := b64.DecodeString(o.Options.Response.User.ID.(string))
	o.Options.Response.User.ID = protocol.URLEncodedBase64(id)
	late := a.postJSON(e.url+"/enroll/verify", map[string]any{"challenge": o.Challenge, "label": "second", "credential": json.RawMessage(newSoftAuthenticator(e.url, "localhost").register(o.Options))})
	if late.StatusCode != http.StatusForbidden || !strings.Contains(body(late), "already used") {
		t.Fatalf("second device: %d", late.StatusCode)
	}
	var n int
	_ = e.cfg.Store.DB().QueryRow(`SELECT count(*) FROM passkeys WHERE person = 'Bob'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d passkeys", n)
	}
	// and a link lasts 24 hours
	token = e.adminLink(admin, "Carol")
	e.shift.Add(int64((enrollTTL + time.Minute) / time.Second))
	if resp := e.browser().get(e.url + "/enroll?t=" + token); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expired link: %d", resp.StatusCode)
	}
}

func TestEnrollSelf(t *testing.T) {
	e := setup(t)
	b := e.browser()
	if resp := b.get(e.url + "/enroll"); resp.StatusCode != http.StatusForbidden || !strings.Contains(body(resp), "Sign in first") {
		t.Fatalf("not logged in: %d", resp.StatusCode)
	}
	if resp := e.register(b, newSoftAuthenticator(e.url, "localhost"), "", "x"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("options without login: %d", resp.StatusCode)
	}
	e.tg.as(bob, "Bob", "bob")
	e.rp("stub").login(b) // his first passkey, after Telegram alone
	e.exec(`INSERT INTO group_members (group_name, person) VALUES ('club', 'Bob')`)
	if page := body(b.get(e.url + "/")); !strings.Contains(page, `href="/enroll"`) {
		t.Fatal(page)
	}
	soft := newSoftAuthenticator(e.url, "localhost")
	ok(t, e.register(b, soft, "", "Mac"))
	// now the passkey-only app opens silently, with both proofs
	idt := e.rp("pk").login(b)
	var c struct {
		AMR []string `json:"amr"`
	}
	_ = idt.Claims(&c)
	if idt.Subject != "Bob" || strings.Join(c.AMR, ",") != "telegram,passkey" {
		t.Fatalf("%s %v", idt.Subject, c.AMR)
	}
	// the same authenticator again: refused, not duplicated
	if resp := e.register(b, soft, "", "Mac again"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate: %d", resp.StatusCode)
	}
}

// Telegram alone never adds a passkey for the admin, or for anyone who already has one: whoever
// takes over the Telegram account would get the admin UI and the passkey-only apps with it.
func TestEnrollSelfNeedsPasskey(t *testing.T) {
	e := setup(t)
	refused := func(who string, b *browser) {
		t.Helper()
		resp := b.get(e.url + "/enroll")
		if page := body(resp); resp.StatusCode != http.StatusForbidden || !strings.Contains(page, `data-next="/enroll"`) || strings.Contains(page, `id="enroll"`) {
			t.Fatalf("%s: page %d %s", who, resp.StatusCode, page)
		}
		if resp := e.register(b, newSoftAuthenticator(e.url, "localhost"), "", "thief"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: options %d", who, resp.StatusCode)
		}
	}
	count := func(person string) (n int) {
		_ = e.cfg.Store.DB().QueryRow(`SELECT count(*) FROM passkeys WHERE person = ?`, person).Scan(&n)
		return n
	}

	thief := e.browser()
	e.tg.as(alice, "Alice", "alice")
	e.rp("running-club").login(thief)
	refused("admin without a passkey", thief)
	soft := e.enroll("Alice")
	refused("admin with a passkey elsewhere", thief)
	if status, _ := e.call(thief, http.MethodGet, "/admin/api/state", nil); status != http.StatusForbidden || count("Alice") != 1 {
		t.Fatalf("admin API: %d, %d passkeys", status, count("Alice"))
	}

	// with the passkey she has, she can add another, and lands back on the page
	if next := nextOf(t, e.passkey(thief, soft, "/enroll")); next != "/enroll" {
		t.Fatalf("next %q", next)
	}
	ok(t, e.register(thief, newSoftAuthenticator(e.url, "localhost"), "", "Mac"))

	// Bob starts his first passkey after Telegram, but gets one elsewhere before he finishes
	phone := e.browser()
	e.tg.as(bob, "Bob", "bob")
	e.rp("stub").login(phone)
	started := phone.postJSON(e.url+"/enroll/options", map[string]string{})
	ok(t, started)
	var o struct {
		Challenge string                       `json:"challenge"`
		Options   *protocol.CredentialCreation `json:"options"`
	}
	if err := json.Unmarshal([]byte(body(started)), &o); err != nil {
		t.Fatal(err)
	}
	id, _ := b64.DecodeString(o.Options.Response.User.ID.(string))
	o.Options.Response.User.ID = protocol.URLEncodedBase64(id)
	e.enroll("Bob")
	late := phone.postJSON(e.url+"/enroll/verify", map[string]any{"challenge": o.Challenge, "label": "late", "credential": json.RawMessage(newSoftAuthenticator(e.url, "localhost").register(o.Options))})
	if late.StatusCode != http.StatusForbidden || count("Bob") != 1 {
		t.Fatalf("late: %d, %d passkeys", late.StatusCode, count("Bob"))
	}
	refused("someone with a passkey", phone)
	// a link still works
	ok(t, e.register(phone, newSoftAuthenticator(e.url, "localhost"), e.adminLink(thief, "Bob"), "by link"))
}

func TestEnrollRefusals(t *testing.T) {
	e := setup(t)
	b := e.browser()
	e.tg.as(bob, "Bob", "bob")
	e.rp("stub").login(b)
	soft := newSoftAuthenticator(e.url, "localhost")
	soft.origin = "https://evil.example"
	if resp := e.register(b, soft, "", "x"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong origin: %d", resp.StatusCode)
	}
	if resp := b.postJSON(e.url+"/enroll/options", map[string]string{}, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site: %d", resp.StatusCode)
	}
	if resp := e.register(b, newSoftAuthenticator(e.url, "localhost"), "not-a-token", "x"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("made-up token: %d", resp.StatusCode)
	}
}
