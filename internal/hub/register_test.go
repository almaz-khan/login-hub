package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
)

var inviteRe = regexp.MustCompile(`/register\?t=([\w-]+)$`)

// invite: the admin (logged in in b) makes a registration link for these groups; its token
func (e *env) invite(b *browser, days int, groups ...string) string {
	e.t.Helper()
	out := e.mustCall(b, http.MethodPost, "/admin/api/invites", map[string]any{"groups": groups, "days": days})
	m := inviteRe.FindStringSubmatch(fmt.Sprint(out["link"]))
	if m == nil {
		e.t.Fatalf("link: %v", out)
	}
	return m[1]
}

func (e *env) people() (n int) {
	_ = e.cfg.Store.DB().QueryRow(`SELECT count(*) FROM people`).Scan(&n)
	return n
}

// submit: the registration form; the page it ends on
func (e *env) submit(b *browser, token, name string, headers ...string) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.url+"/register", strings.NewReader(url.Values{"t": {token}, "name": {name}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := b.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

// signup: the page's script, up to the browser's answer; finish sends that
func (e *env) signup(b *browser, soft *softAuthenticator, token, name string) (*http.Response, func() *http.Response) {
	e.t.Helper()
	resp := b.postJSON(e.url+"/register/options", map[string]string{"token": token, "name": name})
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	var o struct {
		Challenge string                       `json:"challenge"`
		Options   *protocol.CredentialCreation `json:"options"`
	}
	if err := json.Unmarshal([]byte(body(resp)), &o); err != nil {
		e.t.Fatal(err)
	}
	id, _ := b64.DecodeString(o.Options.Response.User.ID.(string))
	o.Options.Response.User.ID = protocol.URLEncodedBase64(id)
	return resp, func() *http.Response {
		return b.postJSON(e.url+"/register/verify", map[string]any{"challenge": o.Challenge, "credential": json.RawMessage(soft.register(o.Options))})
	}
}

func TestRegisterNeedsALink(t *testing.T) {
	e := setup(t)
	b := e.browser()
	for _, path := range []string{"/register", "/register?t=", "/register?t=made-up"} {
		if resp := b.get(e.url + path); resp.StatusCode != http.StatusNotFound || !strings.Contains(body(resp), "doesn't work") {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}
	for _, token := range []string{"", "made-up"} {
		if resp, _ := e.signup(b, nil, token, "Eve"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("options with %q: %d", token, resp.StatusCode)
		}
		e.tg.as(dave, "Dave", "dave")
		dave := e.browser()
		dave.get(e.url + "/login/telegram")
		if resp := e.submit(dave, token, "Dave"); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("form with %q: %d", token, resp.StatusCode)
		}
	}
	if e.people() != 3 {
		t.Fatalf("%d people", e.people())
	}
	// and only the admin makes links
	if status, _ := e.call(b, http.MethodPost, "/admin/api/invites", map[string]any{"days": 1}); status != http.StatusForbidden {
		t.Fatalf("link by nobody: %d", status)
	}
}

func TestRegisterWithTelegram(t *testing.T) {
	e := setup(t)
	admin := e.adminBrowser()
	token := e.invite(admin, 7, "club")

	e.tg.as(dave, "Dave <D>", "dave")
	b := e.browser()
	page := body(b.get(e.url + "/register?t=" + token))
	// the club opens Telegram-only apps, so a passkey alone would leave him outside: not offered
	if !strings.Contains(page, "Register with Telegram") || strings.Contains(page, `id="register"`) {
		t.Fatal(page)
	}
	page = body(b.get(e.url + "/login/telegram?next=" + url.QueryEscape("/register?t="+token)))
	if !strings.Contains(page, `value="Dave &lt;D&gt;"`) || !strings.Contains(page, `action="/register"`) || e.people() != 3 {
		t.Fatalf("form (%d people): %s", e.people(), page)
	}
	if resp := e.submit(b, token, "Dave", "Sec-Fetch-Site", "same-site"); resp.StatusCode != http.StatusForbidden || e.people() != 3 {
		t.Fatalf("from another site: %d", resp.StatusCode)
	}
	if page = body(e.submit(b, token, "  Dave \n D ")); !strings.Contains(page, "You're registered") || !strings.Contains(page, "<b>Dave D</b>") {
		t.Fatal(page)
	}
	idt := e.rp("running-club").login(b)
	if !regexp.MustCompile(`^Dave-D-[0-9a-f]{8}$`).MatchString(idt.Subject) {
		t.Fatalf("sub %q", idt.Subject)
	}
	e.app.Load().wg.Wait()
	m := e.bot.messages()
	if last := m[len(m)-1]["text"].(string); !strings.Contains(last, "Registered: Dave D\nTelegram 444 @dave\nIn the hub: "+idt.Subject+"\nGroups: club") {
		t.Fatalf("bot: %q", last)
	}

	// the link is spent: for him it says he's registered, for anyone else it doesn't work
	if page := body(e.submit(b, token, "Again")); !strings.Contains(page, "<b>Dave D</b>") || e.people() != 4 {
		t.Fatal(page)
	}
	if resp := e.browser().get(e.url + "/register?t=" + token); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("used link: %d", resp.StatusCode)
	}
	if st := e.state(admin); len(st.Invites) != 0 {
		t.Fatalf("invites: %+v", st.Invites)
	}
}

func TestRegisterWithPasskey(t *testing.T) {
	e := setup(t)
	admin := e.adminBrowser()
	e.mustCall(admin, http.MethodPost, "/admin/api/groups", map[string]string{"name": "friends"})
	e.exec(`INSERT INTO app_access (app, group_name) VALUES ('pk', 'friends')`)
	token := e.invite(admin, 1, "friends")

	b := e.browser()
	page := body(b.get(e.url + "/register?t=" + token))
	if strings.Contains(page, "Register with Telegram") || !strings.Contains(page, `id="register"`) {
		t.Fatal(page) // a passkey-only app: Telegram isn't offered
	}
	soft := newSoftAuthenticator(e.url, "localhost")
	if resp, _ := e.signup(b, soft, token, "  "); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("no name: %d", resp.StatusCode)
	}
	// two devices start with the same link; only the first to finish is registered
	_, finish := e.signup(b, soft, token, "Гина")
	_, late := e.signup(e.browser(), newSoftAuthenticator(e.url, "localhost"), token, "Late")
	ok(t, finish())
	if resp := late(); resp.StatusCode != http.StatusForbidden || !strings.Contains(body(resp), "already used") {
		t.Fatalf("second device: %d", resp.StatusCode)
	}
	if e.people() != 4 {
		t.Fatalf("%d people", e.people())
	}
	if page := body(b.get(e.url + "/register?t=" + token)); !strings.Contains(page, "<b>Гина</b>, with passkey") {
		t.Fatal(page)
	}
	idt := e.rp("pk").login(b)
	if !regexp.MustCompile(`^user-[0-9a-f]{8}$`).MatchString(idt.Subject) {
		t.Fatalf("sub %q", idt.Subject)
	}
	// the passkey works for later logins elsewhere
	nextOf(t, e.passkey(e.browser(), soft, "/"))
}

func TestInvites(t *testing.T) {
	e := setup(t)
	admin := e.adminBrowser()
	for name, in := range map[string]map[string]any{
		"no days":       {"groups": []string{}},
		"too long":      {"days": 31},
		"unknown group": {"groups": []string{"nope"}, "days": 1},
	} {
		if status, out := e.call(admin, http.MethodPost, "/admin/api/invites", in); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}

	// no groups: both ways to register, and an existing person doesn't use the link up
	token := e.invite(admin, 1)
	if page := body(admin.get(e.url + "/register?t=" + token)); !strings.Contains(page, "You're registered") {
		t.Fatal(page)
	}
	page := body(e.browser().get(e.url + "/register?t=" + token))
	if !strings.Contains(page, "Register with Telegram") || !strings.Contains(page, `id="register"`) {
		t.Fatal(page)
	}

	// deleted, it stops working
	st := e.state(admin)
	if len(st.Invites) != 1 || len(st.Invites[0].Groups) != 0 || strings.Contains(fmt.Sprint(st.Invites), token) {
		t.Fatalf("invites: %+v", st.Invites)
	}
	e.mustCall(admin, http.MethodDelete, "/admin/api/invites/"+st.Invites[0].ID, nil)
	if resp := e.browser().get(e.url + "/register?t=" + token); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted link: %d", resp.StatusCode)
	}

	// and so does one past its time, also for someone who opened it before
	token = e.invite(admin, 1)
	b := e.browser()
	e.tg.as(dave, "Dave", "dave")
	b.get(e.url + "/login/telegram")
	e.shift.Add(int64((24*time.Hour + time.Minute) / time.Second))
	if resp := e.submit(b, token, "Dave"); resp.StatusCode != http.StatusNotFound || e.people() != 3 {
		t.Fatalf("expired link: %d", resp.StatusCode)
	}
	if st := e.state(admin); len(st.Invites) != 0 {
		t.Fatalf("expired invites: %+v", st.Invites)
	}
}
