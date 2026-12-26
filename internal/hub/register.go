package hub

// Registering: someone adds themselves with a link the admin made (/register?t=…), so nobody has to
// type them into the admin UI first. The link works once and expires, only its hash is kept, and
// without a working one there is no registration. It is spent when the person is saved, not when
// the page is opened, so a chat app's link preview or a cancelled Telegram login doesn't use it up.
//
//	GET  /register?t=…       how to register; the form once Telegram has said who it is; "You're registered"
//	POST /register           the form: the Telegram account of this session → a new person
//	POST /register/options   without Telegram: registration options for a first passkey
//	POST /register/verify    the new credential → a new person with that passkey

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"

	"hub/internal/store"
)

const (
	maxNameRunes  = 60
	maxInviteDays = 30
)

func registerURL(token string) string { return "/register?t=" + url.QueryEscape(token) }

// invited: whether the link works, and the ways to register with it. A method that some app of the
// link's groups refuses would leave the person outside, so it isn't offered; if no method suits
// every app, it's Telegram, since a passkey can be added after it but not the other way round.
func (a *Server) invited(token string) (ok, telegram, passkey bool, err error) {
	if token == "" {
		return false, false, false, nil
	}
	ok, telegram, passkey, err = a.store.Invited(token)
	telegram = a.telegram && (telegram || !passkey)
	return ok, telegram, passkey || !telegram, err
}

func (a *Server) registerPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Cookie")
	token := r.URL.Query().Get("t")
	id, err := a.resolve(a.session(r))
	if err != nil {
		a.broken(w, err)
		return
	}
	if id.person != nil && token != "" { // just registered, or was before: the link isn't spent on them
		page(w, http.StatusOK, pageRegistered(id))
		return
	}
	ok, telegram, passkey, err := a.invited(token)
	switch {
	case err != nil:
		a.broken(w, err)
	case !ok:
		page(w, http.StatusNotFound, pageInviteUsed)
	case id.tg != nil && telegram:
		page(w, http.StatusOK, pageRegisterTelegram(id, token))
	default:
		pageScript(w, http.StatusOK, pageRegister(token, telegram, passkey))
	}
}

func (a *Server) register(w http.ResponseWriter, r *http.Request) {
	if !a.fromHub(r) {
		text(w, http.StatusForbidden, "Registering works only from the registration page")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	_ = r.ParseForm()
	token := r.PostForm.Get("t")
	id, err := a.resolve(a.session(r))
	if err != nil {
		a.broken(w, err)
		return
	}
	if id.person == nil && id.tg != nil {
		name := or(cleanName(r.PostForm.Get("name")), or(cleanName(id.tg.Name), id.tg.Username))
		p := store.Person{Key: newKey(name, id.tg.Username), Name: or(name, "No name"), TelegramID: id.tg.ID}
		groups, err := a.store.Register(store.TokenHash(token), p, nil)
		var refused *store.UserError
		switch {
		case errors.Is(err, store.ErrLinkUsed):
			page(w, http.StatusNotFound, pageInviteUsed)
			return
		case errors.As(err, &refused): // registered in another tab a moment ago: the page says so
			a.log.Printf("registration refused: %s: %s", id.label(), refused.Msg)
		case err != nil:
			a.broken(w, err)
			return
		default:
			how := "Telegram " + p.TelegramID
			if id.tg.Username != "" {
				how += " @" + id.tg.Username
			}
			a.registered(p, groups, how)
		}
	}
	// back to the page, which now says "You're registered" (or how to, if the session is gone)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", registerURL(token))
	w.WriteHeader(http.StatusSeeOther)
}

type registerChallenge struct {
	Session  webauthn.SessionData `json:"session"`
	LinkHash []byte               `json:"link"`
	Handle   []byte               `json:"handle"`
	Name     string               `json:"name"`
}

func (a *Server) registerOptions(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		jsonError(w, http.StatusForbidden, "Only from the registration page")
		return
	}
	var in struct {
		Token string `json:"token"`
		Name  string `json:"name"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in)
	ok, _, _, err := a.invited(in.Token)
	if err != nil {
		a.log.Printf("registration: %v", err)
		jsonError(w, http.StatusInternalServerError, "Couldn't start")
		return
	}
	if !ok {
		jsonError(w, http.StatusForbidden, "This link was already used or has expired")
		return
	}
	name := cleanName(in.Name)
	if name == "" {
		jsonError(w, http.StatusBadRequest, "Enter your name first")
		return
	}
	// nobody is saved yet: the person appears together with their passkey
	u := &waUser{handle: store.NewWebAuthnHandle(), name: name}
	options, session, err := a.beginPasskey(u)
	if err != nil {
		a.log.Printf("registration options: %v", err)
		jsonError(w, http.StatusInternalServerError, "Couldn't start")
		return
	}
	data, _ := json.Marshal(registerChallenge{Session: *session, LinkHash: store.TokenHash(in.Token), Handle: u.handle, Name: name})
	id := random()
	if err := a.store.PutChallenge(id, "signup", data, "", challengeTTL); err != nil {
		jsonError(w, http.StatusServiceUnavailable, "Too many requests at once, try again in a minute")
		return
	}
	jsonOut(w, http.StatusOK, map[string]any{"challenge": id, "options": options})
}

func (a *Server) registerVerify(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		jsonError(w, http.StatusForbidden, "Only from the registration page")
		return
	}
	var in struct {
		Challenge  string          `json:"challenge"`
		Label      string          `json:"label"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		jsonError(w, http.StatusBadRequest, "Couldn't read the passkey's answer")
		return
	}
	data, _, ok, err := a.store.TakeChallenge(in.Challenge, "signup")
	if err != nil || !ok {
		jsonError(w, http.StatusBadRequest, "The request expired. Try again")
		return
	}
	var ch registerChallenge
	if err := json.Unmarshal(data, &ch); err != nil {
		jsonError(w, http.StatusInternalServerError, "Couldn't save it")
		return
	}
	p := store.Person{Key: newKey(ch.Name, ""), Name: ch.Name}
	cred := a.finishPasskey(w, p.Key, &waUser{handle: ch.Handle, name: ch.Name}, ch.Session, in.Credential)
	if cred == nil {
		return
	}
	stored, _ := json.Marshal(cred)
	groups, err := a.store.Register(ch.LinkHash, p, &store.NewPasskey{ID: cred.ID, Data: stored, Handle: ch.Handle, Label: cleanLabel(in.Label)})
	switch {
	case errors.Is(err, store.ErrLinkUsed):
		jsonError(w, http.StatusForbidden, "This link was already used or has expired")
		return
	case err != nil:
		a.log.Printf("registration failed: %v", err)
		jsonError(w, http.StatusInternalServerError, "Couldn't save it")
		return
	}
	a.registered(p, groups, "passkey")
	s, _, err := a.addProof(a.session(r), nil, &pkProof{Person: p.Key, Cred: b64.EncodeToString(cred.ID), At: a.now().Unix()})
	if err == nil {
		a.saveSession(w, s)
	}
	jsonOut(w, http.StatusOK, map[string]bool{"done": true})
}

// registered: a new person, for the log and the notify person
func (a *Server) registered(p store.Person, groups []string, how string) {
	in := or(strings.Join(groups, ", "), "none")
	a.log.Printf("registered: %s («%s», %s), groups: %s", p.Key, p.Name, how, in)
	a.tell("🆕 Registered: " + p.Name + "\n" + how + "\nIn the hub: " + p.Key + "\nGroups: " + in)
}

func cleanName(s string) string { return cleanText(s, maxNameRunes) }

var notKey = regexp.MustCompile(`[^A-Za-z0-9]+`)

// newKey: a person key for someone who registers: their name (or Telegram username) if it is Latin,
// so logs stay readable, and always random digits. Apps keep people's data under this key, so
// nobody may end up with the key of someone else, not even of someone deleted.
func newKey(name, username string) string {
	base := username
	if strings.IndexFunc(name, func(r rune) bool { return r > 127 }) < 0 {
		base = name
	}
	base = notKey.ReplaceAllString(base, "-")
	base = strings.Trim(base[:min(len(base), 40)], "-")
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return or(base, "user") + "-" + hex.EncodeToString(b)
}
