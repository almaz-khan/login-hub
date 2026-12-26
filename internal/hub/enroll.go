package hub

// Adding passkeys. Two ways in:
//
//   - a link the admin made for a person (/enroll?t=…): single use, 24 hours, only its hash kept;
//   - someone already logged in adding this device (/enroll). The admin, and anyone who already has
//     a passkey, must have logged in with a passkey: otherwise a stolen Telegram account could make
//     itself one, and with it open the admin UI and the passkey-only apps.
//
// The passkey is saved at once and proves the person in this browser too. The bot tells the
// notify person. Resident key and user verification are required, as for the login.
//
//	GET  /enroll[?t=…]        the page; the same script as the login, its «create» half
//	POST /enroll/options      registration options for that person (single-use challenge)
//	POST /enroll/verify       the new credential → saved

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"hub/internal/store"
)

const (
	enrollTTL     = 24 * time.Hour
	maxLabelRunes = 60
)

// errNeedPasskey: logged in, but not well enough to add a passkey without a link
var errNeedPasskey = errors.New("a passkey login is needed first")

// enrollSubject: whom a passkey made now would belong to: the link's person, or the logged-in one.
// errNeedPasskey if that person has to log in with a passkey first.
func (a *Server) enrollSubject(r *http.Request, token string) (*store.Person, error) {
	if token != "" {
		key, err := a.store.Enrollment(token)
		if err != nil || key == "" {
			return nil, err
		}
		return a.store.Person(key)
	}
	id, err := a.resolve(a.session(r))
	if err != nil || id.person == nil || id.pk != nil {
		return id.person, err
	}
	need := id.person.Key == a.cfg.Admin
	if !need {
		if need, err = a.store.HasPasskeys(id.person.Key); err != nil {
			return nil, err
		}
	}
	if need {
		return nil, errNeedPasskey
	}
	return id.person, nil
}

func (a *Server) enrollPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("t")
	p, err := a.enrollSubject(r, token)
	switch {
	case errors.Is(err, errNeedPasskey):
		pageScript(w, http.StatusForbidden, pageEnrollConfirm)
	case err != nil:
		a.broken(w, err)
	case p == nil && token != "":
		page(w, http.StatusNotFound, pageLinkUsed)
	case p == nil:
		page(w, http.StatusForbidden, pageLoginFirst)
	default:
		pageScript(w, http.StatusOK, pageEnroll(p, token))
	}
}

type enrollChallenge struct {
	Session  webauthn.SessionData `json:"session"`
	LinkHash []byte               `json:"link,omitempty"`
}

func (a *Server) enrollOptions(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		jsonError(w, http.StatusForbidden, "Only from the sign-in page")
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in)
	p, err := a.enrollSubject(r, in.Token)
	if errors.Is(err, errNeedPasskey) {
		jsonError(w, http.StatusForbidden, "Sign in with a passkey you already have first")
		return
	}
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Couldn't start")
		return
	}
	if p == nil {
		jsonError(w, http.StatusForbidden, "This link was already used or has expired")
		return
	}
	u, err := a.waUser(p)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Couldn't start")
		return
	}
	options, session, err := a.beginPasskey(u)
	if err != nil {
		a.log.Printf("enroll options: %v", err)
		jsonError(w, http.StatusInternalServerError, "Couldn't start")
		return
	}
	ch := enrollChallenge{Session: *session}
	if in.Token != "" {
		ch.LinkHash = store.TokenHash(in.Token)
	}
	data, _ := json.Marshal(ch)
	id := random()
	if err := a.store.PutChallenge(id, "register", data, p.Key, challengeTTL); err != nil {
		jsonError(w, http.StatusServiceUnavailable, "Too many requests at once, try again in a minute")
		return
	}
	jsonOut(w, http.StatusOK, map[string]any{"challenge": id, "options": options})
}

// beginPasskey: what the browser needs to make a passkey for u
func (a *Server) beginPasskey(u *waUser) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	return a.wa.BeginRegistration(u,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude),
	)
}

// finishPasskey: the credential the browser made for u, checked; nil after answering with the refusal
func (a *Server) finishPasskey(w http.ResponseWriter, key string, u *waUser, session webauthn.SessionData, raw []byte) *webauthn.Credential {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		a.log.Printf("enroll failed: %s: parse: %v", key, err)
		jsonError(w, http.StatusBadRequest, "Couldn't read the passkey's answer")
		return nil
	}
	cred, err := a.wa.CreateCredential(u, session, parsed)
	if err != nil {
		a.log.Printf("enroll failed: %s: %s", key, describe(err))
		jsonError(w, http.StatusForbidden, "The passkey couldn't be verified")
		return nil
	}
	return cred
}

func (a *Server) enrollVerify(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		jsonError(w, http.StatusForbidden, "Only from the sign-in page")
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
	data, key, ok, err := a.store.TakeChallenge(in.Challenge, "register")
	if err != nil || !ok {
		jsonError(w, http.StatusBadRequest, "The request expired. Try again")
		return
	}
	var ch enrollChallenge
	if err := json.Unmarshal(data, &ch); err != nil {
		jsonError(w, http.StatusInternalServerError, "Couldn't save it")
		return
	}
	p, err := a.store.Person(key)
	if err != nil || p == nil {
		jsonError(w, http.StatusForbidden, "That person no longer exists")
		return
	}
	// without a link, it must still be that person logged in here, and well enough
	if ch.LinkHash == nil {
		now, err := a.enrollSubject(r, "")
		if err != nil || now == nil || now.Key != p.Key {
			jsonError(w, http.StatusForbidden, "Sign in again and try again")
			return
		}
	}
	u, err := a.waUser(p)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Couldn't save it")
		return
	}
	cred := a.finishPasskey(w, p.Key, u, ch.Session, in.Credential)
	if cred == nil {
		return
	}
	label := cleanLabel(in.Label)
	stored, _ := json.Marshal(cred)
	if ch.LinkHash != nil {
		err = a.store.AddPasskeyWithLink(ch.LinkHash, p.Key, cred.ID, stored, label)
	} else {
		err = a.store.AddPasskey(p.Key, cred.ID, stored, label, p.Key)
	}
	switch {
	case errors.Is(err, store.ErrLinkUsed):
		jsonError(w, http.StatusForbidden, "This link was already used or has expired")
		return
	case err != nil && strings.Contains(err.Error(), "UNIQUE"):
		jsonError(w, http.StatusConflict, "This passkey is already added")
		return
	case err != nil:
		a.log.Printf("enroll failed: %s: %v", p.Key, err)
		jsonError(w, http.StatusInternalServerError, "Couldn't save it")
		return
	}
	how := "signed in"
	if ch.LinkHash != nil {
		how = "by link"
	}
	a.log.Printf("passkey added: %s («%s», %s)", p.Key, label, how)
	a.tell("🔑 New passkey: " + p.Key + " (“" + label + "”, " + how + ")")
	s, _, err := a.addProof(a.session(r), nil, &pkProof{Person: p.Key, Cred: b64.EncodeToString(cred.ID), At: a.now().Unix()})
	if err == nil {
		a.saveSession(w, s)
	}
	jsonOut(w, http.StatusOK, map[string]bool{"done": true})
}

// cleanLabel: the device name, trimmed to something a list can show
func cleanLabel(s string) string { return or(cleanText(s, maxLabelRunes), "Passkey") }

// cleanText: one line of at most maxRunes characters
func cleanText(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
	if utf8.RuneCountInString(s) > maxRunes {
		s = strings.TrimSpace(string([]rune(s)[:maxRunes]))
	}
	return s
}
