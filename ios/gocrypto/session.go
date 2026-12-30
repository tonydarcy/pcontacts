// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package pcrypto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/emersion/go-vcard"
	"github.com/sirupsen/logrus"
)

// DefaultHostURL and DefaultAppVersion match :core:proton-api ProtonApiConfig.
// [V] android-mail@3.0.12 is the newest x-pm-appversion that still allows the
// direct auth/info SRP flow (see ProtonApiConfig and docs/API_RESEARCH.md §2).
const (
	DefaultHostURL    = "https://mail-api.proton.me"
	DefaultAppVersion = "android-mail@3.0.12"
)

// ErrNotLoggedIn is returned when a call needs a completed login.
var ErrNotLoggedIn = errors.New("not logged in")

// Session is one Proton login, used from Swift (ADR-0030). Decrypted contact
// data is only ever returned to the caller; nothing here logs or stores it.
type Session struct {
	m       *proton.Manager
	c       *proton.Client
	auth    proton.Auth
	userKR  *crypto.KeyRing
	keyPass []byte
}

// LoginState tells the app what the next login step is and carries the
// tokens it must keep in the Keychain.
type LoginState struct {
	UID             string
	AccessToken     string
	RefreshToken    string
	Needs2FA        bool
	NeedsMailboxPwd bool
}

// NewSession talks to Proton through DefaultHostURL with DefaultAppVersion.
func NewSession() *Session {
	return newSession(DefaultHostURL, DefaultAppVersion, isProtonURL)
}

func newSession(hostURL, appVersion string, allowURL func(*url.URL) bool) *Session {
	// go-proton-api logs through logrus and resty; nothing either says may
	// reach device logs (request paths carry contact IDs).
	logrus.SetOutput(io.Discard)
	return &Session{m: proton.New(
		proton.WithHostURL(hostURL),
		proton.WithAppVersion(appVersion),
		proton.WithLogger(discardLogger{}),
		proton.WithTransport(hostGuard{allow: allowURL, next: http.DefaultTransport}),
	)}
}

// Login runs SRP via go-srp, which verifies the modulus signature first (ADR-0029).
func (s *Session) Login(username, password string) (*LoginState, error) {
	c, auth, err := s.m.NewClientWithLogin(context.Background(), username, []byte(password))
	if err != nil {
		return nil, err
	}
	s.use(c, auth)
	return &LoginState{
		UID:             auth.UID,
		AccessToken:     auth.AccessToken,
		RefreshToken:    auth.RefreshToken,
		Needs2FA:        auth.TwoFA.Enabled&proton.HasTOTP != 0,
		NeedsMailboxPwd: auth.PasswordMode == proton.TwoPasswordMode,
	}, nil
}

// Resume continues a saved session from its UID and refresh token. The
// refresh token rotates: the caller must save SavedUID and SavedRefreshToken
// again after this and after every later call.
func (s *Session) Resume(uid, refreshToken string) error {
	c, auth, err := s.m.NewClientWithRefresh(context.Background(), uid, refreshToken)
	if err != nil {
		return err
	}
	s.use(c, auth)
	return nil
}

func (s *Session) use(c *proton.Client, auth proton.Auth) {
	s.c, s.auth = c, auth
	c.AddAuthHandler(func(a proton.Auth) { s.auth = a })
}

// SavedUID and SavedRefreshToken are the session's current values, to keep
// in the Keychain (plain methods, so gomobile names them predictably).
func (s *Session) SavedUID() string          { return s.auth.UID }
func (s *Session) SavedRefreshToken() string { return s.auth.RefreshToken }

// Submit2FA sends the TOTP code.
func (s *Session) Submit2FA(code string) error {
	if s.c == nil {
		return ErrNotLoggedIn
	}
	return s.c.Auth2FA(context.Background(), proton.Auth2FAReq{TwoFactorCode: code})
}

// UnlockKeys unlocks the user keys with the login password (one-password
// mode) or the mailbox password (two-password mode).
func (s *Session) UnlockKeys(password string) error {
	if s.c == nil {
		return ErrNotLoggedIn
	}
	ctx := context.Background()
	user, err := s.c.GetUser(ctx)
	if err != nil {
		return err
	}
	salts, err := s.c.GetSalts(ctx)
	if err != nil {
		return err
	}
	keyPass, err := salts.SaltForKey([]byte(password), user.Keys.Primary().ID)
	if err != nil {
		return err
	}
	return s.unlock(ctx, user, keyPass)
}

// KeyPass is the salted key passphrase from the last unlock. Like Android's
// keyPassword (ADR-0009) it is kept in the Keychain so a resumed session can
// unlock without asking for the password again.
func (s *Session) KeyPass() []byte { return s.keyPass }

// UnlockWithKeyPass unlocks the keys with a saved KeyPass.
func (s *Session) UnlockWithKeyPass(keyPass []byte) error {
	if s.c == nil {
		return ErrNotLoggedIn
	}
	ctx := context.Background()
	user, err := s.c.GetUser(ctx)
	if err != nil {
		return err
	}
	return s.unlock(ctx, user, keyPass)
}

func (s *Session) unlock(ctx context.Context, user proton.User, keyPass []byte) error {
	userKR, err := user.Keys.Unlock(keyPass, nil)
	if err != nil {
		return err
	}
	addrs, err := s.c.GetAddresses(ctx)
	if err != nil {
		return err
	}
	// ADR-0020: cards may be encrypted to any active user or address key.
	// go-proton-api unlocks only active keys, verifies each address-key
	// token's signature, and skips keys that fail.
	all, err := userKR.Copy()
	if err != nil {
		return err
	}
	for _, addr := range addrs {
		addrKR := addr.Keys.TryUnlock(keyPass, userKR)
		if addrKR == nil {
			continue
		}
		for _, key := range addrKR.GetKeys() {
			if err := all.AddKey(key); err != nil {
				return err
			}
		}
	}
	s.userKR, s.keyPass = all, keyPass
	return nil
}

// Logout revokes the session on the server and forgets the keys.
func (s *Session) Logout() error {
	if s.c == nil {
		return nil
	}
	err := s.c.AuthDelete(context.Background())
	s.c.Close()
	s.c, s.userKR, s.keyPass = nil, nil, nil
	return err
}

// ContactList is a gomobile-friendly list of decrypted contacts.
type ContactList struct {
	items []contactItem
}

type contactItem struct {
	id, vcard string
	verified  bool
}

func (l *ContactList) Count() int             { return len(l.items) }
func (l *ContactList) ContactID(i int) string { return l.items[i].id }
func (l *ContactList) Card(i int) string      { return l.items[i].vcard }
func (l *ContactList) Verified(i int) bool    { return l.items[i].verified }

// FetchContacts downloads every contact's encrypted cards and decrypts them
// on the device (ADR-0007). A card whose signature does not verify is kept
// with Verified false, as on Android.
// [U] go-proton-api reads one contact from /contacts/v4/{id}; Android uses
// /contacts/v4/contacts/{id} [V]. Proton Bridge relies on the former.
func (s *Session) FetchContacts() (*ContactList, error) {
	if s.c == nil || s.userKR == nil {
		return nil, ErrNotLoggedIn
	}
	ctx := context.Background()
	metas, err := s.c.GetAllContacts(ctx)
	if err != nil {
		return nil, err
	}
	list := &ContactList{}
	for _, meta := range metas {
		contact, err := s.c.GetContact(ctx, meta.ID)
		if err != nil {
			return nil, err
		}
		text, verified, err := mergeCards(contact.Cards, s.userKR)
		if err != nil {
			return nil, fmt.Errorf("contact %s: %w", meta.ID, err)
		}
		list.items = append(list.items, contactItem{id: meta.ID, vcard: text, verified: verified})
	}
	return list, nil
}

// mergeCards decrypts and verifies each card and merges them into one vCard.
// The result is labelled 3.0 because iOS's CNContactVCardSerialization reads
// 3.0. [A] Proton's 4.0 cards use no 4.0-only syntax iOS fails to parse;
// checked against a real account in the first test build.
func mergeCards(cards proton.Cards, kr *crypto.KeyRing) (string, bool, error) {
	merged := vcard.Card{}
	verified := true
	for _, card := range cards {
		data := card.Data
		if card.Type&proton.CardTypeEncrypted != 0 {
			msg, err := crypto.NewPGPMessageFromArmored(data)
			if err != nil {
				return "", false, err
			}
			plain, err := kr.Decrypt(msg, nil, 0)
			if err != nil {
				return "", false, err
			}
			data = plain.GetString()
		}
		if card.Type&proton.CardTypeSigned != 0 {
			verified = verified && verifies(kr, data, card.Signature)
		}
		dec, err := vcard.NewDecoder(strings.NewReader(data)).Decode()
		if err != nil {
			return "", false, err
		}
		for key, fields := range dec {
			if key == vcard.FieldVersion {
				continue
			}
			for _, f := range fields {
				merged.Add(key, f)
			}
		}
	}
	merged.SetValue(vcard.FieldVersion, "3.0")
	var buf bytes.Buffer
	if err := vcard.NewEncoder(&buf).Encode(merged); err != nil {
		return "", false, err
	}
	return buf.String(), verified, nil
}

func verifies(kr *crypto.KeyRing, data, armoredSig string) bool {
	sig, err := crypto.NewPGPSignatureFromArmored(armoredSig)
	if err != nil {
		return false
	}
	return kr.VerifyDetached(crypto.NewPlainMessageFromString(data), sig, crypto.GetUnixTime()) == nil
}

type discardLogger struct{}

func (discardLogger) Errorf(string, ...interface{}) {}
func (discardLogger) Warnf(string, ...interface{})  {}
func (discardLogger) Debugf(string, ...interface{}) {}

// hostGuard refuses any request to a host outside *.proton.me (ADR-0015),
// including redirects, mirroring the Android DNS resolver check.
type hostGuard struct {
	allow func(*url.URL) bool
	next  http.RoundTripper
}

func (g hostGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	if !g.allow(req.URL) {
		return nil, fmt.Errorf("refusing request to host %q", req.URL.Hostname())
	}
	return g.next.RoundTrip(req)
}

func isProtonURL(u *url.URL) bool {
	host := u.Hostname()
	return u.Scheme == "https" && (host == "proton.me" || strings.HasSuffix(host, ".proton.me"))
}
