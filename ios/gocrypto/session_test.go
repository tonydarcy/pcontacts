// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package pcrypto

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/go-proton-api/server"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/emersion/go-vcard"
)

const (
	testUser = "user"
	testPass = "correct horse battery staple"
)

// End to end against go-proton-api's in-process fake Proton server: login,
// key unlock, then fetch and decrypt a contact created through the API.
func TestSessionAgainstFakeServer(t *testing.T) {
	srv := server.New(server.WithTLS(false), server.WithLogger(io.Discard))
	defer srv.Close()
	userID, _, err := srv.CreateUser(testUser, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.CreateAddress(userID, testUser+"@"+srv.GetDomain(), []byte(testPass), true); err != nil {
		t.Fatal(err)
	}

	s := newSession(srv.GetHostURL(), DefaultAppVersion, func(*url.URL) bool { return true })
	state, err := s.Login(testUser, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if state.UID == "" || state.AccessToken == "" || state.RefreshToken == "" || state.Needs2FA {
		t.Fatalf("unexpected login state %+v", state)
	}
	if err := s.UnlockKeys(testPass); err != nil {
		t.Fatal(err)
	}

	// The fake server cannot decrypt cards it stores, so it only takes signed
	// ones; the encrypted path is covered by TestMergeCardsEncryptedAndTampered.
	createSignedContact(t, s, "Alice Example")

	list, err := s.FetchContacts()
	if err != nil {
		t.Fatal(err)
	}
	if list.Count() != 1 {
		t.Fatalf("got %d contacts", list.Count())
	}
	if !list.Verified(0) || !strings.Contains(list.Card(0), "FN:Alice Example") {
		t.Fatalf("verified=%v vcard=%q", list.Verified(0), list.Card(0))
	}

	// A later launch resumes from the saved refresh token and key passphrase.
	uid, refresh, keyPass := s.SavedUID(), s.SavedRefreshToken(), s.KeyPass()
	r := newSession(srv.GetHostURL(), DefaultAppVersion, func(*url.URL) bool { return true })
	if err := r.Resume(uid, refresh); err != nil {
		t.Fatal(err)
	}
	if r.SavedRefreshToken() == refresh {
		t.Fatal("refresh token did not rotate")
	}
	if err := r.UnlockWithKeyPass(keyPass); err != nil {
		t.Fatal(err)
	}
	if again, err := r.FetchContacts(); err != nil || again.Count() != 1 {
		t.Fatalf("resumed fetch: %v", err)
	}
	// The refresh made the first session's tokens stale; log out the resumed one.
	if err := r.Logout(); err != nil {
		t.Fatal(err)
	}
}

func TestUnlockKeysRejectsWrongPassword(t *testing.T) {
	srv := server.New(server.WithTLS(false), server.WithLogger(io.Discard))
	defer srv.Close()
	if _, _, err := srv.CreateUser(testUser, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	s := newSession(srv.GetHostURL(), DefaultAppVersion, func(*url.URL) bool { return true })
	if _, err := s.Login(testUser, testPass); err != nil {
		t.Fatal(err)
	}
	if err := s.UnlockKeys("wrong"); err == nil {
		t.Fatal("wrong password unlocked the keys")
	}
}

func TestHostGuardRefusesNonProtonHosts(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://mail-api.proton.me/core/v4/auth/info": true,
		"https://proton.me/":                           true,
		"http://mail-api.proton.me/":                   false,
		"https://evilproton.me/":                       false,
		"https://proton.me.evil.com/":                  false,
		"https://example.com/":                         false,
	} {
		u, _ := url.Parse(raw)
		if got := isProtonURL(u); got != want {
			t.Errorf("%s: got %v want %v", raw, got, want)
		}
	}
	guard := hostGuard{allow: isProtonURL, next: http.DefaultTransport}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if _, err := guard.RoundTrip(req); err == nil {
		t.Fatal("request to example.com was not refused")
	}
}

func createSignedContact(t *testing.T, s *Session, name string) {
	t.Helper()
	// The fake server checks the signature against the address key, which
	// UnlockKeys adds after the user key.
	keys := s.userKR.GetKeys()
	addrKR, err := crypto.NewKeyRing(keys[len(keys)-1])
	if err != nil {
		t.Fatal(err)
	}
	card, err := proton.NewCard(addrKR, proton.CardTypeSigned)
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Set(addrKR, vcard.FieldFormattedName, &vcard.Field{Value: name}); err != nil {
		t.Fatal(err)
	}
	res, err := s.c.CreateContacts(context.Background(), proton.CreateContactsReq{
		Contacts: []proton.ContactCards{{Cards: []*proton.Card{card}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Response.Code != proton.SuccessCode {
		t.Fatalf("create contact: %+v", res)
	}
}

func TestMergeCardsEncryptedAndTampered(t *testing.T) {
	key, err := crypto.GenerateKey("test", "test@example.com", "x25519", 0)
	if err != nil {
		t.Fatal(err)
	}
	kr, _ := crypto.NewKeyRing(key)
	clear, _ := proton.NewCard(kr, proton.CardTypeClear)
	_ = clear.Set(kr, vcard.FieldEmail, &vcard.Field{Value: "bob@example.com"})
	secret, _ := proton.NewCard(kr, proton.CardTypeEncrypted|proton.CardTypeSigned)
	_ = secret.Set(kr, vcard.FieldTelephone, &vcard.Field{Value: "+61 400 000 000"})

	text, verified, err := mergeCards(proton.Cards{clear, secret}, kr)
	if err != nil || !verified {
		t.Fatalf("verified=%v err=%v", verified, err)
	}
	for _, want := range []string{"EMAIL:bob@example.com", "TEL:+61 400 000 000", "VERSION:3.0"} {
		if !strings.Contains(text, want) {
			t.Errorf("merged vCard lacks %q", want)
		}
	}
	if strings.Count(text, "VERSION:") != 1 {
		t.Errorf("merged vCard has %d VERSION lines", strings.Count(text, "VERSION:"))
	}

	// A bad signature keeps the data but marks it unverified, as on Android.
	other, _ := crypto.GenerateKey("other", "other@example.com", "x25519", 0)
	otherKR, _ := crypto.NewKeyRing(other)
	forged, _ := proton.NewCard(otherKR, proton.CardTypeSigned)
	_ = forged.Set(otherKR, vcard.FieldNote, &vcard.Field{Value: "x"})
	if _, verified, err := mergeCards(proton.Cards{forged}, kr); err != nil || verified {
		t.Fatalf("forged card: verified=%v err=%v", verified, err)
	}
}
