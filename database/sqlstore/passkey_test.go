package sqlstore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

type softKey struct {
	key     *ecdsa.PrivateKey
	id      []byte
	user    string
	origin  string
	counter uint32
	flags   byte
}

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &softKey{key: key, id: []byte(rand.Text()), origin: "https://app.test", flags: 0x05}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (k *softKey) client(kind, challenge string) []byte {
	out, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return out
}

func (k *softKey) authData(flags byte) []byte {
	rp := sha256.Sum256([]byte("app.test"))
	return binary.BigEndian.AppendUint32(append(rp[:], flags), k.counter)
}

func (k *softKey) create(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var options struct {
		PublicKey struct {
			Challenge string
			User      struct{ ID string }
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &options); err != nil {
		t.Fatal(err, w.Body)
	}
	k.user = options.PublicKey.User.ID
	point, err := k.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	data := append(k.authData(k.flags|0x40), make([]byte, 16)...)
	data = binary.BigEndian.AppendUint16(data, uint16(len(k.id)))
	data = append(data, k.id...)
	data = append(data, 0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32)
	data = append(data, point[1:33]...)
	data = append(data, 0x22, 0x58, 32)
	data = append(data, point[33:]...)
	object := append([]byte("\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"), byte(len(data)))
	return k.answer(map[string]any{"clientDataJSON": b64(k.client("webauthn.create", options.PublicKey.Challenge)), "attestationObject": b64(append(object, data...))})
}

func (k *softKey) get(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var options struct{ PublicKey struct{ Challenge string } }
	if err := json.Unmarshal(w.Body.Bytes(), &options); err != nil {
		t.Fatal(err, w.Body)
	}
	k.counter++
	data, client := k.authData(k.flags), k.client("webauthn.get", options.PublicKey.Challenge)
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(data[:len(data):len(data)], hash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.answer(map[string]any{"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(signature), "userHandle": k.user})
}

func (k *softKey) answer(response map[string]any) string {
	out, _ := json.Marshal(map[string]any{"id": b64(k.id), "rawId": b64(k.id), "type": "public-key", "clientExtensionResults": map[string]any{}, "response": response})
	return string(out)
}

func passkeyApp(t *testing.T) accountApp {
	return newAccountApp(t, func(c *authapi.Config) { c.EnablePasskeys, c.PublicBaseURL = true, "https://app.test" })
}

func (a accountApp) finish(path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, r)
	return w
}

func (a accountApp) addKey(k *softKey, cookies []*http.Cookie) {
	a.t.Helper()
	start := a.post("/api/account/passkeys/start", url.Values{"name": {"My phone"}, "current": {"password1"}}, cookies...)
	a.want("start", start, 200)
	a.want("add", a.finish("/api/account/passkeys/finish", k.create(a.t, start), append(cookies, start.Result().Cookies()...)...), 303)
}

func (a accountApp) keyLogin(k *softKey) *httptest.ResponseRecorder {
	a.t.Helper()
	start := a.post("/api/passkey/start", nil)
	a.want("login start", start, 200)
	return a.finish("/api/passkey/finish", k.get(a.t, start), start.Result().Cookies()...)
}

func TestPasskeyLogin(t *testing.T) {
	a, key := passkeyApp(t), newSoftKey(t)
	cookies := a.user("ann@example.com")
	a.want("signed out", a.post("/api/account/passkeys/start", url.Values{"name": {"x"}}), 401)
	a.want("wrong password", a.post("/api/account/passkeys/start", url.Values{"name": {"x"}, "current": {"no"}}, cookies...), 401)
	a.addKey(key, cookies)
	done := a.keyLogin(key)
	a.want("login", done, 303)
	page := request(a.router, "GET", "/account", "", done.Result().Cookies()...)
	if !strings.Contains(page.Body.String(), "My phone") || !strings.Contains(page.Body.String(), "ann@example.com") {
		t.Fatal(page.Code, page.Body)
	}

	start := a.post("/api/passkey/start", nil)
	body := key.get(t, start)
	a.want("first use", a.finish("/api/passkey/finish", body, start.Result().Cookies()...), 303)
	key.counter = 0
	if w := a.finish("/api/passkey/finish", body, start.Result().Cookies()...); w.Code == 303 {
		t.Fatal("the same answer works twice")
	}
	a.want("copied key with an old counter", a.keyLogin(key), 401)
	key.counter = 10
	a.want("without cookie", a.finish("/api/passkey/finish", key.get(t, a.post("/api/passkey/start", nil))), 400)
	other := a.post("/api/passkey/start", nil)
	a.want("another challenge", a.finish("/api/passkey/finish", key.get(t, a.post("/api/passkey/start", nil)), other.Result().Cookies()...), 401)
	key.origin = "https://evil.test"
	a.want("another website", a.keyLogin(key), 401)
	key.origin, key.flags = "https://app.test", 0x01
	a.want("without fingerprint or PIN", a.keyLogin(key), 401)
	key.flags = 0x05
	stranger := newSoftKey(t)
	stranger.id, stranger.user = key.id, key.user
	stranger.counter = 50
	a.want("wrong private key", a.keyLogin(stranger), 401)
	a.want("still works", a.keyLogin(key), 303)
}

func TestSyncedPasskeyWithoutCounter(t *testing.T) {
	a, key := passkeyApp(t), newSoftKey(t)
	key.flags = 0x1d
	a.addKey(key, a.user("ann@example.com"))
	for range 2 {
		start := a.post("/api/passkey/start", nil)
		key.counter = ^uint32(0)
		a.want("login", a.finish("/api/passkey/finish", key.get(t, start), start.Result().Cookies()...), 303)
	}
}

func TestPasskeysAreRemoved(t *testing.T) {
	a := passkeyApp(t)
	cookies, bob := a.user("ann@example.com"), a.user("bob@example.com")
	user, _ := a.module.Database.FindUserByEmail(t.Context(), "ann@example.com")
	store := a.module.Database.(*Store)
	id := func() string {
		saved, err := store.ListPasskeys(t.Context(), user.ID)
		if err != nil || len(saved) != 1 {
			t.Fatal(saved, err)
		}
		return saved[0].ID
	}
	key := newSoftKey(t)
	a.addKey(key, cookies)
	a.post("/api/account/passkeys/delete", url.Values{"id": {id()}}, bob...)
	a.want("bob cannot remove it", a.keyLogin(key), 303)
	a.want("remove", a.post("/api/account/passkeys/delete", url.Values{"id": {id()}}, cookies...), 303)
	a.want("removed", a.keyLogin(key), 401)

	key = newSoftKey(t)
	a.addKey(key, cookies)
	if err := a.module.AdminSetPassword(context.Background(), user.ID, "password1"); err != nil {
		t.Fatal(err)
	}
	a.want("after admin reset", a.keyLogin(key), 401)
	cookies = a.post("/api/login", url.Values{"email": {"ann@example.com"}, "password": {"password1"}}).Result().Cookies()
	key = newSoftKey(t)
	a.addKey(key, cookies)
	a.want("delete account", a.post("/api/account/delete", url.Values{"sure": {"DELETE"}, "current": {"password1"}}, cookies...), 303)
	a.want("after delete", a.keyLogin(key), 401)
}

func TestPasskeySettings(t *testing.T) {
	for base, good := range map[string]bool{"": false, "http://127.0.0.1:8080": false, "http://app.test": false, "https://app.test": true, "http://localhost:8080": true} {
		store := New(Config{DSN: t.TempDir() + "/a.db"})
		err := authapi.New(authapi.Config{Router: gin.New(), Database: store, SessionKey: []byte(strings.Repeat("k", 32)), EnableAccount: true, EnablePasskeys: true, PublicBaseURL: base}).Init()
		if (err == nil) != good {
			t.Errorf("%q: %v", base, err)
		}
		_ = store.Close()
	}
}
