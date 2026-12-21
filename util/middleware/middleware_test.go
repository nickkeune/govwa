package middleware

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/securecookie"
	"github.com/govwa/user/session"
	"github.com/govwa/util/config"
	"github.com/julienschmidt/httprouter"
)

func randomHexKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func setupStore(t *testing.T) {
	t.Helper()
	t.Setenv(config.SessionKeyEnv, randomHexKey(t))
	t.Setenv(config.SessionEncryptionKeyEnv, randomHexKey(t))
	if err := session.InitStore(); err != nil {
		t.Fatal(err)
	}
}

func protectedRoute() httprouter.Handle {
	return New().AuthCheck(func(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {
		w.WriteHeader(http.StatusOK)
	})
}

func forgedCookie(t *testing.T, hashKey []byte) *http.Cookie {
	t.Helper()
	values := map[interface{}]interface{}{
		"govwa_session": true,
		"id":            "1",
		"uname":         "admin",
	}
	codec := securecookie.New(hashKey, nil)
	encoded, err := codec.Encode("govwa", values)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "govwa", Value: encoded}
}

func TestAuthCheckRejectsForgedCookies(t *testing.T) {
	setupStore(t)

	cases := map[string][]byte{
		"empty key":         []byte(""),
		"old committed key": []byte("G0Vw444"),
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/index", nil)
			req.AddCookie(forgedCookie(t, key))
			rec := httptest.NewRecorder()

			protectedRoute()(rec, req, nil)

			if rec.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusSeeOther)
			}
			if loc := rec.Header().Get("Location"); loc != "/login" {
				t.Fatalf("Location = %q, want /login", loc)
			}
		})
	}
}

func TestAuthCheckAcceptsServerIssuedSession(t *testing.T) {
	setupStore(t)

	loginRec := httptest.NewRecorder()
	session.New().SetSession(loginRec, httptest.NewRequest(http.MethodPost, "/login", nil),
		map[string]string{"id": "1", "uname": "admin"})

	cookies := loginRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatalf("unexpected cookie attributes: %+v", c)
	}

	req := httptest.NewRequest(http.MethodGet, "/index", nil)
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	protectedRoute()(rec, req, nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}
