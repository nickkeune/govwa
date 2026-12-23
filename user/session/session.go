package session

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/sessions"
	"github.com/govwa/util/config"
)

const (
	cookieName = "govwa"
	maxAge     = 3600

	sidKey  = "sid"
	CSRFKey = "csrf_token"
)

type Self struct{}

func New() *Self {
	return &Self{}
}

var store = newStore()

func newStore() *sessions.CookieStore {
	s := sessions.NewCookieStore(signingKey(config.Cfg.Sessionkey))
	s.MaxAge(maxAge) // server-side age limit matches the browser expiry
	s.Options.HttpOnly = true
	s.Options.SameSite = http.SameSiteLaxMode
	return s
}

const minKeyLen = 32

// signingKey returns the configured session key, or a random per-process key
// when none of adequate length is configured. Sessions are tracked in memory,
// so a per-process key loses nothing on restart.
func signingKey(configured string) []byte {
	if len(configured) >= minKeyLen {
		return []byte(configured)
	}
	log.Printf("session key missing or shorter than %d bytes; using a random key", minKeyLen)
	k := make([]byte, 64)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

func cookieOptions(r *http.Request, age int) *sessions.Options {
	return &sessions.Options{
		Path:     "/",
		MaxAge:   age,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	}
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

/* server-side registry of live sessions, used to revoke a session on logout */

type registry struct {
	mu       sync.Mutex
	sessions map[string]time.Time
}

var active = &registry{sessions: make(map[string]time.Time)}

func (reg *registry) add(sid string, ttl time.Duration) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	now := time.Now()
	for id, exp := range reg.sessions {
		if now.After(exp) {
			delete(reg.sessions, id)
		}
	}
	reg.sessions[sid] = now.Add(ttl)
}

func (reg *registry) valid(sid string) bool {
	if sid == "" {
		return false
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	exp, ok := reg.sessions[sid]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(reg.sessions, sid)
		return false
	}
	return true
}

func (reg *registry) revoke(sid string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	delete(reg.sessions, sid)
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// SetSession starts a new authenticated session holding data. Any session
// already carried by the request is revoked, so session ids are never reused.
func (self *Self) SetSession(w http.ResponseWriter, r *http.Request, data map[string]string) {
	session, err := store.Get(r, cookieName)
	if err != nil {
		log.Println(err.Error())
	}

	if old, ok := session.Values[sidKey].(string); ok {
		active.revoke(old)
	}
	session.Values = make(map[interface{}]interface{})
	session.Options = cookieOptions(r, maxAge)

	sid := randomToken()
	active.add(sid, maxAge*time.Second)

	session.Values["govwa_session"] = true
	session.Values[sidKey] = sid
	session.Values[CSRFKey] = randomToken()

	for key, value := range data {
		session.Values[key] = value
	}
	err = session.Save(r, w) //safe session and send it to client as cookie

	if err != nil {
		log.Println(err.Error())
	}
}

// GetSession returns the value stored under key, or "" when the request has
// no live session or the key is unset.
func (self *Self) GetSession(r *http.Request, key string) string {
	session, err := store.Get(r, cookieName)
	if err != nil {
		log.Println(err.Error())
		return ""
	}
	if !isActive(session) {
		return ""
	}
	sv, ok := session.Values[key].(string)
	if !ok {
		return ""
	}
	return sv
}

func (self *Self) DeleteSession(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, cookieName)
	if err != nil {
		log.Println(err.Error())
	}

	if sid, ok := session.Values[sidKey].(string); ok {
		active.revoke(sid)
	}

	session.Options = cookieOptions(r, -1)
	session.Values = make(map[interface{}]interface{})
	err = session.Save(r, w) //safe session and send it to client as cookie

	if err != nil {
		log.Println(err.Error())
	}
}

func (self *Self) IsLoggedIn(r *http.Request) bool {
	s, err := store.Get(r, cookieName)
	if err != nil {
		log.Println(err.Error())
		return false
	}
	return isActive(s)
}

func isActive(s *sessions.Session) bool {
	if auth, ok := s.Values["govwa_session"].(bool); !ok || !auth {
		return false
	}
	sid, _ := s.Values[sidKey].(string)
	return active.valid(sid)
}
