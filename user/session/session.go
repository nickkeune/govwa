package session

import (
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/gorilla/sessions"
	"github.com/govwa/util/config"
)

type Self struct{}

func New() *Self {
	return &Self{}
}

var store *sessions.CookieStore

// InitStore builds the cookie store from the session keys in the environment.
// It returns an error when a key is missing or too short.
func InitStore() error {
	hashKey, encryptionKey, err := config.LoadSessionKeys()
	if err != nil {
		return err
	}
	store = sessions.NewCookieStore(hashKey, encryptionKey)
	store.Options = cookieOptions(3600)
	return nil
}

// MustInitStore stops the process when the session keys are not configured.
func MustInitStore() {
	if err := InitStore(); err != nil {
		log.Fatalf("refusing to start: %v", err)
	}
}

func cookieOptions(maxAge int) *sessions.Options {
	return &sessions.Options{
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   strings.HasPrefix(strings.ToLower(config.Cfg.Webserver), "https://"),
		SameSite: http.SameSiteLaxMode,
	}
}

func (self *Self) SetSession(w http.ResponseWriter, r *http.Request, data map[string]string) {
	session, err := store.Get(r, "govwa")

	if err != nil {
		log.Println(err.Error())
	}

	session.Options = cookieOptions(3600)

	session.Values["govwa_session"] = true

	//create new session to store on server side
	if data != nil {
		for key, value := range data {
			session.Values[key] = value
		}
	}
	err = session.Save(r, w) //safe session and send it to client as cookie
	
		if err != nil {
			log.Println(err.Error())
		}
}

func (self *Self) GetSession(r *http.Request, key string) string  {
	session, err := store.Get(r, "govwa")

	if err != nil {
		log.Println(err.Error())
		return ""
	}
	data := session.Values[key]
	sv := fmt.Sprintf("%v", data)
	return sv
}

func (self *Self) DeleteSession(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "govwa")
	if err != nil {
		log.Println(err.Error())
	}
	
	session.Options = cookieOptions(-1)

	session.Values["govwa_session"] = false
	err = session.Save(r, w) //safe session and send it to client as cookie

	if err != nil {
		log.Println(err.Error())
	}

	return
}

func (self *Self) IsLoggedIn(r *http.Request) bool {
	s, err := store.Get(r, "govwa")
	if err != nil {
		log.Println(err.Error())
	}
	if auth, ok := s.Values["govwa_session"].(bool); !ok || !auth {
		return false
	}
	return true
}

