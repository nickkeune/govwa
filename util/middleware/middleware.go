package middleware

import (
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/govwa/user/session"
	"github.com/julienschmidt/httprouter"
)

type Class struct{}

func New() *Class {
	return &Class{}
}

func (self *Class) LoggingMiddleware(h httprouter.Handle) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		start := time.Now()
		log.Printf("Request From %s", r.Header.Get("User-Agent"))
		log.Printf("Started %s %s", r.Method, r.URL.Path)
		h(w, r, ps)
		log.Printf("Completed %s in %v", r.URL.Path, time.Since(start))
	}
}

func (this *Class) AuthCheck(h httprouter.Handle) httprouter.Handle {
	var sess = session.New()
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		if !sess.IsLoggedIn(r) {
			redirect := "/login"
			http.Redirect(w, r, redirect, http.StatusSeeOther)
			return
		}

		h(w, r, ps)
	}
}

func (this *Class) CapturePanic(h httprouter.Handle) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		var err error
		defer func() {
			r := recover()
			if r != nil {
				switch t := r.(type) {
				case string:
					err = errors.New(t)
				case error:
					err = t
				default:
					err = errors.New("Unknown error")
				}
				log.Println(err.Error())
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		}()
		h(w, r, ps)
	}
}

func (this *Class) DetectSQLMap(h httprouter.Handle) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		userAgent := r.Header.Get("User-Agent")
		sqlmapDetected, _ := regexp.MatchString("sqlmap*", userAgent)
		if sqlmapDetected {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("Forbidden"))
			log.Printf("sqlmap detect ")
			return
		} else {
			h(w, r, ps)
		}
	}
}

// CSRFProtect rejects state-changing requests that do not carry the session's
// CSRF token in the X-CSRF-Token header or csrf_token form field, or that
// come from a different origin.
func (this *Class) CSRFProtect(h httprouter.Handle) httprouter.Handle {
	var sess = session.New()
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			h(w, r, ps)
			return
		}

		if !SameOrigin(r) {
			csrfFailure(w, r, "cross-origin request")
			return
		}

		expected := sess.GetSession(r, session.CSRFKey)
		got := r.Header.Get("X-CSRF-Token")
		if got == "" {
			got = r.PostFormValue("csrf_token")
		}
		if expected == "" || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			csrfFailure(w, r, "invalid CSRF token")
			return
		}
		h(w, r, ps)
	}
}

// SameOrigin reports false when the request carries an Origin header naming
// a different host.
func SameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

func csrfFailure(w http.ResponseWriter, r *http.Request, reason string) {
	log.Printf("CSRF check failed for %s %s: %s", r.Method, r.URL.Path, reason)
	http.Error(w, "Forbidden", http.StatusForbidden)
}
