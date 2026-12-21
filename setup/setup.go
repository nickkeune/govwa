package setup

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"

	"github.com/govwa/user/session"
	"github.com/govwa/util"
	"github.com/govwa/util/config"
	"github.com/govwa/util/database"
	"github.com/govwa/util/middleware"

	"github.com/julienschmidt/httprouter"
)

type Setup struct{}

func New() Setup {
	return Setup{}
}

func (self Setup) SetRouter(r *httprouter.Router) {

	mw := middleware.New()

	r.GET("/setup", mw.LoggingMiddleware(mw.CapturePanic(setupViewHandler)))
	r.POST("/setupaction", mw.LoggingMiddleware(mw.CapturePanic(setupActionHandler)))

}

type JsonResp struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

const csrfCookieName = "setup_csrf"

/* setup is a one-time install step: once the Users table exists it is refused */
func refuseIfInstalled(w http.ResponseWriter) bool {
	installed, err := isInstalled()
	if err != nil {
		log.Println(err.Error())
		http.Error(w, "Unable to verify installation state", http.StatusServiceUnavailable)
		return true
	}
	if installed {
		http.Error(w, "Setup already completed", http.StatusForbidden)
		return true
	}
	return false
}

func newCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func validCSRFToken(r *http.Request) bool {
	c, err := r.Cookie(csrfCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	token := r.PostFormValue("csrf_token")
	return token != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(token)) == 1
}

func setupViewHandler(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {

	if refuseIfInstalled(w) {
		return
	}

	token, err := newCSRFToken()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/setupaction",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})

	/* clear login session when setup accessing setup page */
	s := session.New()
	s.DeleteSession(w, r)
	cookies := []string{"Level", "Uid"}
	util.DeleteCookie(w, cookies)

	var info string

	data := make(map[string]interface{})
	ok, err := database.CheckDatabase()

	if !ok || err != nil {
		info = fmt.Sprintf(`<div id="info" class="alert alert-danger">%s
							<a href="#" class="close" data-dismiss="alert" aria-label="close">&times;</a></div>`, err.Error())
		data["error"] = util.ToHTML(info)
	} else {

		info = fmt.Sprintf(`<div id="info" class="alert alert-success">Connection Success Click Reset to reset Database<a href="#" class="close" data-dismiss="alert" aria-label="close">&times;</a></div>`)
		data["error"] = util.ToHTML(info)
	}

	data["csrf_token"] = token
	data["title"] = "Setup/Reset"
	data["weburl"] = config.Fullurl
	util.SafeRender(w, r, "template.setup", data)
}

func setupActionHandler(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {

	if refuseIfInstalled(w) {
		return
	}

	if !validCSRFToken(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}

	if r.Method == "POST" && r.PostFormValue("act") == "cr" {

		res := []JsonResp{}
		loginUrl := util.ToHTML(fmt.Sprintf(`<a href=%slogin>Login</a>`, config.Fullurl))

		/* Profile first, Users last: the Users table marks the install as complete */
		DB, err = database.Connect()
		if err == nil {
			defer DB.Close()
			err = createProfileTable()
		}
		if err != nil {
			res = append(res, JsonResp{
				Status:  "0",
				Message: err.Error(),
			})
		} else {
			res = append(res, JsonResp{
				Status:  "1",
				Message: "Create Profile Table Success Please " + string(loginUrl),
			})

			err = createUsersTable()
			if err != nil {
				res = append(res, JsonResp{
					Status:  "0",
					Message: err.Error(),
				})
			} else {
				res = append(res, JsonResp{
					Status:  "1",
					Message: "Create Users Table Success Please " + string(loginUrl),
				})
			}
		}

		res = append(res, JsonResp{
			Status:  "1",
			Message: "sucess",
		})
		util.RenderAsJson(w, res)

	}
}
