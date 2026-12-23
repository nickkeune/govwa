package user

import (

	"log"
	"net/http"
	"strconv"
	"database/sql"
	"html/template"
	"time"

	"github.com/govwa/util"
	"github.com/govwa/util/config"
	"github.com/govwa/user/session"
	"github.com/govwa/util/database"
	"github.com/govwa/util/middleware"
	"github.com/govwa/util/password"
	"github.com/govwa/util/ratelimit"

	"github.com/julienschmidt/httprouter"
)

/*
uname : admin
pass : govwaadmin

uname : user1
pass : govwauser1

*/

// loginLimiter caps login POSTs per client IP so bcrypt work cannot be used
// to exhaust the server or brute-force passwords.
var loginLimiter = ratelimit.New(10, time.Minute)

type Self struct{} //oop like syntax

func New() *Self {
	return &Self{}
}
func (self *Self) SetRouter(r *httprouter.Router) {
	/* register all router */

	mw := middleware.New() //implement middleware

	r.GET("/login", mw.LoggingMiddleware(mw.CapturePanic(LoginViewHandler)))
	r.POST("/login", mw.LoggingMiddleware(mw.CapturePanic(LoginViewHandler)))
	r.GET("/logout", mw.LoggingMiddleware(Logout))
}

func LoginViewHandler(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {

	/* handler for login view */

	/* check database for setup */
	ok, err := database.CheckDatabase()
	if !ok || err != nil{
		util.Redirect(w, r, "setup", 302) //if no database will redirect to setup page
		return
	}
	
	/* value of data will send to client over template */
	data := make(map[string]interface{})
	data["Title"] = "Login"
	data["govwahost"] = config.Fullurl

	s := session.New()

	if s.IsLoggedIn(r) { //if user session isset wkwk redirect to index page
		util.Redirect(w, r, "index", 302)
		return
	}

	if r.Method == "POST" {

		if !middleware.SameOrigin(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}

		if !loginLimiter.Allow(ratelimit.ClientIP(r)) {
			log.Println("Login rate limit exceeded")
			data["message"] = template.HTML("<div id=\"message\" class=\"alert alert-danger\"><p>Too many login attempts, try again in a minute</p></div>")
			w.WriteHeader(http.StatusTooManyRequests)
			util.SafeRender(w, r, "template.login", data)
			return
		}

		if !validateForm(w,r,ps) {
			data["message"] = template.HTML("<div id=\"message\" class=\"alert alert-danger\"><p>Empty Username or Password</p></div>")
		}else{
			if loginAction(w, r, ps) {
				util.Redirect(w, r, "index", 302)
				return
			} else {
				//the best solution instead of using ajax request
				data["message"] = template.HTML("<div id=\"message\" class=\"alert alert-danger\"><p>Incorrect Username or Password</p></div>")
				log.Println("Login Failed")
			}
		}
	}
	util.SafeRender(w,r, "template.login", data)
}

func loginAction(w http.ResponseWriter, r *http.Request, _ httprouter.Params) bool {

	/* handler for login action */
	uname := r.FormValue("username")
	pass := r.FormValue("password")

	uData, err := findUser(uname)
	if err != nil {
		if err != sql.ErrNoRows {
			log.Println(err.Error())
		}
		password.CompareDummy(pass)
		return false
	}

	ok, needsRehash := password.Verify(uData.hash, pass)
	if !ok {
		return false
	}
	if needsRehash {
		if err := updatePasswordHash(uData.id, pass); err != nil {
			log.Println(err.Error())
		}
	}

	s := session.New()

	/* save user data to session */
	sessionData := make(map[string]string)
	sessionData["uname"] = uData.uname
	sessionData["id"] = strconv.Itoa(uData.id)

	s.SetSession(w, r, sessionData)
	log.Println("Login Success")
	return true
}

func Logout(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {
	s := session.New()
	s.DeleteSession(w, r)
	cookies := []string{"Level", "Uid"}
	util.DeleteCookie(w,cookies)
	util.Redirect(w, r, "login", 302)
}

func validateForm(w http.ResponseWriter, r *http.Request, _ httprouter.Params)bool{
	uname := r.FormValue("username")
	pass := r.FormValue("password")
	if uname == "" || pass == ""{
		return false
	}
	return true
}

/* type to handle user data that return form query */
type UserData struct {
	id    int
	uname string
	hash  string
}

func findUser(username string) (*UserData, error) {
	db, err := database.Connect()
	if err != nil {
		return nil, err
	}

	const query = `SELECT id, uname, pass FROM Users WHERE uname=? LIMIT 1`

	var uData UserData
	err = db.QueryRow(query, username).Scan(&uData.id, &uData.uname, &uData.hash)
	if err != nil {
		return nil, err
	}
	return &uData, nil
}

func updatePasswordHash(id int, plain string) error {
	hash, err := password.Hash(plain)
	if err != nil {
		return err
	}
	db, err := database.Connect()
	if err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE Users SET pass=? WHERE id=?`, hash, id)
	return err
}
