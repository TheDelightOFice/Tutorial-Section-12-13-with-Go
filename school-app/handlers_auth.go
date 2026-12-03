package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"

	"golang.org/x/crypto/bcrypt"
)

type LoginPage struct {
	Error string
}

// authenticate checks a username and password against the users table.
// ok=false with err=nil means "wrong username or password" (we never say which).
func authenticate(username, password string) (s Session, ok bool, err error) {
	var hash string
	err = db.QueryRow(
		"SELECT id, username, password, role FROM users WHERE username = ?",
		username,
	).Scan(&s.UserID, &s.Username, &hash, &s.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return Session{}, false, nil
	}
	return s, true, nil
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	// Already logged in? Go straight to the dashboard.
	if _, ok := currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	page := LoginPage{}
	if r.Method == http.MethodPost {
		s, ok, err := authenticate(r.FormValue("username"), r.FormValue("password"))
		if err != nil {
			log.Println(err)
			http.Error(w, "Server error", http.StatusInternalServerError)
			return
		}
		if ok {
			startSession(w, s)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		// Deliberately vague: don't reveal which field was wrong.
		page.Error = "Incorrect username or password."
	}
	tpl.ExecuteTemplate(w, "login.html", page)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	endSession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
