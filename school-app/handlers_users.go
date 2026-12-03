package main

import (
	"log"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

type UserRow struct {
	ID       int
	Username string
	Role     string
}

type UsersPage struct {
	User  Session
	Users []UserRow
	Error string
}

func usersHandler(w http.ResponseWriter, r *http.Request, s Session) {
	page := UsersPage{User: s}

	if r.Method == http.MethodPost {
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		role := r.FormValue("role")

		// Whitelist roles — never trust raw form input for privileges.
		if role != "admin" && role != "staff" {
			role = "staff"
		}

		switch {
		case username == "":
			page.Error = "Username is required."
		case len(password) < 6:
			page.Error = "Password must be at least 6 characters."
		default:
			hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			if err != nil {
				log.Println(err)
				page.Error = "Could not hash password."
			} else {
				_, err := db.Exec(
					"INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
					username, string(hash), role,
				)
				if mysqlErrNo(err) == 1062 {
					page.Error = "That username is already taken."
				} else if err != nil {
					log.Println(err)
					page.Error = "Could not create user."
				} else {
					http.Redirect(w, r, "/users", http.StatusSeeOther)
					return
				}
			}
		}
	}

	rows, err := db.Query("SELECT id, username, role FROM users ORDER BY id")
	if err != nil {
		log.Println(err)
		http.Error(w, "Server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	for rows.Next() {
		var u UserRow
		if err := rows.Scan(&u.ID, &u.Username, &u.Role); err != nil {
			log.Println(err)
			http.Error(w, "Server error", http.StatusInternalServerError)
			return
		}
		page.Users = append(page.Users, u)
	}
	tpl.ExecuteTemplate(w, "users.html", page)
}

func deleteUserHandler(w http.ResponseWriter, r *http.Request, s Session) {
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	// Guard against an admin accidentally locking themselves out.
	if id != 0 && id != s.UserID {
		if _, err := db.Exec("DELETE FROM users WHERE id = ?", id); err != nil {
			log.Println(err)
		}
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}
