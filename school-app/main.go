package main

import (
	"html/template"
	"log"
	"net/http"
)

var tpl = template.Must(
	template.New("").Funcs(template.FuncMap{
		"inc": func(i int) int { return i + 1 },
	}).ParseGlob("templates/*.html"))

func main() {
	connectDB()
	defer db.Close()

	mux := http.NewServeMux()
	// Public pages
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/logout", logoutHandler)
	mux.HandleFunc("POST /api/login", apiLoginHandler)

	// Any logged-in user
	mux.HandleFunc("GET /{$}", requireLogin(indexHandler))
	mux.HandleFunc("/create", requireLogin(createHandler))
	mux.HandleFunc("/edit", requireLogin(editHandler))
	mux.HandleFunc("GET /api-demo", requireLogin(apiDemoHandler))

	// Admins only
	mux.HandleFunc("POST /delete", requireAdmin(deleteHandler)) // POST only
	mux.HandleFunc("/users", requireAdmin(usersHandler))

	// JSON API (answers 401/403 as JSON instead of redirecting)
	mux.HandleFunc("GET /api/me", apiRequireLogin(apiMeHandler))
	mux.HandleFunc("POST /api/logout", apiRequireLogin(apiLogoutHandler))
	mux.HandleFunc("GET /api/majors", apiRequireLogin(apiListMajors))
	mux.HandleFunc("GET /api/students", apiRequireLogin(apiListStudents))
	mux.HandleFunc("GET /api/students/{id}", apiRequireLogin(apiGetStudent))
	mux.HandleFunc("POST /api/students", apiRequireLogin(apiCreateStudent))
	mux.HandleFunc("PUT /api/students/{id}", apiRequireLogin(apiUpdateStudent))
	mux.HandleFunc("DELETE /api/students/{id}", apiRequireAdmin(apiDeleteStudent))

	log.Println("Server running at http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
