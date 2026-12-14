package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

func insecureClient() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &http.Client{Transport: tr}
}

func queryItem(db *sql.DB, r *http.Request) *sql.Row {
	id := r.URL.Query().Get("id")
	return db.QueryRow(fmt.Sprintf("SELECT * FROM devices WHERE id = '%s'", id))
}

func runDiag(r *http.Request) ([]byte, error) {
	return exec.Command("sh", "-c", "ping -c 1 "+r.URL.Query().Get("host")).CombinedOutput()
}

func fetchExternal(r *http.Request) (*http.Response, error) {
	return http.Get(r.URL.Query().Get("target_url"))
}

func safeQuery(db *sql.DB, id string) *sql.Row {
	return db.QueryRow("SELECT id, name FROM devices WHERE id = $1", id)
}
