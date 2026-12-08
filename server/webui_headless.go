//go:build headless || !embedui

package server

import "net/http"

func MountWebUI(mux *http.ServeMux) error {
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"headless_mode_no_ui"}`, http.StatusNotFound)
	}))
	return nil
}

func IsHeadlessBuild() bool { return true }
