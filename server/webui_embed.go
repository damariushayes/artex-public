//go:build embedui && !headless

package server

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed all:webui/dist
var embeddedWebUI embed.FS

func MountWebUI(mux *http.ServeMux) error {
	sub, err := fs.Sub(embeddedWebUI, "webui/dist")
	if err != nil {
		return err
	}
	fileServer := http.FileServer(http.FS(sub))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			http.NotFound(w, r)
			return
		}
		fileServer.ServeHTTP(w, r)
	}))
	return nil
}

func IsHeadlessBuild() bool { return false }
