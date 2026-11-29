package api

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:webdist
var embeddedWebFS embed.FS

func (s *Server) registerFrontendSPA() {
	sub, err := fs.Sub(embeddedWebFS, "webdist")
	if err != nil {
		return
	}
	fileServer := http.FileServer(http.FS(sub))

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			errJSON(w, http.StatusNotFound, "API 路由不存在")
			return
		}
		cleanPath := strings.TrimPrefix(r.URL.Path, "/")
		if cleanPath == "" {
			cleanPath = "index.html"
		}
		if f, openErr := sub.Open(cleanPath); openErr == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		// Fallback to index.html for SPA navigation
		r.URL.Path = "/"
		fileServer.ServeHTTP(w, r)
	})
}
