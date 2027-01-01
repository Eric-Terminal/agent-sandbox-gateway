package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed static/*
var embeddedStaticFS embed.FS

func (s *ConsoleServer) registerStaticRoutes(mux *http.ServeMux) {
	rawIndexHTML, err := embeddedStaticFS.ReadFile("static/index.html")
	if err != nil {
		panic("读取内置控制台首页失败: " + err.Error())
	}

	subFS, err := fs.Sub(embeddedStaticFS, "static")
	if err != nil {
		panic("初始化内置静态资源文件系统失败: " + err.Error())
	}

	// 计算内置静态资源的聚合内容哈希，自动为首页引用的 CSS/JS 注入 ?v= 指纹参数，
	// 确保服务端升级二进制后客户端普通刷新即可绕过浏览器历史强缓存。
	assetVersion := computeEmbeddedAssetHash(subFS)
	etag := `"` + assetVersion + `"`
	indexHTML := injectAssetVersion(rawIndexHTML, assetVersion)

	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(subFS)))

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexHTML)
	})

	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("ETag", etag)
		if r.URL.Query().Get("v") == assetVersion {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		fileServer.ServeHTTP(w, r)
	}))
}

func computeEmbeddedAssetHash(subFS fs.FS) string {
	h := sha256.New()
	_ = fs.WalkDir(subFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, rerr := fs.ReadFile(subFS, path)
		if rerr == nil {
			h.Write([]byte(path))
			h.Write(b)
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func injectAssetVersion(indexHTML []byte, version string) []byte {
	targets := []string{
		"/static/style.css",
		"/static/security.css",
		"/static/app.js",
		"/static/channels_keys.js",
		"/static/security.js",
		"/static/envs.js",
		"/static/files_agents.js",
		"/static/automations.js",
		"/static/notifications.js",
		"/static/admin.js",
		"/static/overview.js",
	}
	out := indexHTML
	for _, asset := range targets {
		out = bytes.ReplaceAll(out, []byte(`"`+asset+`"`), []byte(`"`+asset+`?v=`+version+`"`))
	}
	return out
}
