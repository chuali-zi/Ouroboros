// Package site is the visitor-facing surface. It can serve generated pages,
// accept two synthetic decisions, and recover an existing receipt. It has no
// proxy, filesystem browsing, command runner, remote fetch or control route.
package site

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/safejson"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

//go:embed desk.html
var deskHTML string

//go:embed desk.css
var stylesheet []byte

const (
	cookieName = "desk_sid"
	maxInput   = 2048
)

var errInput = errors.New("invalid request")

type Site struct {
	store                    *engine.Store
	page                     *template.Template
	landingHTML, landingJSON firstPage
}

func New(store *engine.Store) *Site {
	funcs := template.FuncMap{
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"label": func(s string) string {
			switch s {
			case "accepted":
				return "已通过"
			case "recheck":
				return "需复测"
			case "round_limit":
				return "本期已结束"
			case "write_limit":
				return "已停止派单"
			default:
				return "待复核"
			}
		},
	}
	return &Site{store: store, page: template.Must(template.New("desk").Funcs(funcs).Parse(deskHTML))}
}
func (s *Site) render(v scene.View) ([]byte, error) {
	var b bytes.Buffer
	err := s.page.Execute(&b, v)
	return b.Bytes(), err
}
func encode(v scene.View) ([]byte, error) { return json.Marshal(v) }

type fault struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

var messages = map[string]string{
	"unknown": "找不到这份记录。", "start": "请先从工单列表开始。", "expired": "当前工作区已过期，请重新进入。",
	"conflict": "工单版本或提交内容有变化，请重新查看记录。", "write_limit": "当前工作区已停止接收复核，已有记录仍可查看。",
	"read_only": "当前工作区只允许查看。", "budget": "本次工作区的浏览额度已用完。", "invalid": "请求格式有误，请检查参数。",
	"render": "暂时无法生成这份记录。", "capacity": "工作区已满，请稍后再试。", "unavailable": "服务暂时不可用。",
	"method": "该操作不适用于此页面。", "origin": "请求来源不匹配。", "large": "提交内容过大。", "media": "提交格式不受支持。",
}

func reject(w http.ResponseWriter, api bool, status int, code string) {
	msg := messages[code]
	if msg == "" {
		msg = "暂时无法处理。"
	}
	if api {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(fault{code, msg})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>工作区</title><link rel="stylesheet" href="/desk.css"><main><section class="sheet"><p class="meta">工作区 / %d</p><h1>%s</h1>`, status, template.HTMLEscapeString(msg))
	if code == "expired" || code == "budget" {
		fmt.Fprint(w, `<form method="post" action="/desk/restart"><button>进入新工作区</button></form>`)
	} else {
		fmt.Fprint(w, `<a href="/desk">返回工单列表</a>`)
	}
	fmt.Fprint(w, `</section></main></html>`)
}

func parsePath(p, q string) (scene.Request, error) {
	if p == "" || p == "/followups" {
		page := 1
		if q != "" {
			if !strings.HasPrefix(q, "page=") || len(q) > 9 {
				return scene.Request{}, errInput
			}
			n, err := strconv.Atoi(q[5:])
			if err != nil || n < 1 || strconv.Itoa(n) != q[5:] {
				return scene.Request{}, errInput
			}
			page = n
		}
		if p != "" {
			return scene.Request{Kind: scene.Followups, Page: page}, nil
		}
		return scene.Request{Kind: scene.Queue, Page: page}, nil
	}
	if q != "" || len(p) > 48 {
		return scene.Request{}, errInput
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	want := 8
	if parts[0] == "documents" {
		want = 10
	}
	if len(parts) < 2 || len(parts) > 3 || len(parts[1]) != want {
		return scene.Request{}, scene.ErrNotFound
	}
	r := scene.Request{ID: parts[1]}
	switch parts[0] {
	case "documents":
		r.Kind = scene.Document
	case "tickets":
		r.Kind = scene.Ticket
	case "batches":
		r.Kind = scene.Batch
	case "receipts":
		r.Kind = scene.Receipt
	default:
		return r, scene.ErrNotFound
	}
	if len(parts) == 3 {
		if r.Kind != scene.Ticket || parts[2] != "review" {
			return r, scene.ErrNotFound
		}
		r.Kind = scene.Review
	}
	return r, nil
}
func token(r *http.Request) (string, error) {
	current := ""
	for _, c := range r.Cookies() {
		if c.Name != cookieName {
			continue
		}
		if current != "" || len(c.Value) != 32 {
			return "", errInput
		}
		current = c.Value
	}
	return current, nil
}
func sameOrigin(r *http.Request, required bool) bool {
	if values := r.Header.Values("Sec-Fetch-Site"); len(values) > 1 || len(values) == 1 && values[0] != "same-origin" && values[0] != "none" {
		return false
	}
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return !required
	}
	scheme := "http://"
	if r.TLS != nil {
		scheme = "https://"
	}
	return len(values) == 1 && values[0] == scheme+r.Host
}

func parseReview(w http.ResponseWriter, r *http.Request, req *scene.Request, api bool) (int, string) {
	if !sameOrigin(r, !api) {
		return 403, "origin"
	}
	if r.ContentLength > maxInput {
		return 413, "large"
	}
	if len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return 415, "media"
	}
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
		return 415, "media"
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInput))
	if e != nil {
		var large *http.MaxBytesError
		if errors.As(e, &large) {
			return 413, "large"
		}
		return 400, "invalid"
	}
	if api {
		if media != "application/json" {
			return 415, "media"
		}
		if len(r.Header.Values("Idempotency-Key")) != 1 {
			return 400, "invalid"
		}
		var data struct {
			Decision string `json:"decision"`
			Revision int    `json:"revision"`
		}
		if safejson.Decode(b, &data) != nil {
			return 400, "invalid"
		}
		req.Decision = data.Decision
		req.Revision = data.Revision
		req.Key = r.Header.Get("Idempotency-Key")
	} else {
		if media != "application/x-www-form-urlencoded" {
			return 415, "media"
		}
		vals, err := url.ParseQuery(string(b))
		if err != nil || len(vals) != 3 || len(vals["key"]) != 1 || len(vals["decision"]) != 1 || len(vals["revision"]) != 1 {
			return 400, "invalid"
		}
		req.Key = vals.Get("key")
		req.Decision = vals.Get("decision")
		req.Revision, err = strconv.Atoi(vals.Get("revision"))
		if err != nil || strconv.Itoa(req.Revision) != vals.Get("revision") {
			return 400, "invalid"
		}
	}
	return 0, ""
}

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	p, q := r.URL.Path, r.URL.RawQuery
	api := p == "/desk/api" || strings.HasPrefix(p, "/desk/api/")
	if len(r.RequestURI) > 512 || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.IsAbs() || strings.Contains(p, "//") || strings.Contains(r.RequestURI, "%") || r.Host == "" {
		reject(w, api, 400, "invalid")
		return
	}
	if r.Method == "GET" && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		reject(w, api, 400, "invalid")
		return
	}
	if r.Method == "GET" && q == "" {
		switch p {
		case "/":
			http.Redirect(w, r, "/desk", http.StatusSeeOther)
			return
		case "/desk.css":
			h.Set("Content-Type", "text/css; charset=utf-8")
			h.Set("Cache-Control", "private, max-age=300")
			w.Write(stylesheet)
			return
		case "/favicon.ico":
			w.WriteHeader(204)
			return
		}
	}
	if p == "/desk/restart" && r.Method == "POST" && q == "" {
		if !sameOrigin(r, true) {
			reject(w, false, 403, "origin")
			return
		}
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			reject(w, false, 400, "invalid")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/desk", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1, Secure: r.TLS != nil})
		http.Redirect(w, r, "/desk", 303)
		return
	}
	if p != "/desk" && !strings.HasPrefix(p, "/desk/") {
		reject(w, api, 404, "unknown")
		return
	}
	base := "/desk"
	if api {
		base += "/api"
	}
	req, err := parsePath(strings.TrimPrefix(p, base), q)
	if err != nil {
		if errors.Is(err, scene.ErrNotFound) {
			reject(w, api, 404, "unknown")
		} else {
			reject(w, api, 400, "invalid")
		}
		return
	}
	method := "GET"
	if req.Kind == scene.Review {
		method = "POST"
	}
	if r.Method != method {
		h.Set("Allow", method)
		reject(w, api, 405, "method")
		return
	}
	client, err := token(r)
	if err != nil {
		reject(w, api, 400, "invalid")
		return
	}
	if req.Kind == scene.Review {
		if status, code := parseReview(w, r, &req, api); status != 0 {
			reject(w, api, status, code)
			return
		}
	}
	render := s.htmlResponse
	if api {
		render = s.jsonResponse
	}
	x := s.store.Do(client, req, render)
	if x.Cookie != "" {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: x.Cookie, Path: "/desk", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
	}
	if x.Fault != "" {
		reject(w, api, x.Status, x.Fault)
		return
	}
	if api {
		h.Set("Content-Type", "application/json; charset=utf-8")
		h.Set("X-Record-Revision", strconv.Itoa(x.Revision))
		if x.Replay {
			h.Set("Idempotency-Replayed", "true")
		}
	} else {
		h.Set("Content-Type", "text/html; charset=utf-8")
	}
	w.WriteHeader(x.Status)
	w.Write(x.Body)
}
