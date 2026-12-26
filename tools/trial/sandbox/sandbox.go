// Package sandbox runs the product's JSON handler entirely in memory.
// Only two rehearsal identities exist. The host cannot pass a URL, credential,
// arbitrary command, file reference or HTTP body into this adapter.
package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/safejson"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

var (
	ErrOperation  = errors.New("请从当前工作区选择可用操作。")
	ErrProfile    = errors.New("场景文件未通过校验。请先在场景工作台检查规则。")
	ErrUnexpected = errors.New("本机处理结果不完整，请重新开始体验。")
	validID       = regexp.MustCompile(`^([WFCRB]-[0-9]{6}|D-[0-9]{4}[IAF][0-9]{2}[TV])$`)
)

type command struct {
	path, decision string
	revision       int
}
type client struct {
	cookie  *http.Cookie
	session string
	last    command
	view    scene.View
	problem string
	status  int
	replay  bool
}
type Room struct {
	store    *engine.Store
	handler  *site.Site
	actor    int
	clients  [2]client
	featured int
}
type Input struct {
	Action string `json:"action"`
	ID     string `json:"id"`
	Page   int    `json:"page"`
}
type Guest struct {
	Active                                                bool
	State                                                 string
	Steps, Reviews, Issued, Replays, Loops, Checks, Bytes int
}
type Fact struct {
	Step, Code            int
	Kind, Object, Outcome string
	Pending               bool
}
type Mark struct {
	Rule     string
	Evidence []engine.Point
}
type Screen struct {
	Actor             int
	Guests            [2]Guest
	View              scene.View
	Limits            engine.Limits
	Profile           string
	Depth, Rounds     int
	Last              []Fact
	Signals           []Mark
	CanReplay, Replay bool
	Status            int
	Message           string
}

func New(raw []byte, featured int, readOnly bool, clock func() time.Time) (*Room, error) {
	w, e := scene.Compile(raw)
	if e != nil {
		return nil, ErrProfile
	}
	l := engine.Defaults()
	if readOnly {
		l.Writes = 0
	}
	store, e := engine.New(w, l, clock)
	if e != nil {
		return nil, ErrUnexpected
	}
	room := &Room{store: store, handler: site.New(store), featured: max(1, min(featured, min(w.Count()*scene.Lanes, scene.PerPage)))}
	if err := room.begin(); err != nil {
		return nil, err
	}
	return room, nil
}

func objectPath(id string) (string, error) {
	if !validID.MatchString(id) {
		return "", ErrOperation
	}
	switch id[0] {
	case 'B':
		return "/batches/" + id, nil
	case 'W', 'F':
		return "/tickets/" + id, nil
	case 'C', 'R':
		return "/receipts/" + id, nil
	case 'D':
		return "/documents/" + id, nil
	}
	return "", ErrOperation
}

func (r *Room) begin() error {
	c := &r.clients[r.actor]
	if e := r.send(command{}); e != nil {
		return e
	}
	if c.status != 200 || c.view.Listing == nil || r.featured > len(c.view.Listing.Items) {
		return ErrUnexpected
	}
	p, e := objectPath(c.view.Listing.Items[r.featured-1].ID)
	if e != nil {
		return e
	}
	return r.send(command{path: p})
}

// send calls an http.Handler, never a transport. Cookie and idempotency
// information stay inside Go and do not enter the browser or the export.
func (r *Room) send(q command) error {
	c := &r.clients[r.actor]
	method := http.MethodGet
	var body []byte
	if q.decision != "" {
		method = http.MethodPost
		body, _ = json.Marshal(struct {
			Revision int    `json:"revision"`
			Decision string `json:"decision"`
		}{q.revision, q.decision})
	}
	req := httptest.NewRequest(method, "/desk/api"+q.path, bytes.NewReader(body))
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "trial-form-"+strconv.Itoa(q.revision))
	}
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	res := rec.Result()
	defer res.Body.Close()
	c.replay = res.Header.Get("Idempotency-Replayed") == "true"
	c.status = rec.Code
	if rec.Code != http.StatusOK {
		var fault struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &fault) != nil || fault.Message == "" {
			return ErrUnexpected
		}
		c.problem = fault.Message
		return nil
	}
	var v scene.View
	if e := json.Unmarshal(rec.Body.Bytes(), &v); e != nil || v.ID == "" {
		return ErrUnexpected
	}
	if cookies := res.Cookies(); len(cookies) != 0 {
		c.cookie = cookies[0]
		s := r.store.Snapshot()
		if len(s.Events) == 0 {
			return ErrUnexpected
		}
		c.session = s.Events[len(s.Events)-1].Session
	}
	if c.cookie == nil || c.session == "" {
		return ErrUnexpected
	}
	c.view = v
	c.problem = ""
	if method == http.MethodPost && !c.replay {
		c.last = q
	}
	return nil
}

// Each explicit decision applies only to the currently displayed reviewable
// ticket. A repeated click cannot silently review its newly issued child.
func (r *Room) Act(in Input) error {
	c := &r.clients[r.actor]
	var q command
	switch in.Action {
	case "a", "b":
		r.actor = 0
		if in.Action == "b" {
			r.actor = 1
		}
		if r.clients[r.actor].cookie == nil {
			return r.begin()
		}
		return nil
	case "open":
		path, e := objectPath(in.ID)
		if e != nil {
			return e
		}
		q.path = path
	case "queue", "followups":
		if in.Page < 1 || in.Page > 171 {
			return ErrOperation
		}
		if in.Action == "followups" {
			q.path = "/followups"
		}
		q.path += "?page=" + strconv.Itoa(in.Page)
	case "accepted", "recheck":
		d := c.view.Detail
		if d == nil || !d.CanReview || d.ID != in.ID {
			return ErrOperation
		}
		path, e := objectPath(d.ID)
		if e != nil {
			return e
		}
		q = command{path: path + "/review", decision: in.Action, revision: c.view.Revision}
	case "retry":
		if c.last.decision == "" {
			return ErrOperation
		}
		q = c.last
	default:
		return ErrOperation
	}
	return r.send(q)
}

func (r *Room) Screen() Screen {
	s := r.store.Snapshot()
	c := r.clients[r.actor]
	x := Screen{Actor: r.actor, View: c.view, CanReplay: c.last.decision != "", Replay: c.replay, Limits: s.Limits, Profile: s.Profile, Depth: s.Depth, Rounds: s.Rounds, Status: c.status, Message: c.problem, Last: []Fact{}, Signals: []Mark{}}
	for i, client := range r.clients {
		if client.session == "" {
			x.Guests[i].State = "unused"
			continue
		}
		for _, list := range [][]engine.Summary{s.Active, s.Recent} {
			for _, m := range list {
				if m.ID == client.session {
					x.Guests[i] = Guest{m.State == "active", m.State, m.Steps, m.Reviews, m.Issued, m.Replays, m.Loops, m.Checks, m.Bytes}
				}
			}
		}
	}
	for i := len(s.Events) - 1; i >= 0 && len(x.Last) < 6; i-- {
		e := s.Events[i]
		if e.Session == c.session {
			x.Last = append(x.Last, Fact{e.Step, e.Code, e.Kind, e.Object, e.Outcome, e.AcceptedPending})
		}
	}
	for _, mark := range s.Signals.Items {
		if mark.Session == c.session {
			x.Signals = append(x.Signals, Mark{mark.Rule, mark.Evidence})
		}
	}
	return x
}

// Export labels sessions locally so the offline review can distinguish
// this trial from server exports or recorded examples.
func (r *Room) Export() ([]byte, error) {
	s := r.store.Snapshot()
	rename := func(id string) string {
		for i, c := range r.clients {
			if c.session == id {
				return fmt.Sprintf("TRIAL-%c", 'A'+i)
			}
		}
		return ""
	}
	for i := range s.Active {
		s.Active[i].ID = rename(s.Active[i].ID)
	}
	for i := range s.Recent {
		s.Recent[i].ID = rename(s.Recent[i].ID)
	}
	for i := range s.Signals.Items {
		s.Signals.Items[i].Session = rename(s.Signals.Items[i].Session)
	}
	for i := range s.Events {
		s.Events[i].Session = rename(s.Events[i].Session)
	}
	b, e := json.Marshal(evidence.Export{Mode: "trial", Snapshot: s})
	if e != nil {
		return nil, ErrUnexpected
	}
	if _, e = evidence.Read(b); e != nil {
		return nil, e
	}
	return b, nil
}

func (r *Room) Apply(raw string) (Screen, error) {
	var in Input
	if len(raw) > 256 || safejson.Decode([]byte(raw), &in) != nil {
		return Screen{}, ErrOperation
	}
	if e := r.Act(in); e != nil {
		return Screen{}, e
	}
	return r.Screen(), nil
}
