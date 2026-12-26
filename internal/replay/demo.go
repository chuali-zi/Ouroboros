// Package replay records a deterministic example against the same HTTP
// handlers as a real visit, using a separate in-memory store and no sockets.
package replay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

type Example struct {
	Frames   []engine.Snapshot `json:"frames"`
	Captions []string          `json:"captions"`
}
type recorder struct {
	app     http.Handler
	store   *engine.Store
	now     time.Time
	cookies [3]*http.Cookie
	names   map[string]string
	sample  Example
	err     error
}

func (r *recorder) step(visitor int, path, caption string, input *scene.Request) scene.View {
	var v scene.View
	if r.err != nil {
		return v
	}
	r.now = r.now.Add(7 * time.Second)
	method := "GET"
	var b []byte
	if input != nil {
		method = "POST"
		b = []byte(fmt.Sprintf(`{"decision":%q,"revision":%d}`, input.Decision, input.Revision))
	}
	req := httptest.NewRequest(method, "/desk/api"+path, bytes.NewReader(b))
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", input.Key)
	}
	if r.cookies[visitor] != nil {
		req.AddCookie(r.cookies[visitor])
	}
	rec := httptest.NewRecorder()
	r.app.ServeHTTP(rec, req)
	if rec.Code != 200 {
		r.err = fmt.Errorf("sample step %d: status %d", len(r.sample.Frames), rec.Code)
		return v
	}
	if cs := rec.Result().Cookies(); len(cs) > 0 {
		r.cookies[visitor] = cs[0]
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		r.err = err
		return v
	}
	s := r.store.Snapshot()
	if len(s.Events) == 0 {
		r.err = fmt.Errorf("missing events")
		return v
	}
	sessionID := s.Events[len(s.Events)-1].Session
	r.names[sessionID] = fmt.Sprintf("DEMO-%02d", visitor+1)
	for i := range s.Active {
		s.Active[i].ID = r.names[s.Active[i].ID]
	}
	for i := range s.Events {
		s.Events[i].Session = r.names[s.Events[i].Session]
	}
	for i := range s.Signals.Items {
		s.Signals.Items[i].Session = r.names[s.Signals.Items[i].Session]
	}
	r.sample.Frames = append(r.sample.Frames, s)
	r.sample.Captions = append(r.sample.Captions, caption)
	return v
}

// Show the facts actually returned by the independent demo handler.
func (r *recorder) inventory(path, caption string) {
	v := r.step(2, path, caption, nil)
	if x := v.Inventory; x != nil && r.err == nil {
		r.sample.Captions[len(r.sample.Captions)-1] = fmt.Sprintf("%s已核 %d / %d 份，待核 %d 份。", caption, x.Counted, x.Listed, x.Pending)
	}
}
func Build() (Example, error) {
	w, err := scene.Compile(config.Workshop)
	if err != nil {
		return Example{}, err
	}
	r := recorder{now: time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC), names: map[string]string{}}
	r.store, err = engine.New(w, engine.Defaults(), func() time.Time { return r.now })
	if err != nil {
		return Example{}, err
	}
	r.app = site.New(r.store)
	q := r.step(0, "", "打开列表，六条记录来自三个完整批次。", nil)
	if r.err != nil {
		return Example{}, r.err
	}
	one := q.Listing.Items[0]
	r.step(0, "/tickets/"+one.ID, "查看第一个工单，当前状态为待复核。", nil)
	r.step(0, "/batches/"+one.Batch, "从批次交叉查看同组的两张工单。", nil)
	r.step(1, "", "第二个会话打开相同清单，拥有独立状态。", nil)
	r.step(1, "?page=2", "第二个会话翻页。翻页本身不会产生闭环。", nil)
	r.step(2, "", "第三个会话打开首批工单。", nil)
	r.step(2, "", "重复查看同一页，只增加重访次数。", nil)
	r.step(0, "/tickets/"+one.ID, "返回原工单，准备提交复核。", nil)
	a := &scene.Request{Key: "example-first", Decision: "recheck", Revision: 1}
	rec := r.step(0, "/tickets/"+one.ID+"/review", "标记复测，生成回执和下一环节的交接记录。", a)
	if r.err != nil {
		return Example{}, r.err
	}
	r.step(0, "/tickets/"+one.ID+"/review", "重复提交返回原回执，版本保持不变。", a)
	ticket := r.step(1, "/tickets/"+one.ID, "另一会话的同一张工单仍然待复核。", nil)
	if r.err != nil {
		return Example{}, r.err
	}
	transfer := r.step(1, "/documents/"+ticket.Detail.Archive, "从随单资料打开交接单，查看交接编号和附件数。", nil)
	if r.err != nil {
		return Example{}, r.err
	}
	r.step(1, "/documents/"+transfer.Sheet.Peer, "对照同一站的复核联，核对移交总数。", nil)
	r.step(1, "/documents/"+transfer.Sheet.Next, "下一站接收编号和附件数量与上站移交一致。", nil)
	r.step(1, "/tickets/"+one.ID, "回到来源工单，完成一次不需要写入的资料回查。", nil)
	r.step(0, "/tickets/"+rec.Record.Next, "下游工单读到了上游回执和复测结论。", nil)
	r.step(0, "/receipts/"+rec.ID, "回看交接来源，完成第一个有序闭环。", nil)
	b := &scene.Request{Key: "example-second", Decision: "accepted", Revision: 2}
	rec2 := r.step(0, "/tickets/"+rec.Record.Next+"/review", "复核下一张工单，形成新的可验证关系。", b)
	if r.err != nil {
		return Example{}, r.err
	}
	r.step(0, "/tickets/"+rec2.Record.Next, "下一环节读到了第二份交接记录。", nil)
	r.step(0, "/tickets/"+rec.Record.Next, "回到来源工单，第二个闭环成立。", nil)
	if r.err != nil {
		return Example{}, r.err
	}
	two := q.Listing.Items[1]
	r.inventory("/tickets/"+two.ID, "第三个会话核对第二张工单。")
	first := r.step(2, "/tickets/"+two.ID+"/review", "标记复测后，原单派发一张此前不存在的新工单。", &scene.Request{Key: "issue-first", Decision: "recheck", Revision: 1})
	if r.err != nil {
		return Example{}, r.err
	}
	f1 := first.Record.Followup
	r.inventory("/tickets/"+f1, "第一次复测，仍沿用原单的交接依据。")
	second := r.step(2, "/tickets/"+f1+"/review", "再次要求复测，下一张工单改为比对复测结果。", &scene.Request{Key: "issue-second", Decision: "recheck", Revision: 2})
	if r.err != nil {
		return Example{}, r.err
	}
	f2 := second.Record.Followup
	r.inventory("/tickets/"+f2, "第二次复测，核对剩余附件。")
	r.step(2, "/tickets/"+f2+"/review", "复核通过，停止派单并回填原工单的最新复测结果。", &scene.Request{Key: "close-second", Decision: "accepted", Revision: 3})
	r.inventory("/tickets/"+f1, "回查第一张复测单，保留当时的清点数。")
	r.step(2, "/followups", "复测清单保留两张工单，按实际派发顺序排列。", nil)
	root := r.step(2, "/tickets/"+two.ID, "回到原单。首次结论仍为需复测，最新复测结果已通过。", nil)
	if r.err != nil {
		return Example{}, r.err
	}
	if root.Detail.Series != "accepted" || root.Detail.Current != f2 {
		return Example{}, fmt.Errorf("missing series resolution")
	}
	total := r.store.Snapshot().Total
	if total.Checks != 1 || total.Documents != 3 || total.Loops != 4 || total.Replays != 1 || total.Reviews != 5 || total.Issued != 3 || total.Resolved != 1 || total.Longest != 2 {
		return Example{}, fmt.Errorf("unexpected replay totals: %+v", total)
	}
	return r.sample, nil
}
