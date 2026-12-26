package site

import (
	"bytes"
	"sync/atomic"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// A Site owns exactly one immutable scene. The untouched first page has no
// visitor-specific data. Store at most one bounded response per format, never
// a header, error, ticket, subsequent page or post-review response. Admission,
// history, time and byte checks still happen in Store.Do on every request.
type firstPage struct {
	body atomic.Pointer[[]byte]
}

func (p *firstPage) render(v scene.View, build engine.Render) ([]byte, error) {
	if v.Kind != scene.Queue || v.Revision != 1 || v.Listing == nil || v.Listing.Page != 1 || v.Listing.Followups || v.Listing.Issued != 0 {
		return build(v)
	}
	if b := p.body.Load(); b != nil {
		return *b, nil
	}
	b, e := build(v)
	if e == nil && len(b) > 0 && len(b) <= 16<<10 {
		copyOfPage := bytes.Clone(b)
		p.body.CompareAndSwap(nil, &copyOfPage)
	}
	return b, e
}
func (s *Site) htmlResponse(v scene.View) ([]byte, error) { return s.landingHTML.render(v, s.render) }
func (s *Site) jsonResponse(v scene.View) ([]byte, error) { return s.landingJSON.render(v, encode) }
