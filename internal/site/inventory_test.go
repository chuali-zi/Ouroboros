package site

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInventoryAPIAndHTML(t *testing.T) {
	h, _ := app(t)
	s := httptest.NewServer(h)
	defer s.Close()
	c := client()
	api := s.URL + "/desk/api"
	q, _ := read(t, c, api)
	ticket := q.Listing.Items[1].ID
	item, _ := read(t, c, api+"/tickets/"+ticket)
	if item.Inventory == nil || item.Inventory.Pending == 0 {
		t.Fatal("no evidence")
	}
	n := item.Inventory
	ref, _ := read(t, c, api+"/documents/"+n.Reference)
	if ref.Sheet.After != n.Listed || ref.Sheet.Hop != n.Hop || ref.Sheet.Ticket != ticket {
		t.Fatal("source evidence changed")
	}
	_, page := send(t, c, "GET", s.URL+"/desk/tickets/"+ticket, nil, "", 200)
	for _, snippet := range []string{fmt.Sprintf(`<progress value="%d" max="%d"`, n.Counted, n.Listed), `href="/desk/documents/` + n.Reference + `"`, fmt.Sprintf("待核 %d 份", n.Pending)} {
		if !bytes.Contains(page, []byte(snippet)) {
			t.Fatalf("missing %q", snippet)
		}
	}
	headers := http.Header{"Content-Type": {"application/json"}, "Idempotency-Key": {"record-pass"}}
	send(t, c, "POST", api+"/tickets/"+ticket+"/review", headers, `{"revision":1,"decision":"accepted"}`, 200)
	after, _ := read(t, c, api+"/tickets/"+ticket)
	receipt, _ := read(t, c, api+"/receipts/"+after.Detail.Receipt)
	if receipt.Inventory == nil || *receipt.Inventory != *n || receipt.CurrentInventory != nil || after.Detail.State != "accepted" {
		t.Fatal("facts changed on decision")
	}
	_, result := send(t, c, "GET", s.URL+"/desk/receipts/"+after.Detail.Receipt, nil, "", 200)
	if !strings.Contains(string(result), "已登记人工通过") {
		t.Fatal("missing manual exception")
	}
}
