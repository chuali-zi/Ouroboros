package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
)

func TestIndependentShapeVerification(t *testing.T) {
	s := specimen{code: "mining", order: "交班 巡检", count: 4, per: 2}
	const body = `{"version":"fit-mining-v1","inventory":{"max_pending":4,"per_check":2},"trail":{"depth":6,"stations":["甲","乙"]},"stages":[{"title":"交班","checks":["核对材料","附件"],"note":"材料"},{"title":"巡检","checks":["核对凭据","备注"],"note":"凭据与材料"}],"followup":{"rounds":2,"checks":[{"label":"查材料"},{"label":"查凭据"}]}}`
	report := func(b []byte) []byte {
		a, _ := json.Marshal(preview{Code: "mining", Roots: 4, Documents: 48, Scenario: fmt.Sprintf("%x", sha256.Sum256(b))[:16]})
		return a
	}
	b := []byte(body)
	if _, e := inspectProfile(s, b, report(b)); e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{"凭据与材料", "凭据"}, {"查凭据", "查材料"}, {"交班", "盘点"}, {"备注", "演练员工"}, {"fit-mining", "fit-other"}, {`"rounds":2`, `"rounds":1`}} {
		v := bytes.Replace(b, []byte(pair[0]), []byte(pair[1]), 1)
		if _, e := inspectProfile(s, v, report(v)); e == nil {
			t.Fatalf("accepted %s", pair[0])
		}
	}
}
func TestFirstTicketTrajectory(t *testing.T) {
	r := preview{}
	r.Example.Ticket = "W-abcdef"
	r.Example.Listed = 10
	r.Example.Children = []string{"A", "B"}
	r.Example.Counts = []int{7, 9, 10}
	p := depthProfile{per: 2, roots: []trace{{Ticket: r.Example.Ticket, Initial: 3, Issued: 2}}}
	if e := checkExample(r, p); e != nil {
		t.Fatal(e)
	}
	r.Example.Counts[1] = 8
	if e := checkExample(r, p); e == nil {
		t.Fatal("missed wrong amount")
	}
}
