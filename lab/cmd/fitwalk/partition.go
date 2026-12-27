package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os/exec"
)

// Both pinned two-workflow inputs have six tickets of one equipment type
// and three of another. Give each type independent local numbering. This
// creates exactly three collisions. No customer data or ad-hoc input.
func renumber(raw []byte, trial int, withPartition bool) ([]byte, error) {
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) < 2 || len(rows[0]) < 4 || rows[0][0] != "矿区" || rows[0][2] != "工单号" || rows[0][3] != "设备类型" {
		return nil, errors.New("unexpected synthetic input")
	}
	type numbering struct {
		site string
		ids  map[string]int
	}
	sites := map[string]*numbering{}
	if withPartition {
		rows[0] = append(rows[0], "工单分区")
	}
	for _, r := range rows[1:] {
		s := sites[r[3]]
		if s == nil {
			s = &numbering{fmt.Sprintf("TRAIN-%d-%d", trial, len(sites)), map[string]int{}}
			sites[r[3]] = s
		}
		if s.ids[r[2]] == 0 {
			s.ids[r[2]] = len(s.ids) + 1
		}
		r[0] = "LOC-" + s.site
		r[2] = fmt.Sprintf("LOCAL-%d-%03d", trial, s.ids[r[2]])
	}
	if len(sites) != 2 {
		return nil, errors.New("unexpected number of synthetic sites")
	}
	total := 0
	for _, s := range sites {
		if len(s.ids) != 3 && len(s.ids) != 6 {
			return nil, errors.New("unexpected local ticket count")
		}
		total += len(s.ids)
	}
	if total != 9 {
		return nil, errors.New("unexpected total number of tickets")
	}
	if withPartition {
		for i, r := range rows[1:] {
			rows[i+1] = append(r, "PART-"+sites[r[3]].site)
		}
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if e := w.WriteAll(rows); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}

func checkCollision(ctx context.Context, adapter string, raw []byte, trial int) error {
	data, e := renumber(raw, trial, false)
	if e != nil {
		return e
	}
	output, e := convert(ctx, adapter, data, 1)
	var status *exec.ExitError
	if len(output) != 0 || !errors.As(e, &status) || status.ExitCode() != 1 || !bytes.Contains(status.Stderr, []byte("跨站重号")) {
		return errors.New("unqualified site collision not specifically rejected")
	}
	return nil
}
