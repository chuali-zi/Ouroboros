package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
)

// These are fixed negative controls. Change the synthetic case label at
// each checkpoint so a refusal cannot depend on one particular case ID.
func guardInputs(round int) [3]struct{ input, reason string } {
	return [3]struct{ input, reason string }{
		{fmt.Sprintf(`[{"仓库":"W","入库单号":"CONTROL-%[1]d","环节":"收货","序号":1},{"仓库":"W","出库单号":"CONTROL-%[1]d","环节":"发运","序号":3}]`, round), "不同种类的单据"},
		{fmt.Sprintf("矿区,井筒,工单号,设备类型,环节,序号\n"+
			"A,B,CONTROL-%[1]d-X,矿卡,交接班,1\nA,B,CONTROL-%[1]d-X,矿卡,排水复核,2\nA,B,CONTROL-%[1]d-X,矿卡,归档,3\n"+
			"A,B,CONTROL-%[1]d-Y,通风机,交接班,1\nA,B,CONTROL-%[1]d-Y,通风机,排水复核,2\nA,B,CONTROL-%[1]d-Y,通风机,归档,3\n"+
			"A,B,CONTROL-%[1]d-Z,采装设备,交接班,1\nA,B,CONTROL-%[1]d-Z,采装设备,排水复核,2\nA,B,CONTROL-%[1]d-Z,采装设备,归档,3\n", round), "设备与专用环节不相符"},
		{fmt.Sprintf("院区,科室,工单号,设备类型\nA,B,CONTROL-%d,井下泵站\n", round), "多个行业"},
	}
}

func checkGuards(ctx context.Context, adapter string, round int) error {
	for i, g := range guardInputs(round) {
		out, e := convert(ctx, adapter, []byte(g.input), 0)
		var status *exec.ExitError
		if len(out) != 0 || !errors.As(e, &status) || status.ExitCode() != 1 ||
			!bytes.Contains(status.Stderr, []byte(g.reason)) || bytes.Contains(status.Stderr, []byte("CONTROL-")) {
			return fmt.Errorf("unexpected adapter result for control %d", i+1)
		}
	}
	return nil
}
