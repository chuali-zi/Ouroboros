// Package renewio transports complete synthetic adapter batches. It checks
// only the container shape and byte bounds. The caller must validate the
// index, scenario and review content before use.
package renewio

import (
	"errors"
	"strconv"
)

// Files contains one complete batch. Names use '/' on all platforms.
// A single flow has a scenario and review at the root. A grouped batch
// has one index and two to eight consecutive flow directories, each with
// a scenario and review. Each file is 1 byte through 32 KiB inclusive.
type Files map[string][]byte

const (
	maxFlows = 8
	maxPart  = 32 << 10
	maxZip   = 600 << 10
	index    = "index.json"
)

var (
	pair     = []string{"review.json", "scenario.json"}
	errBatch = errors.New("批次结构或文件大小不符合要求")
	errWrite = errors.New("无法写入新批次，请选择尚不存在的目录")
	errZip   = errors.New("批次压缩包不完整或不符合要求")
)

// The member count determines the entire layout. Emit names in byte order;
// neither directory listings, ZIP entry names nor JSON supply path components.
func layout(count int) (dirs, names []string) {
	if count == 2 {
		return nil, pair
	}
	if count < 5 || count > 2*maxFlows+1 || count%2 == 0 {
		return nil, nil
	}
	for i := 1; i <= count/2; i++ {
		dir := "flow-0" + strconv.Itoa(i)
		dirs = append(dirs, dir)
		for _, leaf := range pair {
			names = append(names, dir+"/"+leaf)
		}
	}
	return dirs, append(names, index)
}

func (files Files) checked() (dirs, names []string) {
	dirs, names = layout(len(files))
	for _, name := range names {
		if n := len(files[name]); n == 0 || n > maxPart {
			return nil, nil
		}
	}
	return dirs, names
}
