package rotation

import (
	"strconv"
	"strings"
)

const MaxLine = 96

type Result struct {
	Status  Status   `json:"status"`
	View    View     `json:"view"`
	Plan    *Plan    `json:"plan,omitempty"`
	Receipt *Receipt `json:"receipt,omitempty"`
}

func positive(s string) int {
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return 0
	}
	n, err := strconv.ParseUint(s, 10, 31)
	if err != nil {
		return 0
	}
	return int(n)
}

// Execute accepts only a tiny closed command vocabulary. Nothing in a
// command becomes a label, expression, path, URL or shell instruction.
func (b *Book) Execute(line string) Result {
	result := Result{Status: Invalid}
	var receipt Receipt
	if len(line) <= MaxLine {
		parts := strings.Fields(line)
		switch len(parts) {
		case 1:
			switch parts[0] {
			case "plan":
				p := b.rules.Plan()
				result.Plan = &p
				result.Status = OK
			case "view":
				result.Status = OK
			case "stop":
				result.Status = b.Stop()
			}
		case 2:
			if parts[0] == "read" {
				receipt, result.Status = b.Read(positive(parts[1]))
			}
		case 3:
			receipt, result.Status = b.Decide(positive(parts[0]), positive(parts[1]), parts[2])
		}
	}
	if receipt.Step != 0 {
		result.Receipt = &receipt
	}
	result.View = b.View()
	return result
}
