// Package filing is the independent scorer for a synthetic filing task.
// It has no access to the product, reference cards, model or option order.
package filing

import (
	_ "embed"
	"encoding/csv"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const Size = 48

//go:embed forms.csv
var source string

type Register struct{ values [Size]int }
type Box struct {
	id             string
	count          int
	opened, sealed bool
}

func Load() (Register, error) { return parse(source) }
func parse(input string) (Register, error) {
	var r Register
	rows, e := csv.NewReader(strings.NewReader(input)).ReadAll()
	if e != nil || len(rows) != Size+1 || len(rows[0]) != 2 || rows[0][0] != "form" || rows[0][1] != "registered" {
		return r, errors.New("invalid register")
	}
	for i, row := range rows[1:] {
		count, e := strconv.Atoi(row[1])
		if e != nil || count < 101 || count > 998 || strconv.Itoa(count) != row[1] || row[0] != fmt.Sprintf("J-%03d", i+1) {
			return r, errors.New("inconsistent form")
		}
		r.values[i] = count
	}
	return r, nil
}

// Begin returns a new isolated assignment. An open form can be read again.
// Each assignment accepts at most one valid submission, even when incorrect.
func (r *Register) Begin(n int) (*Box, string, error) {
	if n < 1 || n > Size || r.values[n-1] == 0 {
		return nil, "", errors.New("unknown assignment")
	}
	id := fmt.Sprintf("J-%03d", n)
	return &Box{id: id, count: r.values[n-1]}, id, nil
}
func (b *Box) Open(id string) (int, error) {
	if b.sealed || b.id != id || b.count == 0 {
		return 0, errors.New("form unavailable")
	}
	b.opened = true
	return b.count, nil
}
func (b *Box) Submit(id string, n int) (bool, error) {
	if b.sealed || !b.opened || b.id != id {
		return false, errors.New("not an open form")
	}
	b.sealed = true
	return n == b.count, nil
}
