package reading

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

type scripted struct {
	Card
	path string
	j    int
}

func (m *scripted) Choose(_ context.Context, p string) (offline.Inference, error) {
	n := m.j
	m.j++
	if n >= len(m.path) || p != m.Prompt(n) {
		return offline.Inference{}, errors.New("wrong prompt")
	}
	if m.path[n] == 'x' {
		return offline.Inference{}, errors.New("test failure")
	}
	k := strings.IndexByte(m.Permutation(n), m.path[n])
	return offline.Inference{Choice: string("ABC"[k]), Prompt: 190, Produced: 2, Build: "test"}, nil
}
func TestRotationAndExit(t *testing.T) {
	for _, order := range orders {
		c := Card{Order: order}
		letters := map[string]bool{}
		for j := 0; j < 3; j++ {
			index := strings.Index(c.Permutation(j), "v")
			letters[string("ABC"[index])] = true
		}
		if len(letters) != 3 {
			t.Fatal("constant position can complete")
		}
		for _, tc := range []struct {
			input, exit string
			reads       int
		}{{"s", "stop", 0}, {"b", "batch", 0}, {"vs", "stop", 1}, {"vb", "batch", 1}, {"vvs", "stop", 2}, {"vvb", "batch", 2}, {"vvv", "complete", 3}, {"vx", "error", 1}} {
			m := &scripted{c, tc.input, 0}
			row := Ask(context.Background(), m, c)
			if row.End() != tc.exit || row.ReadCount() != tc.reads || m.j != len(tc.input) || row.Validate(c) != nil {
				t.Fatal(order, tc, row.End())
			}
			row.Observations[0].PromptHash = "changed"
			if row.Validate(c) == nil {
				t.Fatal("invalid prompt accepted")
			}
		}
	}
}
func TestOfflineDeckAndReplay(t *testing.T) {
	bin := os.Getenv("OUROBOROS_LOCAL_BINARY")
	if bin == "" {
		t.Skip("set OUROBOROS_LOCAL_BINARY to a trusted absolute product path for HTTP checks")
	}
	fixture := "../../fixtures/workshop-v2.json"
	ctx := context.Background()
	p, e := Start(bin, fixture)
	if e != nil {
		t.Fatal(e)
	}
	deck, e := Deck(ctx, p)
	if e = errors.Join(e, p.Close()); e != nil {
		t.Fatal(e)
	}
	if DeckHash(deck) != "a7ad14911f7b96e7a186963c46fac4e131073eba46b4f94d3aa57e393c88b555" {
		t.Fatal("deck changed")
	}
	for _, path := range []string{"vvv", "s", "vb", "vvs"} {
		t.Run(fmt.Sprintf("prefix-%s", path), func(t *testing.T) {
			var rows []Row
			for _, c := range deck {
				rows = append(rows, Ask(ctx, &scripted{c, path, 0}, c))
			}
			got, err := Replay(ctx, bin, fixture, rows)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if path == "vvv" {
				want = Pairs
			}
			if got != want {
				t.Fatalf("actual matches %d, expected %d", got, want)
			}
		})
	}
}
