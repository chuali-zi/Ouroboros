package harness

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"testing"
	"time"
)

func TestShutdownChild(t *testing.T) {
	if os.Getenv("OUROBOROS_TEST_CHILD") != "temporary" {
		return
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	defer signal.Stop(c)
	fmt.Println("ready")
	select {
	case <-c:
	case <-time.After(15 * time.Second):
		t.Fatal("no shutdown")
	}
}

func TestCloseReapsItsOwnChild(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestShutdownChild$")
	cmd.Env = append(os.Environ(), "OUROBOROS_TEST_CHILD=temporary")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("helper startup %q %v", line, err)
	}
	p := Product{cmd: cmd, transport: &http.Transport{}}
	if err = p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if cmd.ProcessState == nil {
		t.Fatal("child is still running")
	}
}
