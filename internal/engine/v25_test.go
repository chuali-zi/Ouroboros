package engine

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestEpochLimitsValidationAndRotation(t *testing.T) {
	for _, mutate := range []func(*Limits){
		func(l *Limits) { l.EpochInterval = 30 * time.Second },
		func(l *Limits) { l.EpochInterval = 25 * time.Hour },
		func(l *Limits) { l.EpochInterval = 5 * time.Minute; l.EpochGrace = 0 },
		func(l *Limits) { l.EpochInterval = 5 * time.Minute; l.EpochGrace = 7 },
		func(l *Limits) { l.EpochInterval = 0; l.EpochGrace = -1 },
		func(l *Limits) { l.EpochInterval = 0; l.EpochGrace = 7 },
	} {
		l := Defaults()
		mutate(&l)
		if err := l.Validate(); err == nil {
			t.Errorf("expected validation error for %+v", l)
		}
	}

	now := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	l := Defaults()
	l.EpochInterval = 5 * time.Minute
	l.EpochGrace = 2
	store, err := New(testWorld(t), l, Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("engine-epoch-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var tok0, mount0 string
	_, err = store.Execute(RequestMeta{IP: "198.51.100.1", UserAgent: "w1", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		mount0 = tx.ActiveAPIMount()
		tok0, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(mount0, "/api/e") {
		t.Fatalf("expected rotating API mount, got %q", mount0)
	}

	// Advance 1 epoch -> tok0 still valid with EpochLag=1, new lure token rotates prefix.
	now = now.Add(5 * time.Minute)
	store.Sweep()
	tv1 := store.VerifyToken(tok0)
	if !tv1.Valid || tv1.EpochLag != 1 {
		t.Fatalf("VerifyToken lag 1 failed: %+v", tv1)
	}
	var gotLag int
	var tok1, mount1 string
	_, err = store.Execute(RequestMeta{
		IP:             "203.0.113.2",
		UserAgent:      "w2",
		Method:         "POST",
		Path:           mount0 + "/auth/exchange",
		PresentedToken: tok0,
		RouteEpochLag:  1,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("expected grace-window token to authenticate")
		}
		gotLag = tx.EpochLag()
		mount1 = tx.ActiveAPIMount()
		tok1, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotLag != 1 || mount1 == mount0 || tok1 == tok0 {
		t.Fatalf("epoch rotation check failed: lag=%d mount0=%q mount1=%q tok0=%q tok1=%q", gotLag, mount0, mount1, tok0, tok1)
	}

	// Advance beyond grace (3 total epochs from tok0) -> tok0 rejected!
	now = now.Add(10 * time.Minute)
	if tvExp := store.VerifyToken(tok0); tvExp.Valid {
		t.Fatalf("expected expired epoch token to fail verification: %+v", tvExp)
	}
}

func TestDiagWorkflowFourStatesAndLRU(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("diag-test-secret-0123456789abcde"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var jobID, diagTok string
	_, err = store.Execute(RequestMeta{IP: "198.51.100.10", UserAgent: "wA", Method: "POST", Path: "/api/v1/nodes/n1/diag"}, func(tx *Tx) ActionResult {
		mut, tok, tid := tx.StartDiagJob("node-us-d0-1234", "dep-s-d0-5678", "invalid;rm -rf /")
		if mut.Status != DiagStatusQueued || mut.Revision != 1 || mut.PollCount != 0 || mut.Profile != "health_check" {
			t.Fatalf("unexpected initial diag job: %+v", mut)
		}
		if !strings.HasPrefix(mut.ID, "job-") || tid == "" {
			t.Fatalf("unexpected job ID/token: id=%q tid=%q", mut.ID, tid)
		}
		jobID = mut.ID
		diagTok = tok
		return ActionResult{Status: 202, RouteKind: "node_diag", ResourceID: mut.ID, Body: []byte("queued")}
	})
	if err != nil {
		t.Fatal(err)
	}

	tv := store.VerifyToken(diagTok)
	if !tv.Valid || tv.ChannelID != scene.ChannelDiagVerify || tv.Channel != "diag_verify" {
		t.Fatalf("unexpected diag token claims: %+v", tv)
	}

	wantStates := []struct {
		status string
		rev    int
		polls  int
	}{
		{DiagStatusRunning, 2, 1},
		{DiagStatusCompleted, 3, 2},
		{DiagStatusPromoted, 4, 3},
		{DiagStatusPromoted, 4, 3}, // terminal idempotency
	}
	for i, want := range wantStates {
		now = now.Add(time.Second)
		_, err = store.Execute(RequestMeta{
			IP:             "203.0.113.20",
			UserAgent:      "wB",
			Method:         "GET",
			Path:           "/api/v1/jobs/" + jobID,
			PresentedToken: diagTok,
		}, func(tx *Tx) ActionResult {
			mut, ok := tx.PollDiagJob(jobID)
			if !ok {
				t.Fatalf("poll %d: job %s not found", i, jobID)
			}
			if mut.Status != want.status || mut.Revision != want.rev || mut.PollCount != want.polls {
				t.Errorf("poll %d: got (%s, rev=%d, polls=%d), want (%s, rev=%d, polls=%d)",
					i, mut.Status, mut.Revision, mut.PollCount, want.status, want.rev, want.polls)
			}
			if mut.CreatedBy == mut.UpdatedBy {
				t.Errorf("poll %d: expected cross-worker UpdatedBy != CreatedBy", i)
			}
			return ActionResult{Status: 200, RouteKind: "diag_job_poll", ResourceID: jobID, Body: []byte("ok")}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestCampaignMeterVHostsAndRecordSSHProbe(t *testing.T) {
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("meter-ssh-secret-0123456789abcde"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogTarget:        "buf",
		LogFormat:        LogFormatOCSF,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Execute HTTP requests across >MaxVHostsPerCampaign distinct hosts to verify cap=16 & dedup.
	var campID string
	for i := 0; i < MaxVHostsPerCampaign+4; i++ {
		host := "svc-" + string(rune('a'+i%26)) + ".helios-ops.internal:8443"
		out, err := store.Execute(RequestMeta{
			IP:        "198.51.100.42",
			UserAgent: "agent/1.0",
			Host:      host,
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: bytes.Repeat([]byte("x"), 512)}
		})
		if err != nil {
			t.Fatal(err)
		}
		campID = out.CampaignID
	}

	// RecordStall + concurrent SSH probe from same IP binds to existing campaign.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		store.RecordStall(campID, 125, true)
	}()
	var sshOut Outcome
	var sshErr error
	go func() {
		defer wg.Done()
		sshOut, sshErr = store.RecordSSHProbe(SSHProbe{
			IP:           "198.51.100.42",
			ClientBanner: "SSH-2.0-OpenSSH_9.6",
			HASSH:        "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
			HASSHRaw:     "kex;enc;mac;comp",
			BytesRead:    420,
			StallMS:      40,
		})
	}()
	wg.Wait()
	if sshErr != nil {
		t.Fatalf("RecordSSHProbe: %v", sshErr)
	}
	if sshOut.CampaignID != campID {
		t.Fatalf("SSH probe did not bind to active IP campaign: got %s want %s", sshOut.CampaignID, campID)
	}

	// SSH probe from brand-new IP allocates its own campaign.
	sshNew, err := store.RecordSSHProbe(SSHProbe{
		IP:           "203.0.113.99",
		ClientBanner: "SSH-2.0-Paramiko_3.4",
		BytesRead:    64,
		StallMS:      10,
	})
	if err != nil || sshNew.CampaignID == campID {
		t.Fatalf("isolated SSH probe failed: err=%v cid=%s", err, sshNew.CampaignID)
	}

	snap := store.Snapshot()
	if snap.Total.DefenderExecUS == 0 || snap.Total.StallMS < 175 || snap.Total.ClientAborts != 1 {
		t.Fatalf("unexpected total meter counters: %+v", snap.Total)
	}
	var foundCamp bool
	for _, c := range snap.Active {
		if c.ID == campID {
			foundCamp = true
			if len(c.VHosts) != MaxVHostsPerCampaign {
				t.Errorf("VHosts len=%d, want %d", len(c.VHosts), MaxVHostsPerCampaign)
			}
			if c.Meter.DefenderExecUS == 0 || c.Meter.OutboundBytes == 0 || c.Meter.EstClientTokens == 0 || c.Meter.EstADCR <= 0 || c.Meter.StallMS < 165 || c.Meter.ClientAborts != 1 {
				t.Errorf("unexpected campaign meter: %+v", c.Meter)
			}
		}
	}
	if !foundCamp {
		t.Fatal("missing test campaign in snapshot")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logBuf.String(), `"v2.5.0"`) || !strings.Contains(logBuf.String(), `"ssh_decoy"`) {
		t.Fatalf("OCSF output missing v2.5.0 or ssh_decoy: %s", logBuf.String())
	}
}
