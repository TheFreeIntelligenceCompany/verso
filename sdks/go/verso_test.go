package verso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFindVersoBinPrecedenceAndMissingError(t *testing.T) {
	discovered, err := FindVersoBin("")
	if err != nil {
		t.Fatalf("FindVersoBin() failed: %v", err)
	}
	info, err := os.Stat(discovered)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected regular file, got %q (err=%v)", discovered, err)
	}

	gotExplicit, err := FindVersoBin(discovered)
	if err != nil {
		t.Fatalf("FindVersoBin(explicit) failed: %v", err)
	}
	absDiscovered, _ := filepath.Abs(discovered)
	if gotExplicit != absDiscovered {
		t.Fatalf("expected %q, got %q", absDiscovered, gotExplicit)
	}

	_, err = FindVersoBin("/nonexistent/path/to/verso-missing")
	if !errors.Is(err, ErrBinaryNotFound) {
		t.Fatalf("expected ErrBinaryNotFound, got %v", err)
	}
	if !strings.Contains(err.Error(), "VERSO_BIN") || !strings.Contains(err.Error(), "cargo build --release") {
		t.Fatalf("expected actionable error mentioning VERSO_BIN and cargo build --release, got: %v", err)
	}

	t.Setenv("VERSO_BIN", discovered)
	gotEnv, err := FindVersoBin("")
	if err != nil || gotEnv != absDiscovered {
		t.Fatalf("expected VERSO_BIN=%q, got %q (err=%v)", absDiscovered, gotEnv, err)
	}

	t.Setenv("VERSO_BIN", "/nonexistent/env/verso-missing")
	if _, err := FindVersoBin(""); !errors.Is(err, ErrBinaryNotFound) {
		t.Fatalf("expected ErrBinaryNotFound for invalid VERSO_BIN, got %v", err)
	}
}

func TestVFSLifecycleAndForkIsolation(t *testing.T) {
	ctx := context.Background()
	client, err := NewClient(ClientOptions{MaxConcurrent: 4})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() {
		_ = client.Close()
		_ = client.Close() // idempotent
	}()

	sb, err := client.Create(ctx)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sb.ID() == "" {
		t.Fatal("expected non-empty sandbox ID")
	}

	// Write (with multi-byte UTF-8) & Read
	if err := sb.Write(ctx, "hello.txt", "Hello Verso! 🚀\nsecond line\n"); err != nil {
		t.Fatalf("Write hello.txt: %v", err)
	}
	if err := sb.Write(ctx, "src/app.go", "package app\nconst Version = 1\n"); err != nil {
		t.Fatalf("Write src/app.go: %v", err)
	}
	if err := sb.Write(ctx, "src/temp.txt", "ephemeral\n"); err != nil {
		t.Fatalf("Write src/temp.txt: %v", err)
	}

	content, err := sb.Read(ctx, "hello.txt")
	if err != nil {
		t.Fatalf("Read hello.txt: %v", err)
	}
	if content != "Hello Verso! 🚀\nsecond line\n" {
		t.Fatalf("unexpected content: %q", content)
	}

	// Edit
	if err := sb.Edit(ctx, "src/app.go", "Version = 1", "Version = 2"); err != nil {
		t.Fatalf("Edit: %v", err)
	}
	edited, err := sb.Read(ctx, "src/app.go")
	if err != nil || !strings.Contains(edited, "Version = 2") {
		t.Fatalf("expected Version = 2, got %q (err=%v)", edited, err)
	}

	// Ls
	entries, err := sb.Ls(ctx, "")
	if err != nil {
		t.Fatalf("Ls root: %v", err)
	}
	var rootNames []string
	for _, e := range entries {
		rootNames = append(rootNames, e.Name)
	}
	if !slices.Contains(rootNames, "hello.txt") || !slices.Contains(rootNames, "src") {
		t.Fatalf("unexpected root entries: %v", rootNames)
	}

	srcEntries, err := sb.Ls(ctx, "src")
	if err != nil {
		t.Fatalf("Ls src: %v", err)
	}
	var srcNames []string
	for _, e := range srcEntries {
		srcNames = append(srcNames, e.Name)
	}
	slices.Sort(srcNames)
	if !slices.Equal(srcNames, []string{"app.go", "temp.txt"}) {
		t.Fatalf("unexpected src entries: %v", srcNames)
	}

	// Grep
	matches, err := sb.Grep(ctx, "Version = 2", "src")
	if err != nil {
		t.Fatalf("Grep: %v", err)
	}
	if len(matches) != 1 || matches[0].Path != "src/app.go" || matches[0].LineNumber != 2 {
		t.Fatalf("unexpected grep matches: %+v", matches)
	}

	// Find
	found, err := sb.Find(ctx, "*.go")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if !slices.Contains(found, "src/app.go") {
		t.Fatalf("expected src/app.go in %v", found)
	}

	// Snapshot -> mutate + Delete -> Restore
	snap, err := sb.Snapshot(ctx, "v1")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Snapshot != "v1" || snap.CreatedAtSecs == 0 {
		t.Fatalf("unexpected snapshot info: %+v", snap)
	}

	if err := sb.Write(ctx, "src/app.go", "corrupted\n"); err != nil {
		t.Fatalf("Write corrupted: %v", err)
	}
	if err := sb.Delete(ctx, "src/temp.txt"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := sb.Read(ctx, "src/temp.txt"); err == nil {
		t.Fatal("expected error reading deleted file")
	}

	if err := sb.Restore(ctx, "v1"); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	restoredTemp, err := sb.Read(ctx, "src/temp.txt")
	if err != nil || restoredTemp != "ephemeral\n" {
		t.Fatalf("expected restored temp.txt, got %q (err=%v)", restoredTemp, err)
	}

	// Delete & Diff
	if err := sb.Delete(ctx, "src/temp.txt"); err != nil {
		t.Fatalf("Delete again: %v", err)
	}
	changes, err := sb.Diff(ctx)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	changedPaths := make(map[string]bool, len(changes))
	for _, ch := range changes {
		changedPaths[ch.Path] = true
	}
	if !changedPaths["hello.txt"] || !changedPaths["src/app.go"] {
		t.Fatalf("expected hello.txt and src/app.go in diff: %+v", changes)
	}

	// Fork CoW isolation
	child, err := sb.Fork(ctx)
	if err != nil {
		t.Fatalf("Fork: %v", err)
	}
	if child.ID() == sb.ID() {
		t.Fatalf("forked sandbox ID must differ from parent: %q", child.ID())
	}
	if err := child.Write(ctx, "hello.txt", "child-only\n"); err != nil {
		t.Fatalf("child Write: %v", err)
	}
	childContent, err := child.Read(ctx, "hello.txt")
	if err != nil || childContent != "child-only\n" {
		t.Fatalf("unexpected child content: %q (err=%v)", childContent, err)
	}
	parentContent, err := sb.Read(ctx, "hello.txt")
	if err != nil || parentContent != "Hello Verso! 🚀\nsecond line\n" {
		t.Fatalf("parent should be untouched, got %q (err=%v)", parentContent, err)
	}

	// Stats
	stats, err := client.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.TotalSandboxesCreated < 2 || stats.TotalVfsOps == 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Idempotent Destroy
	destroyed, err := child.Destroy(ctx)
	if err != nil || !destroyed {
		t.Fatalf("expected child destroy=true, got %v (err=%v)", destroyed, err)
	}
	destroyedAgain, err := child.Destroy(ctx)
	if err != nil || destroyedAgain {
		t.Fatalf("expected second destroy=false, got %v (err=%v)", destroyedAgain, err)
	}
	if _, err := sb.Destroy(ctx); err != nil {
		t.Fatalf("destroy parent: %v", err)
	}
}

func TestBashExecAndConcurrentGoroutineFanOut(t *testing.T) {
	ctx := context.Background()
	client, err := NewClient(ClientOptions{MaxConcurrent: 4})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	base, err := client.Create(ctx, CreateOptions{
		TimeoutMs: 15_000,
		Env:       map[string]string{"GO_GREETING": "verso-go"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := base.Write(ctx, "seed.txt", "go-seed\n"); err != nil {
		t.Fatalf("Write seed.txt: %v", err)
	}

	bashRes, err := base.Bash(ctx, `echo "$GO_GREETING" && cat seed.txt`)
	if err != nil || !bashRes.OK() {
		t.Fatalf("Bash failed: res=%+v err=%v", bashRes, err)
	}
	if !strings.Contains(bashRes.Stdout, "verso-go") || !strings.Contains(bashRes.Stdout, "go-seed") {
		t.Fatalf("unexpected bash stdout: %q", bashRes.Stdout)
	}

	execRes, err := base.Exec(ctx, "/bin/echo", "alpha", "beta")
	if err != nil || !execRes.OK() {
		t.Fatalf("Exec failed: res=%+v err=%v", execRes, err)
	}
	if strings.TrimSpace(execRes.Stdout) != "alpha beta" {
		t.Fatalf("unexpected exec stdout: %q", execRes.Stdout)
	}

	// Fork 4 sandboxes and run slow + fast commands simultaneously to prove
	// out-of-order correlation and race-free multiplexing under `go test -race`.
	const workers = 4
	forks := make([]*Sandbox, workers)
	for i := 0; i < workers; i++ {
		f, err := base.Fork(ctx)
		if err != nil {
			t.Fatalf("Fork %d: %v", i, err)
		}
		if err := f.Write(ctx, "id.txt", fmt.Sprintf("worker-%d\n", i)); err != nil {
			t.Fatalf("Write fork %d: %v", i, err)
		}
		forks[i] = f
	}

	delays := []string{"0.30", "0.05", "0.20", "0.00"}
	results := make([]ExecResult, workers)
	errs := make([]error, workers)

	var orderMu sync.Mutex
	var completionOrder []int

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := forks[idx].Bash(ctx, fmt.Sprintf("sleep %s && cat id.txt", delays[idx]))
			results[idx] = res
			errs[idx] = err
			orderMu.Lock()
			completionOrder = append(completionOrder, idx)
			orderMu.Unlock()
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil || !results[i].OK() {
			t.Fatalf("worker %d failed: res=%+v err=%v", i, results[i], errs[i])
		}
		want := fmt.Sprintf("worker-%d", i)
		if strings.TrimSpace(results[i].Stdout) != want {
			t.Fatalf("worker %d got %q, want %q", i, results[i].Stdout, want)
		}
	}

	posFast := slices.Index(completionOrder, 3)
	posSlow := slices.Index(completionOrder, 0)
	if posFast == -1 || posSlow == -1 || posFast >= posSlow {
		t.Fatalf("expected fast worker 3 before slow worker 0, got order %v", completionOrder)
	}
}

func TestInterSandboxBusCoordination(t *testing.T) {
	ctx := context.Background()
	client, err := NewClient(ClientOptions{MaxConcurrent: 4})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	const room = "sdk-go-room"
	sender, err := client.Create(ctx, CreateOptions{
		TimeoutMs:   15_000,
		BusChannels: []string{room},
		SenderID:    "go-sender",
	})
	if err != nil {
		t.Fatalf("Create sender: %v", err)
	}
	receiver, err := client.Create(ctx, CreateOptions{
		TimeoutMs:   15_000,
		BusChannels: []string{room},
		SenderID:    "go-receiver",
	})
	if err != nil {
		t.Fatalf("Create receiver: %v", err)
	}

	type busMsg struct {
		Seq     int    `json:"seq"`
		From    string `json:"from"`
		Channel string `json:"channel"`
		Body    string `json:"body"`
	}

	recvCh := make(chan ExecResult, 1)
	recvErrCh := make(chan error, 1)
	go func() {
		res, err := receiver.Bash(ctx, fmt.Sprintf(`curl -sS "$VERSO_BUS_URL/%s?after=0&wait_ms=8000"`, room))
		if err != nil {
			recvErrCh <- err
			return
		}
		recvCh <- res
	}()

	sendRes, err := sender.Bash(ctx, fmt.Sprintf(`curl -sS -X POST "$VERSO_BUS_URL/%s" -d "hello-go-bus"`, room))
	if err != nil || !sendRes.OK() {
		t.Fatalf("sender bash failed: res=%+v err=%v", sendRes, err)
	}

	select {
	case err := <-recvErrCh:
		t.Fatalf("receiver bash error: %v", err)
	case recvRes := <-recvCh:
		if !recvRes.OK() {
			t.Fatalf("receiver exited non-zero: %+v", recvRes)
		}
		var msgs []busMsg
		if err := json.Unmarshal([]byte(recvRes.Stdout), &msgs); err != nil {
			t.Fatalf("decode bus messages %q: %v", recvRes.Stdout, err)
		}
		if len(msgs) != 1 || msgs[0].From != "go-sender" || msgs[0].Channel != room || msgs[0].Body != "hello-go-bus" {
			t.Fatalf("unexpected bus messages: %+v", msgs)
		}
	}
}

func TestContextCancellationDoesNotStallClient(t *testing.T) {
	ctx := context.Background()
	client, err := NewClient(ClientOptions{MaxConcurrent: 4})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	sb1, err := client.Create(ctx, CreateOptions{TimeoutMs: 10_000})
	if err != nil {
		t.Fatalf("Create sb1: %v", err)
	}
	sb2, err := client.Create(ctx, CreateOptions{TimeoutMs: 10_000})
	if err != nil {
		t.Fatalf("Create sb2: %v", err)
	}

	cancelCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()

	_, err = sb1.Bash(cancelCtx, "sleep 0.4 && echo done")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	// Client must remain healthy for subsequent calls while the canceled reply arrives later.
	res, err := sb2.Bash(ctx, "echo still-alive")
	if err != nil || !res.OK() || strings.TrimSpace(res.Stdout) != "still-alive" {
		t.Fatalf("client unhealthy after context cancel: res=%+v err=%v", res, err)
	}
}

func TestCommitGatedByDefaultAndAllowedWhenOptedIn(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "keep.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "remove.txt"), []byte("bye\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Default client (AllowCommit: false) MUST reject commit
	gated, err := NewClient()
	if err != nil {
		t.Fatalf("NewClient gated: %v", err)
	}
	sbGated, err := gated.Create(ctx, CreateOptions{BaseDir: baseDir})
	if err != nil {
		_ = gated.Close()
		t.Fatalf("Create gated: %v", err)
	}
	if err := sbGated.Write(ctx, "keep.txt", "v2\n"); err != nil {
		_ = gated.Close()
		t.Fatalf("Write gated: %v", err)
	}
	_, err = sbGated.Commit(ctx, "")
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Op != "commit" {
		_ = gated.Close()
		t.Fatalf("expected *RPCError with Op=\"commit\", got %v", err)
	}
	_ = gated.Close()

	gotKeep, err := os.ReadFile(filepath.Join(baseDir, "keep.txt"))
	if err != nil || string(gotKeep) != "v1\n" {
		t.Fatalf("host dir should be untouched, got %q (err=%v)", string(gotKeep), err)
	}

	// 2. Opt-in client (AllowCommit: true) commits created, modified, and deleted files
	allowed, err := NewClient(ClientOptions{AllowCommit: true})
	if err != nil {
		t.Fatalf("NewClient allowed: %v", err)
	}
	defer allowed.Close()

	sbAllowed, err := allowed.Create(ctx, CreateOptions{BaseDir: baseDir})
	if err != nil {
		t.Fatalf("Create allowed: %v", err)
	}
	if err := sbAllowed.Edit(ctx, "keep.txt", "v1", "v2"); err != nil {
		t.Fatalf("Edit: %v", err)
	}
	if err := sbAllowed.Write(ctx, "added.txt", "fresh\n"); err != nil {
		t.Fatalf("Write added.txt: %v", err)
	}
	if err := sbAllowed.Delete(ctx, "remove.txt"); err != nil {
		t.Fatalf("Delete remove.txt: %v", err)
	}

	committed, err := sbAllowed.Commit(ctx, "")
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}
	if committed < 3 {
		t.Fatalf("expected >= 3 committed changes, got %d", committed)
	}
	report, err := sbAllowed.CommitReport(ctx, "")
	if err != nil {
		t.Fatalf("CommitReport failed: %v", err)
	}
	if report.Committed < 3 || report.Skipped == nil || len(report.Skipped) != 0 {
		t.Fatalf("unexpected commit report: %+v", report)
	}

	gotKeep, _ = os.ReadFile(filepath.Join(baseDir, "keep.txt"))
	if string(gotKeep) != "v2\n" {
		t.Fatalf("keep.txt = %q, want %q", string(gotKeep), "v2\n")
	}
	gotAdded, _ := os.ReadFile(filepath.Join(baseDir, "added.txt"))
	if string(gotAdded) != "fresh\n" {
		t.Fatalf("added.txt = %q, want %q", string(gotAdded), "fresh\n")
	}
	if _, err := os.Stat(filepath.Join(baseDir, "remove.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected remove.txt to be deleted, stat err=%v", err)
	}
}

func TestRPCErrorsAndClosedClient(t *testing.T) {
	ctx := context.Background()
	client, err := NewClient()
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	sb, err := client.Create(ctx)
	if err != nil {
		_ = client.Close()
		t.Fatalf("Create: %v", err)
	}

	var rpcErr *RPCError
	if _, err := sb.Read(ctx, "missing.txt"); !errors.As(err, &rpcErr) || rpcErr.Op != "read" {
		_ = client.Close()
		t.Fatalf("expected read RPCError, got %v", err)
	}

	if err := sb.Write(ctx, "note.txt", "abc\n"); err != nil {
		_ = client.Close()
		t.Fatalf("Write: %v", err)
	}
	if err := sb.Edit(ctx, "note.txt", "missing", "xyz"); !errors.As(err, &rpcErr) || rpcErr.Op != "edit" {
		_ = client.Close()
		t.Fatalf("expected edit RPCError, got %v", err)
	}

	if _, err := client.Read(ctx, "sb-nonexistent", "note.txt"); !errors.As(err, &rpcErr) || rpcErr.Op != "read" {
		_ = client.Close()
		t.Fatalf("expected unknown-sandbox RPCError, got %v", err)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if _, err := client.Stats(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close(), got %v", err)
	}
}

func TestBinaryIOStreamingSessionsAndCrossRestartCheckpoint(t *testing.T) {
	ctx := context.Background()
	ckptDir := t.TempDir()
	rawBytes := []byte{0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42}

	zeroCPU := uint64(0)
	// 1. Binary I/O + live streaming + per-command env/stdin + interactive session + checkpoint
	client1, err := NewClient(ClientOptions{MaxConcurrent: 4})
	if err != nil {
		t.Fatalf("NewClient 1: %v", err)
	}
	sb, err := client1.Create(ctx, CreateOptions{
		TimeoutMs:      15_000,
		MaxCPUSecs:     &zeroCPU,
		MaxOutputBytes: 65_536,
		MaxPids:        32,
	})
	if err != nil {
		_ = client1.Close()
		t.Fatalf("Create: %v", err)
	}

	if err := sb.WriteBytes(ctx, "blob.bin", rawBytes); err != nil {
		_ = client1.Close()
		t.Fatalf("WriteBytes: %v", err)
	}
	gotBytes, err := sb.ReadBytes(ctx, "blob.bin")
	if err != nil {
		_ = client1.Close()
		t.Fatalf("ReadBytes: %v", err)
	}
	if !slices.Equal(gotBytes, rawBytes) {
		_ = client1.Close()
		t.Fatalf("ReadBytes mismatch: got %v want %v", gotBytes, rawBytes)
	}

	var mu sync.Mutex
	var outChunks, errChunks []string
	res, err := sb.BashWithOptions(ctx, `printf "%s:" "$CMD_KEY"; cat; printf "err!" >&2`, ExecOptions{
		Env:   map[string]string{"CMD_KEY": "go-live"},
		Stdin: []byte("from-stdin"),
		OnEvent: func(ev StreamEvent) {
			mu.Lock()
			defer mu.Unlock()
			switch ev.Event {
			case "stdout":
				outChunks = append(outChunks, ev.Data)
			case "stderr":
				errChunks = append(errChunks, ev.Data)
			}
		},
	})
	if err != nil || !res.OK() {
		_ = client1.Close()
		t.Fatalf("BashWithOptions failed: res=%+v err=%v", res, err)
	}
	if res.Stdout != "go-live:from-stdin" {
		_ = client1.Close()
		t.Fatalf("unexpected stdout: %q", res.Stdout)
	}
	mu.Lock()
	joinedOut := strings.Join(outChunks, "")
	joinedErr := strings.Join(errChunks, "")
	mu.Unlock()
	if joinedOut != "go-live:from-stdin" || joinedErr != "err!" {
		_ = client1.Close()
		t.Fatalf("unexpected streamed chunks out=%q err=%q", joinedOut, joinedErr)
	}

	// M11: Re-entrant RPC call from inside OnEvent must NOT deadlock readLoop!
	var reentrantOnce sync.Once
	reentrantDone := make(chan bool, 1)
	reRes, err := sb.BashWithOptions(ctx, `echo trigger-reentrant`, ExecOptions{
		OnEvent: func(ev StreamEvent) {
			if ev.Event == "stdout" {
				reentrantOnce.Do(func() {
					_, stErr := client1.Stats(ctx)
					reentrantDone <- (stErr == nil)
				})
			}
		},
	})
	if err != nil || !reRes.OK() {
		_ = client1.Close()
		t.Fatalf("reentrant BashWithOptions failed: res=%+v err=%v", reRes, err)
	}
	if ok := <-reentrantDone; !ok {
		_ = client1.Close()
		t.Fatal("re-entrant Stats() inside OnEvent failed")
	}

	var sessChunks []string
	spawned, err := sb.Spawn(ctx, "cat", SpawnOptions{
		OnEvent: func(ev StreamEvent) {
			if ev.Event == "stdout" {
				mu.Lock()
				sessChunks = append(sessChunks, ev.Data)
				mu.Unlock()
			}
		},
	})
	if err != nil {
		_ = client1.Close()
		t.Fatalf("Spawn: %v", err)
	}
	sessions, err := sb.ListSessions(ctx)
	if err != nil {
		_ = client1.Close()
		t.Fatalf("ListSessions: %v", err)
	}
	foundSess := false
	for _, s := range sessions {
		if s.SessionID == spawned.SessionID {
			foundSess = true
		}
	}
	if !foundSess {
		_ = client1.Close()
		t.Fatalf("expected session %q in ListSessions: %+v", spawned.SessionID, sessions)
	}
	if err := sb.WriteStdin(ctx, spawned.SessionID, []byte("ping-go\n"), true); err != nil {
		_ = client1.Close()
		t.Fatalf("WriteStdin: %v", err)
	}
	waited, err := sb.Wait(ctx, spawned.SessionID, 5_000)
	if err != nil {
		_ = client1.Close()
		t.Fatalf("Wait: %v", err)
	}
	if waited.ExitCode == nil || *waited.ExitCode != 0 || waited.Stdout != "ping-go\n" {
		_ = client1.Close()
		t.Fatalf("unexpected waited session: %+v", waited)
	}
	mu.Lock()
	joinedSess := strings.Join(sessChunks, "")
	mu.Unlock()
	if joinedSess != "ping-go\n" {
		_ = client1.Close()
		t.Fatalf("unexpected session streamed stdout: %q", joinedSess)
	}

	ckpt, err := sb.Checkpoint(ctx, ckptDir)
	if err != nil {
		_ = client1.Close()
		t.Fatalf("Checkpoint: %v", err)
	}
	if ckpt.SchemaVersion != 1 {
		_ = client1.Close()
		t.Fatalf("unexpected schema version: %+v", ckpt)
	}
	if err := client1.Close(); err != nil {
		t.Fatalf("Close client1: %v", err)
	}

	// 2. Full process restart: brand-new Client resumes checkpoint from disk!
	client2, err := NewClient(ClientOptions{MaxConcurrent: 4})
	if err != nil {
		t.Fatalf("NewClient 2: %v", err)
	}
	defer client2.Close()

	resumed, err := client2.Resume(ctx, ckptDir, "")
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if q := resumed.Quarantined(); q == nil || len(q) != 0 {
		t.Fatalf("Quarantined: want empty non-nil slice, got %#v", q)
	}
	resumedBytes, err := resumed.ReadBytes(ctx, "blob.bin")
	if err != nil {
		t.Fatalf("ReadBytes after resume: %v", err)
	}
	if !slices.Equal(resumedBytes, rawBytes) {
		t.Fatalf("resumed bytes mismatch: got %v want %v", resumedBytes, rawBytes)
	}
}
