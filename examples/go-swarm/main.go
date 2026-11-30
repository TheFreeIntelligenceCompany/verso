// Go Example: 24-Sandbox Sharded Codebase Migration + Integration Merge over `verso rpc`
//
// Zero external Go dependencies — uses only the standard library (`os/exec`, `bufio`,
// `encoding/json`, `sync`) to multiplex concurrent RPC calls against `verso rpc`:
//   1. Generates a 24-module repository on disk that uses a legacy `v1` config format.
//   2. Creates ONE base sandbox over the repo and forks 24 isolated worker sandboxes.
//   3. Launches 24 goroutines simultaneously — each worker reads its assigned module,
//      refactors it, runs an isolated verification command, and collects its `diff`.
//   4. Detects merge conflicts, merges all 24 verified diffs into a clean integration
//      sandbox, runs a full-repo integration test inside that sandbox, and ONLY THEN
//      writes the verified files back to the host directory.
//
// Run from repository root:
//   (cd examples/go-swarm && go run .)
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// 1. Reusable, thread-safe duplex JSONL RPC client for `verso rpc`
// ---------------------------------------------------------------------------

type rpcResponse struct {
	ID     int64           `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type ExecResult struct {
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationUs uint64 `json:"duration_us"`
	Truncated  bool   `json:"truncated"`
}

type FileChange struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`      // "created" | "modified" | "deleted"
	FileType string `json:"file_type"` // "file" | "directory" | "symlink"
	Size     uint64 `json:"size"`
}

type VersoClient struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	writeMu sync.Mutex
	nextID  atomic.Int64
	pending sync.Map // map[int64]chan rpcResponse
	done    chan struct{}
}

func NewVersoClient(versoBin string, maxConcurrent int) (*VersoClient, error) {
	cmd := exec.Command(versoBin, "rpc", "--max-concurrent", fmt.Sprintf("%d", maxConcurrent))
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s rpc: %w", versoBin, err)
	}

	c := &VersoClient{
		cmd:   cmd,
		stdin: stdin,
		done:  make(chan struct{}),
	}

	go func() {
		defer close(c.done)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var resp rpcResponse
			if err := json.Unmarshal([]byte(line), &resp); err != nil {
				continue
			}
			if ch, ok := c.pending.LoadAndDelete(resp.ID); ok {
				ch.(chan rpcResponse) <- resp
			}
		}
		// Unblock any remaining callers if stdout closed early.
		c.pending.Range(func(key, value any) bool {
			c.pending.Delete(key)
			value.(chan rpcResponse) <- rpcResponse{OK: false, Error: "verso rpc closed"}
			return true
		})
	}()

	return c, nil
}

func (c *VersoClient) Call(op string, params map[string]any, out any) error {
	id := c.nextID.Add(1)
	req := make(map[string]any, len(params)+2)
	for k, v := range params {
		req[k] = v
	}
	req["id"] = id
	req["op"] = op

	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	ch := make(chan rpcResponse, 1)
	c.pending.Store(id, ch)

	c.writeMu.Lock()
	_, err = c.stdin.Write(raw)
	c.writeMu.Unlock()
	if err != nil {
		c.pending.Delete(id)
		return err
	}

	resp := <-ch
	if !resp.OK {
		return fmt.Errorf("verso rpc %s failed: %s", op, resp.Error)
	}
	if out != nil && len(resp.Result) > 0 {
		return json.Unmarshal(resp.Result, out)
	}
	return nil
}

func (c *VersoClient) Close() error {
	_ = c.stdin.Close()
	<-c.done
	return c.cmd.Wait()
}

// ---------------------------------------------------------------------------
// 2. Demo repo & sharded LLM refactor orchestrator
// ---------------------------------------------------------------------------

const numModules = 24

func findVersoBin() string {
	if env := os.Getenv("VERSO_BIN"); env != "" {
		return env
	}
	for _, candidate := range []string{
		"../../target/release/verso",
		"../../target/debug/verso",
		"./target/release/verso",
	} {
		if _, err := os.Stat(candidate); err == nil {
			abs, _ := filepath.Abs(candidate)
			return abs
		}
	}
	return "verso"
}

func createDemoRepo() (string, error) {
	dir, err := os.MkdirTemp("", "verso-go-swarm-*")
	if err != nil {
		return "", err
	}
	modDir := filepath.Join(dir, "services")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		return "", err
	}

	for i := 0; i < numModules; i++ {
		content := fmt.Sprintf(
			"# Auto-generated service descriptor\nname=worker-%02d\napi=https://legacy-v1.internal/svc/%02d\ntimeout_ms=5000\n",
			i, i,
		)
		if err := os.WriteFile(filepath.Join(modDir, fmt.Sprintf("worker_%02d.env", i)), []byte(content), 0o644); err != nil {
			return "", err
		}
	}

	// Integration test verifying all 24 modules migrated cleanly with zero legacy references.
	testScript := fmt.Sprintf(`#!/bin/sh
set -eu
if grep -q 'legacy-v1\.internal' services/*.env; then
  echo "FAIL: legacy v1 endpoints still present" >&2
  exit 1
fi
migrated=$(grep -l 'api-v2\.internal' services/*.env | wc -l | tr -d ' ')
if [ "$migrated" != "%d" ]; then
  echo "FAIL: expected %d migrated files, got $migrated" >&2
  exit 1
fi
echo "INTEGRATION PASS: all $migrated services migrated to api-v2.internal"
`, numModules, numModules)

	if err := os.WriteFile(filepath.Join(dir, "verify_all.sh"), []byte(testScript), 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

type workerPatch struct {
	workerID int
	files    map[string]string
	err      error
}

func safeWriteHostFiles(hostDir string, files map[string]string) error {
	root, err := filepath.Abs(hostDir)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, rel := range keys {
		dest := filepath.Clean(filepath.Join(root, rel))
		if !strings.HasPrefix(dest, root+string(filepath.Separator)) {
			return fmt.Errorf("refusing path outside host repo: %s", rel)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, []byte(files[rel]), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	started := time.Now()
	versoBin := findVersoBin()
	repoDir, err := createDemoRepo()
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(repoDir)

	fmt.Printf("Verso binary : %s\n", versoBin)
	fmt.Printf("Demo repo    : %s\n", repoDir)
	fmt.Printf("Sharded swarm: %d concurrent worker sandboxes\n", numModules)

	client, err := NewVersoClient(versoBin, 8)
	if err != nil {
		panic(err)
	}
	defer client.Close()

	// 1. Create ONE base sandbox layered over the host repository.
	var baseRes struct {
		SandboxID string `json:"sandbox_id"`
	}
	if err := client.Call("create", map[string]any{
		"base_dir":   repoDir,
		"timeout_ms": 10000,
	}, &baseRes); err != nil {
		panic(err)
	}
	defer client.Call("destroy", map[string]any{"sandbox_id": baseRes.SandboxID}, nil)

	// 2. Fork 24 isolated sandboxes and run all 24 refactoring workers concurrently!
	forkStart := time.Now()
	sandboxIDs := make([]string, numModules)
	for i := 0; i < numModules; i++ {
		var fRes struct {
			SandboxID string `json:"sandbox_id"`
		}
		if err := client.Call("fork", map[string]any{"sandbox_id": baseRes.SandboxID}, &fRes); err != nil {
			panic(err)
		}
		sandboxIDs[i] = fRes.SandboxID
	}
	fmt.Printf("Forked %d CoW sandboxes in %v\n", numModules, time.Since(forkStart).Round(time.Microsecond))

	runStart := time.Now()
	results := make([]workerPatch, numModules)
	var wg sync.WaitGroup

	for i := 0; i < numModules; i++ {
		wg.Add(1)
		go func(idx int, sbID string) {
			defer wg.Done()
			defer client.Call("destroy", map[string]any{"sandbox_id": sbID}, nil)

			target := fmt.Sprintf("services/worker_%02d.env", idx)

			// Step A: Read current file (in-process VFS microsecond read).
			var readRes struct {
				Content string `json:"content"`
			}
			if err := client.Call("read", map[string]any{
				"sandbox_id": sbID,
				"path":       target,
			}, &readRes); err != nil {
				results[idx] = workerPatch{workerID: idx, err: err}
				return
			}

			// Step B: Simulate LLM agent refactoring its assigned shard.
			// (Swap this block with a real LLM API call using `readRes.Content`!)
			if err := client.Call("edit", map[string]any{
				"sandbox_id": sbID,
				"path":       target,
				"old_text":   "https://legacy-v1.internal/svc/",
				"new_text":   "https://api-v2.internal/v2/svc/",
			}, nil); err != nil {
				results[idx] = workerPatch{workerID: idx, err: err}
				return
			}

			// Step C: Verify the worker's change inside kernel confinement.
			var execRes ExecResult
			if err := client.Call("bash", map[string]any{
				"sandbox_id": sbID,
				"command":    fmt.Sprintf("grep -q 'api-v2.internal/v2/svc/%02d' %s", idx, target),
			}, &execRes); err != nil || execRes.ExitCode != 0 {
				results[idx] = workerPatch{
					workerID: idx,
					err:      fmt.Errorf("worker %02d check failed (exit=%d, err=%v)", idx, execRes.ExitCode, err),
				}
				return
			}

			// Step D: Export changed files via `diff` + `read`.
			var changes []FileChange
			if err := client.Call("diff", map[string]any{"sandbox_id": sbID}, &changes); err != nil {
				results[idx] = workerPatch{workerID: idx, err: err}
				return
			}
			files := make(map[string]string, len(changes))
			for _, ch := range changes {
				if ch.FileType == "file" && ch.Kind != "deleted" {
					var fRead struct {
						Content string `json:"content"`
					}
					if err := client.Call("read", map[string]any{
						"sandbox_id": sbID,
						"path":       ch.Path,
					}, &fRead); err != nil {
						results[idx] = workerPatch{workerID: idx, err: err}
						return
					}
					files[ch.Path] = fRead.Content
				}
			}
			results[idx] = workerPatch{workerID: idx, files: files}
		}(i, sandboxIDs[i])
	}
	wg.Wait()
	fmt.Printf("All %d workers edited & verified concurrently in %v\n", numModules, time.Since(runStart).Round(time.Millisecond))

	// 3. Conflict-checked merge across all 24 workers.
	merged := make(map[string]string, numModules)
	owners := make(map[string]int, numModules)
	for _, r := range results {
		if r.err != nil {
			panic(r.err)
		}
		for path, content := range r.files {
			if prev, exists := owners[path]; exists {
				panic(fmt.Sprintf("merge conflict on %s between worker %02d and worker %02d", path, prev, r.workerID))
			}
			owners[path] = r.workerID
			merged[path] = content
		}
	}

	// 4. Fork a clean integration sandbox, apply all 24 merged patches, and run full-repo tests!
	var integRes struct {
		SandboxID string `json:"sandbox_id"`
	}
	if err := client.Call("fork", map[string]any{"sandbox_id": baseRes.SandboxID}, &integRes); err != nil {
		panic(err)
	}
	defer client.Call("destroy", map[string]any{"sandbox_id": integRes.SandboxID}, nil)

	for path, content := range merged {
		if err := client.Call("write", map[string]any{
			"sandbox_id": integRes.SandboxID,
			"path":       path,
			"content":    content,
		}, nil); err != nil {
			panic(err)
		}
	}

	var verifyRes ExecResult
	if err := client.Call("bash", map[string]any{
		"sandbox_id": integRes.SandboxID,
		"command":    "/bin/sh ./verify_all.sh",
	}, &verifyRes); err != nil || verifyRes.ExitCode != 0 {
		panic(fmt.Sprintf("integration verification failed: exit=%d stderr=%s err=%v", verifyRes.ExitCode, verifyRes.Stderr, err))
	}
	fmt.Printf("Integration sandbox: %s\n", strings.TrimSpace(verifyRes.Stdout))

	// 5. Commit verified merged changes back to host repository!
	if err := safeWriteHostFiles(repoDir, merged); err != nil {
		panic(err)
	}

	// Double-check host repository passes verify_all.sh directly.
	hostCmd := exec.Command("/bin/sh", "./verify_all.sh")
	hostCmd.Dir = repoDir
	hostOut, err := hostCmd.CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("host verify failed: %v\n%s", err, string(hostOut)))
	}
	fmt.Printf("Host repo verified : %s\n", strings.TrimSpace(string(hostOut)))

	var stats map[string]any
	_ = client.Call("stats", nil, &stats)
	fmt.Printf("Completed in %v | total_sandboxes_created=%v total_execs=%v\n",
		time.Since(started).Round(time.Millisecond),
		stats["total_sandboxes_created"],
		stats["total_execs"],
	)
}
