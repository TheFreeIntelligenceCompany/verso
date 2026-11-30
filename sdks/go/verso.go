// Package verso provides a zero-dependency Go SDK for Verso OS sandboxes
// over the concurrent duplex JSONL `verso rpc` protocol.
package verso

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	stderrRingLimit     = 8 * 1024
	maxRPCLineBytes     = 80 * 1024 * 1024
	defaultCloseTimeout = 5 * time.Second
	killGraceTimeout    = 1 * time.Second
)

// ErrClosed is returned when an RPC call is attempted on a closed client.
var ErrClosed = errors.New("verso: client closed")

// ErrBinaryNotFound is returned when the `verso` executable cannot be located.
var ErrBinaryNotFound = errors.New("verso: binary not found")

// RPCError represents a structured error returned by `verso rpc` (`ok: false`).
type RPCError struct {
	Op      string
	Message string
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("verso rpc %q failed: %s", e.Op, e.Message)
}

// IsolationTier selects the sandbox isolation backend.
type IsolationTier string

const (
	TierNativeKernel IsolationTier = "native_kernel"
	TierMicroVM      IsolationTier = "micro_vm"
	TierWasm         IsolationTier = "wasm"
)

// FsBridgeMode selects how the in-memory CoW VFS bridges to OS executions.
type FsBridgeMode string

const (
	FsModeHybridCoW    FsBridgeMode = "hybrid_cow"
	FsModeVirtualMount FsBridgeMode = "virtual_mount"
	FsModeVirtualOnly  FsBridgeMode = "virtual_only"
	FsModeEagerCoW     FsBridgeMode = "eager_cow"
)

// ClientOptions configures a Verso RPC client subprocess.
type ClientOptions struct {
	VersoBin      string
	MaxConcurrent int
	WarmPool      *int
	AllowCommit   bool
	Stderr        io.Writer
	CloseTimeout  time.Duration
}

// SecretSpec configures zero-exposure host-side secret injection for a sandbox.
type SecretSpec struct {
	EnvVar     string `json:"env_var"`
	Host       string `json:"host"`
	PathPrefix string `json:"path_prefix,omitempty"`
	Value      string `json:"value,omitempty"`
}

// CreateOptions configures a newly created sandbox.
type CreateOptions struct {
	BaseDir         string
	Tier            IsolationTier
	FsMode          FsBridgeMode
	TimeoutMs       uint64
	AllowedDomains  []string
	AllowPrivateIPs *bool
	BusChannels     []string
	SenderID        string
	ReadOnlyPaths   []string
	Env             map[string]string
	Secrets         []SecretSpec
}

// ExecResult contains the output and metadata of a `bash` or `exec` call.
type ExecResult struct {
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationUs uint64 `json:"duration_us"`
	Truncated  bool   `json:"truncated"`
}

// OK reports whether the command exited with status 0 and did not time out.
func (r ExecResult) OK() bool {
	return r.ExitCode == 0 && !r.TimedOut
}

// DirEntry describes a single entry returned by `ls`.
type DirEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	FileType string `json:"file_type"`
	Size     uint64 `json:"size"`
}

// GrepMatch describes a single line match returned by `grep`.
type GrepMatch struct {
	Path       string `json:"path"`
	LineNumber int    `json:"line_number"`
	Line       string `json:"line"`
}

// FileChange describes a single overlay change returned by `diff`.
type FileChange struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	FileType string `json:"file_type"`
	Size     uint64 `json:"size"`
}

// SnapshotInfo describes a named O(1) VFS snapshot.
type SnapshotInfo struct {
	Snapshot      string `json:"snapshot"`
	CreatedAtSecs uint64 `json:"created_at_secs"`
}

// RuntimeStats contains live telemetry reported by `stats`.
type RuntimeStats struct {
	MaxConcurrentExecs    int    `json:"max_concurrent_execs"`
	ActiveExecs           int    `json:"active_execs"`
	PeakActiveExecs       int    `json:"peak_active_execs"`
	TotalSandboxesCreated uint64 `json:"total_sandboxes_created"`
	ActiveSandboxes       int    `json:"active_sandboxes"`
	TotalExecs            uint64 `json:"total_execs"`
	WarmPoolHits          uint64 `json:"warm_pool_hits"`
	ColdExecs             uint64 `json:"cold_execs"`
	TotalVfsOps           uint64 `json:"total_vfs_ops"`
	UniqueBlobs           int    `json:"unique_blobs"`
	DeduplicatedBlobBytes int    `json:"deduplicated_blob_bytes"`
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular()
}

func hasPathSep(p string) bool {
	if strings.ContainsRune(p, '/') {
		return true
	}
	return runtime.GOOS == "windows" && strings.ContainsRune(p, '\\')
}

func resolveCandidate(raw, sourceLabel string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if hasPathSep(trimmed) || strings.HasPrefix(trimmed, ".") {
		abs, err := filepath.Abs(trimmed)
		if err == nil && isRegularFile(abs) {
			return abs, nil
		}
		if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(abs), ".exe") {
			withExe := abs + ".exe"
			if isRegularFile(withExe) {
				return withExe, nil
			}
		}
		return "", fmt.Errorf(
			"%w: %s path %q does not exist or is not a regular file (set VERSO_BIN or run `cargo build --release`)",
			ErrBinaryNotFound, sourceLabel, trimmed,
		)
	}
	found, err := exec.LookPath(trimmed)
	if err == nil && isRegularFile(found) {
		return found, nil
	}
	return "", fmt.Errorf(
		"%w: %s command %q not found on PATH (set VERSO_BIN or run `cargo build --release`)",
		ErrBinaryNotFound, sourceLabel, trimmed,
	)
}

func walkAncestorsFor(startDir, relPath string) string {
	curr, err := filepath.Abs(startDir)
	if err != nil {
		return ""
	}
	for {
		candidate := filepath.Join(curr, relPath)
		if isRegularFile(candidate) {
			return candidate
		}
		parent := filepath.Dir(curr)
		if parent == curr {
			return ""
		}
		curr = parent
	}
}

// FindVersoBin locates the `verso` binary using the standard precedence:
//  1. explicit argument (if non-empty)
//  2. VERSO_BIN environment variable
//  3. target/release/verso then target/debug/verso walking up from CWD and SDK source dir
//  4. `verso` on PATH
func FindVersoBin(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return resolveCandidate(explicit, "explicit VersoBin")
	}
	if envBin := strings.TrimSpace(os.Getenv("VERSO_BIN")); envBin != "" {
		return resolveCandidate(envBin, "VERSO_BIN")
	}

	exe := "verso"
	if runtime.GOOS == "windows" {
		exe = "verso.exe"
	}
	relCandidates := []string{
		filepath.Join("target", "release", exe),
		filepath.Join("target", "debug", exe),
	}

	var startDirs []string
	if cwd, err := os.Getwd(); err == nil {
		startDirs = append(startDirs, cwd)
	}
	if _, thisFile, _, ok := runtime.Caller(0); ok {
		srcDir := filepath.Dir(thisFile)
		dup := false
		for _, d := range startDirs {
			if d == srcDir {
				dup = true
				break
			}
		}
		if !dup {
			startDirs = append(startDirs, srcDir)
		}
	}

	for _, rel := range relCandidates {
		for _, start := range startDirs {
			if found := walkAncestorsFor(start, rel); found != "" {
				return found, nil
			}
		}
	}

	if onPath, err := exec.LookPath("verso"); err == nil && isRegularFile(onPath) {
		return onPath, nil
	}

	return "", fmt.Errorf(
		"%w: checked VERSO_BIN, target/release/%s, target/debug/%s, and PATH (set VERSO_BIN or run `cargo build --release`)",
		ErrBinaryNotFound, exe, exe,
	)
}

type stderrRing struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newStderrRing(max int) *stderrRing {
	return &stderrRing{max: max}
}

func (r *stderrRing) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(p) >= r.max {
		r.buf = append(r.buf[:0], p[len(p)-r.max:]...)
		return len(p), nil
	}
	if len(r.buf)+len(p) > r.max {
		drop := len(r.buf) + len(p) - r.max
		copy(r.buf, r.buf[drop:])
		r.buf = r.buf[:len(r.buf)-drop]
	}
	r.buf = append(r.buf, p...)
	return len(p), nil
}

func (r *stderrRing) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.TrimSpace(string(r.buf))
}

type rpcResponse struct {
	ID     int64           `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
	err    error
}

// Client is a concurrency-safe duplex JSONL RPC client for `verso rpc`.
type Client struct {
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	closeTimeout time.Duration
	stderrBuf    *stderrRing
	procDone     chan struct{}

	writeMu sync.Mutex

	stateMu   sync.Mutex
	nextID    int64
	closing   bool
	closed    bool
	termErr   error
	pending   map[int64]chan rpcResponse
	closeOnce sync.Once
	closeErr  error
}

// NewClient spawns a `verso rpc` subprocess and returns a ready-to-use Client.
func NewClient(opts ...ClientOptions) (*Client, error) {
	var opt ClientOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	bin, err := FindVersoBin(opt.VersoBin)
	if err != nil {
		return nil, err
	}

	args := []string{"rpc"}
	if opt.MaxConcurrent < 0 {
		return nil, fmt.Errorf("verso: MaxConcurrent must be >= 0, got %d", opt.MaxConcurrent)
	}
	if opt.MaxConcurrent > 0 {
		args = append(args, "--max-concurrent", strconv.Itoa(opt.MaxConcurrent))
	}
	if opt.WarmPool != nil {
		if *opt.WarmPool < 0 {
			return nil, fmt.Errorf("verso: WarmPool must be >= 0, got %d", *opt.WarmPool)
		}
		args = append(args, "--warm-pool", strconv.Itoa(*opt.WarmPool))
	}
	if opt.AllowCommit {
		args = append(args, "--allow-commit")
	}

	closeTimeout := opt.CloseTimeout
	if closeTimeout <= 0 {
		closeTimeout = defaultCloseTimeout
	}

	cmd := exec.Command(bin, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("verso: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("verso: stdout pipe: %w", err)
	}

	var stderrPipe io.ReadCloser
	var ring *stderrRing
	if opt.Stderr != nil {
		cmd.Stderr = opt.Stderr
	} else {
		stderrPipe, err = cmd.StderrPipe()
		if err != nil {
			_ = stdin.Close()
			return nil, fmt.Errorf("verso: stderr pipe: %w", err)
		}
		ring = newStderrRing(stderrRingLimit)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("verso: start %q rpc: %w", bin, err)
	}

	c := &Client{
		cmd:          cmd,
		stdin:        stdin,
		closeTimeout: closeTimeout,
		stderrBuf:    ring,
		procDone:     make(chan struct{}),
		pending:      make(map[int64]chan rpcResponse),
	}

	var ioWG sync.WaitGroup
	if stderrPipe != nil {
		ioWG.Add(1)
		go func() {
			defer ioWG.Done()
			_, _ = io.Copy(ring, stderrPipe)
		}()
	}

	var readErr error
	ioWG.Add(1)
	go func() {
		defer ioWG.Done()
		readErr = c.readLoop(stdout)
	}()

	go func() {
		ioWG.Wait()
		waitErr := cmd.Wait()
		stderr := c.capturedStderr()
		switch {
		case waitErr != nil && stderr != "":
			c.failPending(fmt.Errorf("%w: verso rpc exited: %v (stderr: %s)", ErrClosed, waitErr, stderr))
		case waitErr != nil:
			c.failPending(fmt.Errorf("%w: verso rpc exited: %v", ErrClosed, waitErr))
		case readErr != nil && stderr != "":
			c.failPending(fmt.Errorf("%w: stdout read error: %v (stderr: %s)", ErrClosed, readErr, stderr))
		case readErr != nil:
			c.failPending(fmt.Errorf("%w: stdout read error: %v", ErrClosed, readErr))
		case stderr != "":
			c.failPending(fmt.Errorf("%w (stderr: %s)", ErrClosed, stderr))
		default:
			c.failPending(ErrClosed)
		}
		close(c.procDone)
	}()

	return c, nil
}

func (c *Client) capturedStderr() string {
	if c.stderrBuf == nil {
		return ""
	}
	return c.stderrBuf.String()
}

func (c *Client) readLoop(stdout io.Reader) error {
	reader := bufio.NewReaderSize(stdout, 64*1024)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			c.dispatchLine(line)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (c *Client) dispatchLine(raw []byte) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return
	}
	var resp rpcResponse
	if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
		return
	}
	if resp.ID == 0 {
		return
	}
	c.stateMu.Lock()
	ch, ok := c.pending[resp.ID]
	if ok {
		delete(c.pending, resp.ID)
	}
	c.stateMu.Unlock()
	if ok {
		// Buffered channel (cap=1): never blocks even if caller canceled ctx.
		ch <- resp
	}
}

func (c *Client) failPending(reason error) {
	c.stateMu.Lock()
	c.closed = true
	if c.termErr == nil {
		c.termErr = reason
	}
	errToSend := c.termErr
	waiters := c.pending
	c.pending = make(map[int64]chan rpcResponse)
	c.stateMu.Unlock()

	for _, ch := range waiters {
		ch <- rpcResponse{err: errToSend}
	}
}

// Call executes an arbitrary `verso rpc` operation and decodes the JSON result into `out` (if non-nil).
func (c *Client) Call(ctx context.Context, op string, params map[string]any, out any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	ch := make(chan rpcResponse, 1)

	c.stateMu.Lock()
	if c.closing || c.closed {
		err := c.termErr
		c.stateMu.Unlock()
		if err != nil {
			return err
		}
		return ErrClosed
	}
	c.nextID++
	id := c.nextID
	c.pending[id] = ch
	c.stateMu.Unlock()

	req := make(map[string]any, len(params)+2)
	for k, v := range params {
		req[k] = v
	}
	req["id"] = id
	req["op"] = op

	line, err := json.Marshal(req)
	if err != nil {
		c.stateMu.Lock()
		delete(c.pending, id)
		c.stateMu.Unlock()
		return fmt.Errorf("verso: marshal %q request: %w", op, err)
	}
	line = append(line, '\n')
	if len(line) > maxRPCLineBytes {
		c.stateMu.Lock()
		delete(c.pending, id)
		c.stateMu.Unlock()
		return fmt.Errorf("verso: %q request exceeds %d MiB limit (%d bytes)", op, maxRPCLineBytes/(1024*1024), len(line))
	}

	c.writeMu.Lock()
	_, writeErr := c.stdin.Write(line)
	c.writeMu.Unlock()
	if writeErr != nil {
		c.stateMu.Lock()
		delete(c.pending, id)
		termErr := c.termErr
		c.stateMu.Unlock()
		if termErr != nil {
			return termErr
		}
		if stderr := c.capturedStderr(); stderr != "" {
			return fmt.Errorf("%w: write %q request: %v (stderr: %s)", ErrClosed, op, writeErr, stderr)
		}
		return fmt.Errorf("%w: write %q request: %v", ErrClosed, op, writeErr)
	}

	select {
	case resp := <-ch:
		if resp.err != nil {
			return resp.err
		}
		if !resp.OK {
			msg := resp.Error
			if msg == "" {
				msg = "unknown RPC error"
			}
			return &RPCError{Op: op, Message: msg}
		}
		if out != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return fmt.Errorf("verso: decode %q result: %w", op, err)
			}
		}
		return nil
	case <-ctx.Done():
		c.stateMu.Lock()
		delete(c.pending, id)
		c.stateMu.Unlock()
		return ctx.Err()
	}
}

// Create provisions a new Verso sandbox and returns a scoped Sandbox handle.
func (c *Client) Create(ctx context.Context, opts ...CreateOptions) (*Sandbox, error) {
	var opt CreateOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	params := make(map[string]any)
	if opt.BaseDir != "" {
		params["base_dir"] = opt.BaseDir
	}
	if opt.Tier != "" {
		params["tier"] = string(opt.Tier)
	}
	if opt.FsMode != "" {
		params["fs_mode"] = string(opt.FsMode)
	}
	if opt.TimeoutMs > 0 {
		params["timeout_ms"] = opt.TimeoutMs
	}
	if len(opt.AllowedDomains) > 0 {
		params["allowed_domains"] = opt.AllowedDomains
	}
	if opt.AllowPrivateIPs != nil {
		params["allow_private_ips"] = *opt.AllowPrivateIPs
	}
	if len(opt.BusChannels) > 0 {
		params["bus_channels"] = opt.BusChannels
	}
	if opt.SenderID != "" {
		params["sender_id"] = opt.SenderID
	}
	if len(opt.ReadOnlyPaths) > 0 {
		params["read_only_paths"] = opt.ReadOnlyPaths
	}
	if len(opt.Env) > 0 {
		params["env"] = opt.Env
	}
	if len(opt.Secrets) > 0 {
		params["secrets"] = opt.Secrets
	}

	var res struct {
		SandboxID    string `json:"sandbox_id"`
		VirtualMount string `json:"virtual_mount"`
	}
	if err := c.Call(ctx, "create", params, &res); err != nil {
		return nil, err
	}
	return &Sandbox{
		client:       c,
		id:           res.SandboxID,
		virtualMount: res.VirtualMount,
		baseDir:      opt.BaseDir,
	}, nil
}

// Stats returns live runtime telemetry.
func (c *Client) Stats(ctx context.Context) (RuntimeStats, error) {
	var stats RuntimeStats
	err := c.Call(ctx, "stats", nil, &stats)
	return stats, err
}

// Fork creates an O(1) CoW fork of an existing sandbox by ID.
func (c *Client) Fork(ctx context.Context, sandboxID string) (*Sandbox, error) {
	var res struct {
		SandboxID    string `json:"sandbox_id"`
		VirtualMount string `json:"virtual_mount"`
	}
	err := c.Call(ctx, "fork", map[string]any{"sandbox_id": sandboxID}, &res)
	if err != nil {
		return nil, err
	}
	return &Sandbox{
		client:       c,
		id:           res.SandboxID,
		virtualMount: res.VirtualMount,
	}, nil
}

// Destroy terminates a sandbox by ID. Returns true if it existed, false if already destroyed.
func (c *Client) Destroy(ctx context.Context, sandboxID string) (bool, error) {
	var res struct {
		Destroyed bool `json:"destroyed"`
	}
	err := c.Call(ctx, "destroy", map[string]any{"sandbox_id": sandboxID}, &res)
	return res.Destroyed, err
}

// Read returns the UTF-8 contents of a file inside a sandbox.
func (c *Client) Read(ctx context.Context, sandboxID, path string) (string, error) {
	var res struct {
		Content string `json:"content"`
	}
	err := c.Call(ctx, "read", map[string]any{
		"sandbox_id": sandboxID,
		"path":       path,
	}, &res)
	return res.Content, err
}

// Write creates or overwrites a file inside a sandbox.
func (c *Client) Write(ctx context.Context, sandboxID, path, content string) error {
	return c.Call(ctx, "write", map[string]any{
		"sandbox_id": sandboxID,
		"path":       path,
		"content":    content,
	}, nil)
}

// Edit replaces a unique occurrence of oldText with newText inside a file.
func (c *Client) Edit(ctx context.Context, sandboxID, path, oldText, newText string) error {
	return c.Call(ctx, "edit", map[string]any{
		"sandbox_id": sandboxID,
		"path":       path,
		"old_text":   oldText,
		"new_text":   newText,
	}, nil)
}

// Delete removes a file or directory inside a sandbox overlay.
func (c *Client) Delete(ctx context.Context, sandboxID, path string) error {
	return c.Call(ctx, "delete", map[string]any{
		"sandbox_id": sandboxID,
		"path":       path,
	}, nil)
}

// Ls lists directory entries at path (pass "" for the sandbox root).
func (c *Client) Ls(ctx context.Context, sandboxID, path string) ([]DirEntry, error) {
	params := map[string]any{"sandbox_id": sandboxID}
	if path != "" {
		params["path"] = path
	}
	var entries []DirEntry
	err := c.Call(ctx, "ls", params, &entries)
	return entries, err
}

// Grep searches sandbox files for pattern (pass path="" to search the entire workspace).
func (c *Client) Grep(ctx context.Context, sandboxID, pattern, path string) ([]GrepMatch, error) {
	params := map[string]any{
		"sandbox_id": sandboxID,
		"pattern":    pattern,
	}
	if path != "" {
		params["path"] = path
	}
	var matches []GrepMatch
	err := c.Call(ctx, "grep", params, &matches)
	return matches, err
}

// Find returns sandbox paths matching a glob pattern.
func (c *Client) Find(ctx context.Context, sandboxID, pattern string) ([]string, error) {
	var files []string
	err := c.Call(ctx, "find", map[string]any{
		"sandbox_id": sandboxID,
		"pattern":    pattern,
	}, &files)
	return files, err
}

// Snapshot creates an O(1) named snapshot of a sandbox's VFS overlay.
func (c *Client) Snapshot(ctx context.Context, sandboxID, name string) (SnapshotInfo, error) {
	var info SnapshotInfo
	err := c.Call(ctx, "snapshot", map[string]any{
		"sandbox_id": sandboxID,
		"snapshot":   name,
	}, &info)
	return info, err
}

// Restore rolls a sandbox's VFS overlay back to a named snapshot.
func (c *Client) Restore(ctx context.Context, sandboxID, name string) error {
	return c.Call(ctx, "restore", map[string]any{
		"sandbox_id": sandboxID,
		"snapshot":   name,
	}, nil)
}

// Diff returns all overlay changes relative to the sandbox's base layer.
func (c *Client) Diff(ctx context.Context, sandboxID string) ([]FileChange, error) {
	var changes []FileChange
	err := c.Call(ctx, "diff", map[string]any{"sandbox_id": sandboxID}, &changes)
	return changes, err
}

// Bash executes a shell command inside a sandbox.
func (c *Client) Bash(ctx context.Context, sandboxID, command string) (ExecResult, error) {
	var res ExecResult
	err := c.Call(ctx, "bash", map[string]any{
		"sandbox_id": sandboxID,
		"command":    command,
	}, &res)
	return res, err
}

// Exec executes a program with arguments directly (without a shell) inside a sandbox.
func (c *Client) Exec(ctx context.Context, sandboxID, program string, args ...string) (ExecResult, error) {
	if args == nil {
		args = []string{}
	}
	var res ExecResult
	err := c.Call(ctx, "exec", map[string]any{
		"sandbox_id": sandboxID,
		"program":    program,
		"args":       args,
	}, &res)
	return res, err
}

// Commit applies a sandbox's overlay changes to targetDir on the host.
// Requires the Client to have been started with AllowCommit: true.
func (c *Client) Commit(ctx context.Context, sandboxID, targetDir string) (int, error) {
	var res struct {
		Committed int `json:"committed"`
	}
	err := c.Call(ctx, "commit", map[string]any{
		"sandbox_id": sandboxID,
		"target_dir": targetDir,
	}, &res)
	return res.Committed, err
}

// Close gracefully closes stdin so `verso rpc` drains in-flight execs and cleans up sandboxes,
// escalating to SIGTERM/SIGKILL if the child does not exit within CloseTimeout.
// Close is safe to call multiple times.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.stateMu.Lock()
		c.closing = true
		c.stateMu.Unlock()

		c.writeMu.Lock()
		_ = c.stdin.Close()
		c.writeMu.Unlock()

		timer := time.NewTimer(c.closeTimeout)
		defer timer.Stop()

		select {
		case <-c.procDone:
		case <-timer.C:
			if c.cmd.Process != nil {
				if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil {
					_ = c.cmd.Process.Kill()
				}
			}
			killTimer := time.NewTimer(killGraceTimeout)
			defer killTimer.Stop()
			select {
			case <-c.procDone:
			case <-killTimer.C:
				if c.cmd.Process != nil {
					_ = c.cmd.Process.Kill()
				}
				<-c.procDone
			}
		}

		c.failPending(ErrClosed)
		c.closeErr = nil
	})
	return c.closeErr
}

// Sandbox is a scoped handle to a live Verso sandbox.
type Sandbox struct {
	client       *Client
	id           string
	virtualMount string
	baseDir      string
}

// ID returns the sandbox's server-assigned identifier.
func (s *Sandbox) ID() string { return s.id }

// VirtualMount returns the sandbox's virtual mount path (if any).
func (s *Sandbox) VirtualMount() string { return s.virtualMount }

// BaseDir returns the host base directory passed to Create (if any).
func (s *Sandbox) BaseDir() string { return s.baseDir }

// Fork creates an O(1) CoW fork of this sandbox, inheriting BaseDir.
func (s *Sandbox) Fork(ctx context.Context) (*Sandbox, error) {
	child, err := s.client.Fork(ctx, s.id)
	if err != nil {
		return nil, err
	}
	child.baseDir = s.baseDir
	return child, nil
}

// Destroy terminates this sandbox.
func (s *Sandbox) Destroy(ctx context.Context) (bool, error) {
	return s.client.Destroy(ctx, s.id)
}

// Read returns the UTF-8 contents of a file inside this sandbox.
func (s *Sandbox) Read(ctx context.Context, path string) (string, error) {
	return s.client.Read(ctx, s.id, path)
}

// Write creates or overwrites a file inside this sandbox.
func (s *Sandbox) Write(ctx context.Context, path, content string) error {
	return s.client.Write(ctx, s.id, path, content)
}

// Edit replaces a unique occurrence of oldText with newText inside a file.
func (s *Sandbox) Edit(ctx context.Context, path, oldText, newText string) error {
	return s.client.Edit(ctx, s.id, path, oldText, newText)
}

// Delete removes a file or directory inside this sandbox.
func (s *Sandbox) Delete(ctx context.Context, path string) error {
	return s.client.Delete(ctx, s.id, path)
}

// Ls lists directory entries at path (pass "" for the sandbox root).
func (s *Sandbox) Ls(ctx context.Context, path string) ([]DirEntry, error) {
	return s.client.Ls(ctx, s.id, path)
}

// Grep searches sandbox files for pattern (pass path="" to search the entire workspace).
func (s *Sandbox) Grep(ctx context.Context, pattern, path string) ([]GrepMatch, error) {
	return s.client.Grep(ctx, s.id, pattern, path)
}

// Find returns sandbox paths matching a glob pattern.
func (s *Sandbox) Find(ctx context.Context, pattern string) ([]string, error) {
	return s.client.Find(ctx, s.id, pattern)
}

// Snapshot creates an O(1) named snapshot of this sandbox's VFS overlay.
func (s *Sandbox) Snapshot(ctx context.Context, name string) (SnapshotInfo, error) {
	return s.client.Snapshot(ctx, s.id, name)
}

// Restore rolls this sandbox's VFS overlay back to a named snapshot.
func (s *Sandbox) Restore(ctx context.Context, name string) error {
	return s.client.Restore(ctx, s.id, name)
}

// Diff returns all overlay changes relative to this sandbox's base layer.
func (s *Sandbox) Diff(ctx context.Context) ([]FileChange, error) {
	return s.client.Diff(ctx, s.id)
}

// Bash executes a shell command inside this sandbox.
func (s *Sandbox) Bash(ctx context.Context, command string) (ExecResult, error) {
	return s.client.Bash(ctx, s.id, command)
}

// Exec executes a program with arguments directly (without a shell) inside this sandbox.
func (s *Sandbox) Exec(ctx context.Context, program string, args ...string) (ExecResult, error) {
	return s.client.Exec(ctx, s.id, program, args...)
}

// Commit applies this sandbox's overlay changes to targetDir on the host.
// If targetDir is empty, it defaults to BaseDir.
func (s *Sandbox) Commit(ctx context.Context, targetDir string) (int, error) {
	resolved := targetDir
	if resolved == "" {
		resolved = s.baseDir
	}
	if resolved == "" {
		return 0, errors.New("verso: Commit requires targetDir when sandbox was not created with BaseDir")
	}
	return s.client.Commit(ctx, s.id, resolved)
}
