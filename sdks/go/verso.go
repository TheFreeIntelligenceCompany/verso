// Package verso provides a zero-dependency Go SDK for Verso OS sandboxes
// over the concurrent duplex JSONL `verso rpc` protocol.
package verso

import (
	"bufio"
	"context"
	"encoding/base64"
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
	maxRPCLineBytes     = 96 * 1024 * 1024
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
	BaseDir                string
	Tier                   IsolationTier
	FsMode                 FsBridgeMode
	TimeoutMs              uint64
	MaxCPUSecs             *uint64
	MaxOutputBytes         uint64
	MaxMemoryMiB           *uint64
	MaxPids                uint64
	AllowDeferredExecPaths *bool
	AllowPty               *bool
	AllowLoopbackBind      *bool
	AllowedBindPorts       []uint16
	AllowedDomains         []string
	AllowPrivateIPs        *bool
	BusChannels            []string
	SenderID               string
	ReadOnlyPaths          []string
	Env                    map[string]string
	Secrets                []SecretSpec
}

// StreamEvent represents a live streaming stdout/stderr/exit notification frame.
type StreamEvent struct {
	Event         string `json:"event"`
	Data          string `json:"data,omitempty"`
	Encoding      string `json:"encoding,omitempty"`
	SandboxID     string `json:"sandbox_id,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	TimedOut      bool   `json:"timed_out,omitempty"`
	DurationUs    uint64 `json:"duration_us,omitempty"`
	LimitExceeded string `json:"limit_exceeded,omitempty"`
}

// ExecOptions configures per-command overrides, stdin, and live streaming callbacks.
type ExecOptions struct {
	Env            map[string]string
	TimeoutMs      uint64
	MaxCPUSecs     *uint64
	MaxOutputBytes uint64
	Stdin          []byte
	OnEvent        func(StreamEvent)
}

// SpawnOptions configures a long-lived background or opt-in PTY session.
type SpawnOptions struct {
	Env           map[string]string
	MaxDurationMs uint64
	MaxCPUSecs    *uint64
	Pty           bool
	Rows          uint16
	Cols          uint16
	OnEvent       func(StreamEvent)
}

// SpawnResult is returned immediately by Spawn.
type SpawnResult struct {
	SessionID string `json:"session_id"`
	PID       uint32 `json:"pid"`
	Pty       bool   `json:"pty"`
}

// SessionInfo describes a running or exited session inside a sandbox.
type SessionInfo struct {
	SessionID     string `json:"session_id"`
	PID           uint32 `json:"pid"`
	Running       bool   `json:"running"`
	Pty           bool   `json:"pty"`
	ExitCode      *int   `json:"exit_code"`
	TimedOut      bool   `json:"timed_out"`
	LimitExceeded string `json:"limit_exceeded,omitempty"`
	DurationUs    uint64 `json:"duration_us"`
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	Truncated     bool   `json:"truncated"`
}

// CheckpointInfo describes an on-disk sandbox checkpoint.
type CheckpointInfo struct {
	CheckpointDir string `json:"checkpoint_dir"`
	SandboxID     string `json:"sandbox_id"`
	SavedAtSecs   uint64 `json:"saved_at_secs"`
	SchemaVersion uint32 `json:"schema_version"`
}

// ExecResult contains the output and metadata of a `bash` or `exec` call.
type ExecResult struct {
	ExitCode      int    `json:"exit_code"`
	TimedOut      bool   `json:"timed_out"`
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	DurationUs    uint64 `json:"duration_us"`
	Truncated     bool   `json:"truncated"`
	LimitExceeded string `json:"limit_exceeded,omitempty"`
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
// SkippedSymlink is a symlink that Commit did not write to the host, with the reason.
type SkippedSymlink struct {
	Path   string `json:"path"`
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// CommitReport is the result of CommitReport: applied entries and symlinks left out.
type CommitReport struct {
	Committed int              `json:"committed"`
	Skipped   []SkippedSymlink `json:"skipped"`
}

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
	ID            int64           `json:"id"`
	OK            bool            `json:"ok"`
	Result        json.RawMessage `json:"result,omitempty"`
	Error         string          `json:"error,omitempty"`
	Event         string          `json:"event,omitempty"`
	Data          string          `json:"data,omitempty"`
	Encoding      string          `json:"encoding,omitempty"`
	SandboxID     string          `json:"sandbox_id,omitempty"`
	SessionID     string          `json:"session_id,omitempty"`
	ExitCode      *int            `json:"exit_code,omitempty"`
	TimedOut      bool            `json:"timed_out,omitempty"`
	DurationUs    uint64          `json:"duration_us,omitempty"`
	LimitExceeded string          `json:"limit_exceeded,omitempty"`
	err           error
}

type streamHandlerEntry struct {
	fn   func(StreamEvent)
	keep bool
}

type eventDispatch struct {
	fn   func(StreamEvent)
	ev   StreamEvent
	sync chan struct{}
}

// Client is a concurrency-safe duplex JSONL RPC client for `verso rpc`.
type Client struct {
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	closeTimeout time.Duration
	stderrBuf    *stderrRing
	procDone     chan struct{}
	eventCh      chan eventDispatch
	eventDone    chan struct{}
	eventMu      sync.Mutex
	eventClosed  bool

	writeMu sync.Mutex

	stateMu        sync.Mutex
	nextID         int64
	closing        bool
	closed         bool
	termErr        error
	pending        map[int64]chan rpcResponse
	streamHandlers map[int64]streamHandlerEntry
	canceledSpawns map[int64]string
	closeOnce      sync.Once
	closeErr       error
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
		cmd:            cmd,
		stdin:          stdin,
		closeTimeout:   closeTimeout,
		stderrBuf:      ring,
		procDone:       make(chan struct{}),
		eventCh:        make(chan eventDispatch, 1024),
		eventDone:      make(chan struct{}),
		pending:        make(map[int64]chan rpcResponse),
		streamHandlers: make(map[int64]streamHandlerEntry),
		canceledSpawns: make(map[int64]string),
	}

	// Dedicated ordered callback goroutine so re-entrant RPC calls inside OnEvent
	// NEVER deadlock readLoop!
	go func() {
		defer close(c.eventDone)
		for item := range c.eventCh {
			if item.sync != nil {
				close(item.sync)
				continue
			}
			if item.fn != nil {
				func() {
					defer func() { _ = recover() }()
					item.fn(item.ev)
				}()
			}
		}
	}()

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
		c.eventMu.Lock()
		c.eventClosed = true
		close(c.eventCh)
		c.eventMu.Unlock()
		<-c.eventDone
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

func (c *Client) enqueueEvent(d eventDispatch) bool {
	c.eventMu.Lock()
	defer c.eventMu.Unlock()
	if c.eventClosed {
		return false
	}
	c.eventCh <- d
	return true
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
	if resp.Event != "" {
		c.stateMu.Lock()
		entry, ok := c.streamHandlers[resp.ID]
		if resp.Event == "exit" {
			delete(c.streamHandlers, resp.ID)
		}
		c.stateMu.Unlock()
		if ok && entry.fn != nil {
			c.enqueueEvent(eventDispatch{
				fn: entry.fn,
				ev: StreamEvent{
					Event:         resp.Event,
					Data:          resp.Data,
					Encoding:      resp.Encoding,
					SandboxID:     resp.SandboxID,
					SessionID:     resp.SessionID,
					ExitCode:      resp.ExitCode,
					TimedOut:      resp.TimedOut,
					DurationUs:    resp.DurationUs,
					LimitExceeded: resp.LimitExceeded,
				},
			})
		}
		return
	}
	c.stateMu.Lock()
	ch, ok := c.pending[resp.ID]
	if ok {
		delete(c.pending, resp.ID)
	}
	canceledSpawnSb, wasCanceledSpawn := c.canceledSpawns[resp.ID]
	if wasCanceledSpawn {
		delete(c.canceledSpawns, resp.ID)
	}
	if entry, hasH := c.streamHandlers[resp.ID]; hasH && (!entry.keep || !resp.OK) {
		delete(c.streamHandlers, resp.ID)
	}
	c.stateMu.Unlock()
	if wasCanceledSpawn && resp.OK && len(resp.Result) > 0 {
		// Caller's Spawn ctx canceled before the reply arrived: clean up the orphaned session!
		var sr SpawnResult
		if err := json.Unmarshal(resp.Result, &sr); err == nil && sr.SessionID != "" {
			go func(sbID, sessID string) {
				killCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, _ = c.Kill(killCtx, sbID, sessID)
			}(canceledSpawnSb, sr.SessionID)
		}
		return
	}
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
	c.streamHandlers = make(map[int64]streamHandlerEntry)
	c.canceledSpawns = make(map[int64]string)
	c.stateMu.Unlock()

	for _, ch := range waiters {
		ch <- rpcResponse{err: errToSend}
	}
}

// Call executes an arbitrary `verso rpc` operation and decodes the JSON result into `out` (if non-nil).
func (c *Client) Call(ctx context.Context, op string, params map[string]any, out any) error {
	return c.callWithStream(ctx, op, params, out, nil, false)
}

func (c *Client) callWithStream(
	ctx context.Context,
	op string,
	params map[string]any,
	out any,
	onEvent func(StreamEvent),
	keepStream bool,
) error {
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
	if onEvent != nil {
		c.streamHandlers[id] = streamHandlerEntry{fn: onEvent, keep: keepStream}
	}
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
		delete(c.streamHandlers, id)
		c.stateMu.Unlock()
		return fmt.Errorf("verso: marshal %q request: %w", op, err)
	}
	line = append(line, '\n')
	if len(line) > maxRPCLineBytes {
		c.stateMu.Lock()
		delete(c.pending, id)
		delete(c.streamHandlers, id)
		c.stateMu.Unlock()
		return fmt.Errorf("verso: %q request exceeds %d MiB limit (%d bytes)", op, maxRPCLineBytes/(1024*1024), len(line))
	}

	c.writeMu.Lock()
	_, writeErr := c.stdin.Write(line)
	c.writeMu.Unlock()
	if writeErr != nil {
		c.stateMu.Lock()
		delete(c.pending, id)
		delete(c.streamHandlers, id)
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
		// Flush queued streaming events for one-shot bash/exec before returning to caller.
		if onEvent != nil && !keepStream {
			barrier := make(chan struct{})
			if c.enqueueEvent(eventDispatch{sync: barrier}) {
				select {
				case <-barrier:
				case <-c.eventDone:
				}
			}
		}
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
		delete(c.streamHandlers, id)
		if op == "spawn" {
			if sbID, ok := params["sandbox_id"].(string); ok && sbID != "" {
				c.canceledSpawns[id] = sbID
			}
		}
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
	if opt.MaxCPUSecs != nil {
		params["max_cpu_secs"] = *opt.MaxCPUSecs
	}
	if opt.MaxOutputBytes > 0 {
		params["max_output_bytes"] = opt.MaxOutputBytes
	}
	if opt.MaxMemoryMiB != nil {
		params["max_memory_mib"] = *opt.MaxMemoryMiB
	}
	if opt.MaxPids > 0 {
		params["max_pids"] = opt.MaxPids
	}
	if opt.AllowDeferredExecPaths != nil {
		params["allow_deferred_exec_paths"] = *opt.AllowDeferredExecPaths
	}
	if opt.AllowPty != nil {
		params["allow_pty"] = *opt.AllowPty
	}
	if opt.AllowLoopbackBind != nil {
		params["allow_loopback_bind"] = *opt.AllowLoopbackBind
	}
	if len(opt.AllowedBindPorts) > 0 {
		params["allowed_bind_ports"] = opt.AllowedBindPorts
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

// ReadBytes returns exact raw binary bytes of a file inside a sandbox.
func (c *Client) ReadBytes(ctx context.Context, sandboxID, path string) ([]byte, error) {
	var res struct {
		Content string `json:"content"`
	}
	if err := c.Call(ctx, "read", map[string]any{
		"sandbox_id": sandboxID,
		"path":       path,
		"encoding":   "base64",
	}, &res); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(res.Content)
}

// Write creates or overwrites a file inside a sandbox.
func (c *Client) Write(ctx context.Context, sandboxID, path, content string) error {
	return c.Call(ctx, "write", map[string]any{
		"sandbox_id": sandboxID,
		"path":       path,
		"content":    content,
	}, nil)
}

// WriteBytes creates or overwrites a file with arbitrary raw bytes inside a sandbox.
func (c *Client) WriteBytes(ctx context.Context, sandboxID, path string, content []byte) error {
	return c.Call(ctx, "write", map[string]any{
		"sandbox_id": sandboxID,
		"path":       path,
		"content":    base64.StdEncoding.EncodeToString(content),
		"encoding":   "base64",
	}, nil)
}

// Checkpoint atomically saves a sandbox's policy, CoW overlay, snapshots, and blobs to disk.
func (c *Client) Checkpoint(ctx context.Context, sandboxID, checkpointDir string) (CheckpointInfo, error) {
	var info CheckpointInfo
	err := c.Call(ctx, "checkpoint", map[string]any{
		"sandbox_id":     sandboxID,
		"checkpoint_dir": checkpointDir,
	}, &info)
	return info, err
}

// Resume restores a previously checkpointed sandbox across client/daemon restarts.
func (c *Client) Resume(ctx context.Context, checkpointDir string, baseDir string, secrets ...SecretSpec) (*Sandbox, error) {
	params := map[string]any{"checkpoint_dir": checkpointDir}
	if baseDir != "" {
		params["base_dir"] = baseDir
	}
	if len(secrets) > 0 {
		params["secrets"] = secrets
	}
	var res struct {
		SandboxID    string           `json:"sandbox_id"`
		VirtualMount string           `json:"virtual_mount"`
		Quarantined  []SkippedSymlink `json:"quarantined"`
	}
	if err := c.Call(ctx, "resume", params, &res); err != nil {
		return nil, err
	}
	if res.Quarantined == nil {
		res.Quarantined = []SkippedSymlink{}
	}
	return &Sandbox{
		client:       c,
		id:           res.SandboxID,
		virtualMount: res.VirtualMount,
		baseDir:      baseDir,
		quarantined:  res.Quarantined,
	}, nil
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

func applyExecOptions(params map[string]any, opt ExecOptions) {
	if len(opt.Env) > 0 {
		params["env"] = opt.Env
	}
	if opt.TimeoutMs > 0 {
		params["timeout_ms"] = opt.TimeoutMs
	}
	if opt.MaxCPUSecs != nil {
		params["max_cpu_secs"] = *opt.MaxCPUSecs
	}
	if opt.MaxOutputBytes > 0 {
		params["max_output_bytes"] = opt.MaxOutputBytes
	}
	if len(opt.Stdin) > 0 {
		params["stdin_base64"] = base64.StdEncoding.EncodeToString(opt.Stdin)
	}
	if opt.OnEvent != nil {
		params["stream"] = true
	}
}

// Bash executes a shell command inside a sandbox.
func (c *Client) Bash(ctx context.Context, sandboxID, command string) (ExecResult, error) {
	return c.BashWithOptions(ctx, sandboxID, command, ExecOptions{})
}

// BashWithOptions executes a shell command with per-command overrides, stdin, and streaming callbacks.
func (c *Client) BashWithOptions(ctx context.Context, sandboxID, command string, opt ExecOptions) (ExecResult, error) {
	params := map[string]any{
		"sandbox_id": sandboxID,
		"command":    command,
	}
	applyExecOptions(params, opt)
	var res ExecResult
	err := c.callWithStream(ctx, "bash", params, &res, opt.OnEvent, false)
	return res, err
}

// Exec executes a program with arguments directly (without a shell) inside a sandbox.
func (c *Client) Exec(ctx context.Context, sandboxID, program string, args ...string) (ExecResult, error) {
	return c.ExecWithOptions(ctx, sandboxID, program, args, ExecOptions{})
}

// ExecWithOptions executes a program directly with per-command overrides, stdin, and streaming callbacks.
func (c *Client) ExecWithOptions(ctx context.Context, sandboxID, program string, args []string, opt ExecOptions) (ExecResult, error) {
	if args == nil {
		args = []string{}
	}
	params := map[string]any{
		"sandbox_id": sandboxID,
		"program":    program,
		"args":       args,
	}
	applyExecOptions(params, opt)
	var res ExecResult
	err := c.callWithStream(ctx, "exec", params, &res, opt.OnEvent, false)
	return res, err
}

// Spawn starts a long-lived background or opt-in PTY session inside a sandbox.
func (c *Client) Spawn(ctx context.Context, sandboxID, command string, opt SpawnOptions) (SpawnResult, error) {
	params := map[string]any{
		"sandbox_id": sandboxID,
		"command":    command,
		"pty":        opt.Pty,
	}
	if opt.Rows > 0 {
		params["rows"] = opt.Rows
	}
	if opt.Cols > 0 {
		params["cols"] = opt.Cols
	}
	if len(opt.Env) > 0 {
		params["env"] = opt.Env
	}
	if opt.MaxDurationMs > 0 {
		params["max_duration_ms"] = opt.MaxDurationMs
	}
	if opt.MaxCPUSecs != nil {
		params["max_cpu_secs"] = *opt.MaxCPUSecs
	}
	if opt.OnEvent != nil {
		params["stream"] = true
	}
	var res SpawnResult
	err := c.callWithStream(ctx, "spawn", params, &res, opt.OnEvent, opt.OnEvent != nil)
	return res, err
}

// WriteStdin sends live bytes (and/or EOF) to a running session.
func (c *Client) WriteStdin(ctx context.Context, sandboxID, sessionID string, data []byte, eof bool) error {
	params := map[string]any{
		"sandbox_id": sandboxID,
		"session_id": sessionID,
		"eof":        eof,
	}
	if len(data) > 0 {
		params["data"] = base64.StdEncoding.EncodeToString(data)
		params["encoding"] = "base64"
	}
	return c.Call(ctx, "stdin", params, nil)
}

// Resize sends TIOCSWINSZ to a running PTY session.
func (c *Client) Resize(ctx context.Context, sandboxID, sessionID string, rows, cols uint16) error {
	return c.Call(ctx, "resize", map[string]any{
		"sandbox_id": sandboxID,
		"session_id": sessionID,
		"rows":       rows,
		"cols":       cols,
	}, nil)
}

// Signal sends a POSIX signal (e.g. "SIGINT", "SIGTERM", "SIGKILL") to a session.
func (c *Client) Signal(ctx context.Context, sandboxID, sessionID, sig string) error {
	return c.Call(ctx, "signal", map[string]any{
		"sandbox_id": sandboxID,
		"session_id": sessionID,
		"signal":     sig,
	}, nil)
}

// Kill terminates a running session inside a sandbox.
func (c *Client) Kill(ctx context.Context, sandboxID, sessionID string) (bool, error) {
	var res struct {
		Killed bool `json:"killed"`
	}
	err := c.Call(ctx, "kill", map[string]any{
		"sandbox_id": sandboxID,
		"session_id": sessionID,
	}, &res)
	return res.Killed, err
}

// Wait blocks until a session exits (or timeoutMs elapses) and returns its snapshot.
func (c *Client) Wait(ctx context.Context, sandboxID, sessionID string, timeoutMs uint64) (SessionInfo, error) {
	params := map[string]any{
		"sandbox_id": sandboxID,
		"session_id": sessionID,
	}
	if timeoutMs > 0 {
		params["timeout_ms"] = timeoutMs
	}
	var info SessionInfo
	err := c.Call(ctx, "wait", params, &info)
	return info, err
}

// ListSessions returns snapshots of all sessions in a sandbox.
func (c *Client) ListSessions(ctx context.Context, sandboxID string) ([]SessionInfo, error) {
	var list []SessionInfo
	err := c.Call(ctx, "ps", map[string]any{"sandbox_id": sandboxID}, &list)
	return list, err
}

// Commit applies a sandbox's overlay changes to targetDir on the host.
// Requires the Client to have been started with AllowCommit: true.
func (c *Client) Commit(ctx context.Context, sandboxID, targetDir string) (int, error) {
	res, err := c.CommitReport(ctx, sandboxID, targetDir)
	return res.Committed, err
}

// CommitReport is like Commit but also returns the symlinks that were not written.
func (c *Client) CommitReport(ctx context.Context, sandboxID, targetDir string) (CommitReport, error) {
	var res CommitReport
	err := c.Call(ctx, "commit", map[string]any{
		"sandbox_id": sandboxID,
		"target_dir": targetDir,
	}, &res)
	if res.Skipped == nil {
		res.Skipped = []SkippedSymlink{}
	}
	return res, err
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
	quarantined  []SkippedSymlink
}

// ID returns the sandbox's server-assigned identifier.
func (s *Sandbox) ID() string { return s.id }

// VirtualMount returns the sandbox's virtual mount path (if any).
func (s *Sandbox) VirtualMount() string { return s.virtualMount }

// BaseDir returns the host base directory passed to Create (if any).
func (s *Sandbox) BaseDir() string { return s.baseDir }

// Quarantined lists checkpoint symlinks Resume left out because they are no
// longer allowed. Empty for sandboxes not created by Resume.
func (s *Sandbox) Quarantined() []SkippedSymlink { return s.quarantined }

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

// ReadBytes returns exact raw binary bytes of a file inside this sandbox.
func (s *Sandbox) ReadBytes(ctx context.Context, path string) ([]byte, error) {
	return s.client.ReadBytes(ctx, s.id, path)
}

// Write creates or overwrites a file inside this sandbox.
func (s *Sandbox) Write(ctx context.Context, path, content string) error {
	return s.client.Write(ctx, s.id, path, content)
}

// WriteBytes creates or overwrites a file with arbitrary raw bytes inside this sandbox.
func (s *Sandbox) WriteBytes(ctx context.Context, path string, content []byte) error {
	return s.client.WriteBytes(ctx, s.id, path, content)
}

// Checkpoint persists this sandbox's policy, CoW overlay, snapshots, and blobs to disk.
func (s *Sandbox) Checkpoint(ctx context.Context, checkpointDir string) (CheckpointInfo, error) {
	return s.client.Checkpoint(ctx, s.id, checkpointDir)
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

// BashWithOptions executes a shell command with per-command overrides, stdin, and streaming.
func (s *Sandbox) BashWithOptions(ctx context.Context, command string, opt ExecOptions) (ExecResult, error) {
	return s.client.BashWithOptions(ctx, s.id, command, opt)
}

// Exec executes a program with arguments directly (without a shell) inside this sandbox.
func (s *Sandbox) Exec(ctx context.Context, program string, args ...string) (ExecResult, error) {
	return s.client.Exec(ctx, s.id, program, args...)
}

// ExecWithOptions executes a program directly with per-command overrides, stdin, and streaming.
func (s *Sandbox) ExecWithOptions(ctx context.Context, program string, args []string, opt ExecOptions) (ExecResult, error) {
	return s.client.ExecWithOptions(ctx, s.id, program, args, opt)
}

// Spawn starts a long-lived background or opt-in PTY session inside this sandbox.
func (s *Sandbox) Spawn(ctx context.Context, command string, opt SpawnOptions) (SpawnResult, error) {
	return s.client.Spawn(ctx, s.id, command, opt)
}

// WriteStdin sends live bytes (and/or EOF) to a running session in this sandbox.
func (s *Sandbox) WriteStdin(ctx context.Context, sessionID string, data []byte, eof bool) error {
	return s.client.WriteStdin(ctx, s.id, sessionID, data, eof)
}

// Resize sends TIOCSWINSZ to a running PTY session in this sandbox.
func (s *Sandbox) Resize(ctx context.Context, sessionID string, rows, cols uint16) error {
	return s.client.Resize(ctx, s.id, sessionID, rows, cols)
}

// Signal sends a POSIX signal to a running session in this sandbox.
func (s *Sandbox) Signal(ctx context.Context, sessionID, sig string) error {
	return s.client.Signal(ctx, s.id, sessionID, sig)
}

// Kill terminates a running session in this sandbox.
func (s *Sandbox) Kill(ctx context.Context, sessionID string) (bool, error) {
	return s.client.Kill(ctx, s.id, sessionID)
}

// Wait waits for a session in this sandbox to exit.
func (s *Sandbox) Wait(ctx context.Context, sessionID string, timeoutMs uint64) (SessionInfo, error) {
	return s.client.Wait(ctx, s.id, sessionID, timeoutMs)
}

// ListSessions lists all sessions in this sandbox.
func (s *Sandbox) ListSessions(ctx context.Context) ([]SessionInfo, error) {
	return s.client.ListSessions(ctx, s.id)
}

// Commit applies this sandbox's overlay changes to targetDir on the host.
// If targetDir is empty, it defaults to BaseDir.
func (s *Sandbox) Commit(ctx context.Context, targetDir string) (int, error) {
	res, err := s.CommitReport(ctx, targetDir)
	return res.Committed, err
}

// CommitReport is like Commit but also returns the symlinks that were not written.
func (s *Sandbox) CommitReport(ctx context.Context, targetDir string) (CommitReport, error) {
	resolved := targetDir
	if resolved == "" {
		resolved = s.baseDir
	}
	if resolved == "" {
		return CommitReport{Skipped: []SkippedSymlink{}}, errors.New("verso: Commit requires targetDir when sandbox was not created with BaseDir")
	}
	return s.client.CommitReport(ctx, s.id, resolved)
}
