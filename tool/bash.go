package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
)

// catastrophicBash matches a small set of irreversibly destructive commands
// that are hard-denied regardless of mode (NFR-10). This is a safety floor, not
// a full sandbox — hosts should still gate Bash via CanUseTool.
var catastrophicBash = []*regexp.Regexp{
	regexp.MustCompile(`\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(-[a-zA-Z]+\s+)*/(\s|$)`), // rm -rf /
	regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;`),                               // fork bomb
	regexp.MustCompile(`\bmkfs\.\w+\s+/dev/`),                                                      // format a device
	regexp.MustCompile(`\bdd\b[^\n]*\bof=/dev/(sd|nvme|hd)`),                                       // overwrite a disk
}

// NewBash builds the Bash tool: run a shell command in the foreground with a
// timeout. There is no background execution in this SDK: hosts that need
// long-running work must run it through their own sandbox/task machinery.
func NewBash() CoreTool {
	props := map[string]any{
		"command":    map[string]any{"type": "string", "description": "The shell command to execute."},
		"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms (default 120000, max 600000)."},
	}
	desc := "Executes a shell command in the working directory and returns combined stdout and stderr. Use for running tests, builds, package managers, and git. Prefer the dedicated file tools for file work."
	prompt := "The command runs through the shell, so you are not limited to one command: chain steps with && or ;, use pipes, and pass multi-line scripts or heredocs. For anything beyond a simple one-liner — loops, parsing, string/JSON handling, HTTP logic, computation — prefer writing a short script (Python, Node, shell, etc.) and executing it (e.g. via a heredoc or by writing a file then running it) rather than forcing everything into a single command. A timeout (default 120s, max 600s) applies. Avoid commands needing interactive input."
	return Build(Spec{
		Name:        "Bash",
		Description: desc,
		Prompt:      prompt,
		Schema: map[string]any{
			"type":       "object",
			"properties": props,
			"required":   []any{"command"},
		},
		Permissions: bashPermissions,
		Run:         runBash,
	})
}

func bashPermissions(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
	var in struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(input, &in)
	for _, re := range catastrophicBash {
		if re.MatchString(in.Command) {
			return permission.Denied("denied: command appears irreversibly destructive and is blocked by the safety floor")
		}
	}
	return permission.AskUser("run shell command: " + in.Command)
}

func runBash(ctx context.Context, input json.RawMessage, tc *ToolContext) (Result, error) {
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(in.Command) == "" {
		return Errorf("Error: command is required"), nil
	}
	timeout := 120 * time.Second
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
		if timeout > 600*time.Second {
			timeout = 600 * time.Second
		}
	}
	return runBashSync(ctx, tc, in.Command, timeout)
}

// runBashSync is the blocking implementation: the command runs in the foreground
// and is killed when the timeout or the caller's context ends.
func runBashSync(ctx context.Context, tc *ToolContext, command string, timeout time.Duration) (Result, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	shell, flags := shellCmd()
	cmd := exec.CommandContext(cctx, shell, append(flags, command)...)
	if tc != nil {
		cmd.Dir = tc.WorkingDir
		cmd.Env = withEnv(tc.Env)
	} else {
		cmd.Env = withEnv(nil)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()

	out := Capture(tc, buf.String())
	if cctx.Err() == context.DeadlineExceeded {
		return Errorf(out + fmt.Sprintf("\n\n[command timed out after %s]", timeout)), nil
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if out == "" {
				out = "(no output)"
			}
			return Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, ee.ExitCode())), nil
		}
		return Errorf(fmt.Sprintf("%s\n\n[failed to run: %v]", out, err)), nil
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return Text(out), nil
}

// nonInteractiveEnv are defaults every spawned shell gets, whether or not the
// host passes any env of its own: a pager must never block a non-interactive
// shell waiting for a terminal nobody is watching, and Debian package frontends
// must never prompt. These deliberately override values inherited from the
// agent's own process — an operator who exports PAGER=less for their shell would
// otherwise hand every child a pager that hangs. A host that names the same key
// explicitly still wins (see withEnv).
var nonInteractiveEnv = []string{
	"PAGER=cat",
	"GIT_PAGER=cat",
	"SYSTEMD_PAGER=cat",
	"DEBIAN_FRONTEND=noninteractive",
}

// withEnv builds the child environment, in precedence order:
//
//	process environment  <  nonInteractiveEnv defaults  <  the host's extra vars
//
// Each layer is applied by DROPPING the earlier entry for that key rather than
// appending a duplicate. os/exec's own dedup would resolve duplicates in favour
// of the last occurrence, so appending alone would work for a child it spawns;
// dropping makes the slice correct on its own terms, so it also reads correctly
// anywhere it is inspected, logged, or handed to something that does not dedup.
// (mcp/stdio.go relies on exec's last-wins dedup and is fine as it is.)
//
// The result is never nil — the defaults always apply.
func withEnv(extra []string) []string {
	extraKeys := make(map[string]bool, len(extra))
	for _, kv := range extra {
		if k := envKey(kv); k != "" {
			extraKeys[k] = true
		}
	}
	drop := make(map[string]bool, len(extraKeys)+len(nonInteractiveEnv))
	for k := range extraKeys {
		drop[k] = true
	}
	for _, kv := range nonInteractiveEnv {
		if k := envKey(kv); k != "" && !extraKeys[k] {
			drop[k] = true
		}
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+len(nonInteractiveEnv)+len(extra))
	for _, kv := range base {
		if k := envKey(kv); k != "" && drop[k] {
			continue
		}
		out = append(out, kv)
	}
	for _, kv := range nonInteractiveEnv {
		if k := envKey(kv); k != "" && extraKeys[k] {
			continue // host override wins
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}

// envKey extracts the KEY of a "KEY=value" entry ("" when malformed).
func envKey(kv string) string {
	if i := strings.IndexByte(kv, '='); i > 0 {
		return kv[:i]
	}
	return ""
}

// shellCmd returns the platform shell and the argument flags that precede the
// command string. On Windows it uses PowerShell with -NoProfile -NonInteractive
// (the command is passed to -Command) so a user profile can't inject banners or
// prompts and an interactive prompt can't hang an unattended run. Elsewhere it
// uses `bash -c`.
func shellCmd() (string, []string) {
	if runtime.GOOS == "windows" {
		return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command"}
	}
	return "bash", []string{"-c"}
}
