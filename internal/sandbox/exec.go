package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// ErrOutputLimit reports that a command produced more output than allowed by
// [limits].max_output_bytes; the guest process is killed when it happens.
var ErrOutputLimit = errors.New("output limit exceeded")

// outputBudget enforces a combined stdout+stderr byte limit (0 = unlimited).
type outputBudget struct {
	limit    int64
	written  int64
	exceeded bool
}

// take reserves up to size bytes from the budget and returns how many bytes
// may be written. Any excess sets exceeded.
func (b *outputBudget) take(size int) int {
	if size <= 0 {
		return 0
	}
	if b.limit <= 0 {
		b.written += int64(size)
		return size
	}
	remaining := b.limit - b.written
	if remaining <= 0 {
		b.exceeded = true
		return 0
	}
	if int64(size) > remaining {
		b.written += remaining
		b.exceeded = true
		return int(remaining)
	}
	b.written += int64(size)
	return size
}

// streamExec runs a command in a sandbox with a PTY-less streaming exec and
// forwards stdout/stderr chunks to the supplied writers as they arrive. This
// avoids buffering potentially large command output in memory and gives live
// progress for long builds. maxOutputBytes caps combined stdout+stderr bytes
// (0 = unlimited); on overflow the guest process is killed and ErrOutputLimit
// is returned wrapped. It returns the process exit code.
func streamExec(
	ctx context.Context,
	sb *microsandbox.Sandbox,
	cmd string,
	args []string,
	stdout, stderr io.Writer,
	maxOutputBytes int64,
	opts ...microsandbox.ExecOption,
) (int, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	handle, err := sb.ExecStream(ctx, cmd, args, opts...)
	if err != nil {
		return -1, err
	}
	defer handle.Close()

	budget := &outputBudget{limit: maxOutputBytes}
	writeOutput := func(w io.Writer, data []byte) error {
		allowed := budget.take(len(data))
		if allowed > 0 {
			_, _ = w.Write(data[:allowed])
		}
		if budget.exceeded {
			killCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = handle.Kill(killCtx)
			cancel()
			return fmt.Errorf("вывод команды превысил лимит %d байт: %w", maxOutputBytes, ErrOutputLimit)
		}
		return nil
	}

	exitCode := -1
	exited := false
	for {
		event, err := handle.Recv(ctx)
		if err != nil {
			return -1, err
		}
		switch event.Kind {
		case microsandbox.ExecEventStdout:
			if err := writeOutput(stdout, event.Data); err != nil {
				return -1, err
			}
		case microsandbox.ExecEventStderr:
			if err := writeOutput(stderr, event.Data); err != nil {
				return -1, err
			}
		case microsandbox.ExecEventFailed:
			message := "не удалось запустить " + cmd
			if event.Failure != nil && event.Failure.Message != "" {
				message = event.Failure.Message
			}
			return -1, fmt.Errorf("%s", message)
		case microsandbox.ExecEventExited:
			exitCode = event.ExitCode
			exited = true
		case microsandbox.ExecEventDone:
			if !exited {
				return -1, fmt.Errorf("процесс завершился без кода возврата")
			}
			return exitCode, nil
		}
	}
}
