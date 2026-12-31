//go:build linux

package guest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strings"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// prepare
// ---------------------------------------------------------------------------

func runPrepare() int {
	if err := os.MkdirAll(guestLogDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "ocjail: cannot create %s: %v\n", guestLogDir, err)
		return 1
	}
	if err := os.MkdirAll("/run/ocjail", 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "ocjail: cannot create /run/ocjail: %v\n", err)
		return 1
	}
	if err := installGuestConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "ocjail: %v\n", err)
		return 1
	}
	if os.Getenv("OCJAIL_DISABLE_DOCKER") == "1" {
		return 0
	}
	dockerdPID := 0
	if !dockerReady() {
		pid, err := startDockerd()
		if err != nil {
			fmt.Fprintf(os.Stderr, "ocjail: %v\n", err)
			return 1
		}
		dockerdPID = pid
		for i := 0; i < 120; i++ {
			if dockerReady() {
				break
			}
			if dockerdPID > 0 && !processAlive(dockerdPID) {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	if !dockerReady() {
		if dockerdPID > 0 && !processAlive(dockerdPID) {
			fmt.Fprintln(os.Stderr, "ocjail: dockerd exited before becoming ready inside the microVM")
		} else {
			fmt.Fprintln(os.Stderr, "ocjail: dockerd did not become ready inside the microVM")
		}
		printLogTail(guestDockerLog, 50)
		return 1
	}
	return loadPreloadedImages()
}

func installGuestConfig() error {
	info, err := os.Stat(guestOpenCodeSource)
	if err != nil {
		return fmt.Errorf("missing injected path: %s", guestOpenCodeSource)
	}
	if !info.IsDir() {
		return fmt.Errorf("OpenCode config_dir is not a directory: %s", guestOpenCodeSource)
	}
	if err := os.MkdirAll(guestOCJailDir, 0o700); err != nil {
		return fmt.Errorf("cannot create %s: %w", guestOCJailDir, err)
	}
	_ = os.Chmod(guestOCJailDir, 0o700)
	if _, err := os.Stat(guestCASource); err == nil {
		if err := copyFile(guestCASource, guestCAPath, 0o644); err != nil {
			return fmt.Errorf("cannot copy CA: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot inspect CA source %s: %w", guestCASource, err)
	}
	if _, err := os.Stat(guestPreloadSource); err == nil {
		if err := copyFile(guestPreloadSource, guestPreloadPath, 0o600); err != nil {
			return fmt.Errorf("cannot copy preload manifest: %w", err)
		}
	} else {
		if err := os.WriteFile(guestPreloadPath, []byte("[]\n"), 0o600); err != nil {
			return fmt.Errorf("cannot write preload manifest: %w", err)
		}
	}
	_ = os.Chmod(guestPreloadPath, 0o600)
	if err := copyTree(guestOpenCodeSource, guestOpenCodeDir); err != nil {
		return fmt.Errorf("failed to copy OpenCode config_dir: %w", err)
	}
	_ = os.Chmod(guestOpenCodeDir, 0o700)
	return nil
}

func dockerReady() bool {
	_, _, err := runCommand(3*time.Second, "docker", "info")
	return err == nil
}

// processAlive reports whether a detached process with pid still exists.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func startDockerd() (int, error) {
	logFile, err := os.OpenFile(guestDockerLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return 0, fmt.Errorf("cannot open dockerd log: %w", err)
	}
	defer logFile.Close()
	cmd := exec.Command("dockerd")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("failed to start dockerd: %w", err)
	}
	pid := cmd.Process.Pid
	// dockerd must outlive this short-lived helper; detach it and let init reap it.
	_ = cmd.Process.Release()
	return pid, nil
}

type preloadEntry struct {
	Ref  string `json:"ref"`
	Tag  string `json:"tag,omitempty"`
	File string `json:"file"`
}

// imageRef is the local Docker reference to inspect after loading. Digest-pinned
// refs carry a synthetic archive tag because docker-archive requires a repo tag.
func (e preloadEntry) imageRef() string {
	if e.Tag != "" {
		return e.Tag
	}
	return e.Ref
}

// validPreloadEntry restricts manifest entries to tars inside the read-only
// preload cache directory mounted by the host, without traversal or cleaning.
// Digest-pinned refs must carry a synthetic tag; regular tag refs must not.
func validPreloadEntry(entry preloadEntry) bool {
	const prefix = guestPreloadDir + "/"
	if entry.Ref == "" || entry.File == "" || !strings.HasPrefix(entry.File, prefix) {
		return false
	}
	if strings.ContainsAny(entry.Ref, " \t\r\n\x00\\") {
		return false
	}
	if strings.ContainsAny(entry.File, "\\\x00") || strings.HasSuffix(entry.File, "/") {
		return false
	}
	digestPinned := strings.Contains(entry.Ref, "@")
	if digestPinned != (entry.Tag != "") {
		return false
	}
	if entry.Tag != "" {
		if len(entry.Tag) > 512 || strings.ContainsAny(entry.Tag, " \t\r\n\x00\\") {
			return false
		}
	}
	rel := strings.TrimPrefix(entry.File, prefix)
	if rel == "" || strings.Contains(rel, "/") {
		return false
	}
	return path.Clean(entry.File) == entry.File
}

func readPreloadManifest(path string) ([]preloadEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []preloadEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func loadPreloadedImages() int {
	if _, err := os.Stat(guestPreloadPath); err != nil {
		return 0
	}
	entries, err := readPreloadManifest(guestPreloadPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ocjail: cannot read %s: %v\n", guestPreloadPath, err)
		return 1
	}
	for _, entry := range entries {
		if !validPreloadEntry(entry) {
			fmt.Fprintf(os.Stderr, "ocjail: invalid manifest entry: %+v\n", entry)
			return 1
		}
		displayRef := entry.imageRef()
		if imageExists(displayRef) {
			continue
		}
		if _, err := os.Stat(entry.File); err != nil {
			fmt.Fprintf(os.Stderr, "ocjail: preload tar not found for %s: %s\n", displayRef, entry.File)
			return 1
		}
		fmt.Fprintf(os.Stdout, "ocjail: loading Docker image %s ...\n", displayRef)
		_, stderr, err := runCommand(30*time.Minute, "docker", "load", "-i", entry.File)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ocjail: docker load failed for %s: %s\n", displayRef, strings.TrimSpace(string(stderr)))
			return 1
		}
	}
	return 0
}

func imageExists(ref string) bool {
	_, _, err := runCommand(10*time.Second, "docker", "image", "inspect", ref)
	return err == nil
}

func printLogTail(path string, lines int) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	var all []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		all = append(all, scanner.Text())
	}
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	for _, line := range all {
		fmt.Fprintln(os.Stderr, line)
	}
}
