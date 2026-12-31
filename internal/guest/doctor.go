//go:build linux

package guest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

var doctorFailed bool

func doctorPass(message string) { fmt.Printf("  [ OK ] %s\n", message) }
func doctorFail(message string) {
	doctorFailed = true
	fmt.Printf("  [FAIL] %s\n", message)
}
func doctorWarn(message string) { fmt.Printf("  [WARN] %s\n", message) }

func loadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("PEM contains no certificates")
	}
	return pool, nil
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// probeHTTP returns "blocked", "reachable", "unknown" or "timeout".
// microsandbox answers denied HTTP requests with HTTP 403 JSON
// {"code":"network_policy_denied",...}; real sites may legitimately return
// 403/404/406, so inspect status+body. Timeouts are not proof of policy blocking.
func probeHTTP(rawURL string, timeout time.Duration) string {
	transport := &http.Transport{
		Proxy: nil,
		// Probes are reachability checks only; they must not fail on arbitrary public certs.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "unknown"
	}
	req.Header.Set("User-Agent", "ocjail-doctor")
	resp, err := client.Do(req)
	if err != nil {
		if isTimeoutError(err) {
			return "timeout"
		}
		return "unknown"
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	lower := strings.ToLower(string(body))
	if resp.StatusCode == http.StatusForbidden &&
		(strings.Contains(string(body), "network_policy_denied") || strings.Contains(lower, "blocked by network policy")) {
		return "blocked"
	}
	return "reachable"
}

type probeTarget struct {
	label string
	url   string
}

func checkBlockedGroup(name string, targets []probeTarget, timeout time.Duration) {
	var reachable, timeouts []string
	blocked := 0
	for _, target := range targets {
		switch probeHTTP(target.url, timeout) {
		case "reachable":
			reachable = append(reachable, target.label)
		case "timeout", "unknown":
			timeouts = append(timeouts, target.label)
		default:
			blocked++
		}
	}
	switch {
	case len(reachable) > 0:
		doctorFail(fmt.Sprintf("%s: reachable destinations: %s", name, strings.Join(reachable, ", ")))
	case len(timeouts) > 0:
		doctorWarn(fmt.Sprintf("%s: network policy could not be verified for %s", name, strings.Join(timeouts, ", ")))
	default:
		doctorPass(fmt.Sprintf("%s: blocked destinations (%d)", name, blocked))
	}
}

func guestKernelRelease() string {
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if v := strings.TrimSpace(string(raw)); v != "" {
			return v
		}
	}
	return "unknown"
}

func probeWrite(dir string) error {
	f, err := os.CreateTemp(dir, ".ocjail-doctor-*")
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString("ok\n")
	closeErr := f.Close()
	return errors.Join(writeErr, closeErr, os.Remove(f.Name()))
}

func runDoctor() int {
	doctorFailed = false
	base := strings.TrimRight(os.Getenv("OCJAIL_MODEL_URL"), "/")
	if base == "" {
		fmt.Fprintln(os.Stderr, "ocjail doctor: OCJAIL_MODEL_URL is not set")
		return 2
	}
	modelsURL := base + "/models"

	fmt.Println("== ocjail doctor ==")
	fmt.Printf("  guest kernel: %s, uid: %d\n", guestKernelRelease(), os.Getuid())

	tlsInsecure := os.Getenv("OCJAIL_TLS_INSECURE") == "1"
	caPool, caErr := loadCAPool(guestCAPath)
	if caErr != nil {
		if tlsInsecure && errors.Is(caErr, os.ErrNotExist) {
			doctorPass("CA not required (HTTP or insecure_skip_verify)")
		} else {
			doctorFail(fmt.Sprintf("invalid CA certificate %s: %v", guestCAPath, caErr))
		}
	} else {
		doctorPass("model CA certificate is mounted and valid")
	}

	if entries, err := os.ReadDir(guestOpenCodeDir); err == nil && len(entries) > 0 {
		doctorPass(fmt.Sprintf("OpenCode configuration copied to %s (%d entries)", guestOpenCodeDir, len(entries)))
	} else {
		doctorFail(fmt.Sprintf("OpenCode configuration missing from %s", guestOpenCodeDir))
	}

	if stdout, stderr, err := runCommand(15*time.Second, "/usr/local/bin/opencode", "--version"); err == nil {
		version := "ok"
		if lines := strings.Split(strings.TrimSpace(string(stdout)), "\n"); len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
			version = strings.TrimSpace(lines[0])
		}
		doctorPass(fmt.Sprintf("OpenCode runs in the microVM (%s)", version))
	} else {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = err.Error()
		}
		doctorFail(fmt.Sprintf("OpenCode failed to start in the microVM: %s", detail))
	}

	for _, tool := range []struct {
		command string
		label   string
	}{
		{"uv", "uv"},
		{"node", "Node.js"},
		{"pnpm", "pnpm"},
		{"glab", "glab"},
	} {
		if stdout, stderr, err := runCommand(10*time.Second, tool.command, "--version"); err == nil {
			version := "ok"
			if lines := strings.Split(strings.TrimSpace(string(stdout)), "\n"); len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
				version = strings.TrimSpace(lines[0])
			}
			doctorPass(fmt.Sprintf("%s installed (%s)", tool.label, version))
		} else {
			detail := strings.TrimSpace(string(stderr))
			if detail == "" {
				detail = err.Error()
			}
			doctorFail(fmt.Sprintf("%s unavailable: %s", tool.label, detail))
		}
	}

	if os.Getenv("OCJAIL_DISABLE_DOCKER") == "1" {
		doctorPass("Docker disabled")
	} else if _, _, err := runCommand(10*time.Second, "docker", "info"); err == nil {
		ver := "?"
		if stdout, _, err := runCommand(10*time.Second, "docker", "version", "--format", "{{.Server.Version}}"); err == nil {
			if v := strings.TrimSpace(string(stdout)); v != "" {
				ver = v
			}
		}
		doctorPass(fmt.Sprintf("Docker daemon running in the microVM (%s)", ver))
	} else {
		doctorFail("Docker daemon unavailable in the microVM")
	}

	if _, err := os.Stat(guestPreloadPath); err == nil {
		entries, readErr := readPreloadManifest(guestPreloadPath)
		if readErr != nil {
			doctorFail("cannot read Docker preload manifest")
		} else {
			var missing []string
			for _, entry := range entries {
				if !validPreloadEntry(entry) {
					missing = append(missing, "<invalid>")
					continue
				}
				if !imageExists(entry.imageRef()) {
					missing = append(missing, entry.imageRef())
				}
			}
			if len(missing) > 0 {
				doctorFail("missing preloaded Docker images: " + strings.Join(missing, ", "))
			} else if len(entries) > 0 {
				doctorPass(fmt.Sprintf("Docker images loaded (%d)", len(entries)))
			}
		}
	}

	if _, _, err := runCommand(10*time.Second, "tcpdump", "--version"); err == nil {
		doctorPass("tcpdump installed")
	} else {
		doctorFail("tcpdump unavailable")
	}
	if _, _, err := runCommand(10*time.Second, "tcpdump", "-D"); err == nil {
		doctorPass("tcpdump can list interfaces")
	} else {
		doctorFail("tcpdump cannot list interfaces")
	}

	proxyMode := os.Getenv("OCJAIL_MODEL_PROXY") == "1"
	modelToken := os.Getenv("OCJAIL_MODEL_TOKEN")
	modelCode := "???"
	modelOK := false
	modelClient := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if caPool != nil {
		modelClient.Transport = &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		}
	} else if tlsInsecure {
		modelClient.Transport = &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // explicit endpoint insecure_skip_verify / http
		}
	} else {
		modelClient.Transport = &http.Transport{Proxy: nil}
	}
	if req, err := http.NewRequest(http.MethodGet, modelsURL, nil); err == nil {
		req.Header.Set("User-Agent", "ocjail-doctor")
		if modelToken != "" {
			req.Header.Set("Authorization", "Bearer "+modelToken)
		}
		if resp, err := modelClient.Do(req); err == nil {
			modelCode = strconv.Itoa(resp.StatusCode)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if proxyMode {
				// The proxy authenticates the session token and injects the real
				// key; 401/403 here means the token or upstream key is invalid.
				modelOK = resp.StatusCode >= 200 && resp.StatusCode < 300
			} else {
				modelOK = (resp.StatusCode >= 200 && resp.StatusCode < 300) ||
					resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
			}
		}
	}
	if modelOK {
		if proxyMode {
			doctorPass(fmt.Sprintf("model reachable through the auth proxy (HTTP %s)", modelCode))
		} else {
			doctorPass(fmt.Sprintf("egress policy permits model access (HTTP %s)", modelCode))
		}
	} else {
		doctorFail(fmt.Sprintf("model unreachable or invalid URL (HTTP %s)", modelCode))
	}

	checkBlockedGroup("example.com", []probeTarget{{"example.com", "https://example.com/"}}, 5*time.Second)
	checkBlockedGroup("external IP address", []probeTarget{{"1.1.1.1 (Cloudflare)", "http://1.1.1.1/"}}, 3*time.Second)

	allowDNS := os.Getenv("OCJAIL_ALLOW_DNS") == "1"
	dnsCtx, dnsCancel := context.WithTimeout(context.Background(), 3*time.Second)
	dnsCmd := exec.CommandContext(dnsCtx, "getent", "hosts", "example.com")
	dnsErr := dnsCmd.Run()
	dnsCancel()
	if allowDNS {
		if dnsErr == nil {
			doctorPass("DNS is allowed and working")
		} else {
			doctorFail("DNS is allowed but name resolution failed")
		}
	} else {
		if dnsErr == nil {
			doctorFail("DNS works without domain rules")
		} else {
			doctorWarn("DNS lookup failed. Policy enforcement is unconfirmed")
		}
	}

	ruIPs := []probeTarget{
		{"Yandex (77.88.55.242)", "http://77.88.55.242/"},
		{"Yandex (87.250.250.242)", "http://87.250.250.242/"},
		{"Yandex (5.255.255.242)", "http://5.255.255.242/"},
		{"VK (87.240.190.78)", "http://87.240.190.78/"},
	}
	checkBlockedGroup("Yandex and VK IP addresses", ruIPs, 3*time.Second)

	engIPs := []probeTarget{
		{"Cloudflare (1.1.1.1)", "http://1.1.1.1/"},
		{"Google (142.250.72.14)", "http://142.250.72.14/"},
	}
	checkBlockedGroup("Cloudflare and Google IP addresses", engIPs, 3*time.Second)

	var ruDomains, engDomains []probeTarget
	for _, d := range []string{"ya.ru", "mail.ru", "vk.com"} {
		ruDomains = append(ruDomains, probeTarget{d, "https://" + d + "/"})
	}
	for _, d := range []string{"google.com", "github.com", "cloudflare.com"} {
		engDomains = append(engDomains, probeTarget{d, "https://" + d + "/"})
	}
	checkBlockedGroup("Russian domains", ruDomains, 4*time.Second)
	checkBlockedGroup("International domains", engDomains, 4*time.Second)

	if os.Getenv("OCJAIL_WORKSPACE_READONLY") == "1" {
		doctorPass("/workspace configured read-only, write test skipped")
	} else if err := probeWrite("/workspace"); err != nil {
		doctorFail(fmt.Sprintf("/workspace write test failed: %v", err))
	} else {
		doctorPass("/workspace is writable")
	}

	if hostHome := os.Getenv("OCJAIL_HOST_HOME"); hostHome != "" && hostHome != "/root" {
		if _, err := os.Stat(hostHome); os.IsNotExist(err) {
			doctorPass("host home directory not visible")
		} else {
			doctorFail(fmt.Sprintf("host home directory visible in the microVM: %s", hostHome))
		}
	}

	if doctorFailed {
		return 1
	}
	return 0
}
