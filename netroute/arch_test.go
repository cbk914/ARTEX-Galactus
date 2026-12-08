package netroute

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// directDial matches code that opens a connection or resolves a name without
// netroute. A new match fails the test: route it through netroute
// (DialContext, LookupNetIP), or, when it can only reach something internal,
// add it below with the reason.
var directDial = regexp.MustCompile(`\(&net\.Dialer\{[^}]*\}\)\.DialContext|[^.\w]net\.Dial\(|net\.DialTimeout\(|tls\.DialWithDialer\(|tls\.Dial\(|net\.DefaultResolver\.|net\.DialUDP\(|net\.ListenPacket\(|var d net\.Dialer|d := &net\.Dialer|&http\.Transport\{`)

// allowed lists file and line fragments that are not outside connections.
var allowed = []struct{ file, fragment, why string }{
	{"cmd/artex-mcp-bridge/main.go", "", "Unix socket of the panel"},
	{"sandboxbroker/client.go", "", "Unix socket of the sandbox broker"},
	{"sandboxbroker/identity_linux.go", "", "Unix socket of the sandbox broker"},
	{"sandbox/docker.go", "", "Docker Engine socket"},
	{"sandbox/kube_client.go", "", "Kubernetes API server of the cluster"},
	{"sandbox/client.go", "", "panel to runner, an internal service"},
	{"sandbox/proxy.go", "", "wraps a connection DialPinned already opened"},
	{"cmd/artex-nmap/main.go", "", "dials only the task's egress proxy, which goes through Tor"},
	{"enrich/enrich.go", "&http.Transport{", "DialContext is the gated dialer, set on the next lines"},
	{"traffic/replay.go", "&http.Transport{", "DialContext is netroute, set on the next lines"},
	{"notify/email.go", "d := &net.Dialer{", "used through netroute.DialContext(d) on the next line"},
	{"intercept/target_dial.go", "net.DefaultResolver.", "lookup only, after checkDatagram; the process resolver is netroute's in Tor mode"},
	{"", "= &http.Transport{}", "fallback when http.DefaultTransport is not an *http.Transport, which it always is"},
	{"", "return &http.Transport{}", "same fallback"},
	{"", "netroute.", "routed"},
	{"ghidra/client.go", "&http.Transport{Proxy: nil}", "same fallback"},
}

func TestNoDirectDialOutsideNetroute(t *testing.T) {
	root := ".."
	var bad []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".git", "testdata", "web", "vendor", "netroute":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		n := 0
		for sc.Scan() {
			n++
			line := sc.Text()
			if strings.HasPrefix(strings.TrimSpace(line), "//") || !directDial.MatchString(line) {
				continue
			}
			ok := false
			for _, a := range allowed {
				if (a.file == "" || a.file == rel) && strings.Contains(line, a.fragment) {
					ok = true
					break
				}
			}
			if !ok {
				bad = append(bad, rel+":"+itoa(n)+": "+strings.TrimSpace(line))
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("connections or lookups that bypass netroute (ARTEX_NETWORK_MODE=tor would leak them):\n%s", strings.Join(bad, "\n"))
	}
}

func itoa(n int) string {
	b := []byte{}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
