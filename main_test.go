package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeBundle builds a bundle the way boxtriage does, with the given artifacts
// and the time it was collected.
func writeBundle(t *testing.T, path string, collected time.Time, files map[string]string) string {
	t.Helper()

	type fileEntry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
		Check  string `json:"check"`
	}

	names := make([]string, 0, len(files))
	for p := range files {
		names = append(names, p)
	}
	sortStrings(names)

	var entries []fileEntry
	for _, p := range names {
		body := []byte(files[p])
		h := sha256.Sum256(body)
		entries = append(entries, fileEntry{Path: p, SHA256: hex.EncodeToString(h[:]), Size: int64(len(body)), Check: "x"})
	}
	m := map[string]any{
		"format_version": 1,
		"tool":           "boxtriage",
		"version":        "0.1.0",
		"started":        collected,
		"finished":       collected.Add(2 * time.Second),
		"host":           map[string]any{"hostname": "testhost"},
		"checks":         []any{},
		"files":          entries,
	}
	blob, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(blob)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, body []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range names {
		add(p, []byte(files[p]))
	}
	add("manifest.json", blob)
	add("manifest.sha256", []byte(hex.EncodeToString(h[:])+"  manifest.json\n"))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func tempBundle(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "case.tar.gz")
}

func collected() time.Time { return time.Date(2026, 12, 17, 9, 17, 52, 0, time.UTC) }

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := run(args, &out, &errw)
	return code, out.String(), errw.String()
}

func TestSyslogLineGetsTheBundlesYear(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/logins/auth.log.txt": "# file: /var/log/auth.log\n" +
			"Dec 17 11:00:00 host sshd[42]: Accepted password for deploy from 10.0.0.7\n",
	})

	tl := build([]*bundle{mustOpen(t, b)}, time.UTC, false)
	if len(tl.Events) != 1 {
		t.Fatalf("%d events, want 1", len(tl.Events))
	}
	e := tl.Events[0]
	if got, want := e.Time.Format(time.RFC3339), "2026-12-17T11:00:00Z"; got != want {
		t.Errorf("time = %s, want %s", got, want)
	}
	if e.Line != 2 {
		t.Errorf("line = %d, want 2: the header line is not evidence", e.Line)
	}
	if !strings.HasPrefix(e.Text, "Dec 17 11:00:00 host sshd[42]") {
		t.Errorf("the event text is not the line it came from: %q", e.Text)
	}
	if e.Format != "syslog" {
		t.Errorf("format = %q", e.Format)
	}
}

func TestSyslogFromLastYearGetsTheYearBefore(t *testing.T) {
	// A log line from December inside a bundle collected on January 2 is from
	// the year before: a file cannot carry a timestamp from the future.
	b := writeBundle(t, tempBundle(t), time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC), map[string]string{
		"raw/logins/auth.log.txt": "Dec 31 23:59:00 host sshd[9]: Accepted password for root from 10.0.0.9\n",
	})
	tl := build([]*bundle{mustOpen(t, b)}, time.UTC, false)
	if got, want := tl.Events[0].Time.Format(time.RFC3339), "2026-12-31T23:59:00Z"; got != want {
		t.Errorf("time = %s, want %s", got, want)
	}
}

func TestLastLineIsParsed(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/logins/last.txt": "# command: last -n 20\n# exit: 0\n" +
			"deploy   pts/0        10.0.0.7         Thu Dec 17 09:00 - 09:30  (00:30)\n" +
			"reboot   system boot  6.8.0-45-generic Thu Dec 17 08:55   still running\n",
	})
	tl := build([]*bundle{mustOpen(t, b)}, time.UTC, false)
	if len(tl.Events) != 2 {
		t.Fatalf("%d events, want 2", len(tl.Events))
	}
	if got, want := tl.Events[0].Time.Format(time.RFC3339), "2026-12-17T08:55:00Z"; got != want {
		t.Errorf("the boot line came out at %s, want %s", got, want)
	}
	if got, want := tl.Events[1].Time.Format(time.RFC3339), "2026-12-17T09:00:00Z"; got != want {
		t.Errorf("the login came out at %s, want %s", got, want)
	}
}

func TestFileTimesUseTheHostTimezone(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/recentbins/recent.txt": "# command: find\n# exit: 0\n" +
			"-rwxr-xr-x 2026-12-16 15:57 /tmp/lab/check.sh\n",
	})

	cairo, err := time.LoadLocation("Africa/Cairo")
	if err != nil {
		t.Skip("no timezone database in this environment")
	}
	tl := build([]*bundle{mustOpen(t, b)}, cairo, false)
	// 15:57 in Cairo (UTC+2 in December) is 13:57 UTC.
	if got, want := tl.Events[0].Time.Format(time.RFC3339), "2026-12-16T13:57:00Z"; got != want {
		t.Errorf("time = %s, want %s", got, want)
	}
}

func TestHistoryTimesAreAlreadyUTC(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/history/history-files.txt": "# home directory history files\n" +
			"/home/deploy/.bash_history     4096 bytes  last changed 2026-12-16 15:57\n",
	})
	cairo, err := time.LoadLocation("Africa/Cairo")
	if err != nil {
		t.Skip("no timezone database in this environment")
	}
	// The collector wrote this time with ModTime().UTC(), so -tz must not move
	// it. Moving it would shift every history event by the host's offset.
	tl := build([]*bundle{mustOpen(t, b)}, cairo, false)
	if got, want := tl.Events[0].Time.Format(time.RFC3339), "2026-12-16T15:57:00Z"; got != want {
		t.Errorf("time = %s, want %s", got, want)
	}
}

func TestLinesWithNoTimeAreCountedAndShown(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/logins/auth.log.txt": "Dec 17 11:00:00 host sshd[42]: accepted\n" +
			"this line has no timestamp at all\n",
	})
	tl := build([]*bundle{mustOpen(t, b)}, time.UTC, false)
	if len(tl.Events) != 1 {
		t.Errorf("%d events, want 1", len(tl.Events))
	}
	if len(tl.Unparsed) != 1 || !strings.Contains(tl.Unparsed[0].Text, "no timestamp") {
		t.Fatalf("the line with no time was not counted: %+v", tl.Unparsed)
	}

	code, out, errw := runCLI(t, "-unparsed", b)
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out, "no time") {
		t.Errorf("-unparsed did not print the line:\n%s", out)
	}
	if !strings.Contains(errw, "1 lines carried no time") {
		t.Errorf("the summary does not count the line:\n%s", errw)
	}
}

func TestArtifactsWithNoClockAreReported(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/identity/passwd.txt": "# file: /etc/passwd\nroot:x:0:0:root:/root:/bin/bash\n",
		"raw/logins/auth.log.txt": "Dec 17 11:00:00 host sshd[42]: accepted\n",
	})
	tl := build([]*bundle{mustOpen(t, b)}, time.UTC, false)
	var quiet []string
	for _, s := range tl.Sources {
		if s.Skipped != "" {
			quiet = append(quiet, s.Path)
		}
	}
	if len(quiet) != 1 || quiet[0] != "raw/identity/passwd.txt" {
		t.Errorf("the artifacts with no timestamp were not named: %v", quiet)
	}
}

func TestEventsComeOutInTimeOrderAcrossSources(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/recentbins/recent.txt": "# command: find\n-rwxr-xr-x 2026-12-17 08:00 /tmp/early\n",
		"raw/logins/auth.log.txt":   "Dec 17 10:00:00 host sshd[42]: later\nDec 17 09:00:00 host sshd[42]: middle\n",
	})
	tl := build([]*bundle{mustOpen(t, b)}, time.UTC, false)
	var got []string
	for _, e := range tl.Events {
		got = append(got, e.Time.Format("15:04"))
	}
	want := []string{"08:00", "09:00", "10:00"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("order = %v, want %v", got, want)
	}
}

func TestSeveralBundlesKeepTheirSourceApart(t *testing.T) {
	dir := t.TempDir()
	a := writeBundle(t, filepath.Join(dir, "monday.tar.gz"), collected(), map[string]string{
		"raw/logins/auth.log.txt": "Dec 15 09:00:00 host sshd[1]: accepted\n",
	})
	b := writeBundle(t, filepath.Join(dir, "tuesday.tar.gz"), collected().Add(24*time.Hour), map[string]string{
		"raw/logins/auth.log.txt": "Dec 16 09:00:00 host sshd[2]: accepted\n",
	})
	tl := build([]*bundle{mustOpen(t, a), mustOpen(t, b)}, time.UTC, true)
	if len(tl.Events) != 2 {
		t.Fatalf("%d events, want 2", len(tl.Events))
	}
	if !strings.HasPrefix(tl.Events[0].Source, "monday.tar.gz:") {
		t.Errorf("source %q does not name the bundle it came from", tl.Events[0].Source)
	}
	if !strings.HasPrefix(tl.Events[1].Source, "tuesday.tar.gz:") {
		t.Errorf("source %q does not name the bundle it came from", tl.Events[1].Source)
	}
}

func TestJSONHasTheShapeLeadsReads(t *testing.T) {
	b := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/logins/auth.log.txt": "Dec 17 11:00:00 host sshd[42]: accepted\n",
	})
	code, out, errw := runCLI(t, "-json", b)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errw)
	}
	var got struct {
		Tool   string `json:"tool"`
		Events []struct {
			Time   time.Time `json:"time"`
			Source string    `json:"source"`
			Line   int       `json:"line"`
			Format string    `json:"format"`
			Text   string    `json:"text"`
		} `json:"events"`
		Unparsed []any `json:"unparsed"`
		Sources  []any `json:"sources"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("the JSON does not parse: %v\n%s", err, out)
	}
	if got.Tool != "boxline" {
		t.Errorf("tool = %q", got.Tool)
	}
	if len(got.Events) != 1 {
		t.Fatalf("%d events in the JSON, want 1", len(got.Events))
	}
	e := got.Events[0]
	if e.Time.IsZero() || e.Source == "" || e.Line == 0 || e.Text == "" {
		t.Errorf("an event is missing a field leads needs: %+v", e)
	}
	if got.Sources == nil {
		t.Error("the JSON has no sources block, and leads reports on it")
	}
}

func TestRefusesABundleEditedAfterCollection(t *testing.T) {
	path := writeBundle(t, tempBundle(t), collected(), map[string]string{
		"raw/logins/auth.log.txt": "Dec 17 11:00:00 host sshd[42]: accepted\n",
	})

	// Rewrite the bundle with one artifact changed and the manifest left alone,
	// which is what a bundle that was edited after collection looks like.
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	gzIn, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gzIn)
	var buf bytes.Buffer
	gzOut := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzOut)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		body := new(bytes.Buffer)
		body.ReadFrom(tr)
		if strings.HasSuffix(hdr.Name, "auth.log.txt") {
			body.Reset()
			body.WriteString("Dec 17 00:00:00 host sshd[42]: something else\n")
			hdr.Size = int64(body.Len())
		}
		tw.WriteHeader(hdr)
		tw.Write(body.Bytes())
	}
	tw.Close()
	gzOut.Close()
	in.Close()

	edited := filepath.Join(t.TempDir(), "edited.tar.gz")
	if err := os.WriteFile(edited, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := open(edited); err == nil {
		t.Fatal("a bundle edited after collection was accepted")
	}
	code, _, errw := runCLI(t, edited)
	if code != exitProblem {
		t.Fatalf("exit %d, want %d", code, exitProblem)
	}
	if !strings.Contains(errw, "not intact") {
		t.Errorf("the error does not say why: %s", errw)
	}
}

func TestRefusesThingsThatAreNotBundles(t *testing.T) {
	plain := filepath.Join(t.TempDir(), "notes.tar.gz")
	if err := os.WriteFile(plain, []byte("this is not a gzip file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errw := runCLI(t, plain); code != exitProblem {
		t.Fatalf("exit %d, want %d", code, exitProblem)
	} else if !strings.Contains(errw, "not a boxtriage bundle") {
		t.Errorf("the error does not say what is wrong: %s", errw)
	}

	if code, _, _ := runCLI(t); code != exitProblem {
		t.Errorf("no arguments exit %d, want %d", code, exitProblem)
	}
	if code, _, _ := runCLI(t, "-tz", "Not/AZone", plain); code != exitProblem {
		t.Errorf("a bad timezone exit %d, want %d", code, exitProblem)
	}
}

func mustOpen(t *testing.T, p string) *bundle {
	t.Helper()
	b, err := open(p)
	if err != nil {
		t.Fatalf("open(%s): %v", p, err)
	}
	return b
}
