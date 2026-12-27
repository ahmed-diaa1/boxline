// Command boxline reads a boxtriage bundle and prints the events inside it in
// time order, in the shape tlmerge and leads already read.
//
// A bundle answers "what is on this box" as a set of snapshots: the last
// twenty logins, the auth log, the files that changed this week. The question
// that comes next is the same one an incident asks first, and the bundle has
// the answer in it: what happened, in what order.
//
// boxline extracts the timestamps the bundle actually carries, keeps every
// line it took them from, and says how many lines it could not read a time
// from. Nothing is invented: a line with no timestamp is counted, not guessed.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "0.1.0"

const (
	exitOK      = 0
	exitFailed  = 1
	exitProblem = 2
)

// Event is one line of the bundle with the time it carries. The fields are
// tlmerge's, so the output of this command can be piped straight into leads.
type Event struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
	Line   int       `json:"line"`
	Format string    `json:"format"`
	Text   string    `json:"text"`
}

// Unparsed is a content line that carried no time this tool could read.
type Unparsed struct {
	Source string `json:"source"`
	Line   int    `json:"line"`
	Text   string `json:"text"`
}

// Source is what one artifact contributed.
type Source struct {
	Path     string `json:"path"`
	Events   int    `json:"events"`
	Unparsed int    `json:"unparsed"`
	Skipped  string `json:"skipped,omitempty"`
}

// ---------------------------------------------------------------- bundle

type fileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	FormatVersion int       `json:"format_version"`
	Tool          string    `json:"tool"`
	Version       string    `json:"version"`
	Started       time.Time `json:"started"`
	Finished      time.Time `json:"finished"`
	Host          struct {
		Hostname string `json:"hostname"`
	} `json:"host"`
	Files []fileEntry `json:"files"`
}

type bundle struct {
	Path     string
	Manifest manifest
	Files    map[string][]byte
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// open reads a bundle and refuses one that is not intact, because a timeline
// built from a bundle somebody edited is a timeline nobody can defend.
func open(p string) (*bundle, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s is not a boxtriage bundle: %v", p, err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s is not a readable bundle: %v", p, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		files[hdr.Name] = body
	}

	raw, ok := files["manifest.json"]
	if !ok {
		return nil, fmt.Errorf("%s has no manifest.json", p)
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%s has a manifest that is not JSON: %v", p, err)
	}
	if m.FormatVersion != 1 {
		return nil, fmt.Errorf("%s is manifest format %d, and this reads format 1", p, m.FormatVersion)
	}
	recorded, ok := files["manifest.sha256"]
	if !ok {
		return nil, fmt.Errorf("%s has no manifest.sha256, so the manifest itself cannot be checked", p)
	}
	if f := strings.Fields(string(recorded)); len(f) == 0 || f[0] != sum(raw) {
		return nil, fmt.Errorf("%s is not intact: manifest.json does not match the hash recorded beside it", p)
	}
	for _, fe := range m.Files {
		body, ok := files[fe.Path]
		if !ok {
			return nil, fmt.Errorf("%s is not intact: %s is listed in the manifest but missing from the bundle", p, fe.Path)
		}
		if sum(body) != fe.SHA256 {
			return nil, fmt.Errorf("%s is not intact: %s was changed after collection", p, fe.Path)
		}
	}
	return &bundle{Path: p, Manifest: m, Files: files}, nil
}

// ---------------------------------------------------------------- lines

// line is one content line with the number it has in the raw file, so a
// citation can be checked with sed -n against the extracted bundle.
type line struct {
	n    int
	text string
}

// content is the captured output of one artifact, with the collector's header
// separated from the lines that came from the host.
func content(body []byte) []line {
	text := strings.TrimSuffix(string(body), "\n")
	if text == "" {
		return nil
	}
	raw := strings.Split(text, "\n")
	for i, l := range raw {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "# command:") || strings.HasPrefix(t, "# file:") ||
			strings.HasPrefix(t, "# exit:") || strings.HasPrefix(t, "# error:") {
			continue
		}
		out := make([]line, 0, len(raw)-i)
		for j := i; j < len(raw); j++ {
			out = append(out, line{n: j + 1, text: raw[j]})
		}
		return out
	}
	return nil
}

// ---------------------------------------------------------------- parsing

var (
	// Dec 17 11:00:00 host sshd[42]: Accepted password for deploy from 10.0.0.7
	syslogRe = regexp.MustCompile(`^([A-Z][a-z]{2}) ([ 0-9][0-9]) ([0-9]{2}:[0-9]{2}:[0-9]{2})\s`)

	// deploy   pts/0        10.0.0.7         Thu Dec 17 09:00 - 09:30  (00:30)
	lastRe = regexp.MustCompile(`(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +([0-9]{1,2}) ([0-9]{2}:[0-9]{2})`)

	// -rwxr-xr-x 2026-12-16 15:57 /tmp/lab/check.sh
	findTimeRe = regexp.MustCompile(`^[-dlbcps][-rwxsStT]{9}\s+([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9]{2}:[0-9]{2})\s+(.+)$`)

	// /home/deploy/.bash_history  4096 bytes  last changed 2026-12-16 15:57
	historyRe = regexp.MustCompile(`^(\S+)\s+([0-9]+) bytes\s+last changed ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2})$`)
)

var months = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March, "Apr": time.April,
	"May": time.May, "Jun": time.June, "Jul": time.July, "Aug": time.August,
	"Sep": time.September, "Oct": time.October, "Nov": time.November, "Dec": time.December,
}

// yearFor picks the year a line without one belongs to. A log that says
// "Dec 31 23:59" inside a bundle collected on January 1 is from the year
// before: the file cannot have been written in the future.
func yearFor(month time.Month, day, hour, minute, second int, loc *time.Location, collected time.Time) time.Time {
	c := collected.In(loc)
	t := time.Date(c.Year(), month, day, hour, minute, second, 0, loc)
	if t.After(c.Add(24 * time.Hour)) {
		t = time.Date(c.Year()-1, month, day, hour, minute, second, 0, loc)
	}
	return t
}

func parseSyslog(line string, loc *time.Location, collected time.Time) (time.Time, bool) {
	m := syslogRe.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	month, ok := months[m[1]]
	if !ok {
		return time.Time{}, false
	}
	day, err := strconv.Atoi(strings.TrimSpace(m[2]))
	if err != nil {
		return time.Time{}, false
	}
	parts := strings.Split(m[3], ":")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	h, _ := strconv.Atoi(parts[0])
	mi, _ := strconv.Atoi(parts[1])
	s, _ := strconv.Atoi(parts[2])
	return yearFor(month, day, h, mi, s, loc, collected), true
}

func parseLast(line string, loc *time.Location, collected time.Time) (time.Time, bool) {
	m := lastRe.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	month, ok := months[m[2]]
	if !ok {
		return time.Time{}, false
	}
	day, err := strconv.Atoi(m[3])
	if err != nil {
		return time.Time{}, false
	}
	parts := strings.Split(m[4], ":")
	if len(parts) != 2 {
		return time.Time{}, false
	}
	h, _ := strconv.Atoi(parts[0])
	mi, _ := strconv.Atoi(parts[1])
	return yearFor(month, day, h, mi, 0, loc, collected), true
}

func parseFindTime(line string, loc *time.Location) (time.Time, bool) {
	m := findTimeRe.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04", m[1]+" "+m[2], loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// parseHistory is UTC on purpose: the collector wrote these times with
// ModTime().UTC(), so they are already absolute and the -tz flag must not
// move them.
func parseHistory(line string) (time.Time, bool) {
	m := historyRe.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04", m[3], time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// ---------------------------------------------------------------- sources

type parser func(line string) (time.Time, bool)

// parsers says which artifact carries which kind of time. A check with no
// entry here is a snapshot with no clock in it, and the report says so rather
// than staying quiet about it.
func parsers(loc *time.Location, collected time.Time) map[string]struct {
	parser parser
	format string
} {
	return map[string]struct {
		parser parser
		format string
	}{
		"raw/logins/auth.log.txt":       {func(l string) (time.Time, bool) { return parseSyslog(l, loc, collected) }, "syslog"},
		"raw/logins/last.txt":           {func(l string) (time.Time, bool) { return parseLast(l, loc, collected) }, "last"},
		"raw/logins/lastb.txt":          {func(l string) (time.Time, bool) { return parseLast(l, loc, collected) }, "last"},
		"raw/recentbins/recent.txt":     {func(l string) (time.Time, bool) { return parseFindTime(l, loc) }, "mtime"},
		"raw/history/history-files.txt": {func(l string) (time.Time, bool) { return parseHistory(l) }, "mtime-utc"},
	}
}

// ---------------------------------------------------------------- run

type timeline struct {
	Tool     string     `json:"tool"`
	Version  string     `json:"version"`
	Bundles  []string   `json:"bundles"`
	Events   []Event    `json:"events"`
	Unparsed []Unparsed `json:"unparsed"`
	Sources  []Source   `json:"sources"`
}

func build(bundles []*bundle, loc *time.Location, multi bool) timeline {
	tl := timeline{Tool: "boxline", Version: version}
	var all []Event
	var unparsed []Unparsed

	for _, b := range bundles {
		tl.Bundles = append(tl.Bundles, b.Path)
		known := parsers(loc, b.Manifest.Started)

		paths := make([]string, 0, len(b.Files))
		for p := range b.Files {
			if p == "manifest.json" || p == "manifest.sha256" {
				continue
			}
			paths = append(paths, p)
		}
		sort.Strings(paths)

		for _, p := range paths {
			src := Source{Path: p}
			entry, ok := known[p]
			if !ok {
				src.Skipped = "this artifact is a snapshot with no timestamp in it"
				tl.Sources = append(tl.Sources, src)
				continue
			}
			label := p
			if multi {
				label = path.Base(b.Path) + ":" + p
			}
			for _, l := range content(b.Files[p]) {
				if strings.TrimSpace(l.text) == "" {
					continue
				}
				t, ok := entry.parser(l.text)
				if !ok {
					src.Unparsed++
					unparsed = append(unparsed, Unparsed{Source: label, Line: l.n, Text: l.text})
					continue
				}
				src.Events++
				all = append(all, Event{Time: t.UTC(), Source: label, Line: l.n, Format: entry.format, Text: l.text})
			}
			tl.Sources = append(tl.Sources, src)
		}
	}

	sort.SliceStable(all, func(i, j int) bool {
		if !all[i].Time.Equal(all[j].Time) {
			return all[i].Time.Before(all[j].Time)
		}
		if all[i].Source != all[j].Source {
			return all[i].Source < all[j].Source
		}
		return all[i].Line < all[j].Line
	})
	tl.Events = all
	tl.Unparsed = unparsed
	return tl
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("boxline", flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() {
		fmt.Fprint(errw, `boxline `+version+`

Prints the events a boxtriage bundle carries, in time order.

  boxline [-tz ZONE] [-json] [-unparsed] bundle.tar.gz [more bundles]

  -tz ZONE    the host's timezone, used for log lines and file times (default UTC)
  -json       output in tlmerge's shape, so it can be piped into leads
  -unparsed   also print the lines that carried no time this tool could read

The bundle's own hashes are checked before anything is read, so a timeline is
never built from a bundle that was edited after collection.
`)
	}
	tz := fs.String("tz", "UTC", "the host's timezone")
	asJSON := fs.Bool("json", false, "machine readable output in tlmerge's shape")
	showUnparsed := fs.Bool("unparsed", false, "also print the lines with no readable time")

	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(out, "boxline "+version)
		return exitOK
	}
	if err := fs.Parse(reorder(args, map[string]bool{"-tz": true, "--tz": true})); err != nil {
		return exitProblem
	}
	if fs.NArg() == 0 {
		fs.Usage()
		fmt.Fprintln(errw, "boxline: at least one bundle is needed")
		return exitProblem
	}

	loc, err := time.LoadLocation(*tz)
	if err != nil {
		fmt.Fprintf(errw, "boxline: -tz %q is not a timezone name: %v\n", *tz, err)
		return exitProblem
	}

	var bundles []*bundle
	for _, p := range fs.Args() {
		b, err := open(p)
		if err != nil {
			fmt.Fprintf(errw, "boxline: %v\n", err)
			return exitProblem
		}
		bundles = append(bundles, b)
	}

	tl := build(bundles, loc, len(bundles) > 1)

	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(tl); err != nil {
			return exitProblem
		}
		return exitOK
	}

	for _, e := range tl.Events {
		fmt.Fprintf(out, "%s  %s:%d  %s\n", e.Time.UTC().Format("2006-01-02 15:04:05Z"), e.Source, e.Line, e.Text)
	}
	if *showUnparsed {
		for _, u := range tl.Unparsed {
			fmt.Fprintf(out, "%s  %s:%d  %s\n", "no time", u.Source, u.Line, u.Text)
		}
	}

	fmt.Fprintf(errw, "%d events from %d bundles", len(tl.Events), len(tl.Bundles))
	if n := len(tl.Unparsed); n > 0 {
		fmt.Fprintf(errw, ", %d lines carried no time they could be read from", n)
	}
	fmt.Fprintln(errw)
	quiet := 0
	for _, s := range tl.Sources {
		if s.Skipped != "" {
			quiet++
		}
	}
	if quiet > 0 {
		fmt.Fprintf(errw, "%d of %d artifacts are snapshots with no timestamp in them\n", quiet, len(tl.Sources))
	}
	return exitOK
}

// reorder moves flags to the front so they may follow the bundle argument.
func reorder(args []string, withValue map[string]bool) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if withValue[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}
