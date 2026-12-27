# boxline

A [boxtriage](https://github.com/ahmed-diaa1/boxtriage) bundle answers "what is
on this box" as a set of snapshots: the last twenty logins, the auth log, the
files that changed this week. The question an incident asks first is a
different one, and the bundle already holds the answer: **what happened, in
what order**.

Getting it out by hand is a `grep` per artifact and a `sort`, and the part that
goes wrong is quiet: a timestamp shape the sort did not expect, a line that
dropped out of the pipeline, and a timeline that looks complete while missing
the entry that mattered.

boxline reads the bundle, pulls the times it actually carries, keeps the line
each one came from, and counts the lines it could not read a time from. The
output is the shape [tlmerge](https://github.com/ahmed-diaa1/tlmerge) prints and
[leads](https://github.com/ahmed-diaa1/leads) reads, so the chain keeps going:

```
$ boxline -json case.tar.gz | leads
```

## A real run

The bundle below was collected on the machine this was written on, with
`boxtriage collect`, and nothing in the output is edited:

```
$ boxline /tmp/case.tar.gz | head -3
2026-12-24 10:28:00Z  raw/recentbins/recent.txt:2  -rwxr-xr-x 2026-12-24 10:28 /usr/local/bin/agent-exec-server
2026-12-24 10:29:00Z  raw/recentbins/recent.txt:1  -rwxr-xr-x 2026-12-24 10:29 /usr/local/bin/tools
2026-12-24 10:36:00Z  raw/logins/last.txt:2  wtmp begins Thu Dec 24 10:36:59 2026
```

and what it says about itself, on stderr so stdout stays pipeable:

```
238 events from 1 bundles, 3 lines carried no time they could be read from
26 of 31 artifacts are snapshots with no timestamp in them
```

That second line is the honest part. Most of a bundle is state, not events:
`/etc/passwd`, the setuid list, the loaded modules. They are collected once and
they carry no clock. boxline says how many artifacts it left out and why,
rather than printing a short timeline that looks complete.

## Where the times come from

| artifact | what it carries | how it is read |
| --- | --- | --- |
| `raw/logins/auth.log.txt` | syslog lines | `Dec 17 11:00:00 host sshd[42]: ...` |
| `raw/logins/last.txt` | logins and boots | `deploy pts/0 10.0.0.7 Thu Dec 17 09:00 - 09:30` |
| `raw/logins/lastb.txt` | failed logins | same shape |
| `raw/recentbins/recent.txt` | file mtimes | `-rwxr-xr-x 2026-12-16 15:57 /tmp/lab/check.sh` |
| `raw/history/history-files.txt` | history file mtimes | `/home/deploy/.bash_history 4096 bytes last changed 2026-12-16 15:57` |

Nothing else in a bundle carries a time, and boxline does not invent one.

### The year a log line belongs to

`Dec 17 11:00:00` has no year in it. The bundle does: it says when it was
collected. A line is placed in the collection year, unless that would put it in
the future, in which case it is placed in the year before. A log that says
`Dec 31 23:59` inside a bundle collected on January 2 is from the year that
just ended, because a file cannot carry a timestamp from tomorrow. There is a
test for exactly that case.

### The timezone, and the one place it does not apply

`-tz` is the timezone of the host the bundle came from, because syslog, `last`
and `find` all write local time. Get it wrong and every event moves by the
offset, which is why it is a flag you have to type and not a guess.

One artifact is different: the collector wrote the history file times with
`ModTime().UTC()`, so those are already absolute and `-tz` must not move them.
boxline treats them as UTC and there is a test that would fail if it ever
started applying the offset twice.

## Flags

```
-tz ZONE     the host's timezone, used for log lines and file times (default UTC)
-json        output in tlmerge's shape, ready for leads
-unparsed    also print the lines that carried no time this tool could read
```

`-unparsed` exists because a line that did not parse is the interesting one. A
timeline that silently drops it looks complete.

```
$ boxline -unparsed case.tar.gz
...
no time  raw/logins/auth.log.txt:47  last message repeated 3 times
```

## The bundle is checked first

Every file is re-hashed against the manifest, and the manifest against the hash
recorded beside it, before a single line is read. A timeline built on a bundle
somebody edited is a timeline nobody can defend:

```
$ boxline edited.tar.gz
boxline: edited.tar.gz is not intact: raw/logins/auth.log.txt was changed after collection
```

Several bundles can be given at once. Each event's source then names the bundle
it came from, so a week of collections becomes one ordered list and a reader can
still tell which file to open:

```
$ boxline monday.tar.gz tuesday.tar.gz
2026-12-16 09:00:00Z  tuesday.tar.gz:raw/logins/auth.log.txt:14  Dec 16 11:00:00 host sshd[91]: Accepted password for deploy from 10.0.0.7
```

## What it does not do

- **No log parsing beyond the five artifacts above.** A bundle with a web server
  log in it would need that artifact added to the table, not a regexp guessed
  from the filename.
- **No interpretation.** It puts events in order and cites them. Whether a login
  at 03:00 is odd is `leads`'s question and yours.
- **No repair of a bad timezone.** If `-tz` is wrong, every event is wrong by
  the same offset. The tool cannot tell, and says so here instead of guessing.

## Building and testing

```
go build -o boxline .
go test ./...
```

Standard library only. Go 1.22 or newer.

The tests build bundles the way boxtriage writes them and check the parts that
would quietly produce a wrong timeline: a syslog line takes the bundle's year,
a December line in a January bundle takes the year before, `last` lines and
boot lines parse, file mtimes follow `-tz` while history mtimes stay UTC, the
collector's header lines never become events, a line with no time is counted
and printed on request, artifacts with no clock are named, events come out in
order across artifacts, several bundles keep their sources apart, the JSON has
the fields `leads` reads, a bundle edited after collection is refused, and a
file that is not a bundle says so.

## Continuous integration

`ci.yml` runs `gofmt`, `go vet`, `go test` and a build. It sits outside
`.github/workflows/` because the token that publishes these repositories cannot
create workflow files, and GitHub rejects the whole push when one is included:

```
mkdir -p .github/workflows && git mv ci.yml .github/workflows/ci.yml
```

## License

MIT
