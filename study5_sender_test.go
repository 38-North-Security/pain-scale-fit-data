package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// The tests of the command sender start the test binary itself as the sender
// command. The binary runs TestStudy5SenderHelper alone, and the behavior of
// the helper comes from the environment, so no other binary is built.

// The environment variables that turn the test binary into a sender command:
// the behavior it takes and the directory in which it records each request.
const (
	study5HelperMode = "STUDY5SENDERHELPER"
	study5HelperDir  = "STUDY5SENDERDIR"
)

// study5HelperRefusal is the text that the failing helper prints last on its
// error stream, after 500 bytes of padding.
const study5HelperRefusal = "the service refused the request"

// study5HelperSender sets the behavior of the helper and the directory of its
// records, and returns a command sender that starts the test binary as the
// helper.
func study5HelperSender(t *testing.T, mode, dir string) study5CommandSender {
	t.Helper()
	t.Setenv(study5HelperMode, mode)
	t.Setenv(study5HelperDir, dir)
	return study5CommandSender{name: os.Args[0], args: []string{"-test.run=^TestStudy5SenderHelper$"}}
}

// TestStudy5SenderHelper is the sender command of the tests of the command
// sender. A test starts the test binary with this test as its only test and
// the behavior in the environment, and the helper exits with its own code
// before the test framework prints anything. In a run of the suite the
// behavior is unset, and the test is skipped.
func TestStudy5SenderHelper(t *testing.T) {
	if os.Getenv(study5HelperMode) == "" {
		t.Skip("this test is the sender command of the tests of the command sender, and runs only when " +
			study5HelperMode + " sets its behavior")
	}
	mode := os.Getenv(study5HelperMode)
	describe := os.Args[len(os.Args)-1] == study5DescribeArg
	os.Exit(study5Helper(mode, os.Getenv(study5HelperDir), describe))
}

// study5Helper is the body of the helper and returns its exit code. With
// describe it prints the description of the model. Otherwise it records the
// request it reads in a new file of dir and answers it by its behavior.
func study5Helper(mode, dir string, describe bool) int {
	if describe {
		desc := `{"developer":"Example Labs","model":"example","sampling":"the default settings"}`
		if mode == "describemissing" {
			desc = `{"developer":"Example Labs","model":"example"}`
		}
		fmt.Println(desc)
		return 0
	}
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 2
	}
	f, err := os.CreateTemp(dir, "request-*")
	if err != nil {
		return 2
	}
	_, werr := f.Write(in)
	if errors.Join(werr, f.Close()) != nil {
		return 2
	}
	var req study5WireRequest
	if json.Unmarshal(in, &req) != nil {
		return 2
	}
	reply := study5WireReply{Text: "narrow\nreason", Model: "example-1", Stop: "end", Input: len(req.System) + len(req.User), Output: 2}
	switch mode {
	case "fail":
		fmt.Fprint(os.Stderr, strings.Repeat("x", 500)+study5HelperRefusal)
		return 3
	case "unknown":
		fmt.Print(`{"text":"narrow","model":"example-1","stop":"end","input":1,"output":1,"extra":1}`)
		return 0
	case "missing":
		fmt.Print(`{"text":"narrow","model":"example-1","input":1,"output":1}`)
		return 0
	case "two":
		fmt.Print(`{"text":"narrow","model":"example-1","stop":"end","input":1,"output":1}` + "\n" + `{"text":"narrow"}`)
		return 0
	case "nomodel":
		reply.Model = ""
	case "script":
		call, err := study5HelperCall(dir, req)
		if err != nil {
			return 2
		}
		reply.Text = study5Script(req.System, req.User, call)
	}
	b, err := json.Marshal(reply)
	if err != nil {
		return 2
	}
	fmt.Println(string(b))
	return 0
}

// study5HelperCall counts the requests with the system prompt and the user
// message of req in a file of dir named by their digest, and returns the
// count with this request. One worker sends every request of one persona and
// finding in order, so no two helpers count in the same file at once.
func study5HelperCall(dir string, req study5WireRequest) (int, error) {
	path := filepath.Join(dir, fmt.Sprintf("count-%x", sha256.Sum256([]byte(req.System+"|"+req.User))))
	call := 1
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		n, err := strconv.Atoi(string(b))
		if err != nil {
			return 0, err
		}
		call = n + 1
	case !errors.Is(err, os.ErrNotExist):
		return 0, err
	}
	return call, os.WriteFile(path, []byte(strconv.Itoa(call)), 0o600)
}

// study5HelperRequests returns the requests that the helper recorded in dir.
func study5HelperRequests(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "request-*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// TestStudy5CommandSender holds the command sender, against the helper as a
// real child process, to the description and the reply that the helper
// prints, to the request that the helper reads, byte for byte, and to a
// transport failure for each output that the protocol refuses.
func TestStudy5CommandSender(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := study5HelperSender(t, "good", dir)
	desc, err := s.Describe(ctx)
	if want := (study5Model{Developer: "Example Labs", Name: "example", Sampling: "the default settings"}); err != nil || desc != want {
		t.Fatalf("Describe returned %+v, %v; want %+v", desc, err, want)
	}
	if n := len(study5HelperRequests(t, dir)); n != 0 {
		t.Errorf("Describe sent %d requests, want none", n)
	}
	system := "a system prompt\n\nwith a blank line"
	user := "an \"entry\" with <b> & c\nand a second line · Ancillary"
	reply, err := s.Send(ctx, system, user)
	want := study5Reply{Text: "narrow\nreason", Model: "example-1", Stop: "end", Input: len(system) + len(user), Output: 2}
	if err != nil || reply != want {
		t.Fatalf("Send returned %+v, %v; want %+v", reply, err, want)
	}
	files := study5HelperRequests(t, dir)
	if len(files) != 1 {
		t.Fatalf("the helper recorded %d requests, want 1", len(files))
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"system": system, "user": user}; !reflect.DeepEqual(got, want) {
		t.Errorf("the helper read the request %q, want the system prompt %q and the user message %q", raw, system, user)
	}
	if !bytes.HasSuffix(raw, []byte("}\n")) || bytes.Count(raw, []byte("\n")) != 1 {
		t.Errorf("the request %q is not one JSON object and one line feed", raw)
	}

	for _, c := range []struct{ mode, want string }{
		{"fail", "exit status 3"},
		{"unknown", "want exactly"},
		{"missing", "want exactly"},
		{"two", "more than one JSON value"},
		{"nomodel", "names no model version"},
	} {
		_, err := study5HelperSender(t, c.mode, t.TempDir()).Send(ctx, system, user)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("the helper %s: Send returned %v, want an error that holds %q", c.mode, err, c.want)
		}
	}
	_, err = study5HelperSender(t, "fail", t.TempDir()).Send(ctx, system, user)
	if tail := strings.Repeat("x", study5StderrTail-len(study5HelperRefusal)) + study5HelperRefusal; err == nil ||
		!strings.Contains(err.Error(), tail) || strings.Contains(err.Error(), "x"+tail) {
		t.Errorf("the failing helper: Send returned %v, want the last %d bytes of its error stream", err, study5StderrTail)
	}
	if _, err := study5HelperSender(t, "describemissing", t.TempDir()).Describe(ctx); err == nil ||
		!strings.Contains(err.Error(), "want exactly") {
		t.Errorf("a description with a missing key: Describe returned %v, want the refusal", err)
	}
	absent := study5CommandSender{name: filepath.Join(t.TempDir(), "absent")}
	if _, err := absent.Send(ctx, system, user); err == nil || !strings.Contains(err.Error(), "the sender command") {
		t.Errorf("an absent command: Send returned %v, want a transport failure", err)
	}
}

// study5SecondTestRow writes the entry of s2, the second synthetic finding of
// study5TestRows, alone, into a new temporary directory and returns the
// directory and the row as the loader reads it.
func study5SecondTestRow(t *testing.T) (string, []study5SheetRow) {
	t.Helper()
	dir, rows := study5TestRows(t)
	study5WriteEntries(t, dir, rows[1:2])
	got, err := study5ReadPanelEntries(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	return dir, got
}

// study5NoLevelRecords returns the number of records of the journal of dir
// that have no level.
func study5NoLevelRecords(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	for _, rec := range study5ReadJournal(t, dir) {
		if rec.Level == "" {
			n++
		}
	}
	return n
}

// TestStudy5CommandSenderRun runs the panel over the synthetic finding s2
// through the helper as the sender command with four workers, and holds its
// label files, the number of records of its journal and the number of them
// with no level equal to a run of the fake sender with the same script. On
// s2 the script gives the persona mission two replies that are not valid, so
// the count of the helper decides its replies. Each request starts one child
// process, so the test runs one finding, and TestStudy5PanelRun holds the
// replies that are not valid over all three findings with the fake sender.
func TestStudy5CommandSenderRun(t *testing.T) {
	refDir, refRows := study5SecondTestRow(t)
	if err := study5RunIn(refDir, refRows, &study5Fake{version: "example-1", answer: study5Script}, study5Clock(), 1); err != nil {
		t.Fatal(err)
	}
	dir, rows := study5SecondTestRow(t)
	if err := study5RunIn(dir, rows, study5HelperSender(t, "script", t.TempDir()), study5Clock(), 4); err != nil {
		t.Fatal(err)
	}
	got, want := study5ReadFiles(t, dir), study5ReadFiles(t, refDir)
	for _, arm := range study5Arms {
		if len(want[arm.ratings]) == 0 || !bytes.Equal(got[arm.ratings], want[arm.ratings]) {
			t.Errorf("%s differs between the command sender and the fake sender:\n%s\nwant\n%s", arm.ratings, got[arm.ratings], want[arm.ratings])
		}
	}
	n, ref := len(study5ReadJournal(t, dir)), len(study5ReadJournal(t, refDir))
	if ref == 0 || n != ref {
		t.Errorf("the journal holds %d records, want the %d records of the run of the fake sender, and more than none", n, ref)
	}
	n, ref = study5NoLevelRecords(t, dir), study5NoLevelRecords(t, refDir)
	if ref == 0 || n != ref {
		t.Errorf("the journal holds %d records with no level, want the %d of the run of the fake sender, and more than none", n, ref)
	}
}

// TestStudy5PanelTokenLimit stops a run at the limit on the summed input
// tokens and, in a second case, at the limit on the summed output tokens.
// The run stops before the request after the sum reaches the limit, names
// the limit and the sum, and writes no output. The resumed run with a higher
// limit completes and equals a run with no stop.
func TestStudy5PanelTokenLimit(t *testing.T) {
	for _, c := range []struct {
		kind, flag    string
		input, output int
	}{
		{"input", "-max-input", 10, 1},
		{"output", "-max-output", 1, 10},
	} {
		refDir, refRows := study5TestRows(t)
		ref := &study5Fake{version: "v1", answer: study5Script, input: c.input, output: c.output}
		if err := study5RunIn(refDir, refRows, ref, study5Clock(), 1); err != nil {
			t.Fatal(err)
		}
		dir, rows := study5TestRows(t)
		f := &study5Fake{version: "v1", answer: study5Script, input: c.input, output: c.output}
		clock := study5Clock()
		r := &study5Run{dir: dir, rows: rows, sender: f, now: clock, parallel: 1, maxInput: study5DefaultMaxTokens, maxOutput: study5DefaultMaxTokens}
		if c.kind == "input" {
			r.maxInput = 160
		} else {
			r.maxOutput = 160
		}
		err := r.run(context.Background())
		want := fmt.Sprintf("the journal sums 160 %s tokens, which reaches the limit of 160 that %s sets", c.kind, c.flag)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: the run returned %v, want an error that holds %q", c.kind, err, want)
		}
		if f.sent != 16 {
			t.Errorf("%s: %d requests were sent before the limit, want 16", c.kind, f.sent)
		}
		if got := study5ReadFiles(t, dir); len(got) != 1 {
			t.Errorf("%s: the stopped run left %d files beside the journal, want none", c.kind, len(got)-1)
		}
		if err := study5RunIn(dir, rows, f, clock, 1); err != nil {
			t.Fatalf("%s: the resumed run returned %v", c.kind, err)
		}
		if got, want := study5ReadFiles(t, dir), study5ReadFiles(t, refDir); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the resumed run differs from a run with no stop", c.kind)
		}
	}
}

// TestStudy5PanelDescribeFirst holds a run whose sender command cannot
// describe its model to an error before any request: the helper records no
// request, and the journal is not created.
func TestStudy5PanelDescribeFirst(t *testing.T) {
	dir, rows := study5TestRows(t)
	helperDir := t.TempDir()
	err := study5RunIn(dir, rows, study5HelperSender(t, "describemissing", helperDir), study5Clock(), 2)
	if err == nil || !strings.Contains(err.Error(), "so no request is sent") || !strings.Contains(err.Error(), "want exactly") {
		t.Errorf("the run returned %v, want the refusal of the description", err)
	}
	if n := len(study5HelperRequests(t, helperDir)); n != 0 {
		t.Errorf("%d requests were sent after the description failed, want none", n)
	}
	if _, err := os.Stat(filepath.Join(dir, study5RepliesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the journal exists after the description failed (%v)", err)
	}
}

// TestStudy5PanelSenderFlags holds the options of the sender and the token
// limits to their values and defaults, to each refusal, and the command to
// building the sender that -sender names.
func TestStudy5PanelSenderFlags(t *testing.T) {
	opts, err := study5PanelFlags([]string{
		"-parallel", "2", "-sender", "send", "-sender-arg", "a b", "-max-input", "5", "-sender-arg", "c", "-max-output", "7",
	})
	want := study5PanelOptions{parallel: 2, maxInput: 5, maxOutput: 7, sender: "send", senderArgs: []string{"a b", "c"}}
	if err != nil || !reflect.DeepEqual(opts, want) {
		t.Errorf("the options read %+v, %v; want %+v", opts, err, want)
	}
	opts, err = study5PanelFlags([]string{"-dry-run"})
	if want := (study5PanelOptions{dryRun: true, parallel: 1, maxInput: 8000000, maxOutput: 8000000}); err != nil || !reflect.DeepEqual(opts, want) {
		t.Errorf("the defaults read %+v, %v; want %+v", opts, err, want)
	}
	for _, args := range [][]string{
		{"-max-input", "0"}, {"-max-output", "-1"}, {"-max-input", "many"}, {"-max-output"},
		{"-sender", ""}, {"-sender"}, {"-sender-arg", "a"}, {"-sender-arg"},
	} {
		if _, err := study5PanelFlags(args); err == nil {
			t.Errorf("the arguments %q were accepted", args)
		}
	}
	err = cmdStudy5Panel([]string{"-out", t.TempDir(), "-sender", "send"})
	if err == nil || !strings.Contains(err.Error(), "read the Study 5 entries") {
		t.Errorf("the command with -sender returned %v, want it to read the entries with a sender", err)
	}
}
