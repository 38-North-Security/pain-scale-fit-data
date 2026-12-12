package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// study5PlanText returns the validation plan with each line break read as
// one line feed.
func study5PlanText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(study5PlanFile)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// TestStudy5PanelPromptsMatchPlan holds each of the nine prompt texts equal
// to the fenced text block that follows its introducing sentence in the
// section Persona Prompts. The sentences must stand in this order, each
// after the block of the one before, and the section must hold nine blocks,
// so a reworded, reordered or added block fails.
func TestStudy5PanelPromptsMatchPlan(t *testing.T) {
	text := study5PlanText(t)
	// The replacement of each line break by one space keeps every offset.
	flat := strings.ReplaceAll(text, "\n", " ")
	blocks := []struct{ sentence, got string }{
		{"The paragraph of the persona `3pao` is the following text.", study5Persona3pao},
		{"The paragraph of the persona `mission` is the following text.", study5PersonaMission},
		{"The paragraph of the persona `redteam` is the following text.", study5PersonaRedteam},
		{"The paragraph of the persona `pmo` is the following text.", study5PersonaPmo},
		{"The published reading is the following text.", study5ReadingPublished},
		{"The impact-if-exploited reading is the following text.", study5ReadingImpact},
		{"The published definitions are the following text.", study5DefinitionsPublished},
		{"The FedRAMP definitions are the following text.", study5DefinitionsFedRAMP},
		{"The closing is the following text.", study5Closing},
	}
	after := 0
	for i, b := range blocks {
		at := strings.Index(flat, b.sentence)
		if at < 0 {
			t.Fatalf("the validation plan does not hold the sentence %q", b.sentence)
		}
		if at < after {
			t.Fatalf("the sentence %q stands before the end of the block above it: the plan was reordered", b.sentence)
		}
		_, rest, ok := strings.Cut(text[at+len(b.sentence):], "\n```text\n")
		block := ""
		if ok {
			block, _, ok = strings.Cut(rest, "\n```")
		}
		if !ok {
			t.Fatalf("no fenced text block follows the sentence %q", b.sentence)
		}
		if b.got != block {
			t.Errorf("prompt text %d differs from the block after %q:\n got %q\nwant %q", i+1, b.sentence, b.got, block)
		}
		after = len(text) - len(rest) + len(block)
	}
	_, section, ok := strings.Cut(text, "\n### Persona Prompts\n")
	if ok {
		section, _, ok = strings.Cut(section, "\n### Arms, Replicates and Replies\n")
	}
	if !ok {
		t.Fatal("the validation plan has no section Persona Prompts followed by the section Arms, Replicates and Replies")
	}
	if n := strings.Count(section, "\n```text\n"); n != len(blocks) {
		t.Errorf("the section Persona Prompts holds %d fenced text blocks, want %d", n, len(blocks))
	}
}

// TestStudy5PanelArmsMatchPlanTable holds the four arms equal to Table 3 of
// the validation plan: the number, the instruction, the entry and the parts
// of each row. It also pins the sentence that sets the blank line between
// the parts.
func TestStudy5PanelArmsMatchPlanTable(t *testing.T) {
	text := study5PlanText(t)
	if !strings.Contains(strings.ReplaceAll(text, "\n", " "), "A blank line separates each part from the next.") {
		t.Error("the validation plan no longer states that a blank line separates each part from the next")
	}
	const head = "Table 3. Arms of the Study 5 panel.\n\n" +
		"| Arm | Instruction | Entry of a finding | Parts of the instruction, in order |\n|---|---|---|---|\n"
	_, table, ok := strings.Cut(text, head)
	if !ok {
		t.Fatal("the validation plan has no Table 3 with the four columns of the arms")
	}
	lines := strings.Split(table, "\n")
	if len(lines) <= len(study5Arms) || lines[len(study5Arms)] != "" {
		t.Fatalf("Table 3 does not hold %d rows followed by a blank line", len(study5Arms))
	}
	instructions := map[string]string{"Published": study5ReadingPublished, "Impact if exploited": study5ReadingImpact}
	entries := map[string]study5EntryKind{
		"The entry in the published sheet of its labeled set":                 study5EntryPublished,
		"The entry in the sheet of this study":                                study5EntryStudy,
		"The entry in the sheet of this study, with the listed terms removed": study5EntryRemoved,
	}
	parts := map[string]string{
		"the published reading":           study5ReadingPublished,
		"the impact-if-exploited reading": study5ReadingImpact,
		"the published definitions":       study5DefinitionsPublished,
		"the FedRAMP definitions":         study5DefinitionsFedRAMP,
		"the closing":                     study5Closing,
	}
	for i, arm := range study5Arms {
		cells := strings.Split(lines[i], "|")
		if len(cells) != 6 {
			t.Fatalf("the row %q of Table 3 does not have four cells", lines[i])
		}
		for c := range cells {
			cells[c] = strings.TrimSpace(cells[c])
		}
		if cells[1] != strconv.Itoa(arm.n) {
			t.Errorf("row %d of Table 3 is the arm %s, want %d", i+1, cells[1], arm.n)
		}
		if entries[cells[3]] != arm.entry {
			t.Errorf("arm %d sends the entry %d, and Table 3 states %q", arm.n, arm.entry, cells[3])
		}
		var got []string
		for k, phrase := range strings.Split(cells[4], ", ") {
			if k == 0 {
				phrase = strings.ToLower(phrase[:1]) + phrase[1:]
			}
			part, known := parts[phrase]
			if !known {
				t.Errorf("arm %d: Table 3 names the part %q, which no prompt text holds", arm.n, phrase)
			}
			got = append(got, part)
		}
		if !slices.Equal(arm.parts, got) {
			t.Errorf("arm %d: the parts of its instruction are not the parts %q of Table 3, in that order", arm.n, cells[4])
		}
		if instructions[cells[2]] != arm.parts[0] {
			t.Errorf("arm %d: its instruction does not open on the reading of %q", arm.n, cells[2])
		}
	}
}

// TestStudy5PanelSystemPrompts holds one system prompt equal to its parts
// joined by hand, and the sixteen prompts distinct except that arms 3 and 4
// share theirs.
func TestStudy5PanelSystemPrompts(t *testing.T) {
	want := study5PersonaMission + "\n\n" + study5ReadingImpact + "\n\n" + study5DefinitionsPublished + "\n\n" + study5Closing
	if got := study5SystemPrompt(study5Arms[1], study5RaterMission); got != want {
		t.Errorf("the system prompt of arm 2 and the persona mission is\n%q\nwant\n%q", got, want)
	}
	distinct := map[string]bool{}
	for i, arm := range study5Arms {
		if arm.n != i+1 {
			t.Errorf("arm %d stands at position %d", arm.n, i+1)
		}
		for _, persona := range study5RaterNames {
			distinct[study5SystemPrompt(arm, persona)] = true
		}
	}
	if len(distinct) != 12 {
		t.Errorf("%d distinct system prompts, want 12: sixteen, with arms 3 and 4 sharing four", len(distinct))
	}
	for _, persona := range study5RaterNames {
		if study5SystemPrompt(study5Arms[2], persona) != study5SystemPrompt(study5Arms[3], persona) {
			t.Errorf("arms 3 and 4 differ in the system prompt of the persona %s", persona)
		}
	}
	if study5Arms[2].ratings != study5RatingsFile {
		t.Errorf("the labels of arm 3 go to %s, want %s", study5Arms[2].ratings, study5RatingsFile)
	}
}

// TestStudy5PanelRequests holds the requests over the committed entries to
// 6,480 in the stated order: 1,620 per arm and per persona and 48 per
// finding, with the published message in arm 1, the study message in arms
// 2 and 3 and the removed message in arm 4.
func TestStudy5PanelRequests(t *testing.T) {
	rows, err := study5ReadPanelEntries(study5SheetDataDir, study5FindingCount)
	if err != nil {
		t.Fatal(err)
	}
	reqs := study5Requests(rows)
	if len(reqs) != 6480 {
		t.Fatalf("%d requests, want 6480", len(reqs))
	}
	perArm, perPersona, perID := map[int]int{}, map[string]int{}, map[string]int{}
	for i, q := range reqs {
		perArm[q.Arm]++
		perPersona[q.Persona]++
		perID[q.ID]++
		arm, row, persona := study5Arms[i/1620], rows[(i/12)%len(rows)], study5RaterNames[(i/3)%4]
		user := map[int]string{1: row.Published.Message, 2: row.Study.Message, 3: row.Study.Message, 4: row.Removed.Message}[arm.n]
		want := study5Request{
			N: i + 1, Arm: arm.n, Persona: persona, ID: row.ID, Reply: i%3 + 1, System: study5SystemPrompt(arm, persona), User: user,
		}
		if q != want {
			t.Fatalf("request %d is n %d, arm %d, persona %s, id %s, reply %d; want n %d, arm %d, persona %s, id %s, reply %d and its prompt and message",
				i, q.N, q.Arm, q.Persona, q.ID, q.Reply, want.N, want.Arm, want.Persona, want.ID, want.Reply)
		}
	}
	for _, arm := range study5Arms {
		if perArm[arm.n] != 1620 {
			t.Errorf("arm %d has %d requests, want 1620", arm.n, perArm[arm.n])
		}
	}
	for _, persona := range study5RaterNames {
		if perPersona[persona] != 1620 {
			t.Errorf("the persona %s has %d requests, want 1620", persona, perPersona[persona])
		}
	}
	if len(perID) != study5FindingCount {
		t.Errorf("%d findings have requests, want %d", len(perID), study5FindingCount)
	}
	for id, n := range perID {
		if n != 48 {
			t.Errorf("the finding %s has %d requests, want 48", id, n)
		}
	}
}

// TestStudy5PanelDryRun holds the dry run over the committed entries to one
// JSON line per request, in the key order of the plan, then one count line,
// and holds the command without -dry-run to the error that no model is
// configured. It also checks that HTML characters print as they are and
// that a bad option is refused.
func TestStudy5PanelDryRun(t *testing.T) {
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if err := study5Panel(ctx, []string{"-dry-run", "-out", study5SheetDataDir}, nil, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 6480 {
		t.Fatalf("the dry run printed %d lines, want 6480", len(lines))
	}
	rows, err := study5ReadPanelEntries(study5SheetDataDir, study5FindingCount)
	if err != nil {
		t.Fatal(err)
	}
	reqs := study5Requests(rows)
	for i, line := range lines {
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		var q study5Request
		if err := dec.Decode(&q); err != nil || q != reqs[i] {
			t.Fatalf("line %d of the dry run does not decode to request %d: %v", i+1, i+1, err)
		}
	}
	if !strings.HasPrefix(lines[0], `{"n":1,"arm":1,"persona":"3pao","id":"`) {
		t.Errorf("the first line does not open with the keys n, arm, persona and id in that order: %.60s", lines[0])
	}
	if got, want := errOut.String(), "dry run: 6480 requests printed, and none was sent to a model\n"; got != want {
		t.Errorf("the dry run printed %q on the error stream, want %q", got, want)
	}

	_, small := study5TestRows(t)
	small[0].Published = study5NewEntry("a <b> & c", "context")
	out.Reset()
	if err := study5DryRun(&out, &errOut, small); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "a <b> & c") {
		t.Error("the dry run escaped the HTML characters of a message")
	}

	if err := cmdStudy5Panel([]string{"-out", t.TempDir()}); err == nil || err.Error() != study5NoModel {
		t.Errorf("the command without -dry-run returned %v, want %q", err, study5NoModel)
	}
	for _, args := range [][]string{
		{"-dry-run", "-parallel", "0"}, {"-dry-run", "-parallel", "17"}, {"-dry-run", "-parallel"},
		{"-dry-run", "-out"}, {"-dry-run", "-set", "golden"},
	} {
		if err := study5Panel(ctx, args, nil, &out, &errOut); err == nil {
			t.Errorf("the arguments %q were accepted", args)
		}
	}
}

// TestStudy5PanelReplyLevel holds the validity rule of a reply to hand
// cases.
func TestStudy5PanelReplyLevel(t *testing.T) {
	cases := []struct {
		text string
		want string // the word, or "" for a reply that is not valid
	}{
		{"narrow\nreason", wordNarrow},
		{"Narrow.\nx", wordNarrow},
		{" DISRUPTIVE \nx", wordDisruptive},
		{"minimal\r\nx", wordMinimal},
		{"debilitating", wordDebilitating},
		{"narrow..", ""},
		{"narrow .", ""},
		{"**narrow**", wordNarrow},
		{"**Disruptive.**\nx", wordDisruptive},
		{"**debilitating**.\nx", wordDebilitating},
		{"_minimal_\nx", wordMinimal},
		{" *narrow* \nx", wordNarrow},
		{"* narrow\nx", wordNarrow},
		{"nar*row\nx", wordNarrow},
		{"**narrow** because x", ""},
		{"**narrow..**", ""},
		{"**", ""},
		{"`narrow`", ""},
		{"# narrow", ""},
		{"\n**narrow**", ""},
		{"\nnarrow", ""},
		{"narrow because x", ""},
		{"", ""},
		{"severe", ""},
	}
	for _, c := range cases {
		rank, ok := study5ReplyLevel(c.text)
		got := ""
		if ok {
			got = rankWord[rank]
		}
		if got != c.want {
			t.Errorf("study5ReplyLevel(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

// TestStudy5PanelPersonaLevel holds the label of a persona to hand cases:
// the median of three, the higher of two that differ, the one level of one,
// and no label for none.
func TestStudy5PanelPersonaLevel(t *testing.T) {
	cases := []struct {
		levels []int
		want   int
		ok     bool
	}{
		{[]int{3, 0, 1}, 1, true},
		{[]int{2, 2, 0}, 2, true},
		{[]int{0, 3}, 3, true},
		{[]int{1, 1}, 1, true},
		{[]int{2}, 2, true},
		{nil, 0, false},
	}
	for _, c := range cases {
		got, ok := study5PersonaLevel(c.levels)
		if got != c.want || ok != c.ok {
			t.Errorf("study5PersonaLevel(%v) = %d, %v; want %d, %v", c.levels, got, ok, c.want, c.ok)
		}
	}
}

// errStudy5Transport is the transport failure of the fake sender.
var errStudy5Transport = errors.New("the connection was reset")

// study5Fake is a scripted sender. answer gives the text of the call-th
// request with the same system prompt and user message. A request whose
// number would be failAt fails as a transport failure and is not counted.
// delay holds each request in flight for a while, so workers overlap. Each
// reply names the model version version, the stop reason end, and input and
// output tokens. sampling replaces the sampling sentence of the description
// when it is not empty.
type study5Fake struct {
	mu          sync.Mutex
	version     string
	sampling    string
	input       int
	output      int
	answer      func(system, user string, call int) string
	failAt      int
	delay       time.Duration
	calls       map[string]int
	sent        int
	inFlight    int
	maxInFlight int
}

// study5FakeModel is the description that the fake senders give.
var study5FakeModel = study5Model{Developer: "Example Labs", Name: "example", Sampling: "the default settings"}

// Describe returns the description of the fake, with its own sampling
// sentence when it names one.
func (f *study5Fake) Describe(context.Context) (study5Model, error) {
	desc := study5FakeModel
	if f.sampling != "" {
		desc.Sampling = f.sampling
	}
	return desc, nil
}

// Send answers one request from the script.
func (f *study5Fake) Send(_ context.Context, system, user string) (study5Reply, error) {
	f.mu.Lock()
	if f.failAt > 0 && f.sent+1 == f.failAt {
		f.mu.Unlock()
		return study5Reply{}, errStudy5Transport
	}
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.sent++
	f.calls[system+"|"+user]++
	call := f.calls[system+"|"+user]
	f.inFlight++
	f.maxInFlight = max(f.maxInFlight, f.inFlight)
	version, input, output := f.version, f.input, f.output
	f.mu.Unlock()
	time.Sleep(f.delay)
	text := f.answer(system, user, call)
	f.mu.Lock()
	f.inFlight--
	f.mu.Unlock()
	return study5Reply{Text: text, Model: version, Stop: "end", Input: input, Output: output}, nil
}

// study5ArmWord is the word the script gives in each arm, read from the
// request: minimal in arm 1, narrow in arm 2, disruptive in arm 3 and
// debilitating in arm 4.
func study5ArmWord(system, user string) string {
	switch {
	case strings.Contains(user, "published "):
		return wordMinimal
	case strings.Contains(user, "removed "):
		return wordDebilitating
	case strings.Contains(system, study5DefinitionsFedRAMP):
		return wordDisruptive
	default:
		return wordNarrow
	}
}

// study5Script answers with the word of the arm, except for two personas.
// The persona mission on s2 gives two replies that are not valid before its
// first valid one. The persona redteam on s3 gives three replies that are
// not valid, so its first reply has no level, then narrow and disruptive,
// so its label is the higher of the two.
func study5Script(system, user string, call int) string {
	switch {
	case strings.HasPrefix(system, study5PersonaMission) && strings.Contains(user, " s2\n") && call <= 2:
		return []string{"narrow because\nwords", "\nnarrow"}[call-1]
	case strings.HasPrefix(system, study5PersonaRedteam) && strings.Contains(user, " s3\n"):
		switch {
		case call <= 3:
			return "severe\nnot a level"
		case call == 4:
			return "**narrow**\nreason"
		default:
			return "Disruptive.\nreason"
		}
	}
	return study5ArmWord(system, user) + "\nreason"
}

// study5Clock returns a clock that moves one second on each reading.
func study5Clock() func() time.Time {
	at := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	return func() time.Time {
		at = at.Add(time.Second)
		return at
	}
}

// study5WriteEntries writes rows as the entries file of dir.
func study5WriteEntries(t *testing.T, dir string, rows []study5SheetRow) {
	t.Helper()
	b, err := study5RenderEntries(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, study5EntriesFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// study5TestRows writes the entries of three synthetic findings, s1 to s3,
// into a new temporary directory and returns the directory and the rows as
// the loader reads them.
func study5TestRows(t *testing.T) (string, []study5SheetRow) {
	t.Helper()
	dir := t.TempDir()
	var rows []study5SheetRow
	for _, id := range []string{"s1", "s2", "s3"} {
		rows = append(rows, study5SheetRow{
			ID: id, Set: setGolden, Terms: []string{},
			Published: study5NewEntry("published "+id, "context"),
			Study:     study5NewEntry("study "+id, "context"),
			Removed:   study5NewEntry("removed "+id, "context"),
		})
	}
	study5WriteEntries(t, dir, rows)
	got, err := study5ReadPanelEntries(dir, len(rows))
	if err != nil {
		t.Fatal(err)
	}
	return dir, got
}

// study5RunIn runs the panel over rows in dir with the sender and the clock,
// under the default token limits.
func study5RunIn(dir string, rows []study5SheetRow, s study5Sender, now func() time.Time, parallel int) error {
	r := &study5Run{
		dir: dir, rows: rows, sender: s, now: now, parallel: parallel,
		maxInput: study5DefaultMaxTokens, maxOutput: study5DefaultMaxTokens,
	}
	return r.run(context.Background())
}

// study5ReadJournal reads the journal of dir. Each line must hold exactly
// the fifteen keys of a record.
func study5ReadJournal(t *testing.T, dir string) []study5Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, study5RepliesFile))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"arm", "at", "attempt", "entry", "id", "input", "level", "model", "output", "persona", "prompt",
		"reply", "sender", "stop", "text"}
	var recs []study5Record
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		var keys map[string]json.RawMessage
		var rec study5Record
		if err := json.Unmarshal([]byte(line), &keys); err != nil {
			t.Fatalf("journal line %d: %v", i+1, err)
		}
		got := make([]string, 0, len(keys))
		for k := range keys {
			got = append(got, k)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("journal line %d holds the keys %v, want %v", i+1, got, want)
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("journal line %d: %v", i+1, err)
		}
		recs = append(recs, rec)
	}
	return recs
}

// study5WantRatings returns the labels file the script gives for an arm:
// the word of the arm for every persona and finding, except disruptive for
// the persona redteam on s3. It is written by hand, so it pins the two-space
// indent and the final newline.
func study5WantRatings(word string) string {
	var b strings.Builder
	b.WriteString("{\n")
	personas := []string{"3pao", "mission", "pmo", "redteam"}
	for i, persona := range personas {
		fmt.Fprintf(&b, "  %q: {\n", persona)
		for k, id := range []string{"s1", "s2", "s3"} {
			w, sep := word, ","
			if persona == "redteam" && id == "s3" {
				w = wordDisruptive
			}
			if k == 2 {
				sep = ""
			}
			fmt.Fprintf(&b, "    %q: %q%s\n", id, w, sep)
		}
		if i == len(personas)-1 {
			b.WriteString("  }\n")
		} else {
			b.WriteString("  },\n")
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// study5ArmWords are the words of the script by arm number.
var study5ArmWords = map[int]string{1: wordMinimal, 2: wordNarrow, 3: wordDisruptive, 4: wordDebilitating}

// study5ReadFiles reads the outputs of a run in dir, by name. An absent
// file has no entry.
func study5ReadFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	names := []string{study5ConfigurationFile, study5RepliesFile}
	for _, arm := range study5Arms {
		names = append(names, arm.ratings)
	}
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		out[name] = b
	}
	return out
}

// TestStudy5PanelRun runs the panel over three synthetic findings and holds
// the retries, the journal, the labels files and the configuration file to
// the script.
func TestStudy5PanelRun(t *testing.T) {
	dir, rows := study5TestRows(t)
	f := &study5Fake{version: "v1", answer: study5Script}
	if err := study5RunIn(dir, rows, f, study5Clock(), 1); err != nil {
		t.Fatal(err)
	}
	study5NoLock(t, dir, "a complete run")
	// 36 replies per arm, and two repeats each for mission on s2 and
	// redteam on s3.
	if f.sent != 160 {
		t.Errorf("%d requests were sent, want 160", f.sent)
	}
	recs := study5ReadJournal(t, dir)
	if len(recs) != 160 {
		t.Fatalf("the journal holds %d records, want 160", len(recs))
	}
	levels := map[study5ReplyKey][]string{}
	for _, rec := range recs {
		levels[rec.key()] = append(levels[rec.key()], rec.Level)
		if rec.Model != "v1" {
			t.Errorf("a record names the model %q, want v1", rec.Model)
		}
	}
	for key, ls := range levels {
		if len(ls) > study5Attempts {
			t.Errorf("%+v was sent %d times, want at most %d", key, len(ls), study5Attempts)
		}
	}
	for _, arm := range study5Arms {
		word := study5ArmWords[arm.n]
		checks := map[study5ReplyKey][]string{
			{arm: arm.n, persona: study5RaterMission, id: "s2", reply: 1}: {"", "", word},
			{arm: arm.n, persona: study5RaterMission, id: "s2", reply: 2}: {word},
			{arm: arm.n, persona: study5RaterRedTeam, id: "s3", reply: 1}: {"", "", ""},
			{arm: arm.n, persona: study5RaterRedTeam, id: "s3", reply: 2}: {wordNarrow},
			{arm: arm.n, persona: study5RaterRedTeam, id: "s3", reply: 3}: {wordDisruptive},
		}
		for key, want := range checks {
			if !slices.Equal(levels[key], want) {
				t.Errorf("%+v has the levels %q, want %q", key, levels[key], want)
			}
		}
		b, err := os.ReadFile(filepath.Join(dir, arm.ratings))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := string(b), study5WantRatings(word); got != want {
			t.Errorf("%s is\n%s\nwant\n%s", arm.ratings, got, want)
		}
	}
	if recs[0].At != "2026-12-10T09:00:01Z" || recs[159].At != "2026-12-10T09:02:40Z" {
		t.Errorf("the journal runs from %s to %s, want the clock of the run", recs[0].At, recs[159].At)
	}

	b, err := os.ReadFile(filepath.Join(dir, study5ConfigurationFile))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var cfg study5Configuration
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	// Every record names the digest of the three fields of the description
	// in the configuration, joined with a line feed.
	sender := study5Digest(cfg.Developer + "\n" + cfg.Model + "\n" + cfg.Sampling)
	for i, rec := range recs {
		if rec.Sender != sender {
			t.Fatalf("record %d names the sender description %q, want %q, the digest of the configuration", i+1, rec.Sender, sender)
		}
	}
	want := study5Configuration{
		Developer: "Example Labs", Model: "example", Version: "v1", Sampling: "the default settings",
		Fresh: true, Visible: study5Visible, Started: "2026-12-10T09:00:01Z", Finished: "2026-12-10T09:02:40Z",
		Replies: 160, Invalid: 20, Stopped: []int{},
	}
	for _, arm := range study5Arms {
		for _, persona := range study5RaterNames {
			want.Prompts = append(want.Prompts, study5Prompt{Arm: arm.n, Persona: persona, System: study5SystemPrompt(arm, persona)})
		}
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("the configuration is %+v, want %+v", cfg, want)
	}
	if !bytes.Contains(b, []byte("\n  \"stopped\": [],\n")) || !bytes.HasSuffix(b, []byte("}\n")) {
		t.Error("the configuration does not list an empty stopped set or does not end on a newline")
	}
}

// TestStudy5PanelArmStop holds an arm with a persona and a finding that
// give no valid reply to a stop of that arm only: the other arms complete,
// the stopped arm writes no labels and sends nothing more, the error names
// the arm, the persona and the finding, and a resume sends nothing.
func TestStudy5PanelArmStop(t *testing.T) {
	dir, rows := study5TestRows(t)
	answer := func(system, user string, call int) string {
		if strings.HasPrefix(system, study5PersonaPmo) && user == rows[1].Study.Message &&
			!strings.Contains(system, study5DefinitionsFedRAMP) {
			return "unsure\nno level"
		}
		return study5Script(system, user, call)
	}
	f := &study5Fake{version: "v1", answer: answer}
	clock := study5Clock()
	err := study5RunIn(dir, rows, f, clock, 1)
	var stop *study5ArmStop
	if !errors.As(err, &stop) || stop.arm != 2 || stop.persona != study5RaterProgramOff || stop.id != "s2" {
		t.Fatalf("the run returned %v, want the stop of arm 2 at the persona pmo and s2", err)
	}
	study5NoLock(t, dir, "an arm stop")
	for _, want := range []string{"arm 2", "persona pmo", "finding s2"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error %q does not name %q", err, want)
		}
	}
	// Arm 2 sends 12 for s1, then 3, 5, 3 and 9 for the four personas of
	// s2, and nothing for s3. The other arms send 40 each.
	if f.sent != 152 {
		t.Errorf("%d requests were sent, want 152", f.sent)
	}
	for _, persona := range study5RaterNames {
		if n := f.calls[study5SystemPrompt(study5Arms[1], persona)+"|"+rows[2].Study.Message]; n != 0 {
			t.Errorf("arm 2 sent %d requests for s3 and the persona %s after its stop", n, persona)
		}
	}
	files := study5ReadFiles(t, dir)
	for _, arm := range study5Arms {
		if _, ok := files[arm.ratings]; ok != (arm.n != 2) {
			t.Errorf("arm %d: labels file present %v, want %v", arm.n, ok, arm.n != 2)
		}
	}
	var cfg study5Configuration
	if err := json.Unmarshal(files[study5ConfigurationFile], &cfg); err != nil || !slices.Equal(cfg.Stopped, []int{2}) {
		t.Errorf("the configuration lists the stopped arms %v (%v), want [2]", cfg.Stopped, err)
	}

	err = study5RunIn(dir, rows, f, clock, 1)
	if !errors.As(err, &stop) || stop.arm != 2 {
		t.Errorf("the resume returned %v, want the stop of arm 2", err)
	}
	if f.sent != 152 {
		t.Errorf("the resume sent %d requests, want none", f.sent-152)
	}
	if again := study5ReadFiles(t, dir); !reflect.DeepEqual(again, files) {
		t.Error("the resume changed an output or the journal")
	}
}

// TestStudy5PanelResume stops a run on a transport failure inside the
// repeats of one reply, resumes it, and holds the result to a run with no
// failure: the same journal and outputs, and no request sent twice.
func TestStudy5PanelResume(t *testing.T) {
	refDir, refRows := study5TestRows(t)
	if err := study5RunIn(refDir, refRows, &study5Fake{version: "v1", answer: study5Script}, study5Clock(), 1); err != nil {
		t.Fatal(err)
	}
	dir, rows := study5TestRows(t)
	f := &study5Fake{version: "v1", answer: study5Script, failAt: 17}
	clock := study5Clock()
	if err := study5RunIn(dir, rows, f, clock, 1); !errors.Is(err, errStudy5Transport) {
		t.Fatalf("the run returned %v, want the transport failure", err)
	}
	study5NoLock(t, dir, "a transport failure")
	if n := len(study5ReadJournal(t, dir)); n != 16 {
		t.Errorf("the journal holds %d records after the failure, want 16", n)
	}
	if got := study5ReadFiles(t, dir); len(got) != 1 {
		t.Errorf("the failed run left %d files beside the journal, want none", len(got)-1)
	}
	f.failAt = 0
	if err := study5RunIn(dir, rows, f, clock, 1); err != nil {
		t.Fatal(err)
	}
	if f.sent != 160 {
		t.Errorf("the two runs sent %d requests, want 160", f.sent)
	}
	if got, want := study5ReadFiles(t, dir), study5ReadFiles(t, refDir); !reflect.DeepEqual(got, want) {
		t.Error("the resumed run differs from a run with no failure")
	}
}

// study5ChangedRequest is the sentence of the refusal of a record whose
// request is not the request that the current code and entries give.
const study5ChangedRequest = "The entries or the prompts changed after the record was written"

// TestStudy5PanelResumeAfterChangedEntry changes the entry of arms 2 and 3
// of the first, a middle and the last finding after a complete run. A
// resume is refused, sends nothing, and the error names the first record of
// that finding in arm 2 and the entry digest.
func TestStudy5PanelResumeAfterChangedEntry(t *testing.T) {
	for k := 0; k < 3; k++ {
		dir, rows := study5TestRows(t)
		f := &study5Fake{version: "v1", answer: study5Script}
		clock := study5Clock()
		if err := study5RunIn(dir, rows, f, clock, 1); err != nil {
			t.Fatal(err)
		}
		changed := slices.Clone(rows)
		changed[k].Study = study5NewEntry("study changed "+rows[k].ID, "context")
		study5WriteEntries(t, dir, changed)
		err := study5RunIn(dir, changed, f, clock, 1)
		want := fmt.Sprintf("arm 2, persona %s, finding %s: the record names the entry digest", study5RaterNames[0], rows[k].ID)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), study5ChangedRequest) {
			t.Errorf("finding %d: the resume returned %v, want an error that holds %q", k+1, err, want)
		}
		if f.sent != 160 {
			t.Errorf("finding %d: the resume sent %d requests, want none", k+1, f.sent-160)
		}
	}
}

// TestStudy5PanelResumeAfterChangedPrompt writes, after a complete run, the
// digest of another system prompt into the first record of the first, a
// middle and the last finding, which is the journal that a change of a
// prompt constant leaves. A resume is refused, sends nothing, and the error
// names that record and the prompt digest.
func TestStudy5PanelResumeAfterChangedPrompt(t *testing.T) {
	for k := 0; k < 3; k++ {
		dir, rows := study5TestRows(t)
		f := &study5Fake{version: "v1", answer: study5Script}
		clock := study5Clock()
		if err := study5RunIn(dir, rows, f, clock, 1); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		var first study5Record
		for _, rec := range study5ReadJournal(t, dir) {
			if rec.ID == rows[k].ID && first.ID == "" {
				rec.Prompt = study5Digest("another prompt")
				first = rec
			}
			if err := enc.Encode(rec); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, study5RepliesFile), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		err := study5RunIn(dir, rows, f, clock, 1)
		want := fmt.Sprintf("arm %d, persona %s, finding %s: the record names the prompt digest", first.Arm, first.Persona, first.ID)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), study5ChangedRequest) {
			t.Errorf("finding %d: the resume returned %v, want an error that holds %q", k+1, err, want)
		}
		if f.sent != 160 {
			t.Errorf("finding %d: the resume sent %d requests, want none", k+1, f.sent-160)
		}
	}
}

// TestStudy5PanelCanceledRun checks that a run whose context is canceled
// before any request returns the cancellation, sends nothing and writes no
// output, so a later run is not refused over a configuration file of an
// incomplete run.
func TestStudy5PanelCanceledRun(t *testing.T) {
	dir, rows := study5TestRows(t)
	f := &study5Fake{version: "v1", answer: study5Script}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &study5Run{
		dir: dir, rows: rows, sender: f, now: study5Clock(), parallel: 2,
		maxInput: study5DefaultMaxTokens, maxOutput: study5DefaultMaxTokens,
	}
	if err := r.run(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("the run returned %v, want the cancellation", err)
	}
	if f.sent != 0 {
		t.Errorf("the canceled run sent %d requests, want none", f.sent)
	}
	got := study5ReadFiles(t, dir)
	delete(got, study5RepliesFile)
	if len(got) != 0 {
		t.Errorf("the canceled run wrote %d output files, want none", len(got))
	}
	if err := study5RunIn(dir, rows, f, study5Clock(), 1); err != nil {
		t.Errorf("the run after the canceled run returned %v, want no error", err)
	}
}

// TestStudy5PanelDigest pins the form of a digest of the journal: the first
// eight bytes of the SHA-256 of the text, each half byte written as one
// letter from a to p. The SHA-256 of the empty text opens with e3b0c442
// 98fc1c14.
func TestStudy5PanelDigest(t *testing.T) {
	if got, want := study5Digest(""), "odlameecjipmbmbe"; got != want {
		t.Errorf("the digest of the empty text is %q, want %q", got, want)
	}
	for _, text := range []string{"a", study5Persona3pao, "published s1\ncontext"} {
		if d := study5Digest(text); len(d) != study5DigestLen || strings.Trim(d, "abcdefghijklmnop") != "" {
			t.Errorf("the digest %q of %q is not %d letters from a to p", d, text, study5DigestLen)
		}
	}
}

// study5NoLock fails the test when a run left its lock in dir.
func study5NoLock(t *testing.T, dir, after string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, study5LockFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the lock %s is left after %s (%v), want it removed", study5LockFile, after, err)
	}
}

// TestStudy5PanelLock holds a run beside the lock of another run to a
// refusal that names the lock, sends nothing, opens no journal and leaves
// the lock as it is.
func TestStudy5PanelLock(t *testing.T) {
	dir, rows := study5TestRows(t)
	lock := filepath.Join(dir, study5LockFile)
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &study5Fake{version: "v1", answer: study5Script}
	err := study5RunIn(dir, rows, f, study5Clock(), 1)
	if err == nil || !strings.Contains(err.Error(), lock) || !strings.Contains(err.Error(), "remove it only when no run is active") {
		t.Errorf("the run beside a lock returned %v, want the refusal that names %s", err, lock)
	}
	if f.sent != 0 {
		t.Errorf("the run beside a lock sent %d requests, want none", f.sent)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Errorf("the refused run removed the lock of another run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, study5RepliesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused run opened the journal: %v", err)
	}
}

// study5HeldFake answers every request with the word of its arm, except in
// arm 1 for the finding whose published entry is user. There the persona
// whose system prompt is stopper gives no valid reply, which stops the arm,
// and the first request of the persona whose system prompt is held stays in
// flight while that happens. The held request returns the error of its
// context when that context is canceled, and otherwise a valid reply 200
// milliseconds after the last attempt of the stopper, which leaves the stop
// the time to cancel the arm.
type study5HeldFake struct {
	user, stopper, held string
	entered, release    chan struct{}
	mu                  sync.Mutex
	stops               int
	holding             bool
}

// Describe returns a fixed description.
func (f *study5HeldFake) Describe(context.Context) (study5Model, error) {
	return study5Model{Developer: "Example Labs", Name: "example", Sampling: "the default settings"}, nil
}

// Send answers one request. The stopper waits until the held request is in
// flight before its first answer.
func (f *study5HeldFake) Send(ctx context.Context, system, user string) (study5Reply, error) {
	text := study5ArmWord(system, user) + "\nreason"
	if user == f.user && system == f.stopper {
		<-f.entered
		f.mu.Lock()
		f.stops++
		if f.stops == study5Replies*study5Attempts {
			time.AfterFunc(200*time.Millisecond, func() { close(f.release) })
		}
		f.mu.Unlock()
		text = "unsure\nno level"
	}
	if user == f.user && system == f.held {
		f.mu.Lock()
		first := !f.holding
		f.holding = true
		f.mu.Unlock()
		if first {
			close(f.entered)
			select {
			case <-ctx.Done():
				return study5Reply{}, ctx.Err()
			case <-f.release:
			}
		}
	}
	return study5Reply{Text: text, Model: "v1", Stop: "end", Input: 1, Output: 1}, nil
}

// TestStudy5PanelInFlightRecorded holds a request that is in flight when
// another worker stops its arm to a record in the journal. The stop cancels
// the arm, and the request finishes under a context that the cancel does
// not reach.
func TestStudy5PanelInFlightRecorded(t *testing.T) {
	dir, rows := study5TestRows(t)
	f := &study5HeldFake{
		user:    rows[0].Published.Message,
		stopper: study5SystemPrompt(study5Arms[0], study5RaterNames[0]),
		held:    study5SystemPrompt(study5Arms[0], study5RaterNames[1]),
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	err := study5RunIn(dir, rows, f, study5Clock(), 2)
	var stop *study5ArmStop
	if !errors.As(err, &stop) || stop.arm != 1 || stop.persona != study5RaterNames[0] {
		t.Fatalf("the run returned %v, want the stop of arm 1 at the persona %s", err, study5RaterNames[0])
	}
	want := study5ReplyKey{arm: 1, persona: study5RaterNames[1], id: rows[0].ID, reply: 1}
	for _, rec := range study5ReadJournal(t, dir) {
		if rec.key() == want && rec.Attempt == 1 && rec.Level == wordMinimal {
			return
		}
	}
	t.Errorf("the journal holds no record of %+v, the request in flight when the arm stopped", want)
}

// study5Arm1Sentence is the sentence of study5Visible that states what the
// entry of arm 1 shows.
const study5Arm1Sentence = "The entry of arm 1 is the row of the published sheet of the labeled set, which shows the CVSS base " +
	"score, the exposure tier and the exploitability signals of the finding."

// TestStudy5PanelVisible holds the statement of what each request held to
// the committed entries. It states that the entry of arm 1 shows the CVSS
// base score exactly when an arm 1 message of the committed entries names
// CVSS, and no context part of an entry of arms 2, 3 and 4 opens with CVSS.
func TestStudy5PanelVisible(t *testing.T) {
	rows, err := study5ReadPanelEntries(study5SheetDataDir, study5FindingCount)
	if err != nil {
		t.Fatal(err)
	}
	cvss := false
	for _, row := range rows {
		cvss = cvss || strings.Contains(row.Published.Message, "CVSS")
		for _, e := range []study5Entry{row.Study, row.Removed} {
			for _, part := range strings.Split(e.Context, study5PartSep) {
				if strings.HasPrefix(part, "CVSS") {
					t.Errorf("the finding %s has the context part %q in an entry of arms 2 to 4", row.ID, part)
				}
			}
		}
	}
	if got := strings.Contains(study5Visible, study5Arm1Sentence); got != cvss {
		t.Errorf("study5Visible states that the entry of arm 1 shows the CVSS base score: %v; an arm 1 message names CVSS: %v",
			got, cvss)
	}
}

// TestStudy5PanelOutputsRefuseIncompleteArm checks that no output is
// rendered while an arm is neither complete nor stopped.
func TestStudy5PanelOutputsRefuseIncompleteArm(t *testing.T) {
	_, rows := study5TestRows(t)
	if _, err := study5Outputs(rows, newStudy5Journal(rows), study5Model{}, nil); err == nil ||
		!strings.Contains(err.Error(), "neither complete nor stopped") {
		t.Errorf("study5Outputs over an empty journal returned %v, want the refusal of an incomplete arm", err)
	}
}

// TestStudy5PanelModelMismatch holds a response that names another model
// version than the journal to an error, with no record written.
func TestStudy5PanelModelMismatch(t *testing.T) {
	dir, rows := study5TestRows(t)
	f := &study5Fake{version: "v1", answer: study5Script, failAt: 17}
	clock := study5Clock()
	if err := study5RunIn(dir, rows, f, clock, 1); !errors.Is(err, errStudy5Transport) {
		t.Fatalf("the run returned %v, want the transport failure", err)
	}
	f.failAt, f.version = 0, "v2"
	err := study5RunIn(dir, rows, f, clock, 1)
	if err == nil || !strings.Contains(err.Error(), "One model version labels all four arms") {
		t.Errorf("the run returned %v, want the refusal of a second model version", err)
	}
	if n := len(study5ReadJournal(t, dir)); n != 16 {
		t.Errorf("the journal holds %d records, want 16", n)
	}
}

// study5ChangedDescription is the sentence of the refusal of a resume whose
// sender command describes another developer, model or sampling.
const study5ChangedDescription = "the description of the sender command changed after records were written"

// TestStudy5PanelResumeAfterChangedDescription stops a run on a transport
// failure and resumes it with a sender whose sampling sentence changed. The
// resume is refused before its first request: it sends nothing, and the
// journal and the data directory stay as they were.
func TestStudy5PanelResumeAfterChangedDescription(t *testing.T) {
	dir, rows := study5TestRows(t)
	f := &study5Fake{version: "v1", answer: study5Script, failAt: 17}
	clock := study5Clock()
	if err := study5RunIn(dir, rows, f, clock, 1); !errors.Is(err, errStudy5Transport) {
		t.Fatalf("the run returned %v, want the transport failure", err)
	}
	before := study5ReadFiles(t, dir)
	f.failAt, f.sampling = 0, "a temperature of 0.5"
	err := study5RunIn(dir, rows, f, clock, 1)
	if err == nil || !strings.Contains(err.Error(), study5ChangedDescription) ||
		!strings.Contains(err.Error(), "One description covers all records") {
		t.Errorf("the resume returned %v, want the refusal of a changed description", err)
	}
	if f.sent != 16 {
		t.Errorf("the resume sent %d requests, want none", f.sent-16)
	}
	if after := study5ReadFiles(t, dir); !reflect.DeepEqual(after, before) {
		t.Error("the refused resume changed the journal or wrote an output")
	}
	study5NoLock(t, dir, "a refused description")
}

// TestStudy5PanelJournalOtherSender holds the journal loader to the refusal
// of one record of another sender description, at the first, a middle and
// the last record. A first record of another description differs from the
// second, so the refusal names the second line.
func TestStudy5PanelJournalOtherSender(t *testing.T) {
	_, rows := study5TestRows(t)
	dig := newStudy5Journal(rows)
	sender := study5FakeModel.digest()
	recs := []study5Record{}
	for _, persona := range study5RaterNames {
		recs = append(recs, study5Record{
			Arm: 1, Persona: persona, ID: "s1", Reply: 1, Attempt: 1,
			Prompt: dig.prompts[study5ArmKey{1, persona}], Entry: dig.entries[study5ArmKey{1, "s1"}],
			At: "2026-12-10T09:00:01Z", Model: "v1", Sender: sender, Text: "narrow", Level: wordNarrow,
		})
	}
	other := study5Model{Developer: "Example Labs", Name: "example", Sampling: "a temperature of 0.5"}.digest()
	for _, c := range []struct{ at, line int }{{0, 2}, {2, 3}, {len(recs) - 1, len(recs)}} {
		var b bytes.Buffer
		for i, rec := range recs {
			if i == c.at {
				rec.Sender = other
			}
			line, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			b.Write(append(line, '\n'))
		}
		path := filepath.Join(t.TempDir(), study5RepliesFile)
		if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := study5LoadJournal(path, rows)
		want := fmt.Sprintf("line %d: ", c.line)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "One description covers all records") {
			t.Errorf("another sender description at record %d: the loader returned %v, want the refusal at %q", c.at+1, err, want)
		}
	}
}

// TestStudy5PanelOutputNotReplaced holds a rerun over a complete journal to
// no request and no change, and a labels file with other bytes to an error
// that leaves it as it is.
func TestStudy5PanelOutputNotReplaced(t *testing.T) {
	dir, rows := study5TestRows(t)
	f := &study5Fake{version: "v1", answer: study5Script}
	clock := study5Clock()
	if err := study5RunIn(dir, rows, f, clock, 1); err != nil {
		t.Fatal(err)
	}
	if err := study5RunIn(dir, rows, f, clock, 1); err != nil || f.sent != 160 {
		t.Fatalf("a rerun returned %v and sent %d requests in all, want no error and 160", err, f.sent)
	}
	path := filepath.Join(dir, study5Arms[0].ratings)
	changed := []byte("{}\n")
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	err := study5RunIn(dir, rows, f, clock, 1)
	if err == nil || !strings.Contains(err.Error(), study5Arms[0].ratings) || !strings.Contains(err.Error(), "not replaced") {
		t.Errorf("the run returned %v, want the refusal to replace %s", err, study5Arms[0].ratings)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, changed) {
		t.Errorf("%s was replaced: %q, %v", path, b, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("the run left the temporary file %s", e.Name())
		}
	}
}

// TestStudy5PanelParallel runs the panel with four workers under the race
// detector and holds its outputs equal to a run with one worker. The fake
// holds each request in flight, so the workers overlap.
func TestStudy5PanelParallel(t *testing.T) {
	oneDir, oneRows := study5TestRows(t)
	if err := study5RunIn(oneDir, oneRows, &study5Fake{version: "v1", answer: study5Script}, study5Clock(), 1); err != nil {
		t.Fatal(err)
	}
	dir, rows := study5TestRows(t)
	f := &study5Fake{version: "v1", answer: study5Script, delay: time.Millisecond}
	if err := study5RunIn(dir, rows, f, study5Clock(), 4); err != nil {
		t.Fatal(err)
	}
	if f.maxInFlight < 2 {
		t.Errorf("at most %d requests were in flight with four workers, want 2 or more", f.maxInFlight)
	}
	got, want := study5ReadFiles(t, dir), study5ReadFiles(t, oneDir)
	for name, b := range want {
		if name != study5RepliesFile && !bytes.Equal(got[name], b) {
			t.Errorf("%s differs between four workers and one", name)
		}
	}
	if n := len(study5ReadJournal(t, dir)); n != 160 || f.sent != 160 {
		t.Errorf("four workers wrote %d records and sent %d requests, want 160 and 160", n, f.sent)
	}
}

// TestStudy5PanelJournalRefusals holds the journal loader to each refusal:
// it loads a valid journal, and refuses each record that cannot follow it.
func TestStudy5PanelJournalRefusals(t *testing.T) {
	_, rows := study5TestRows(t)
	dig := newStudy5Journal(rows)
	rec := func(arm int, persona, id string, reply, attempt int, text, level string) study5Record {
		return study5Record{
			Arm: arm, Persona: persona, ID: id, Reply: reply, Attempt: attempt,
			Prompt: dig.prompts[study5ArmKey{arm, persona}], Entry: dig.entries[study5ArmKey{arm, id}],
			At: "2026-12-10T09:00:01Z", Model: "v1", Sender: study5FakeModel.digest(), Text: text, Level: level,
		}
	}
	base := []study5Record{
		rec(1, "3pao", "s1", 1, 1, "maybe", ""),
		rec(1, "3pao", "s1", 1, 2, "narrow\nreason", wordNarrow),
		rec(1, "mission", "s1", 1, 1, "minimal", wordMinimal),
	}
	lines := func(recs []study5Record) string {
		var b strings.Builder
		for _, r := range recs {
			line, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			b.Write(append(line, '\n'))
		}
		return b.String()
	}
	load := func(text string) (*study5Journal, error) {
		path := filepath.Join(t.TempDir(), study5RepliesFile)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return study5LoadJournal(path, rows)
	}
	j, err := load(lines(base))
	if err != nil {
		t.Fatalf("the valid journal was refused: %v", err)
	}
	if st := j.replies[study5ReplyKey{arm: 1, persona: "3pao", id: "s1", reply: 1}]; st != (study5ReplyState{attempts: 2, rank: 1, valid: true}) {
		t.Errorf("the state of the first reply is %+v, want two attempts and the level narrow", st)
	}
	other := rec(1, "pmo", "s1", 1, 1, "narrow", wordNarrow)
	other.Model = "v2"
	none := rec(1, "pmo", "s1", 1, 1, "narrow", wordNarrow)
	none.Model = ""
	noSender := rec(1, "pmo", "s1", 1, 1, "narrow", wordNarrow)
	noSender.Sender = ""
	negative := rec(1, "pmo", "s1", 1, 1, "narrow", wordNarrow)
	negative.Output = -1
	otherPrompt := rec(1, "pmo", "s1", 1, 1, "narrow", wordNarrow)
	otherPrompt.Prompt = study5Digest("another prompt")
	otherEntry := rec(1, "pmo", "s1", 1, 1, "narrow", wordNarrow)
	otherEntry.Entry = dig.entries[study5ArmKey{2, "s1"}]
	unterminated := study5RepliesFile + " does not end in a line feed, so its last record is incomplete or unterminated"
	cases := []struct {
		name, line, want string
	}{
		{"an unknown arm", lines([]study5Record{rec(5, "pmo", "s1", 1, 1, "narrow", wordNarrow)}), "unknown arm 5"},
		{"an unknown persona", lines([]study5Record{rec(1, "auditor", "s1", 1, 1, "narrow", wordNarrow)}), "unknown persona"},
		{"an unknown id", lines([]study5Record{rec(1, "pmo", "s9", 1, 1, "narrow", wordNarrow)}), "unknown finding"},
		{"a reply below 1", lines([]study5Record{rec(1, "pmo", "s1", 0, 1, "narrow", wordNarrow)}), "the reply 0"},
		{"a reply above 3", lines([]study5Record{rec(1, "pmo", "s1", 4, 1, "narrow", wordNarrow)}), "the reply 4"},
		{"an attempt below 1", lines([]study5Record{rec(1, "pmo", "s1", 1, 0, "narrow", wordNarrow)}), "the attempt 0, outside"},
		{"an attempt above 3", lines([]study5Record{rec(1, "pmo", "s1", 1, 4, "narrow", wordNarrow)}), "the attempt 4, outside"},
		{"a repeated attempt", lines([]study5Record{rec(1, "mission", "s1", 1, 1, "minimal", wordMinimal)}), "repeats the attempt 1"},
		{"an attempt after a valid one", lines([]study5Record{rec(1, "3pao", "s1", 1, 3, "narrow", wordNarrow)}), "after a valid attempt"},
		{"a gap in the attempts", lines([]study5Record{rec(1, "pmo", "s1", 1, 2, "narrow", wordNarrow)}), "without a gap"},
		{"a level of another word", lines([]study5Record{rec(1, "pmo", "s1", 1, 1, "narrow", wordMinimal)}), "is not the level"},
		{"a level on a reply that is not valid", lines([]study5Record{rec(1, "pmo", "s1", 1, 1, "narrow because", wordNarrow)}), "is not the level"},
		{"no level on a valid reply", lines([]study5Record{rec(1, "pmo", "s1", 1, 1, "narrow", "")}), "is not the level"},
		// The rule of 9 December 2026 gave a reply in emphasis no level. A
		// journal written under that rule is refused, so it cannot resume.
		{"no level on a reply in emphasis", lines([]study5Record{rec(1, "pmo", "s1", 1, 1, "**narrow**", "")}),
			`the level "" is not the level "narrow" of its text`},
		{"a second model version", lines([]study5Record{other}), "One model version labels all four arms"},
		{"no model version", lines([]study5Record{none}), "names no model version"},
		{"no sender description", lines([]study5Record{noSender}), "names no description of the sender command"},
		{"a negative token count", lines([]study5Record{negative}), "a count that is negative"},
		{"an unknown key", "{\"arm\":1,\"extra\":1}\n", "unknown field"},
		{"two records on one line", strings.TrimSuffix(lines(base[2:]), "\n") + " {}\n", "more than one record"},
		{"an empty line", "\n", "line 4"},
		{"a digest of another prompt", lines([]study5Record{otherPrompt}), "arm 1, persona pmo, finding s1: the record names the prompt digest"},
		{"a digest of another entry", lines([]study5Record{otherEntry}), "arm 1, persona pmo, finding s1: the record names the entry digest"},
		{"a torn last line", `{"arm":1,"persona":"pm`, unterminated},
		{"a last record with no line feed",
			strings.TrimSuffix(lines([]study5Record{rec(1, "pmo", "s1", 1, 1, "narrow", wordNarrow)}), "\n"), unterminated},
	}
	for _, c := range cases {
		_, err := load(lines(base) + c.line)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: the loader returned %v, want an error that holds %q", c.name, err, c.want)
		}
	}
}

// TestStudy5PanelEntriesRefusals holds the entries loader to its refusals:
// a row count other than the one asked for, a repeated id, and a message
// that is not the entry of its narrative and context.
func TestStudy5PanelEntriesRefusals(t *testing.T) {
	dir, rows := study5TestRows(t)
	if _, err := study5ReadPanelEntries(dir, len(rows)+1); err == nil || !strings.Contains(err.Error(), "holds 3 findings, want 4") {
		t.Errorf("a count of 4 was not refused: %v", err)
	}
	const breaks = "a narrative or a context that holds a line feed or a carriage return"
	edits := []struct {
		name string
		edit func(rows []study5SheetRow)
		want string
	}{
		{"a repeated id", func(rows []study5SheetRow) { rows[2].ID = rows[0].ID }, "empty or repeated"},
		{"an empty id", func(rows []study5SheetRow) { rows[1].ID = "" }, "empty or repeated"},
		{"an edited message", func(rows []study5SheetRow) { rows[1].Removed.Message += " more" }, "not the entry"},
		{"an empty message", func(rows []study5SheetRow) { rows[2].Published = study5Entry{} }, "not the entry"},
		{"a line feed in a narrative", func(rows []study5SheetRow) { rows[0].Study = study5NewEntry("study\ns1", "context") }, breaks},
		{"a line feed in a context", func(rows []study5SheetRow) { rows[1].Published = study5NewEntry("published s2", "con\ntext") }, breaks},
		{"a carriage return in a narrative", func(rows []study5SheetRow) { rows[1].Study = study5NewEntry("study\rs2", "context") }, breaks},
		{"a carriage return in a context", func(rows []study5SheetRow) { rows[2].Removed = study5NewEntry("removed s3", "con\rtext") }, breaks},
	}
	for _, e := range edits {
		bad := slices.Clone(rows)
		e.edit(bad)
		study5WriteEntries(t, dir, bad)
		if _, err := study5ReadPanelEntries(dir, len(rows)); err == nil || !strings.Contains(err.Error(), e.want) {
			t.Errorf("%s: the loader returned %v, want an error that holds %q", e.name, err, e.want)
		}
	}
}
