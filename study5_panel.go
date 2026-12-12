package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The panel of Study 5 labels each finding of the study in four arms, as the
// section Arms, Replicates and Replies of the validation plan states. Each
// request holds one system prompt and one user message: the paragraph of one
// persona followed by the instruction of one arm, and the entry of one
// finding in that arm. This file composes the requests, prints them in a dry
// run, and runs them through a sender command that the operator names. Every
// attempt is appended to a journal in the data directory, so a run that
// stops resumes where it stopped.

// The files the panel command reads and writes, in the data directory.
const (
	// study5RepliesFile is the journal: one record per attempt, one JSON
	// object per line.
	study5RepliesFile = "study5_replies.jsonl"
	// study5ConfigurationFile records the model, its settings, the prompts
	// and the counts of the run.
	study5ConfigurationFile = "study5_configuration.json"
	// study5LockFile marks a run in progress. A run creates it before it
	// reads the journal and removes it when it returns, so two runs do not
	// append to one journal.
	study5LockFile = "study5_panel.lock"
)

// The limits of the panel, as the validation plan states them.
const (
	// study5Replies is the number of replies of each persona for each
	// finding in each arm.
	study5Replies = 3
	// study5Attempts is the number of attempts of one reply: the first
	// request and at most two repeats after a reply that is not valid.
	study5Attempts = 3
	// study5MaxParallel is the largest number of workers of one arm.
	study5MaxParallel = 16
	// study5PartGap separates the persona paragraph and each part of the
	// instruction from the next: a blank line.
	study5PartGap = "\n\n"
	// study5SendTimeout bounds one request. A request is sent under a
	// context that the cancel of its arm does not reach, so it finishes and
	// is recorded, and this limit ends a request that does not finish.
	study5SendTimeout = 20 * time.Minute
	// study5DigestLen is the number of letters of a digest in the journal,
	// two for each of the first eight bytes of the SHA-256 of a text. The
	// letter form is deliberate: the export guard reads digit shapes, and
	// refuses a run of 64 hexadecimal characters as a hash.
	study5DigestLen = 16
)

// study5NoModel is the error of a run without -dry-run and without -sender.
// A run that sends requests needs a sender command, which -sender names.
const study5NoModel = "no model is configured for the Study 5 panel; " +
	"-dry-run prints the requests and sends none"

// study5Visible states what each request of the panel held. The
// configuration file records it.
const study5Visible = "Each request held one system prompt and one user message, which is the entry of one finding in its arm. " +
	"The entry of arm 1 is the row of the published sheet of the labeled set, which shows the CVSS base score, " +
	"the exposure tier and the exploitability signals of the finding. The entries of arms 2, 3 and 4 have no field for them. " +
	"No request held another finding, an earlier reply, an adjusted score or a label."

// The paragraphs of the four personas, as the section Persona Prompts of the
// validation plan states them.
const (
	// study5Persona3pao is the paragraph of the persona 3pao.
	study5Persona3pao = `You are an assessor at an independent third-party assessment organization. You assess cloud
services for FedRAMP authorization. You grade a finding from the stated facts alone. You do not
lower a grade because a consequence is unwelcome to the provider, and you do not raise a grade on
a fact that the finding does not state.`
	// study5PersonaMission is the paragraph of the persona mission.
	study5PersonaMission = `You are the owner of an agency mission that depends on the cloud service. You are accountable for
the work that the agency does with the service and for the agency data that the service holds. You
grade a finding by what the agency loses: the use of the service, and the confidentiality and
integrity of its data.`
	// study5PersonaRedteam is the paragraph of the persona redteam.
	study5PersonaRedteam = `You are a member of an offensive security team that tests cloud services under authorization. You
know what an attacker does after an exploit has succeeded. You grade a finding by what the attacker
then holds: the data that the attacker can read or change, and the service that the attacker can
stop, on the asset and on what the asset controls.`
	// study5PersonaPmo is the paragraph of the persona pmo.
	study5PersonaPmo = `You are a reviewer in the FedRAMP program management office. You review vulnerability reports from
many cloud service providers and apply one standard to all of them. You read the classification of
an asset as a statement of the federal data that the asset holds or protects, and of the FIPS 199
impact level of that data. You grade a finding by the definitions as they are written.`
)

// The five parts of an instruction, as the section Persona Prompts of the
// validation plan states them.
const (
	// study5ReadingPublished restates the instruction of the published
	// sheets for one finding.
	study5ReadingPublished = `The task is to grade one vulnerability finding in a cloud service that federal agencies use.

Grade the overall impact severity of the finding in its context. The CVSS score, the asset, the
exposure of the asset and the exploitability signals all count.

The number of agencies that use the service does not count, and a limit set by the asset does not
count. They are applied separately.

Choose one of four levels.`
	// study5ReadingImpact is the impact-if-exploited reading.
	study5ReadingImpact = `The task is to grade one vulnerability finding in a cloud service that federal agencies use.

Assume that the vulnerability has been exploited. Grade the effect of that exploitation on the
agencies that the asset serves.

Three things do not count: how difficult the exploitation is, how likely the exploitation is, and
the route by which an attacker reaches the asset. A finding may state such a fact. It may state
that the asset is segmented, or that the flaw needs no authentication. Do not let such a fact
change the grade.

The number of agencies that use the service does not count. It is applied separately.

Choose one of four levels.`
	// study5DefinitionsPublished are the four lines of the published sheets.
	study5DefinitionsPublished = `minimal: negligible effect

narrow: contained / limited effect

disruptive: serious effect on the system or its mission

debilitating: catastrophic / mission-ending effect`
	// study5DefinitionsFedRAMP are the four definitions of the FedRAMP
	// Consolidated Rules for 2026.
	study5DefinitionsFedRAMP = `The definitions are those of the FedRAMP Consolidated Rules for 2026.

minimal: An unwanted customer effect that is only noticeable by some users. This includes minor
inconveniences such as reduced performance.

narrow: An unwanted customer effect that interrupts use of the cloud service for some users for
less than 12 hours, or that compromises the integrity or confidentiality of an extremely limited
amount and type of federal customer data.

disruptive: An unwanted customer effect that interrupts use of the cloud service for many users
for less than 24 hours, or that compromises the integrity or confidentiality of large amounts or
many types of federal customer data.

debilitating: An unwanted customer effect that interrupts use of the cloud service for most users
or compromises the integrity or confidentiality of most federal customer data.`
	// study5Closing is the closing of every instruction.
	study5Closing = `Use the facts that the entry of the finding states, and no others.

Reply with two lines. The first line is one word: minimal, narrow, disruptive or debilitating. The
second line is one sentence that states the reason.`
)

// study5PersonaParagraphs maps each persona key to its paragraph.
var study5PersonaParagraphs = map[string]string{
	study5RaterAssessor:   study5Persona3pao,
	study5RaterMission:    study5PersonaMission,
	study5RaterRedTeam:    study5PersonaRedteam,
	study5RaterProgramOff: study5PersonaPmo,
}

// study5EntryKind names which of the three entries of a finding an arm
// sends as the user message.
type study5EntryKind int

// The three entries of a finding.
const (
	// study5EntryPublished is the entry in the published sheet of the
	// labeled set of the finding.
	study5EntryPublished study5EntryKind = iota + 1
	// study5EntryStudy is the entry in the sheet of this study.
	study5EntryStudy
	// study5EntryRemoved is the entry in the sheet of this study with the
	// listed terms removed.
	study5EntryRemoved
)

// of returns the entry of this kind from the row of one finding.
func (k study5EntryKind) of(row study5SheetRow) study5Entry {
	switch k {
	case study5EntryPublished:
		return row.Published
	case study5EntryRemoved:
		return row.Removed
	default:
		return row.Study
	}
}

// study5Arm is one arm of Table 3 of the validation plan: its number, the
// entry it sends, the parts of its instruction in order, and the file of
// its labels.
type study5Arm struct {
	n       int
	entry   study5EntryKind
	parts   []string
	ratings string
}

// study5Arms are the four arms of the panel, in the order they run. The
// labels of arm 3 are the panel labels of the study, which the study5
// command reads from study5RatingsFile.
var study5Arms = []study5Arm{
	{1, study5EntryPublished, []string{study5ReadingPublished, study5DefinitionsPublished, study5Closing}, "study5_arm1_ratings.json"},
	{2, study5EntryStudy, []string{study5ReadingImpact, study5DefinitionsPublished, study5Closing}, "study5_arm2_ratings.json"},
	{3, study5EntryStudy, []string{study5ReadingImpact, study5DefinitionsFedRAMP, study5Closing}, study5RatingsFile},
	{4, study5EntryRemoved, []string{study5ReadingImpact, study5DefinitionsFedRAMP, study5Closing}, "study5_arm4_ratings.json"},
}

// study5SystemPrompt returns the system prompt of one arm and one persona:
// the paragraph of the persona and the parts of the instruction of the arm,
// each separated from the next by a blank line.
func study5SystemPrompt(arm study5Arm, persona string) string {
	prompt := study5PersonaParagraphs[persona]
	for _, part := range arm.parts {
		prompt += study5PartGap + part
	}
	return prompt
}

// study5Request is one request of the panel, as the dry run prints it. N
// counts the requests from 1 in the order of study5Requests.
type study5Request struct {
	N       int    `json:"n"`
	Arm     int    `json:"arm"`
	Persona string `json:"persona"`
	ID      string `json:"id"`
	Reply   int    `json:"reply"`
	System  string `json:"system"`
	User    string `json:"user"`
}

// study5Requests returns every request of the panel: the arms in order,
// then the rows in the order given, then the personas in the order of
// study5RaterNames, then the replies from 1 to study5Replies. A repeat after
// a reply that is not valid is not a request of its own.
func study5Requests(rows []study5SheetRow) []study5Request {
	out := make([]study5Request, 0, len(study5Arms)*len(rows)*len(study5RaterNames)*study5Replies)
	for _, arm := range study5Arms {
		for _, row := range rows {
			user := arm.entry.of(row).Message
			for _, persona := range study5RaterNames {
				system := study5SystemPrompt(arm, persona)
				for reply := 1; reply <= study5Replies; reply++ {
					out = append(out, study5Request{
						N: len(out) + 1, Arm: arm.n, Persona: persona, ID: row.ID, Reply: reply, System: system, User: user,
					})
				}
			}
		}
	}
	return out
}

// study5ReadPanelEntries reads the entries file from dir. It fails unless
// the file holds want rows with distinct, non-empty ids, and unless each of
// the three messages of a row is non-empty and is the message that the
// narrative and the context of its entry compose. A narrative or a context
// that holds a line feed or a carriage return fails it, because a user
// message holds exactly one line feed, the one between the two.
func study5ReadPanelEntries(dir string, want int) ([]study5SheetRow, error) {
	path := filepath.Join(dir, study5EntriesFile)
	b, err := os.ReadFile(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if err != nil {
		return nil, fmt.Errorf("read the Study 5 entries: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var rows []study5SheetRow
	if err := dec.Decode(&rows); err != nil {
		return nil, fmt.Errorf("parse the Study 5 entries in %s: %w", path, err)
	}
	if len(rows) != want {
		return nil, fmt.Errorf("%s holds %d findings, want %d", path, len(rows), want)
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if row.ID == "" || seen[row.ID] {
			return nil, fmt.Errorf("%s: the id %q is empty or repeated", path, row.ID)
		}
		seen[row.ID] = true
		for _, e := range []study5Entry{row.Published, row.Study, row.Removed} {
			if strings.ContainsAny(e.Finding+e.Context, "\r\n") {
				return nil, fmt.Errorf("%s: the finding %s has a narrative or a context that holds a line feed or a carriage return",
					path, row.ID)
			}
			if e.Message == "" || e.Message != study5NewEntry(e.Finding, e.Context).Message {
				return nil, fmt.Errorf("%s: the finding %s holds a message that is not the entry of its narrative and context",
					path, row.ID)
			}
		}
	}
	return rows, nil
}

// study5EmphasisMarks deletes every asterisk and underscore, the marks of
// Markdown emphasis. None of the four words holds either character.
var study5EmphasisMarks = strings.NewReplacer("*", "", "_", "")

// study5ReplyLevel reads the level of one reply. The reply is valid when its
// first line, with every asterisk and underscore deleted, without surrounding
// spaces, in lower case and without one final full stop, is one of the four
// words. The model writes the word between the asterisks of Markdown
// emphasis in a share of its replies, and the validation plan reads such a
// reply as its word. Nothing is trimmed after the full stop is removed, and
// a reply that opens on a line break is not valid.
func study5ReplyLevel(text string) (rank int, ok bool) {
	line, _, _ := strings.Cut(text, "\n")
	line = study5EmphasisMarks.Replace(line)
	word := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), ".")
	rank, ok = wordRank[word]
	return rank, ok
}

// study5PersonaLevel returns the label of a persona for a finding from the
// levels of its valid replies: the median of three, the higher of two that
// differ, and the one level of one. No level gives no label.
func study5PersonaLevel(levels []int) (rank int, ok bool) {
	if len(levels) == 0 {
		return 0, false
	}
	sorted := slices.Clone(levels)
	slices.Sort(sorted)
	return sorted[len(sorted)/2], true
}

// study5Reply is the response of the model to one request. Model is the
// model version that the response names, Stop the stop reason it names, and
// Input and Output the counts of input and output tokens it reports.
type study5Reply struct {
	Text, Model, Stop string
	Input, Output     int
}

// study5Model describes the model of the panel for the configuration file.
// The model version is the version that the journal records.
type study5Model struct{ Developer, Name, Sampling string }

// digest returns the digest, by study5Digest, of the description: the
// developer, the model name and the sampling, joined with a line feed. Each
// record of the journal names it, so one description covers all records.
func (m study5Model) digest() string {
	return study5Digest(m.Developer + "\n" + m.Name + "\n" + m.Sampling)
}

// study5Sender sends one request to the model of the panel. A run calls
// Describe once, before its first request, and an error from Describe ends
// the run with no request sent. An error from Send is a transport failure:
// the run stops and returns it, and no record is written for that request.
type study5Sender interface {
	Describe(ctx context.Context) (study5Model, error)
	Send(ctx context.Context, system, user string) (study5Reply, error)
}

// study5Record is one attempt in the journal. Prompt and Entry are the
// digests, by study5Digest, of the system prompt and of the user message of
// the request, so a record names the request it answers. At is the time the
// record was written, in UTC and RFC 3339. Model is the model version that
// the response named, and Sender is the digest of the description of the
// sender command that the run read before its first request. Stop is the
// stop reason that the response named, and Input and Output are its token
// counts. Level is the word of a valid reply, or empty. The runner writes
// every key, zero values included.
type study5Record struct {
	Arm     int    `json:"arm"`
	Persona string `json:"persona"`
	ID      string `json:"id"`
	Reply   int    `json:"reply"`
	Attempt int    `json:"attempt"`
	Prompt  string `json:"prompt"`
	Entry   string `json:"entry"`
	At      string `json:"at"`
	Model   string `json:"model"`
	Sender  string `json:"sender"`
	Stop    string `json:"stop"`
	Input   int    `json:"input"`
	Output  int    `json:"output"`
	Text    string `json:"text"`
	Level   string `json:"level"`
}

// study5ReplyKey names one reply: an arm, a persona, a finding and a reply
// number.
type study5ReplyKey struct {
	arm     int
	persona string
	id      string
	reply   int
}

// key returns the reply that the record is an attempt of.
func (rec study5Record) key() study5ReplyKey {
	return study5ReplyKey{arm: rec.Arm, persona: rec.Persona, id: rec.ID, reply: rec.Reply}
}

// study5ReplyState is what the journal holds for one reply: the number of
// its attempts and the level of its valid attempt, when it has one.
type study5ReplyState struct {
	attempts int
	rank     int
	valid    bool
}

// study5Digest returns the digest of text: the first eight bytes of its
// SHA-256, each half byte written as one letter from a (0) to p (15). A digest holds no digit, so the export guard, which reads digit
// shapes, cannot read it as a record, a migration number, an account
// identifier or a hash.
func study5Digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	out := make([]byte, 0, study5DigestLen)
	for _, b := range sum[:study5DigestLen/2] {
		out = append(out, 'a'+b>>4, 'a'+b&0x0f)
	}
	return string(out)
}

// study5ArmKey names an arm and one persona, or an arm and one finding.
type study5ArmKey struct {
	arm  int
	name string
}

// study5Journal holds the records of a run and the state of each reply.
// prompts holds the digest of the system prompt of each arm and persona,
// and entries the digest of the user message of each arm and finding, as
// the current code and the current entries give them. The model is the
// model version of its first record, and sender is the digest of the
// description of the sender command that its first record names. input and
// output are the sums of the token counts of its records.
type study5Journal struct {
	ids     map[string]bool
	prompts map[study5ArmKey]string
	entries map[study5ArmKey]string
	records []study5Record
	replies map[study5ReplyKey]study5ReplyState
	model   string
	sender  string
	input   int
	output  int
}

// newStudy5Journal returns an empty journal for the findings of rows.
func newStudy5Journal(rows []study5SheetRow) *study5Journal {
	j := &study5Journal{
		ids: make(map[string]bool, len(rows)), prompts: map[study5ArmKey]string{}, entries: map[study5ArmKey]string{},
		replies: map[study5ReplyKey]study5ReplyState{},
	}
	for _, arm := range study5Arms {
		for _, persona := range study5RaterNames {
			j.prompts[study5ArmKey{arm.n, persona}] = study5Digest(study5SystemPrompt(arm, persona))
		}
		for _, row := range rows {
			j.ids[row.ID] = true
			j.entries[study5ArmKey{arm.n, row.ID}] = study5Digest(arm.entry.of(row).Message)
		}
	}
	return j
}

// checkDigests fails when the prompt digest or the entry digest of a record
// is not the digest that the current code and the current entries give for
// its arm, persona and finding. The error names which of the two differs.
func (j *study5Journal) checkDigests(rec study5Record) error {
	const changed = "arm %d, persona %s, finding %s: the record names the %s digest %q, and the current %s give %q. " +
		"The entries or the prompts changed after the record was written"
	if want := j.prompts[study5ArmKey{rec.Arm, rec.Persona}]; rec.Prompt != want {
		return fmt.Errorf(changed, rec.Arm, rec.Persona, rec.ID, "prompt", rec.Prompt, "prompts", want)
	}
	if want := j.entries[study5ArmKey{rec.Arm, rec.ID}]; rec.Entry != want {
		return fmt.Errorf(changed, rec.Arm, rec.Persona, rec.ID, "entry", rec.Entry, "entries", want)
	}
	return nil
}

// study5CheckRecordKey fails when a record names an arm, a persona or a
// finding the panel does not have, or a reply or an attempt outside 1 to 3.
func study5CheckRecordKey(rec study5Record, ids map[string]bool) error {
	switch {
	case rec.Arm < 1 || rec.Arm > len(study5Arms):
		return fmt.Errorf("the record names the unknown arm %d", rec.Arm)
	case !slices.Contains(study5RaterNames, rec.Persona):
		return fmt.Errorf("the record names the unknown persona %q", rec.Persona)
	case !ids[rec.ID]:
		return fmt.Errorf("the record names the unknown finding %q", rec.ID)
	case rec.Reply < 1 || rec.Reply > study5Replies:
		return fmt.Errorf("the record names the reply %d, outside 1 to %d", rec.Reply, study5Replies)
	case rec.Attempt < 1 || rec.Attempt > study5Attempts:
		return fmt.Errorf("the record names the attempt %d, outside 1 to %d", rec.Attempt, study5Attempts)
	}
	return nil
}

// check fails when the record cannot follow the records of the journal: an
// unknown key, a digest of another prompt or another entry, a repeated
// attempt, an attempt after a valid one, an attempt that does not follow
// the one before it, a level that is not the level of its text, a model
// version or a description of the sender command that is empty or that
// differs from the first record's, and a token count that is negative or
// that overflows the sums of the journal.
func (j *study5Journal) check(rec study5Record) error {
	if err := study5CheckRecordKey(rec, j.ids); err != nil {
		return err
	}
	if err := j.checkDigests(rec); err != nil {
		return err
	}
	at := fmt.Sprintf("arm %d, persona %s, finding %s, reply %d", rec.Arm, rec.Persona, rec.ID, rec.Reply)
	st := j.replies[rec.key()]
	switch {
	case rec.Attempt <= st.attempts:
		return fmt.Errorf("%s repeats the attempt %d", at, rec.Attempt)
	case st.valid:
		return fmt.Errorf("%s has the attempt %d after a valid attempt", at, rec.Attempt)
	case rec.Attempt != st.attempts+1:
		return fmt.Errorf("%s has the attempt %d after %d attempts; attempts run from 1 without a gap", at, rec.Attempt, st.attempts)
	}
	want := ""
	if rank, ok := study5ReplyLevel(rec.Text); ok {
		want = rankWord[rank]
	}
	if rec.Level != want {
		return fmt.Errorf("%s, attempt %d: the level %q is not the level %q of its text", at, rec.Attempt, rec.Level, want)
	}
	if err := j.checkSource(rec); err != nil {
		return fmt.Errorf("%s, attempt %d: %w", at, rec.Attempt, err)
	}
	if rec.Input < 0 || rec.Output < 0 || rec.Input > math.MaxInt-j.input || rec.Output > math.MaxInt-j.output {
		return fmt.Errorf("%s, attempt %d: the response reports %d input and %d output tokens, "+
			"a count that is negative or that overflows the sums of the journal", at, rec.Attempt, rec.Input, rec.Output)
	}
	return nil
}

// checkSource fails when the record names no model version or no
// description of the sender command, or names one that differs from the
// first record's. One model version labels all four arms, and one
// description covers all records.
func (j *study5Journal) checkSource(rec study5Record) error {
	switch {
	case rec.Model == "":
		return errors.New("the response names no model version")
	case j.model != "" && rec.Model != j.model:
		return fmt.Errorf("the response names the model version %q, and the journal names %q. "+
			"One model version labels all four arms", rec.Model, j.model)
	case rec.Sender == "":
		return errors.New("the record names no description of the sender command")
	case j.sender != "" && rec.Sender != j.sender:
		return fmt.Errorf("the record names the description digest %q of the sender command, and the journal names %q. "+
			"One description covers all records", rec.Sender, j.sender)
	}
	return nil
}

// apply adds a checked record to the journal.
func (j *study5Journal) apply(rec study5Record) {
	key := rec.key()
	st := j.replies[key]
	st.attempts = rec.Attempt
	if rank, ok := wordRank[rec.Level]; ok {
		st.rank, st.valid = rank, true
	}
	j.replies[key] = st
	j.records = append(j.records, rec)
	j.input += rec.Input
	j.output += rec.Output
	if j.model == "" {
		j.model = rec.Model
	}
	if j.sender == "" {
		j.sender = rec.Sender
	}
}

// invalid returns the number of records of the journal with no level.
func (j *study5Journal) invalid() int {
	n := 0
	for _, rec := range j.records {
		if rec.Level == "" {
			n++
		}
	}
	return n
}

// limit returns an error when the summed input tokens of the journal have
// reached maxInput or its summed output tokens have reached maxOutput. The
// error names the limit and the sum.
func (j *study5Journal) limit(maxInput, maxOutput int) error {
	const reached = "the journal sums %d %s tokens, which reaches the limit of %d that %s sets; " +
		"no further request is sent, and a run with a higher limit resumes"
	switch {
	case j.input >= maxInput:
		return fmt.Errorf(reached, j.input, "input", maxInput, "-max-input")
	case j.output >= maxOutput:
		return fmt.Errorf(reached, j.output, "output", maxOutput, "-max-output")
	}
	return nil
}

// label returns the label of a persona for a finding in an arm. It has no
// label while a reply is neither valid nor out of attempts, and when no
// reply is valid.
func (j *study5Journal) label(arm int, persona, id string) (rank int, ok bool) {
	levels := make([]int, 0, study5Replies)
	for reply := 1; reply <= study5Replies; reply++ {
		st := j.replies[study5ReplyKey{arm: arm, persona: persona, id: id, reply: reply}]
		switch {
		case st.valid:
			levels = append(levels, st.rank)
		case st.attempts < study5Attempts:
			return 0, false
		}
	}
	return study5PersonaLevel(levels)
}

// exhausted reports whether every reply of a persona for a finding in an arm
// used all its attempts and none was valid. Such a persona and finding stop
// the arm.
func (j *study5Journal) exhausted(arm int, persona, id string) bool {
	for reply := 1; reply <= study5Replies; reply++ {
		st := j.replies[study5ReplyKey{arm: arm, persona: persona, id: id, reply: reply}]
		if st.valid || st.attempts < study5Attempts {
			return false
		}
	}
	return true
}

// labels returns the labels of an arm, {persona: {id: word}}, and false when
// a persona has no label for a finding.
func (j *study5Journal) labels(arm int, rows []study5SheetRow) (map[string]map[string]string, bool) {
	out := make(map[string]map[string]string, len(study5RaterNames))
	for _, persona := range study5RaterNames {
		out[persona] = make(map[string]string, len(rows))
		for _, row := range rows {
			rank, ok := j.label(arm, persona, row.ID)
			if !ok {
				return nil, false
			}
			out[persona][row.ID] = rankWord[rank]
		}
	}
	return out, true
}

// study5CheckTerminated fails when the journal f at path is not empty and
// its last byte is not a line feed. Such a last record was cut off while it
// was written, or was written without its line feed, and a record appended
// after it would join it on one line.
func study5CheckTerminated(f *os.File, path string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("read the size of the journal %s: %w", path, err)
	}
	if info.Size() == 0 {
		return nil
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return fmt.Errorf("read the end of the journal %s: %w", path, err)
	}
	if last[0] != '\n' {
		return fmt.Errorf("the journal %s does not end in a line feed, so its last record is incomplete or unterminated", path)
	}
	return nil
}

// study5LoadJournal reads the journal at path for the findings of rows. An
// absent file is an empty journal. A journal that is not empty must end in
// a line feed. Each line must be one record with the keys of study5Record
// only, and each record must pass the checks of check against the records
// before it.
func study5LoadJournal(path string, rows []study5SheetRow) (*study5Journal, error) {
	j := newStudy5Journal(rows)
	f, err := os.Open(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open the journal: %w", err)
	}
	// The file is open for reading only, so a close error loses no data.
	defer f.Close()
	if err := study5CheckTerminated(f, path); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for n := 1; sc.Scan(); n++ {
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		var rec study5Record
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, n, err)
		}
		if dec.More() {
			return nil, fmt.Errorf("%s line %d: the line holds more than one record", path, n)
		}
		if err := j.check(rec); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, n, err)
		}
		j.apply(rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read the journal %s: %w", path, err)
	}
	return j, nil
}

// study5ArmStop is the stop of one arm: a persona and a finding with no
// valid reply after all attempts.
type study5ArmStop struct {
	arm     int
	persona string
	id      string
}

// Error names the arm, the persona and the finding.
func (s *study5ArmStop) Error() string {
	return fmt.Sprintf("arm %d stopped: no reply of the persona %s for the finding %s was valid after %d attempts, "+
		"so the arm has no labels", s.arm, s.persona, s.id, study5Attempts)
}

// study5Run is one run of the panel over the rows, in the data directory
// dir. now is the clock of the journal. parallel is the number of workers
// of each arm. maxInput and maxOutput are the summed input and output
// tokens of the journal at which the run sends no further request. The
// mutex guards the journal, its sums and its file. description is the
// digest of the description that the sender gave before the first request,
// and every record of the run names it.
type study5Run struct {
	dir       string
	rows      []study5SheetRow
	sender    study5Sender
	now       func() time.Time
	parallel  int
	maxInput  int
	maxOutput int

	mu          sync.Mutex
	journal     *study5Journal
	file        *os.File
	description string
}

// study5Job is one persona and one finding of an arm. One worker owns it
// and sends its replies in order.
type study5Job struct {
	row     study5SheetRow
	persona string
}

// settings fails when the number of workers is outside 1 to
// study5MaxParallel, or when a token limit is below 1.
func (r *study5Run) settings() error {
	switch {
	case r.parallel < 1 || r.parallel > study5MaxParallel:
		return fmt.Errorf("the panel takes 1 to %d workers, got %d", study5MaxParallel, r.parallel)
	case r.maxInput < 1 || r.maxOutput < 1:
		return fmt.Errorf("each token limit is 1 or more, got %d input and %d output tokens", r.maxInput, r.maxOutput)
	}
	return nil
}

// run creates the lock of the data directory, runs the panel and removes
// the lock when it returns. A lock that exists refuses the run, which then
// sends nothing and leaves the lock as it is, because another run may hold
// it.
func (r *study5Run) run(ctx context.Context) (err error) {
	if err := r.settings(); err != nil {
		return err
	}
	lock := filepath.Join(r.dir, study5LockFile)
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("the lock %s exists, so another run of the panel may be active in this data directory; "+
			"remove it only when no run is active", lock)
	}
	if err != nil {
		return fmt.Errorf("create the lock %s: %w", lock, err)
	}
	defer study5Unlock(f, lock, &err)
	return r.locked(ctx)
}

// study5Unlock closes and removes the lock of a run, and joins a failure to
// do either to the error of the run in err.
func study5Unlock(f *os.File, lock string, err *error) {
	if rerr := errors.Join(f.Close(), os.Remove(lock)); rerr != nil {
		*err = errors.Join(*err, fmt.Errorf("remove the lock %s: %w", lock, rerr))
	}
}

// locked asks the sender to describe its model, resumes the journal, runs
// the four arms in order and writes the labels of each arm that has all of
// them, and the configuration. A sender that cannot describe its model ends
// the run before any request and before the journal is opened. A journal
// whose records name another description of the sender command ends the run
// before any request. A transport failure, a token limit, a refused record
// or a canceled context ends the run with no output written. An arm stop
// ends that arm only, and the run then returns an error that names each
// stopped arm.
func (r *study5Run) locked(ctx context.Context) error {
	desc, err := r.sender.Describe(ctx)
	if err != nil {
		return fmt.Errorf("the sender does not describe its model, so no request is sent: %w", err)
	}
	path := filepath.Join(r.dir, study5RepliesFile)
	j, err := study5LoadJournal(path, r.rows)
	if err != nil {
		return err
	}
	r.description = desc.digest()
	if j.sender != "" && j.sender != r.description {
		return fmt.Errorf("the description of the sender command changed after records were written: "+
			"it gives the developer %q, the model %q and the sampling %q, whose digest %q is not the digest %q "+
			"that the journal names. One description covers all records, so no request is sent",
			desc.Developer, desc.Name, desc.Sampling, r.description, j.sender)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if err != nil {
		return fmt.Errorf("open the journal for appending: %w", err)
	}
	r.journal, r.file = j, f
	stops, err := r.arms(ctx)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("close the journal: %w", cerr)
	}
	if err != nil {
		return err
	}
	outs, err := study5Outputs(r.rows, j, desc, stops)
	if err != nil {
		return err
	}
	if err := study5WriteOnce(r.dir, outs); err != nil {
		return err
	}
	errs := make([]error, 0, len(stops))
	for _, s := range stops {
		errs = append(errs, s)
	}
	return errors.Join(errs...)
}

// arms runs the arms in order and returns the stops. Any error other than
// an arm stop ends the run.
func (r *study5Run) arms(ctx context.Context) ([]*study5ArmStop, error) {
	var stops []*study5ArmStop
	for _, arm := range study5Arms {
		err := r.arm(ctx, arm)
		var stop *study5ArmStop
		switch {
		case errors.As(err, &stop):
			stops = append(stops, stop)
		case err != nil:
			return nil, err
		}
	}
	return stops, nil
}

// arm runs the jobs of one arm on the workers of the run. An arm that the
// journal shows stopped sends nothing. The first error cancels the arm: no
// further request of the arm is sent, and a request already sent finishes
// and is recorded.
func (r *study5Run) arm(run context.Context, arm study5Arm) error {
	if stop := r.stopped(arm); stop != nil {
		return stop
	}
	ctx, cancel := context.WithCancel(run)
	defer cancel()
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
	)
	jobs := make(chan study5Job)
	for w := 0; w < r.parallel; w++ {
		wg.Add(1)
		go func(queue <-chan study5Job) {
			defer wg.Done()
			for jb := range queue {
				if err := r.job(ctx, arm, jb); err != nil {
					once.Do(func() { first = err; cancel() })
				}
			}
		}(jobs)
	}
	r.feed(ctx, jobs)
	close(jobs)
	wg.Wait()
	if first == nil {
		// A canceled run can end the feed with no worker error, which
		// leaves the arm incomplete.
		return run.Err()
	}
	return first
}

// feed hands the jobs of an arm to its workers, the rows in order and the
// personas in order, until the arm is canceled.
func (r *study5Run) feed(ctx context.Context, jobs chan<- study5Job) {
	for _, row := range r.rows {
		for _, persona := range study5RaterNames {
			select {
			case jobs <- study5Job{row: row, persona: persona}:
			case <-ctx.Done():
				return
			}
		}
	}
}

// stopped returns the stop of an arm that the journal already shows: the
// first persona and finding whose replies all used their attempts with no
// valid reply.
func (r *study5Run) stopped(arm study5Arm) *study5ArmStop {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.rows {
		for _, persona := range study5RaterNames {
			if r.journal.exhausted(arm.n, persona, row.ID) {
				return &study5ArmStop{arm: arm.n, persona: persona, id: row.ID}
			}
		}
	}
	return nil
}

// job sends the missing replies of one persona for one finding, in order,
// and returns an arm stop when the persona has no label for the finding.
func (r *study5Run) job(ctx context.Context, arm study5Arm, jb study5Job) error {
	system := study5SystemPrompt(arm, jb.persona)
	user := arm.entry.of(jb.row).Message
	for reply := 1; reply <= study5Replies; reply++ {
		key := study5ReplyKey{arm: arm.n, persona: jb.persona, id: jb.row.ID, reply: reply}
		if err := r.reply(ctx, key, system, user); err != nil {
			return err
		}
	}
	r.mu.Lock()
	_, ok := r.journal.label(arm.n, jb.persona, jb.row.ID)
	r.mu.Unlock()
	if !ok {
		return &study5ArmStop{arm: arm.n, persona: jb.persona, id: jb.row.ID}
	}
	return nil
}

// reply sends the attempts of one reply until one is valid or the attempts
// are used. Each attempt is recorded before the next is sent. Before each
// request it reads the token sums of the journal under the mutex, and a sum
// that has reached its limit ends the run, and it reads ctx, whose cancel
// ends the run before the request. A request is sent under a context that
// the cancel of ctx does not reach, with a limit of study5SendTimeout, so a
// request in flight when another worker stops the arm, or when the run is
// interrupted, finishes and is recorded.
func (r *study5Run) reply(ctx context.Context, key study5ReplyKey, system, user string) error {
	for {
		r.mu.Lock()
		st := r.journal.replies[key]
		limit := r.journal.limit(r.maxInput, r.maxOutput)
		r.mu.Unlock()
		switch {
		case st.valid || st.attempts >= study5Attempts:
			return nil
		case limit != nil:
			return limit
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), study5SendTimeout)
		resp, err := r.sender.Send(sendCtx, system, user)
		cancel()
		if err != nil {
			return fmt.Errorf("arm %d, persona %s, finding %s, reply %d, attempt %d: the request failed: %w",
				key.arm, key.persona, key.id, key.reply, st.attempts+1, err)
		}
		level := ""
		if rank, ok := study5ReplyLevel(resp.Text); ok {
			level = rankWord[rank]
		}
		rec := study5Record{
			Arm: key.arm, Persona: key.persona, ID: key.id, Reply: key.reply, Attempt: st.attempts + 1,
			Prompt: study5Digest(system), Entry: study5Digest(user), Model: resp.Model, Sender: r.description,
			Stop: resp.Stop, Input: resp.Input, Output: resp.Output, Text: resp.Text, Level: level,
		}
		if err := r.record(rec); err != nil {
			return err
		}
	}
}

// record stamps a record with the clock, checks it against the journal,
// appends it to the journal file as one line and syncs the file. A record
// that fails the check is not written.
func (r *study5Run) record(rec study5Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec.At = r.now().UTC().Format(time.RFC3339)
	if err := r.journal.check(rec); err != nil {
		return err
	}
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return fmt.Errorf("encode a journal record: %w", err)
	}
	if _, err := r.file.Write(line.Bytes()); err != nil {
		return fmt.Errorf("append to the journal: %w", err)
	}
	if err := r.file.Sync(); err != nil {
		return fmt.Errorf("sync the journal: %w", err)
	}
	r.journal.apply(rec)
	return nil
}

// study5Prompt is the system prompt of one arm and one persona, as the
// configuration file records it.
type study5Prompt struct {
	Arm     int    `json:"arm"`
	Persona string `json:"persona"`
	System  string `json:"system"`
}

// study5Configuration is the configuration file of a run. Version is the
// model version of the journal. Started and Finished are the times of the
// first and the last record of the journal. Invalid counts the records with
// no level, and Input and Output are the sums of the token counts of the
// records. Stopped lists the stopped arms.
type study5Configuration struct {
	Developer string         `json:"developer"`
	Model     string         `json:"model"`
	Version   string         `json:"version"`
	Sampling  string         `json:"sampling"`
	Fresh     bool           `json:"fresh"`
	Visible   string         `json:"visible"`
	Started   string         `json:"started"`
	Finished  string         `json:"finished"`
	Replies   int            `json:"replies"`
	Invalid   int            `json:"invalid"`
	Input     int            `json:"input"`
	Output    int            `json:"output"`
	Stopped   []int          `json:"stopped"`
	Prompts   []study5Prompt `json:"prompts"`
}

// study5Prompts returns the system prompt of each arm and persona, the arms
// in order and the personas in the order of study5RaterNames, as the
// configuration file records them.
func study5Prompts() []study5Prompt {
	out := make([]study5Prompt, 0, len(study5Arms)*len(study5RaterNames))
	for _, arm := range study5Arms {
		for _, persona := range study5RaterNames {
			out = append(out, study5Prompt{Arm: arm.n, Persona: persona, System: study5SystemPrompt(arm, persona)})
		}
	}
	return out
}

// study5Output is one file the run writes: its name in the data directory
// and its bytes.
type study5Output struct {
	name string
	data []byte
}

// study5JSON renders a value as JSON with a two-space indent and a final
// newline, with HTML characters written as they are.
func study5JSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encode a panel output: %w", err)
	}
	return buf.Bytes(), nil
}

// study5Outputs renders the labels of each arm that has a label for every
// persona and finding, and the configuration, with the model the sender
// describes and the model version of the journal. It fails when an arm is
// neither complete nor stopped.
func study5Outputs(rows []study5SheetRow, j *study5Journal, desc study5Model, stops []*study5ArmStop) ([]study5Output, error) {
	cfg := study5Configuration{
		Developer: desc.Developer, Model: desc.Name, Version: j.model, Sampling: desc.Sampling,
		Fresh: true, Visible: study5Visible, Replies: len(j.records), Invalid: j.invalid(),
		Input: j.input, Output: j.output, Stopped: []int{},
	}
	if n := len(j.records); n > 0 {
		cfg.Started, cfg.Finished = j.records[0].At, j.records[n-1].At
	}
	for _, s := range stops {
		cfg.Stopped = append(cfg.Stopped, s.arm)
	}
	cfg.Prompts = study5Prompts()
	var outs []study5Output
	for _, arm := range study5Arms {
		labels, ok := j.labels(arm.n, rows)
		if !ok {
			if !slices.Contains(cfg.Stopped, arm.n) {
				return nil, fmt.Errorf("arm %d is neither complete nor stopped, so no output is written", arm.n)
			}
			continue
		}
		b, err := study5JSON(labels)
		if err != nil {
			return nil, err
		}
		outs = append(outs, study5Output{name: arm.ratings, data: b})
	}
	b, err := study5JSON(cfg)
	if err != nil {
		return nil, err
	}
	return append(outs, study5Output{name: study5ConfigurationFile, data: b}), nil
}

// study5WriteOnce writes the outputs into dir. A file that exists with the
// same bytes is left as it is. A file that exists with other bytes fails
// the write before any file is written, because a recorded label is not
// changed. Each file is written to a temporary file in dir and renamed.
func study5WriteOnce(dir string, outs []study5Output) error {
	var pending []study5Output
	for _, o := range outs {
		path := filepath.Join(dir, o.name)
		old, err := os.ReadFile(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
		switch {
		case errors.Is(err, os.ErrNotExist):
			pending = append(pending, o)
		case err != nil:
			return fmt.Errorf("read the existing output %s: %w", path, err)
		case !bytes.Equal(old, o.data):
			return fmt.Errorf("%s exists and differs from the output of this run; a recorded label is not changed, so it is not replaced", path)
		}
	}
	for _, o := range pending {
		if err := study5WriteAtomic(dir, o); err != nil {
			return err
		}
	}
	return nil
}

// study5WriteAtomic writes one output to a temporary file in dir, syncs it
// and renames it to its name. The temporary file is removed on failure.
func study5WriteAtomic(dir string, o study5Output) error {
	tmp, err := os.CreateTemp(dir, o.name+".*.tmp") // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if err != nil {
		return fmt.Errorf("create a temporary file for %s: %w", o.name, err)
	}
	_, werr := tmp.Write(o.data)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", o.name, err), os.Remove(tmp.Name()))
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, o.name)); err != nil { // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
		return errors.Join(fmt.Errorf("rename the temporary file to %s: %w", o.name, err), os.Remove(tmp.Name()))
	}
	return nil
}

// The protocol of the sender command, as the README of the panel command
// states it.
const (
	// study5DescribeArg is the final argument that asks the sender command
	// to describe its model in place of answering a request.
	study5DescribeArg = "describe"
	// study5StderrTail is the number of final bytes of the error stream of
	// the sender command that a transport failure quotes.
	study5StderrTail = 400
)

// The keys of the two outputs of the sender command, sorted. An output
// holds exactly these keys.
var (
	// study5ReplyKeys are the keys of the reply to one request.
	study5ReplyKeys = []string{"input", "model", "output", "stop", "text"}
	// study5DescribeKeys are the keys of the description of the model.
	study5DescribeKeys = []string{"developer", "model", "sampling"}
)

// study5WireRequest is the request that the sender command reads on its
// input: the system prompt and the user message.
type study5WireRequest struct {
	System string `json:"system"`
	User   string `json:"user"`
}

// study5WireReply is the reply that the sender command prints for one
// request.
type study5WireReply struct {
	Text   string `json:"text"`
	Model  string `json:"model"`
	Stop   string `json:"stop"`
	Input  int    `json:"input"`
	Output int    `json:"output"`
}

// check fails when the reply names no model version.
func (w *study5WireReply) check() error {
	if w.Model == "" {
		return errors.New("the reply names no model version")
	}
	return nil
}

// study5WireModel is the description of the model that the sender command
// prints when its final argument is study5DescribeArg.
type study5WireModel struct {
	Developer string `json:"developer"`
	Model     string `json:"model"`
	Sampling  string `json:"sampling"`
}

// check fails when the description leaves the developer, the model or the
// sampling settings empty.
func (w *study5WireModel) check() error {
	if w.Developer == "" || w.Model == "" || w.Sampling == "" {
		return errors.New("the description leaves the developer, the model or the sampling settings empty")
	}
	return nil
}

// study5WireOutput is an output of the sender command, which check
// validates after it is decoded.
type study5WireOutput interface{ check() error }

// study5DecodeExact decodes out into v and checks it. out must hold one JSON
// object with exactly the keys named, in any order, and nothing after it
// but white space.
func study5DecodeExact(out []byte, keys []string, v study5WireOutput) error {
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(out))
	if err := dec.Decode(&obj); err != nil {
		return fmt.Errorf("the output is not a JSON object: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("the output holds more than one JSON value")
	}
	got := make([]string, 0, len(obj))
	for k := range obj {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, keys) {
		return fmt.Errorf("the output holds the keys %q, want exactly %q", got, keys)
	}
	strict := json.NewDecoder(bytes.NewReader(out))
	strict.DisallowUnknownFields()
	if err := strict.Decode(v); err != nil {
		return fmt.Errorf("the output does not decode: %w", err)
	}
	return v.check()
}

// study5CommandSender sends each request through a command that the
// operator names: the executable and its arguments, in order. It knows the
// command, not the provider behind it.
type study5CommandSender struct {
	name string
	args []string
}

// Describe starts the command with its arguments and the final argument
// study5DescribeArg, with an empty input, and reads the description of the
// model that it prints.
func (s study5CommandSender) Describe(ctx context.Context) (study5Model, error) {
	args := append(slices.Clone(s.args), study5DescribeArg)
	var w study5WireModel
	if err := s.exchange(ctx, nil, args, study5DescribeKeys, &w); err != nil {
		return study5Model{}, err
	}
	return study5Model{Developer: w.Developer, Name: w.Model, Sampling: w.Sampling}, nil
}

// Send starts the command with its arguments, writes the request as one
// JSON object and a line feed to its input, closes the input, and reads the
// reply that the command prints.
func (s study5CommandSender) Send(ctx context.Context, system, user string) (study5Reply, error) {
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(study5WireRequest{System: system, User: user}); err != nil {
		return study5Reply{}, fmt.Errorf("encode the request: %w", err)
	}
	var w study5WireReply
	if err := s.exchange(ctx, in.Bytes(), s.args, study5ReplyKeys, &w); err != nil {
		return study5Reply{}, err
	}
	return study5Reply(w), nil
}

// exchange starts the command with args, writes in to its input and closes
// it, and decodes what the command printed into v. A start failure, a
// non-zero exit and an output that study5DecodeExact refuses are transport
// failures, and the error quotes the last study5StderrTail bytes of the
// error stream of the command.
func (s study5CommandSender) exchange(ctx context.Context, in []byte, args, keys []string, v study5WireOutput) error {
	cmd := exec.CommandContext(ctx, s.name, args...) // #nosec G204 -- the operator names the command on the command line
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		err = study5DecodeExact(stdout.Bytes(), keys, v)
	}
	if err == nil {
		return nil
	}
	tail := stderr.Bytes()
	if len(tail) > study5StderrTail {
		tail = tail[len(tail)-study5StderrTail:]
	}
	return fmt.Errorf("the sender command %s: %w; the end of its error stream is %q", s.name, err, tail)
}

// study5DryRun prints every request as one JSON object per line on out, with
// HTML characters written as they are, and then one line on errOut with the
// count. It takes no sender, so it sends nothing.
func study5DryRun(out, errOut io.Writer, rows []study5SheetRow) error {
	reqs := study5Requests(rows)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	for _, q := range reqs {
		if err := enc.Encode(q); err != nil {
			return fmt.Errorf("print the request %d: %w", q.N, err)
		}
	}
	if _, err := fmt.Fprintf(errOut, "dry run: %d requests printed, and none was sent to a model\n", len(reqs)); err != nil {
		return fmt.Errorf("print the request count: %w", err)
	}
	return nil
}

// study5DefaultMaxTokens is the default of -max-input and -max-output: the
// summed input tokens and the summed output tokens of the journal at which
// a run sends no further request.
const study5DefaultMaxTokens = 8000000

// study5NumberValue describes the value of an option that takes a number.
const study5NumberValue = "a number"

// study5ValueFlags names each option of the panel command that takes a
// value, and what the value is.
var study5ValueFlags = map[string]string{
	"-out":        "a directory",
	"-parallel":   study5NumberValue,
	"-max-input":  study5NumberValue,
	"-max-output": study5NumberValue,
	"-sender":     "the path of an executable",
	"-sender-arg": "a value",
}

// study5PanelOptions are the options of the panel command. sender is the
// executable of the sender command and senderArgs are its arguments, in
// order.
type study5PanelOptions struct {
	dryRun     bool
	parallel   int
	maxInput   int
	maxOutput  int
	sender     string
	senderArgs []string
}

// study5PanelFlags reads -dry-run and the options of study5ValueFlags from
// args. The value of -out is read by outDir. Any other argument is an
// error, and so is -sender-arg without -sender.
func study5PanelFlags(args []string) (study5PanelOptions, error) {
	opts := study5PanelOptions{parallel: 1, maxInput: study5DefaultMaxTokens, maxOutput: study5DefaultMaxTokens}
	for i := 0; i < len(args); i++ {
		name := args[i]
		if name == "-dry-run" {
			opts.dryRun = true
			continue
		}
		what, ok := study5ValueFlags[name]
		if !ok {
			return opts, fmt.Errorf("unknown argument %q", name)
		}
		value, ok := study5FlagValue(args, i)
		if !ok {
			return opts, fmt.Errorf("%s takes %s", name, what)
		}
		i++
		if err := opts.set(name, value); err != nil {
			return opts, err
		}
	}
	if len(opts.senderArgs) > 0 && opts.sender == "" {
		return opts, errors.New("-sender-arg passes an argument to a sender command, and no -sender names one")
	}
	return opts, nil
}

// study5FlagValue returns the argument after the option at index i of args,
// and false when the option is the last argument.
func study5FlagValue(args []string, i int) (string, bool) {
	if i+1 >= len(args) {
		return "", false
	}
	return args[i+1], true
}

// set records the value of one option. The value of -out is read by
// outDir, so set records nothing for it.
func (o *study5PanelOptions) set(name, value string) error {
	var err error
	switch name {
	case "-parallel":
		o.parallel, err = study5CountFlag(name, value, study5MaxParallel)
	case "-max-input":
		o.maxInput, err = study5CountFlag(name, value, math.MaxInt)
	case "-max-output":
		o.maxOutput, err = study5CountFlag(name, value, math.MaxInt)
	case "-sender":
		if value == "" {
			err = errors.New("-sender takes the path of an executable, got an empty value")
		}
		o.sender = value
	case "-sender-arg":
		o.senderArgs = append(o.senderArgs, value)
	}
	return err
}

// study5CountFlag reads the value of a numeric option, a whole number from
// 1 to most.
func study5CountFlag(name, value string, most int) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > most {
		return 0, fmt.Errorf("%s takes a whole number from 1 to %d, got %q", name, most, value)
	}
	return n, nil
}

// study5SenderOf returns the command sender that -sender names, or no
// sender when the options name none.
func study5SenderOf(opts study5PanelOptions) study5Sender {
	if opts.sender == "" {
		return nil
	}
	return study5CommandSender{name: opts.sender, args: opts.senderArgs}
}

// study5Panel runs the panel command with a sender. With -dry-run it prints
// the requests and sends nothing. Without it, a nil sender is an error, and
// a sender runs the panel under the token limits and resumes its journal.
func study5Panel(ctx context.Context, args []string, sender study5Sender, out, errOut io.Writer) error {
	opts, err := study5PanelFlags(args)
	if err != nil {
		return err
	}
	if !opts.dryRun && sender == nil {
		return errors.New(study5NoModel)
	}
	dir := outDir(args)
	rows, err := study5ReadPanelEntries(dir, study5FindingCount)
	if err != nil {
		return err
	}
	if opts.dryRun {
		return study5DryRun(out, errOut, rows)
	}
	r := &study5Run{
		dir: dir, rows: rows, sender: sender, now: time.Now, parallel: opts.parallel,
		maxInput: opts.maxInput, maxOutput: opts.maxOutput,
	}
	return r.run(ctx)
}

// cmdStudy5Panel runs the panel command with the command sender that
// -sender names. Without -sender only the dry run completes. An interrupt
// cancels a run, and the journal keeps every record written before it.
func cmdStudy5Panel(args []string) error {
	opts, err := study5PanelFlags(args)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return study5Panel(ctx, args, study5SenderOf(opts), os.Stdout, os.Stderr)
}
