package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
)

// The study5 command reads the labels of all four arms of the panel, the
// journal of its replies and its configuration, and it refuses a label file
// that is not the labels the journal gives. This file loads those inputs and
// prints the figures of the section Figures and Criteria of the validation
// plan that name an arm, the replies or the unmarked findings, and the
// figures of Study 2 for arm 1, which is the first panel of that study.

// study5ArmPairs are the pairs of arms whose labels the report tables. The
// first arm of a pair is in the rows, and a label rose when the label of the
// second arm is higher.
var study5ArmPairs = [][2]int{{1, 2}, {2, 3}, {3, 4}}

// study5NoVerdictArms are the arms whose Fleiss kappa and fit figures the
// report prints with no verdict.
var study5NoVerdictArms = []int{2, 4}

// study5Study2Arm is the arm that is the first panel of Study 2.
const study5Study2Arm = 1

// study5StoppedLine is the line that a section prints in place of its
// figures for an arm that stopped.
const study5StoppedLine = "  arm %d stopped and has no labels, which is a departure from the validation plan\n"

// study5Data holds every input of the study5 command. rows are the findings
// with the labels of arm 3, and ids are their ids in the same order. arms
// holds the labels of each arm that has them, by id, and a stopped arm has
// no entry. marked records, by id, whether a listed term marks the entry of
// a finding. cfg is the configuration of the run of the panel.
type study5Data struct {
	rows    []study5Row
	ids     []string
	arms    map[int]map[string]study5Label
	marked  map[string]bool
	journal *study5Journal
	cfg     study5Configuration
}

// loadStudy5Data reads every input of the study5 command from dir and checks
// each against the others. It reads the findings, the labels of arm 3 and
// the published labels first, then the entries, the journal, the
// configuration and the label file of each arm. It fails on the first input
// that is absent or that does not agree with the others.
func loadStudy5Data(dir string) (*study5Data, error) {
	rows, err := loadStudy5(dir)
	if err != nil {
		return nil, err
	}
	d := &study5Data{rows: rows, ids: make([]string, len(rows)), arms: map[int]map[string]study5Label{}, marked: map[string]bool{}}
	for i, r := range rows {
		d.ids[i] = r.finding.ID
	}
	entries, err := study5ReadEntriesOf(dir, d.ids)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		d.marked[e.ID] = e.Marked
	}
	if d.journal, err = study5LoadReplies(dir, entries); err != nil {
		return nil, err
	}
	if d.cfg, err = study5LoadConfiguration(dir, d.journal); err != nil {
		return nil, err
	}
	for _, arm := range study5Arms {
		if err := d.loadArm(dir, arm); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// study5ReadEntriesOf reads the entries of the findings from dir and returns
// the entry of each finding of ids, in the order of ids. It fails when the
// entries fail the checks of study5ReadPanelEntries, and when a finding has
// no entry.
func study5ReadEntriesOf(dir string, ids []string) ([]study5SheetRow, error) {
	entries, err := study5ReadPanelEntries(dir, study5FindingCount)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]study5SheetRow, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}
	out := make([]study5SheetRow, 0, len(ids))
	for _, id := range ids {
		e, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("%s has no entry for the finding %s", study5EntriesFile, id)
		}
		out = append(out, e)
	}
	return out, nil
}

// study5LoadReplies reads the journal of the panel from dir for the
// findings of rows. It fails when the journal is absent, when a record
// fails the checks of study5LoadJournal, and when the journal holds no
// record.
func study5LoadReplies(dir string, rows []study5SheetRow) (*study5Journal, error) {
	path := filepath.Join(dir, study5RepliesFile)
	if _, err := os.Stat(path); err != nil { // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
		return nil, fmt.Errorf("the journal of the panel replies: %w", err)
	}
	j, err := study5LoadJournal(path, rows)
	if err != nil {
		return nil, err
	}
	if len(j.records) == 0 {
		return nil, fmt.Errorf("the journal %s holds no record", path)
	}
	return j, nil
}

// study5LoadConfiguration reads the configuration of the panel from dir. It
// refuses an unknown key, a model version that is not the model version of
// the journal, a developer, model and sampling whose digest is not the
// digest of the description that the journal names, a count of replies that
// is not the number of records of the
// journal, a count of replies that were not valid that is not the number of
// records with no level, token sums that are not the sums of the journal,
// prompts that are not exactly the system prompts that the code builds, in
// order, and a stopped arm that the panel does not have.
func study5LoadConfiguration(dir string, j *study5Journal) (study5Configuration, error) {
	var cfg study5Configuration
	path := filepath.Join(dir, study5ConfigurationFile)
	b, err := os.ReadFile(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if err != nil {
		return cfg, fmt.Errorf("read the configuration of the panel: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	switch {
	case cfg.Version != j.model:
		return cfg, fmt.Errorf("%s names the model version %q, and the journal names %q", path, cfg.Version, j.model)
	case study5Model{Developer: cfg.Developer, Name: cfg.Model, Sampling: cfg.Sampling}.digest() != j.sender:
		return cfg, fmt.Errorf("%s describes the sender command as the developer %q, the model %q and the sampling %q, "+
			"and the digest of that description is not the digest that the journal names. One description covers all records",
			path, cfg.Developer, cfg.Model, cfg.Sampling)
	case cfg.Replies != len(j.records):
		return cfg, fmt.Errorf("%s counts %d replies, and the journal holds %d records", path, cfg.Replies, len(j.records))
	case cfg.Invalid != j.invalid():
		return cfg, fmt.Errorf("%s counts %d replies that were not valid, and the journal holds %d records with no level",
			path, cfg.Invalid, j.invalid())
	case cfg.Input != j.input:
		return cfg, fmt.Errorf("%s sums %d input tokens, and the journal sums %d", path, cfg.Input, j.input)
	case cfg.Output != j.output:
		return cfg, fmt.Errorf("%s sums %d output tokens, and the journal sums %d", path, cfg.Output, j.output)
	case !slices.Equal(cfg.Prompts, study5Prompts()):
		return cfg, fmt.Errorf("%s records prompts that are not the %d system prompts that the code builds, in order; "+
			"the prompts changed after the run", path, len(study5Prompts()))
	}
	for _, n := range cfg.Stopped {
		if n < 1 || n > len(study5Arms) {
			return cfg, fmt.Errorf("%s lists the unknown arm %d as stopped", path, n)
		}
	}
	return cfg, nil
}

// loadArm reads the label file of one arm into arms. An arm that the
// configuration lists as stopped has no label file, and the journal must
// show its stop. Any other arm has its label file, and the file must give
// each persona, for each finding, the label that the journal gives.
func (d *study5Data) loadArm(dir string, arm study5Arm) error {
	stopped := slices.Contains(d.cfg.Stopped, arm.n)
	_, err := os.Stat(filepath.Join(dir, arm.ratings)) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	present := err == nil
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("the label file of arm %d: %w", arm.n, err)
	case stopped && present:
		return fmt.Errorf("arm %d is listed as stopped in %s, and its label file %s exists",
			arm.n, study5ConfigurationFile, arm.ratings)
	case stopped:
		return d.checkStop(arm.n)
	case !present:
		return fmt.Errorf("the label file %s of arm %d is absent, and %s does not list the arm as stopped",
			arm.ratings, arm.n, study5ConfigurationFile)
	}
	ranks, err := readStudy5Ranks(dir, arm.ratings, d.ids)
	if err != nil {
		return err
	}
	if err := d.matchJournal(arm, ranks); err != nil {
		return err
	}
	d.arms[arm.n] = study5LabelsOf(ranks, d.ids)
	return nil
}

// checkStop fails unless the journal shows the stop of an arm: a persona
// and a finding whose replies all used their attempts with no valid reply.
func (d *study5Data) checkStop(arm int) error {
	for _, id := range d.ids {
		for _, persona := range study5RaterNames {
			if d.journal.exhausted(arm, persona, id) {
				return nil
			}
		}
	}
	return fmt.Errorf("arm %d is listed as stopped in %s, and the journal shows no persona and finding of the arm "+
		"with no valid reply after %d attempts", arm, study5ConfigurationFile, study5Attempts)
}

// matchJournal fails unless the ranks read from the label file of an arm
// are, persona by persona and finding by finding, the labels that the
// journal gives. The error names the arm, the persona and the finding.
func (d *study5Data) matchJournal(arm study5Arm, ranks map[string]map[string]int) error {
	for _, persona := range study5RaterNames {
		for _, id := range d.ids {
			want, ok := d.journal.label(arm.n, persona, id)
			got := ranks[persona][id]
			switch {
			case !ok:
				return fmt.Errorf("arm %d: %s gives the persona %s the label %s for the finding %s, and the journal gives no label",
					arm.n, arm.ratings, persona, rankWord[got], id)
			case got != want:
				return fmt.Errorf("arm %d: %s gives the persona %s the label %s for the finding %s, and the journal gives %s",
					arm.n, arm.ratings, persona, rankWord[got], id, rankWord[want])
			}
		}
	}
	return nil
}

// stopped prints, for an arm that the configuration lists as stopped, the
// line that the arm stopped and has no labels, and reports whether it
// printed that line.
func (d *study5Data) stopped(arm int) bool {
	if !slices.Contains(d.cfg.Stopped, arm) {
		return false
	}
	fmt.Printf(study5StoppedLine, arm)
	return true
}

// ranks returns the rank of the label of each finding in an arm, -1 for a
// finding with no panel label.
func (d *study5Data) ranks(arm int) map[string]int {
	out := make(map[string]int, len(d.ids))
	for id, l := range d.arms[arm] {
		out[id] = l.rank
	}
	return out
}

// armRows returns the rows with the labels of an arm in place of the labels
// of arm 3.
func (d *study5Data) armRows(arm int) []study5Row {
	rows := slices.Clone(d.rows)
	for i := range rows {
		rows[i].label = d.arms[arm][rows[i].finding.ID]
	}
	return rows
}

// reportStudy5Arms prints the figures that name an arm, the replies or the
// unmarked findings, and arm 1 as the first panel of Study 2. fits are the
// zero-underestimate fits of each score to the labels of arm 3 on all the
// findings, and fit computes each fit that the sections of the arms print.
func reportStudy5Arms(d *study5Data, fits map[string]study5Fit, fit study5Fitter) {
	reportStudy5ArmShifts(d)
	for _, arm := range study5NoVerdictArms {
		reportStudy5ArmFits(d, arm, fit)
	}
	reportStudy5Unanimity(d)
	reportStudy5Invalid(d)
	reportStudy5Unmarked(d, fits)
	reportStudy5Study2(d, fit)
}

// reportStudy5ArmShifts prints, for each pair of study5ArmPairs, the table of
// the labels of the first arm against the labels of the second, the number
// of findings whose label rose, fell or stayed from the first arm to the
// second, and the number left out because one of the two arms has no panel
// label for them.
func reportStudy5ArmShifts(d *study5Data) {
	for _, pair := range study5ArmPairs {
		from, to := pair[0], pair[1]
		fmt.Printf("\n--- The labels of arm %d against the labels of arm %d, a label rose when the label of arm %d is higher: %d findings ---\n",
			from, to, to, len(d.ids))
		fromStopped, toStopped := d.stopped(from), d.stopped(to)
		if fromStopped || toStopped {
			continue
		}
		left := reportStudy5Shift(d.ids, d.ranks(from), d.ranks(to),
			fmt.Sprintf("Arm %d label", from), fmt.Sprintf("arm %d label", to), false)
		fmt.Printf("  left out, with no panel label in one of the two arms %d\n", left)
	}
}

// reportStudy5ArmFits prints the Fleiss kappa, the 2-2 splits, the findings
// with no panel label and the fit figures of each score for the labels of
// one arm on all the findings. The figures carry no verdict. fit computes
// each fit.
func reportStudy5ArmFits(d *study5Data, arm int, fit study5Fitter) {
	fmt.Printf("\n--- The Fleiss kappa and the fit figures of each score for the labels of arm %d: %d findings. "+
		"They carry no verdict ---\n", arm, len(d.rows))
	if d.stopped(arm) {
		return
	}
	rows := d.armRows(arm)
	reportStudy5Agreement(rows)
	fmt.Printf("Fits to the labels of arm %d:\n", arm)
	reportStudy5Fits(rows, fit)
}

// reportStudy5Unanimity prints, for each persona in each arm, the number of
// findings on which its three replies were not the same level. A finding
// counts when one of the replies has no level or their levels differ. A
// stopped arm has replies for part of the findings only, so it prints the
// stop line in place of its counts.
func reportStudy5Unanimity(d *study5Data) {
	fmt.Printf("\n--- For each persona in each arm, the number of findings on which its %d replies were not the same level ---\n",
		study5Replies)
	for _, arm := range study5Arms {
		if d.stopped(arm.n) {
			continue
		}
		fmt.Printf("  arm %d", arm.n)
		for _, persona := range study5RaterNames {
			n := 0
			for _, id := range d.ids {
				if !study5Unanimous(d.journal, arm.n, persona, id) {
					n++
				}
			}
			fmt.Printf("   %s %d", persona, n)
		}
		fmt.Println()
	}
}

// study5Unanimous reports whether every reply of a persona for a finding in
// an arm has a level and the levels are the same.
func study5Unanimous(j *study5Journal, arm int, persona, id string) bool {
	first := j.replies[study5ReplyKey{arm: arm, persona: persona, id: id, reply: 1}]
	for reply := 1; reply <= study5Replies; reply++ {
		st := j.replies[study5ReplyKey{arm: arm, persona: persona, id: id, reply: reply}]
		if !st.valid || st.rank != first.rank {
			return false
		}
	}
	return true
}

// reportStudy5Invalid prints the replies that were not valid: for each arm,
// the number of records of the journal with no level and the number of
// replies with no level after all their attempts, then the totals. It then
// prints, for each arm and in total, the number of records by the stop
// reason that the response named, so a declined request is counted apart
// from a reply that is not valid.
func reportStudy5Invalid(d *study5Data) {
	fmt.Println("\n--- The number of replies that were not valid ---")
	var records, replies int
	for _, arm := range study5Arms {
		r, n := study5InvalidCounts(d.journal, arm.n)
		fmt.Printf("  arm %d   records with no level %d   replies with no level after %d attempts %d\n",
			arm.n, r, study5Attempts, n)
		records, replies = records+r, replies+n
	}
	fmt.Printf("  total   records with no level %d   replies with no level after %d attempts %d\n",
		records, study5Attempts, replies)
	total := map[string]int{}
	for _, arm := range study5Arms {
		stops := map[string]int{}
		for _, rec := range d.journal.records {
			if rec.Arm == arm.n {
				stops[rec.Stop]++
				total[rec.Stop]++
			}
		}
		fmt.Printf("  arm %d   records by stop reason%s\n", arm.n, study5StopCounts(stops))
	}
	fmt.Printf("  total   records by stop reason%s\n", study5StopCounts(total))
}

// study5StopCounts renders counts of records by stop reason, sorted by the
// reason text. Each reason is quoted, so an empty reason or one with a space
// in it reads as one reason.
func study5StopCounts(counts map[string]int) string {
	reasons := make([]string, 0, len(counts))
	for reason := range counts {
		reasons = append(reasons, reason)
	}
	slices.Sort(reasons)
	line := ""
	for _, reason := range reasons {
		line += fmt.Sprintf("   %q %d", reason, counts[reason])
	}
	return line
}

// study5InvalidCounts returns, for one arm, the number of records of the
// journal with no level and the number of replies that used all their
// attempts with no valid one.
func study5InvalidCounts(j *study5Journal, arm int) (records, replies int) {
	for _, rec := range j.records {
		if rec.Arm == arm && rec.Level == "" {
			records++
		}
	}
	for key, st := range j.replies {
		if key.arm == arm && !st.valid && st.attempts >= study5Attempts {
			replies++
		}
	}
	return records, replies
}

// reportStudy5Unmarked prints, for score A and each of B, C, D, C-R and
// D-R, the exact matches, overestimates and underestimates on the unmarked
// findings that have a panel label of arm 3. Each score is cut at the
// thresholds of its zero-underestimate fit to the labels of arm 3 on all the
// findings, and a score with no such fit prints that it has none. The plan
// draws no verdict from these figures.
func reportStudy5Unmarked(d *study5Data, fits map[string]study5Fit) {
	var unmarked []study5Row
	labeled := 0
	for _, r := range d.rows {
		if d.marked[r.finding.ID] {
			continue
		}
		unmarked = append(unmarked, r)
		if r.label.rank >= 0 {
			labeled++
		}
	}
	fmt.Printf("\n--- The %d unmarked findings, at the thresholds fitted to the labels of arm 3. "+
		"The plan draws no verdict from them ---\n", len(unmarked))
	fmt.Printf("unmarked findings %d   with a panel label of arm 3 %d\n", len(unmarked), labeled)
	for _, name := range append([]string{study5ScoreA}, study5CandidateNames...) {
		points := study5Points(unmarked, name)
		f := fits[name]
		if f.feasible {
			f = study5At(points, f.t)
		}
		printStudy5Fit(name, "arm 3 thresholds", f, len(points))
	}
}

// reportStudy5Study2 prints arm 1 as the first panel of Study 2 against the
// published panel labels: the Fleiss kappa, the agreement with the
// published labels, and the zero-underestimate fit of score A to the labels
// of arm 1 with the movement of each threshold from the frozen thresholds.
// It prints the figures only, and no verdict. fit computes the fit.
func reportStudy5Study2(d *study5Data, fit study5Fitter) {
	fmt.Printf("\n--- Study 2, first panel: the labels of arm %d against the published panel labels: %d findings ---\n",
		study5Study2Arm, len(d.rows))
	if d.stopped(study5Study2Arm) {
		return
	}
	rows := d.armRows(study5Study2Arm)
	reportStudy5Agreement(rows)
	reportStudy5Published(rows)
	points := study5Points(rows, study5ScoreA)
	f := fit.zeroUnder(points)
	printStudy5Fit(study5ScoreA, "zero underestimates", f, len(points))
	if f.feasible {
		fmt.Printf("  movement from the frozen thresholds   narrow %.4f   disruptive %.4f   debilitating %.4f\n",
			math.Abs(f.t.narrow-lockedThresholds.narrow), math.Abs(f.t.disruptive-lockedThresholds.disruptive),
			math.Abs(f.t.debilitating-lockedThresholds.debilitating))
	}
}

// reportStudy5Published prints, for rows that carry the labels of one panel,
// the share of the findings with a panel label whose label equals the
// published label, the largest difference in levels, and every finding
// whose label differs, with both labels.
func reportStudy5Published(rows []study5Row) {
	var same, labeled, largest int
	var differ []study5Row
	for _, r := range rows {
		if r.label.rank < 0 {
			continue
		}
		labeled++
		diff := r.label.rank - r.published
		largest = max(largest, diff, -diff)
		if diff == 0 {
			same++
		} else {
			differ = append(differ, r)
		}
	}
	share := study5NotAvailable
	if labeled > 0 {
		share = fmt.Sprintf("%.1f%%", 100*float64(same)/float64(labeled))
	}
	fmt.Printf("findings with a panel label that carry the published label %d/%d (%s)\n", same, labeled, share)
	fmt.Printf("largest difference from the published label, in levels %d\n", largest)
	fmt.Println("Findings whose panel label differs from the published label:")
	for _, r := range differ {
		fmt.Printf("  %-5s panel %-12s published %-12s %s\n",
			r.finding.ID, rankWord[r.label.rank], rankWord[r.published], r.finding.Title)
	}
	if len(differ) == 0 {
		fmt.Println("  " + study5NoLabel)
	}
}
