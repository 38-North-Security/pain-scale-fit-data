package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// study5PlanTermSentence is the sentence of the validation plan that the
// fenced text block of the term list follows.
const study5PlanTermSentence = "as a whole word, in any case. A word joined by hyphens also matches by each of its parts."

// study5PlanTermCount is the number of terms in that list.
const study5PlanTermCount = 27

// study5PlanTermList returns the term list of the validation plan: the words
// of the first fenced text block after study5PlanTermSentence, joined by one
// space. A line break inside the sentence reads as a space.
func study5PlanTermList(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(study5PlanFile)
	if err != nil {
		t.Fatal(err)
	}
	// The replacement of each line break by one space keeps every offset, so
	// an offset in flat is the same offset in text.
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	flat := strings.ReplaceAll(text, "\n", " ")
	at := strings.Index(flat, study5PlanTermSentence)
	if at < 0 {
		t.Fatalf("%s does not hold the sentence %q", study5PlanFile, study5PlanTermSentence)
	}
	_, block, ok := strings.Cut(text[at+len(study5PlanTermSentence):], "\n```text\n")
	if ok {
		block, _, ok = strings.Cut(block, "\n```")
	}
	if !ok {
		t.Fatalf("%s has no fenced text block after the sentence %q", study5PlanFile, study5PlanTermSentence)
	}
	return strings.Join(strings.Fields(block), " ")
}

// TestStudy5SheetTermList checks that the listed terms are the term list of
// the validation plan, in its order, and that the list holds
// study5PlanTermCount distinct terms.
func TestStudy5SheetTermList(t *testing.T) {
	if len(study5Terms) != study5PlanTermCount {
		t.Errorf("%d terms, want %d", len(study5Terms), study5PlanTermCount)
	}
	if got, want := strings.Join(study5Terms, " "), study5PlanTermList(t); got != want {
		t.Errorf("terms = %q, want the list of the validation plan %q", got, want)
	}
	if len(study5TermSet) != len(study5Terms) {
		t.Errorf("the lookup holds %d terms, want %d: a term is listed twice", len(study5TermSet), len(study5Terms))
	}
}

// TestStudy5SheetRemovalRule holds the removal rule and the marking rule to
// hand cases.
func TestStudy5SheetRemovalRule(t *testing.T) {
	cases := []struct {
		name, in, want string
		terms          []string
	}{
		{"a hyphen word that matches by a part goes whole", "a non-bastion host", "a host", []string{"bastion"}},
		{"a hyphen term in mixed case", "Pre-auth RCE in the gateway", "RCE in the gateway", []string{"pre-auth"}},
		{"a hyphen term that also matches by a part", "an internet-facing portal", "an portal",
			[]string{"internet", "internet-facing"}},
		{"a term inside parentheses", "a flaw (unauthenticated by default)", "a flaw ( by default)",
			[]string{"unauthenticated"}},
		{"a space before a comma", "the console exposed, then patched", "the console, then patched",
			[]string{"exposed"}},
		{"spaces and commas at the start and at the end", "internal, a batch worker, exposed", "a batch worker",
			[]string{"exposed", "internal"}},
		{"commas at both ends and no term", ", a batch worker ,", "a batch worker", nil},
		{"a run of spaces", "a  local   flaw", "a flaw", []string{"local"}},
		{"upper case, and a term as a part", "KEV-listed and EXPLOITED", "and", []string{"exploited", "kev"}},
		{"a term only inside a longer word is kept", "internally publicly exploitation localhost",
			"internally publicly exploitation localhost", nil},
		{"every word a term", "segmented, internal", "", []string{"internal", "segmented"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := study5RemoveTerms(c.in); got != c.want {
				t.Errorf("remove(%q) = %q, want %q", c.in, got, c.want)
			}
			got := study5TextTerms(c.in)
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, c.terms) {
				t.Errorf("terms(%q) = %q, want %q", c.in, got, c.terms)
			}
		})
	}
}

// study5RepoSheet builds the sheet from the data directory of the
// repository.
func study5RepoSheet(t *testing.T) []study5SheetRow {
	t.Helper()
	rows, err := study5BuildSheet(study5SheetDataDir)
	if err != nil {
		t.Fatalf("build the sheet from %s: %v", study5SheetDataDir, err)
	}
	return rows
}

// study5RowIDs returns the ids of rows, in order.
func study5RowIDs(rows []study5SheetRow) []string {
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	return ids
}

// TestStudy5SheetMarkedCounts holds the repository data to the figures of the
// validation plan: 135 findings, each once, and 125 marked.
func TestStudy5SheetMarkedCounts(t *testing.T) {
	rows := study5RepoSheet(t)
	if len(rows) != study5FindingCount {
		t.Fatalf("%d rows, want %d", len(rows), study5FindingCount)
	}
	seen := map[string]bool{}
	marked := map[string]int{}
	total := 0
	for _, r := range rows {
		if seen[r.ID] {
			t.Errorf("finding %s has two rows", r.ID)
		}
		seen[r.ID] = true
		if r.Marked != (len(r.Terms) > 0) {
			t.Errorf("finding %s: marked %v with the terms %q", r.ID, r.Marked, r.Terms)
		}
		if r.Marked {
			marked[r.Set]++
			total++
		}
	}
	want := map[string]int{setGolden: 86, setExposure: 12, setNonHost: 22, setProbe: 5}
	if !maps.Equal(marked, want) {
		t.Errorf("marked per set = %v, want %v", marked, want)
	}
	if total != 125 {
		t.Errorf("%d marked, want 125", total)
	}
}

// TestStudy5SheetRemovedEntries checks arm 4 on the repository data: no
// narrative and no cleaned asset context holds a matching word, and every
// other part of the context equals the part of the study entry.
func TestStudy5SheetRemovedEntries(t *testing.T) {
	findings, err := study5ReadSheetFindings(study5SheetDataDir)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]study5SheetFinding{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	for _, r := range study5RepoSheet(t) {
		f := byID[r.ID]
		cleaned := study5RemoveTerms(f.AssetContext)
		if terms := study5TextTerms(r.Removed.Finding); len(terms) > 0 {
			t.Errorf("finding %s: the arm 4 narrative %q holds %q", r.ID, r.Removed.Finding, terms)
		}
		if terms := study5TextTerms(cleaned); len(terms) > 0 {
			t.Errorf("finding %s: the cleaned asset context %q holds %q", r.ID, cleaned, terms)
		}
		study := strings.Split(r.Study.Context, study5PartSep)
		removed := strings.Split(r.Removed.Context, study5PartSep)
		at := 0
		if f.AssetKind != "" {
			at = 1
		}
		if f.AssetContext != "" {
			if study[at] != f.AssetContext {
				t.Errorf("finding %s: the study asset context is %q, want %q", r.ID, study[at], f.AssetContext)
			}
			study = slices.Delete(study, at, at+1)
		}
		if cleaned != "" {
			if removed[at] != cleaned {
				t.Errorf("finding %s: the arm 4 asset context is %q, want %q", r.ID, removed[at], cleaned)
			}
			removed = slices.Delete(removed, at, at+1)
		}
		if !slices.Equal(study, removed) {
			t.Errorf("finding %s: the arm 4 parts %q differ from the study parts %q", r.ID, removed, study)
		}
	}
}

// study5TestTiers are the exposure tier names that the published sheets show.
var study5TestTiers = map[string]bool{
	"Internal-Routable": true, "Public-Authenticated": true, "Public-Unauthenticated": true, "Restricted-Segmented": true,
}

// study5Withheld reports whether a part of a published context has the shape
// of a part that the study withholds.
func study5Withheld(part string) bool {
	switch {
	case part == "no CVSS", part == "KEV", part == "ransomware", part == "reachable from an Internet Gateway",
		study5TestTiers[part], strings.HasPrefix(part, "CVSS "), strings.HasPrefix(part, "scanner severity "):
		return true
	}
	if rest, ok := strings.CutPrefix(part, "EPSS "); ok {
		_, err := strconv.ParseFloat(rest, 64)
		return err == nil && len(rest) == 4
	}
	if rest, ok := strings.CutPrefix(part, "port "); ok {
		num, proto, found := strings.Cut(rest, "/")
		n, err := strconv.Atoi(num)
		return found && err == nil && n > 0 && proto != "" && strings.ToUpper(proto) == proto
	}
	return false
}

// TestStudy5SheetWithholdsExactlyTheWithheldParts checks, on the repository
// data, that the study context is the published context with the withheld
// parts left out: each study part is a published part, in the same relative
// order, no study part has a withheld shape, and each published part that the
// study context lacks has one.
func TestStudy5SheetWithholdsExactlyTheWithheldParts(t *testing.T) {
	for _, r := range study5RepoSheet(t) {
		if r.Study.Finding != r.Published.Finding {
			t.Errorf("finding %s: the narrative %q differs from the published %q", r.ID, r.Study.Finding, r.Published.Finding)
		}
		study := strings.Split(r.Study.Context, study5PartSep)
		published := strings.Split(r.Published.Context, study5PartSep)
		if len(published) <= len(study) {
			t.Errorf("finding %s: the study context %q withholds no part of %q", r.ID, r.Study.Context, r.Published.Context)
		}
		j := 0
		for _, part := range study {
			if study5Withheld(part) {
				t.Errorf("finding %s: the study context shows the withheld part %q", r.ID, part)
			}
			for j < len(published) && published[j] != part {
				if !study5Withheld(published[j]) {
					t.Errorf("finding %s: the published part %q is not withheld and not shown", r.ID, published[j])
				}
				j++
			}
			if j == len(published) {
				t.Errorf("finding %s: the study part %q is not in the published context in order", r.ID, part)
				break
			}
			j++
		}
		for ; j < len(published); j++ {
			if !study5Withheld(published[j]) {
				t.Errorf("finding %s: the published part %q is not withheld and not shown", r.ID, published[j])
			}
		}
	}
}

// TestStudy5SheetFindingDeclaresOnlyTheShownFields pins the JSON fields of the
// narrow struct, so no withheld value can be decoded into the sheet.
func TestStudy5SheetFindingDeclaresOnlyTheShownFields(t *testing.T) {
	want := []string{
		"asset_context", "asset_kind", "classification", "has_rce_plus_lpe", "high_sev_density", "id",
		"product_cluster_size", "title",
	}
	typ := reflect.TypeOf(study5SheetFinding{})
	var got []string
	for i := range typ.NumField() {
		f := typ.Field(i)
		tag, ok := f.Tag.Lookup("json")
		if !f.IsExported() {
			if ok {
				t.Errorf("the unexported field %s carries a JSON tag", f.Name)
			}
			continue
		}
		got = append(got, tag)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("JSON fields = %q, want %q", got, want)
	}
}

// TestStudy5SheetPublishedSheetFailsClosed checks that an absent sheet, a
// malformed row, a row for an id that is not a finding of the set, a repeated
// id, a missing row, a finding cell that is not the narrative, an unknown
// classification and a narrative that the removal rule empties are each
// refused, and that the error names the cause.
func TestStudy5SheetPublishedSheetFailsClosed(t *testing.T) {
	const head = study5TableHeader + "\n" + study5TableRule + "\n"
	const row = "| 1 | X1 | A flaw | Ancillary · CVSS 5.0 | |\n"
	ids := map[string]bool{"X1": true}
	cases := []struct{ name, sheet, want string }{
		{"a row with too few cells", head + "| 1 | X1 | A flaw | |\n", "does not have the five cells"},
		{"a filled word cell", head + "| 1 | X1 | A flaw | Ancillary | narrow |\n", "does not have the five cells"},
		{"a cell without padding", head + "| 1 |X1| A flaw | Ancillary | |\n", "without one space of padding"},
		{"a row with no number", head + "| x | X1 | A flaw | Ancillary | |\n", "does not open on a row number"},
		{"a row for an id that is not a finding of the set", head + row + "| 2 | X9 | A flaw | Ancillary | |\n",
			"line 4: the row of X9 names no finding of the probe set"},
		{"a repeated id", head + row + row, "finding X1 has two rows"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, sheetName(setProbe)), []byte(c.sheet), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := study5ReadPublishedSheet(dir, setProbe, ids)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), sheetName(setProbe)) {
				t.Errorf("err = %v, want %q and the file name", err, c.want)
			}
		})
	}
	if _, err := study5ReadPublishedSheet(t.TempDir(), setProbe, ids); err == nil ||
		!strings.Contains(err.Error(), "read the published sheet of the probe set") ||
		!strings.Contains(err.Error(), sheetName(setProbe)) {
		t.Errorf("absent sheet: err = %v, want the read error with the file name", err)
	}

	finding := study5SheetFinding{ID: "X2", Title: "A flaw", Classification: study5ClassAncillary, set: setProbe}
	rowCases := []struct {
		name      string
		f         study5SheetFinding
		published map[string]study5Cells
		want      string
	}{
		{"a missing row", finding, map[string]study5Cells{"X1": {"A flaw", "Ancillary"}}, "finding X2 has no row in the sheet"},
		{"a finding cell that is not the narrative", finding, map[string]study5Cells{"X2": {"Another flaw", "Ancillary"}},
			"finding X2: the finding cell of the sheet"},
		{"an unknown classification", study5SheetFinding{ID: "X2", Title: "A flaw", Classification: "Other"},
			map[string]study5Cells{"X2": {"A flaw", "Other"}}, "unknown classification"},
		{"a narrative the removal rule empties",
			study5SheetFinding{ID: "X2", Title: "Unauthenticated exploit", Classification: study5ClassAncillary},
			map[string]study5Cells{"X2": {"Unauthenticated exploit", "Ancillary"}}, "leaves the narrative empty"},
	}
	for _, c := range rowCases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := study5SheetRowOf(c.f, c.published, "the sheet"); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// study5MaxAdjacentNumbers is the largest number of adjacent row pairs of the
// sheet whose id numbers differ by 1.
const study5MaxAdjacentNumbers = 6

// study5IDNumber returns the number of an id: the part after its leading
// letter.
func study5IDNumber(t *testing.T, id string) int {
	t.Helper()
	n, err := strconv.Atoi(id[1:])
	if err != nil {
		t.Fatalf("the id %q has no number after its leading letter: %v", id, err)
	}
	return n
}

// TestStudy5SheetOrder checks that the rows are in ascending order of the
// SHA-256 digest of the id, compared as bytes, that a second build gives the
// same order, and that at most study5MaxAdjacentNumbers adjacent pairs of
// rows hold ids whose numbers differ by 1. The FNV-1a order over the 135 ids
// gives 19 such pairs, so the bound fails on it.
func TestStudy5SheetOrder(t *testing.T) {
	rows := study5RepoSheet(t)
	adjacent := 0
	for i := 1; i < len(rows); i++ {
		a, b := rows[i-1].ID, rows[i].ID
		da, db := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
		if c := bytes.Compare(da[:], db[:]); c > 0 || (c == 0 && a >= b) {
			t.Errorf("row %d (%s, %x) is not before row %d (%s, %x)", i, a, da, i+1, b, db)
		}
		if d := study5IDNumber(t, a) - study5IDNumber(t, b); d == 1 || d == -1 {
			adjacent++
		}
	}
	if adjacent > study5MaxAdjacentNumbers {
		t.Errorf("%d adjacent pairs of rows hold ids whose numbers differ by 1, want at most %d",
			adjacent, study5MaxAdjacentNumbers)
	}
	t.Logf("%d adjacent pairs of rows hold ids whose numbers differ by 1", adjacent)
	if again := study5RepoSheet(t); !slices.Equal(study5RowIDs(rows), study5RowIDs(again)) {
		t.Error("a second build gives another order")
	}
}

// study5CopyInputs copies the four labeled sets and their published sheets
// from the data directory of the repository into dir.
func study5CopyInputs(t *testing.T, dir string, withSheets bool) {
	t.Helper()
	for _, set := range study5Sets {
		names := []string{set + study5VectorsSuffix}
		if withSheets {
			names = append(names, sheetName(set))
		}
		for _, name := range names {
			b, err := os.ReadFile(filepath.Join(study5SheetDataDir, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestStudy5SheetFilesAreCurrent checks that the command, run on a copy of
// the repository data, writes the committed sheet and entries file byte for
// byte, and that the entries file writes an ampersand as it is, not as an
// HTML escape.
func TestStudy5SheetFilesAreCurrent(t *testing.T) {
	dir := t.TempDir()
	study5CopyInputs(t, dir, true)
	var runErr error
	out := captureStdout(t, func() { runErr = cmdStudy5Sheet([]string{"-out", dir}) })
	if runErr != nil {
		t.Fatal(runErr)
	}
	if !strings.Contains(out, "135 findings, 125 marked") {
		t.Errorf("output = %q, want the finding and marked counts", out)
	}
	for _, name := range []string{study5SheetFile, study5EntriesFile} {
		fresh, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		committed, err := os.ReadFile(filepath.Join(study5SheetDataDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(fresh, committed) {
			t.Errorf("%s is not current: run the study5-sheet command on the data directory", name)
		}
		if name == study5EntriesFile && !bytes.Contains(committed, []byte("ID, Secrets & Control")) {
			t.Errorf("%s does not write the ampersand as it is", name)
		}
	}
}

// TestStudy5SheetMessages checks, on the repository data, that the user
// message of the entry of each arm is the line "Finding: " and the narrative,
// then the line "Context: " and the context of that entry.
func TestStudy5SheetMessages(t *testing.T) {
	for _, r := range study5RepoSheet(t) {
		arms := []struct {
			name  string
			entry study5Entry
		}{{"arm 1", r.Published}, {"arms 2 and 3", r.Study}, {"arm 4", r.Removed}}
		for _, a := range arms {
			// The plan states both line prefixes (section Persona Prompts),
			// so the test holds them as literals and a change to either
			// constant fails here.
			want := "Finding: " + a.entry.Finding + "\n" + "Context: " + a.entry.Context
			if a.entry.Message != want {
				t.Errorf("finding %s, %s: the message is %q, want %q", r.ID, a.name, a.entry.Message, want)
			}
		}
	}
}

// TestStudy5SheetRenderedRows checks that the committed sheet holds one table
// row per finding, in the order of a fresh build: the row at position i
// carries the number i+1, the id of the row of the build at i, and the
// narrative and the context of its study entry.
func TestStudy5SheetRenderedRows(t *testing.T) {
	rows := study5RepoSheet(t)
	b, err := os.ReadFile(filepath.Join(study5SheetDataDir, study5SheetFile))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(line, "|") || line == study5TableHeader || line == study5TableRule {
			continue
		}
		id, cells, err := study5ParseRow(line)
		if err != nil {
			t.Fatal(err)
		}
		if n == len(rows) {
			t.Fatalf("the sheet holds more than %d rows: %q", len(rows), line)
		}
		r := rows[n]
		n++
		if want := fmt.Sprintf("| %d | ", n); !strings.HasPrefix(line, want) {
			t.Errorf("the row %q does not open on the number %d", line, n)
		}
		if id != r.ID {
			t.Errorf("row %d holds the id %s, want %s", n, id, r.ID)
		}
		if cells.finding != r.Study.Finding || cells.context != r.Study.Context {
			t.Errorf("row %d (%s) shows %q and %q, want the study entry %q and %q",
				n, id, cells.finding, cells.context, r.Study.Finding, r.Study.Context)
		}
	}
	if n != study5FindingCount {
		t.Errorf("the sheet holds %d rows, want %d", n, study5FindingCount)
	}
}

// TestStudy5SheetMalformedSetRefused checks that a set file that is not a
// JSON array of findings is refused, and that the error names the file.
func TestStudy5SheetMalformedSetRefused(t *testing.T) {
	dir := t.TempDir()
	study5CopyInputs(t, dir, false)
	path := filepath.Join(dir, setNonHost+study5VectorsSuffix)
	if err := os.WriteFile(path, []byte("[{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := study5ReadSheetFindings(dir); err == nil || !strings.Contains(err.Error(), "parse "+path) {
		t.Errorf("err = %v, want the parse error of %s", err, path)
	}
}

// TestStudy5SheetCommandFailsClosed checks that the command refuses sets that
// do not hold the 135 findings, an id in two sets, an absent set, an absent
// published sheet and a published row for a finding of another set, and that
// it writes no file in each case.
func TestStudy5SheetCommandFailsClosed(t *testing.T) {
	one := func(id string) []study5SheetFinding {
		return []study5SheetFinding{{ID: id, Title: "A flaw", Classification: study5ClassAncillary}}
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  string
	}{
		{"too few findings", func(t *testing.T, dir string) {
			for i, set := range study5Sets {
				writeStudy5JSON(t, dir, set+study5VectorsSuffix, one("X"+strconv.Itoa(i)))
			}
		}, "the labeled sets hold 4 distinct findings, want 135"},
		{"an id in two sets", func(t *testing.T, dir string) {
			for _, set := range study5Sets {
				writeStudy5JSON(t, dir, set+study5VectorsSuffix, one("X1"))
			}
		}, "finding X1 is in both"},
		{"an absent set", func(t *testing.T, dir string) {
			writeStudy5JSON(t, dir, setGolden+study5VectorsSuffix, one("X1"))
		}, setExposure + study5VectorsSuffix},
		{"an absent published sheet", func(t *testing.T, dir string) {
			study5CopyInputs(t, dir, false)
		}, "read the published sheet of the golden set"},
		{"a published row for a finding of another set", func(t *testing.T, dir string) {
			study5CopyInputs(t, dir, true)
			findings, err := study5ReadSheetFindings(dir)
			if err != nil {
				t.Fatal(err)
			}
			// The first finding is of the first set of study5Sets, which is
			// not the probe set.
			path := filepath.Join(dir, sheetName(setProbe))
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			b = append(b, "\n"+fmt.Sprintf(study5RowFormat, 8, findings[0].ID, "A flaw", "Ancillary")...)
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "names no finding of the probe set"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			c.setup(t, dir)
			if err := cmdStudy5Sheet([]string{"-out", dir}); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
			for _, name := range []string{study5SheetFile, study5EntriesFile} {
				if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s was written, or its state is unknown: %v", name, err)
				}
			}
		})
	}
}
