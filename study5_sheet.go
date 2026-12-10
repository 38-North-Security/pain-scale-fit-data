package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The sheet of Study 5 shows each finding as the validation plan states:
// the narrative unchanged, the asset kind and the asset context where the
// labeled set carries them, the classification and the proximate facts. It
// shows no field of the CVSS score, the scanner severity, the exposure tier,
// the port, the internet reachability, KEV membership, the EPSS percentile or
// the ransomware flag. The narrative and the asset context are shown as the
// labeled set states them, and some of them state such a fact in words. The
// entries file holds, for each finding, the entry of
// arm 1 (the row of the published sheet of its labeled set), the entry of
// arms 2 and 3 (the row of this sheet) and the entry of arm 4 (the row of
// this sheet with the listed terms removed).

// The files the sheet command reads and writes.
const (
	// study5SheetFile is the sheet of the study, in the data directory.
	study5SheetFile = "study5_labeling_sheet.md"
	// study5EntriesFile holds the three entries of each finding.
	study5EntriesFile = "study5_entries.json"
)

// The parts of an entry. The phrases and their order are those of the
// published sheets.
const (
	// study5PartSep joins the parts of a context: a space, a middle dot and
	// a space.
	study5PartSep = " · "
	// study5AssetKindPrefix opens the asset kind part.
	study5AssetKindPrefix = "asset kind "
	// study5DensityFormat is the part of the co-located density signal.
	study5DensityFormat = "%d co-located high-sev"
	// study5ClusterFormat is the part of the product cluster signal.
	study5ClusterFormat = "%d-CVE product cluster"
	// study5PairPart is the part of the remote code execution and local
	// privilege escalation pair.
	study5PairPart = "RCE+LPE pair"
	// study5FindingPrefix opens the first line of the user message.
	study5FindingPrefix = "Finding: "
	// study5ContextPrefix opens the second line of the user message.
	study5ContextPrefix = "Context: "
)

// The table of a sheet. A row of a published sheet splits at each bar into
// study5RowPieces pieces: an empty piece, the number, the id, the finding,
// the context, the empty word cell and an empty piece.
const (
	study5TableHeader = "| # | ID | Finding | Context | Your word |"
	study5TableRule   = "|---|---|---|---|---|"
	study5RowFormat   = "| %d | %s | %s | %s | |\n"
	study5RowPieces   = 7
	study5WordCell    = 5
	study5EmptyCell   = " "
)

// study5SheetIntro is the paragraph above the table of the sheet. It names
// no withheld value.
const study5SheetIntro = "This sheet holds the entry of each finding of Study 5 of the validation plan. " +
	"The instruction and the definitions of the four levels are in the section Persona Prompts of the " +
	"validation plan. Each row shows the narrative of the finding, the asset kind and the asset context " +
	"where the labeled set carries them, the classification of the asset and the proximate-vulnerability " +
	"facts. The order of the findings is set by a stable hash of the identifier."

// study5Terms are the terms that mark an entry and that arm 4 removes, as
// the validation plan lists them.
var study5Terms = []string{
	"unauthenticated", "authenticated", "pre-auth", "privileged", "admin-only", "local", "requiring", "requires",
	"victim", "click", "segmented", "internal", "public", "internet", "internet-facing", "reachable", "exposed",
	"firewall", "bastion", "behind", "wormable", "exploited", "exploit", "exploits", "kev", "epss", "ransomware",
}

// study5TermSet holds the terms for lookup.
var study5TermSet = study5Lookup(study5Terms)

// study5Lookup returns a set that holds each of the given words.
func study5Lookup(words []string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
}

// study5WordPattern matches a word of the marking rule: a maximal run of
// ASCII letters and digits, joined by single hyphens.
var study5WordPattern = regexp.MustCompile(`[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*`)

// study5SpaceRun matches a run of two or more spaces.
var study5SpaceRun = regexp.MustCompile(` {2,}`)

// study5SheetFinding is the part of one labeled finding that the sheet
// shows. It declares no field that holds a withheld value, so no withheld
// field can reach the sheet. The narrative and the asset context are shown
// as the labeled set states them.
type study5SheetFinding struct {
	ID                 string `json:"id"`
	Title              string `json:"title"`
	AssetKind          string `json:"asset_kind"`
	AssetContext       string `json:"asset_context"`
	Classification     string `json:"classification"`
	HighSevDensity     int    `json:"high_sev_density"`
	ProductClusterSize int    `json:"product_cluster_size"`
	HasRCEPlusLPE      bool   `json:"has_rce_plus_lpe"`

	set string // the labeled set the row was read from
}

// study5Entry is the entry of one finding in one arm: the narrative, the
// context and the user message of one request.
type study5Entry struct {
	Finding string `json:"finding"`
	Context string `json:"context"`
	Message string `json:"message"`
}

// study5SheetRow holds the three entries of one finding and whether a listed
// term marks it. Terms are the listed terms that matched, sorted.
type study5SheetRow struct {
	ID        string      `json:"id"`
	Set       string      `json:"set"`
	Marked    bool        `json:"marked"`
	Terms     []string    `json:"terms"`
	Published study5Entry `json:"published"`
	Study     study5Entry `json:"study"`
	Removed   study5Entry `json:"removed"`
}

// study5Cells are the finding cell and the context cell of one row of a
// published sheet.
type study5Cells struct {
	finding, context string
}

// study5WordTerms returns the listed terms that one word matches, in lower
// case: the word when it is a listed term, and each of its hyphen-separated
// parts that is a listed term.
func study5WordTerms(word string) []string {
	lower := strings.ToLower(word)
	var terms []string
	if study5TermSet[lower] {
		terms = append(terms, lower)
	}
	if !strings.Contains(lower, "-") {
		return terms
	}
	for _, part := range strings.Split(lower, "-") {
		if study5TermSet[part] {
			terms = append(terms, part)
		}
	}
	return terms
}

// study5TextTerms returns the listed terms that the words of a text match,
// with repeats.
func study5TextTerms(text string) []string {
	var terms []string
	for _, w := range study5WordPattern.FindAllString(text, -1) {
		terms = append(terms, study5WordTerms(w)...)
	}
	return terms
}

// study5RemoveTerms applies the removal rule of arm 4 to one text. It
// deletes each word that matches a listed term, whole, so a hyphen-joined
// word that matches by one part goes entirely. It then reduces each run of
// spaces to one space, deletes a space before a comma, and deletes spaces
// and commas at the start and at the end. Other punctuation stays.
func study5RemoveTerms(text string) string {
	s := study5WordPattern.ReplaceAllStringFunc(text, func(w string) string {
		if len(study5WordTerms(w)) > 0 {
			return ""
		}
		return w
	})
	s = study5SpaceRun.ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, " ,", ",")
	return strings.Trim(s, " ,")
}

// study5ContextParts returns the parts of the context of a study entry, in
// the order of the published sheets, with every withheld part left out. The
// asset context is passed apart from the finding, so arm 4 can pass its
// cleaned form. An empty asset context has no part. It fails on a
// classification that is not one of the seven of the model.
func study5ContextParts(f study5SheetFinding, assetContext string) ([]string, error) {
	if _, ok := study5Classes[f.Classification]; !ok {
		return nil, fmt.Errorf("finding %s: unknown classification %q", f.ID, f.Classification)
	}
	var parts []string
	if f.AssetKind != "" {
		parts = append(parts, study5AssetKindPrefix+f.AssetKind)
	}
	if assetContext != "" {
		parts = append(parts, assetContext)
	}
	parts = append(parts, f.Classification)
	if f.HighSevDensity > 0 {
		parts = append(parts, fmt.Sprintf(study5DensityFormat, f.HighSevDensity))
	}
	if f.ProductClusterSize > 0 {
		parts = append(parts, fmt.Sprintf(study5ClusterFormat, f.ProductClusterSize))
	}
	if f.HasRCEPlusLPE {
		parts = append(parts, study5PairPart)
	}
	return parts, nil
}

// study5NewEntry returns the entry of a narrative and a context, with the
// user message of its request.
func study5NewEntry(finding, context string) study5Entry {
	return study5Entry{
		Finding: finding,
		Context: context,
		Message: study5FindingPrefix + finding + "\n" + study5ContextPrefix + context,
	}
}

// study5ReadSheetFindings reads the labeled sets for the sheet, with the
// checks of study5ReadSets.
func study5ReadSheetFindings(dir string) ([]study5SheetFinding, error) {
	return study5ReadSets(dir,
		func(f study5SheetFinding) string { return f.ID },
		func(f *study5SheetFinding, set string) { f.set = set })
}

// study5ParseRow reads one row of a published sheet. Each of its first four
// cells carries one space of padding on each side, which is removed, and its
// word cell is empty. The number must be a positive integer.
func study5ParseRow(line string) (string, study5Cells, error) {
	pieces := strings.Split(line, "|")
	if len(pieces) != study5RowPieces || pieces[0] != "" || pieces[study5RowPieces-1] != "" ||
		pieces[study5WordCell] != study5EmptyCell {
		return "", study5Cells{}, fmt.Errorf("the row %q does not have the five cells of a sheet row", line)
	}
	var cells [4]string
	for i := range cells {
		c := pieces[i+1]
		if len(c) < 3 || c[0] != ' ' || c[len(c)-1] != ' ' {
			return "", study5Cells{}, fmt.Errorf("the row %q has a cell without one space of padding on each side", line)
		}
		cells[i] = c[1 : len(c)-1]
	}
	if n, err := strconv.Atoi(cells[0]); err != nil || n < 1 {
		return "", study5Cells{}, fmt.Errorf("the row %q does not open on a row number", line)
	}
	return cells[1], study5Cells{finding: cells[2], context: cells[3]}, nil
}

// study5ReadPublishedSheet reads the published sheet of one set and returns
// the cells of each row by id. ids holds the ids of the findings of the set.
// Every line that opens on a bar, except the header and the rule under it,
// must be a sheet row. It fails when the file is absent, when a row is
// malformed, when a row names an id that is not in ids and when an id has two
// rows.
func study5ReadPublishedSheet(dir, set string, ids map[string]bool) (map[string]study5Cells, error) {
	path := filepath.Join(dir, sheetName(set))
	b, err := os.ReadFile(path) // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
	if err != nil {
		return nil, fmt.Errorf("read the published sheet of the %s set: %w", set, err)
	}
	rows := map[string]study5Cells{}
	for i, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "|") || line == study5TableHeader || line == study5TableRule {
			continue
		}
		id, cells, err := study5ParseRow(line)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		if !ids[id] {
			return nil, fmt.Errorf("%s line %d: the row of %s names no finding of the %s set", path, i+1, id, set)
		}
		if _, dup := rows[id]; dup {
			return nil, fmt.Errorf("%s: finding %s has two rows", path, id)
		}
		rows[id] = cells
	}
	return rows, nil
}

// study5SheetRowOf builds the three entries of one finding. published holds
// the rows of the published sheet of its set, which sheet names. It fails
// when the finding has no row there, when the finding cell of its row is not
// its narrative, and when the removal rule leaves its narrative empty.
func study5SheetRowOf(f study5SheetFinding, published map[string]study5Cells, sheet string) (study5SheetRow, error) {
	pub, ok := published[f.ID]
	if !ok {
		return study5SheetRow{}, fmt.Errorf("finding %s has no row in %s", f.ID, sheet)
	}
	if pub.finding != f.Title {
		return study5SheetRow{}, fmt.Errorf("finding %s: the finding cell of %s is %q, and the narrative of its labeled set is %q",
			f.ID, sheet, pub.finding, f.Title)
	}
	parts, err := study5ContextParts(f, f.AssetContext)
	if err != nil {
		return study5SheetRow{}, err
	}
	removedTitle := study5RemoveTerms(f.Title)
	if removedTitle == "" {
		return study5SheetRow{}, fmt.Errorf("finding %s: the removal rule leaves the narrative empty", f.ID)
	}
	removedParts, err := study5ContextParts(f, study5RemoveTerms(f.AssetContext))
	if err != nil {
		return study5SheetRow{}, err
	}
	terms := append(study5TextTerms(f.Title), study5TextTerms(f.AssetContext)...)
	slices.Sort(terms)
	terms = slices.Compact(terms)
	if terms == nil {
		terms = []string{}
	}
	return study5SheetRow{
		ID:        f.ID,
		Set:       f.set,
		Marked:    len(terms) > 0,
		Terms:     terms,
		Published: study5NewEntry(pub.finding, pub.context),
		Study:     study5NewEntry(f.Title, strings.Join(parts, study5PartSep)),
		Removed:   study5NewEntry(removedTitle, strings.Join(removedParts, study5PartSep)),
	}, nil
}

// study5SortRows orders the rows by the SHA-256 digest of the id, compared as
// bytes, ascending, with the id deciding a tie.
func study5SortRows(rows []study5SheetRow) {
	slices.SortFunc(rows, func(a, b study5SheetRow) int {
		da, db := sha256.Sum256([]byte(a.ID)), sha256.Sum256([]byte(b.ID))
		if c := bytes.Compare(da[:], db[:]); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// study5BuildSheet reads the findings and the published sheets in dir and
// returns the entries of every finding, in the order of the sheet.
func study5BuildSheet(dir string) ([]study5SheetRow, error) {
	findings, err := study5ReadSheetFindings(dir)
	if err != nil {
		return nil, err
	}
	ids := make(map[string]map[string]bool, len(study5Sets))
	for _, f := range findings {
		if ids[f.set] == nil {
			ids[f.set] = map[string]bool{}
		}
		ids[f.set][f.ID] = true
	}
	published := make(map[string]map[string]study5Cells, len(study5Sets))
	for _, set := range study5Sets {
		if published[set], err = study5ReadPublishedSheet(dir, set, ids[set]); err != nil {
			return nil, err
		}
	}
	rows := make([]study5SheetRow, 0, len(findings))
	for _, f := range findings {
		row, err := study5SheetRowOf(f, published[f.set], filepath.Join(dir, sheetName(f.set)))
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	study5SortRows(rows)
	return rows, nil
}

// study5RenderSheet returns the sheet of the study: a title, the paragraph
// and one table row per finding, in the row shape of the published sheets.
func study5RenderSheet(rows []study5SheetRow) []byte {
	var b strings.Builder
	b.WriteString("# Study 5 Labeling Sheet\n\n")
	b.WriteString(study5SheetIntro + "\n\n")
	b.WriteString(study5TableHeader + "\n")
	b.WriteString(study5TableRule + "\n")
	for i, r := range rows {
		fmt.Fprintf(&b, study5RowFormat, i+1, r.ID, r.Study.Finding, r.Study.Context)
	}
	return []byte(b.String())
}

// study5RenderEntries returns the entries file: the rows as a JSON array
// with a two-space indent and a final newline. HTML characters are written
// as they are, so an ampersand in a classification is not escaped.
func study5RenderEntries(rows []study5SheetRow) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rows); err != nil {
		return nil, fmt.Errorf("encode the Study 5 entries: %w", err)
	}
	return buf.Bytes(), nil
}

// study5WriteSheet renders the sheet and the entries file and writes both
// into dir. Both are rendered before either is written.
func study5WriteSheet(dir string, rows []study5SheetRow) error {
	entries, err := study5RenderEntries(rows)
	if err != nil {
		return err
	}
	sheet := filepath.Join(dir, study5SheetFile)
	if err := os.WriteFile(sheet, study5RenderSheet(rows), 0o600); err != nil { // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
		return fmt.Errorf("write %s: %w", sheet, err)
	}
	path := filepath.Join(dir, study5EntriesFile)
	if err := os.WriteFile(path, entries, 0o600); err != nil { // #nosec G703 -- a fixed file name in the data directory the operator names on the command line
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// cmdStudy5Sheet writes the sheet of Study 5 and the entries of its four
// arms into the data directory. It reads the labeled sets and their
// published sheets from the same directory, and it writes nothing when a
// read fails.
func cmdStudy5Sheet(args []string) error {
	dir := outDir(args)
	rows, err := study5BuildSheet(dir)
	if err != nil {
		return err
	}
	if err := study5WriteSheet(dir, rows); err != nil {
		return err
	}
	marked := 0
	for _, r := range rows {
		if r.Marked {
			marked++
		}
	}
	fmt.Printf("wrote %s and %s: %d findings, %d marked by a listed term\n",
		study5SheetFile, study5EntriesFile, len(rows), marked)
	return nil
}
