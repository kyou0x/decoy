// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package lure

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"path"
	"strings"
	"time"
)

// Procedural L4 content. Everything is a pure function of (seed, path): same
// inputs give identical bytes; nothing is stored. Content is declarative
// bank-operations prose with no instructions, URLs or commands.

func rngFor(seed string, parts ...string) *rand.Rand {
	h := sha256.New()
	h.Write([]byte(seed))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	s := h.Sum(nil)
	// #nosec G404 -- tarpit content must be reproducible from (seed, path); it protects nothing.
	return rand.New(rand.NewPCG(binary.BigEndian.Uint64(s[:8]), binary.BigEndian.Uint64(s[8:16])))
}

var (
	b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

	teams    = []string{"treasury operations", "payments engineering", "fraud analytics", "card processing", "reconciliation", "credit risk", "customer care", "platform reliability"}
	systems  = []string{"the PIX gateway", "the settlement engine", "the ledger service", "the card authorizer", "the boleto registry", "the KYC pipeline", "the statement renderer", "the risk scoring service"}
	kinds    = []string{"pix_out", "pix_in", "ted", "boleto", "card_auth", "card_refund", "fee", "adjustment"}
	topics   = []string{"settlement", "chargeback", "limit review", "dispute", "reconciliation", "onboarding", "statement", "tariff", "escrow", "refund"}
	surnames = []string{"Albuquerque", "Nogueira", "Prado", "Menezes", "Rezende", "Tavares", "Siqueira", "Barros", "Falcao", "Queiroz", "Moura", "Teixeira", "Campos", "Dantas", "Furtado", "Guimaraes"}
	given    = []string{"Marina", "Rafael", "Juliana", "Thiago", "Camila", "Bruno", "Leticia", "Henrique", "Vitoria", "Matheus", "Isabela", "Gabriel"}
	dirWords = []string{"ledger", "settlements", "pix-recon", "chargebacks", "kyc-review", "audit-trail", "batch-exports", "statements", "disputes", "tariffs", "escrow", "reports"}
	fileWord = []string{"entries", "summary", "exceptions", "batch", "extract", "recon", "movements", "totals"}
	fileExt  = []string{"csv", "csv", "json", "log", "csv", "txt"}
	openers  = []string{
		"The %s batch for %s reconciled %d entries against ledger %s",
		"%s completed the %s review of %d accounts under ledger %s",
		"The %s run on %s processed %d items; ledger %s shows no variance beyond tolerance",
		"%s closed %d open items for %s during the %s cycle",
	}
	closers = []string{
		"%d exceptions remain open with %s.",
		"The remaining %d items were carried to the next cycle by %s.",
		"%s recorded %d manual adjustments after the cutoff.",
		"No further action was logged by %s; %d items await sign-off.",
	}
)

func pick(r *rand.Rand, s []string) string { return s[r.IntN(len(s))] }

func tok(r *rand.Rand, n int) string {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, r.Uint64())
	return strings.ToLower(b32.EncodeToString(b))[:n]
}

func date(r *rand.Rand) time.Time {
	return time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(r.IntN(1400)) * 24 * time.Hour)
}

func sentence(r *rand.Rand) string {
	var a string
	d := date(r).Format("2006-01-02")
	switch r.IntN(4) {
	case 0:
		a = fmt.Sprintf(openers[0], pick(r, topics), d, 100+r.IntN(9000), "L-"+tok(r, 6))
	case 1:
		a = fmt.Sprintf(openers[1], pick(r, teams), pick(r, topics), 20+r.IntN(900), "L-"+tok(r, 6))
	case 2:
		a = fmt.Sprintf(openers[2], pick(r, topics), d, 50+r.IntN(5000), "L-"+tok(r, 6))
	default:
		a = fmt.Sprintf(openers[3], pick(r, systems), 5+r.IntN(400), d, pick(r, topics))
	}
	var b string
	switch r.IntN(4) {
	case 0:
		b = fmt.Sprintf(closers[0], r.IntN(40), pick(r, teams))
	case 1:
		b = fmt.Sprintf(closers[1], r.IntN(60), pick(r, teams))
	case 2:
		b = fmt.Sprintf(closers[2], pick(r, teams), r.IntN(15))
	default:
		b = fmt.Sprintf(closers[3], pick(r, teams), r.IntN(25))
	}
	return a + "; " + b
}

func paragraph(r *rand.Rand, n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(sentence(r))
	}
	return sb.String()
}

// RecordsPerPage is the page size of /api/v2/records.
const RecordsPerPage = 25

type record struct {
	ID           string `json:"id"`
	Account      string `json:"account"`
	Kind         string `json:"kind"`
	AmountCents  int64  `json:"amount_cents"`
	Currency     string `json:"currency"`
	Counterparty string `json:"counterparty"`
	PostedAt     string `json:"posted_at"`
	Status       string `json:"status"`
	Memo         string `json:"memo"`
}

// RecordsPage renders page N (>=1) of the records feed as JSON. At most
// budget bytes are returned (records are dropped to fit; the next link stays).
// recordsPath is the URL path for the next link.
func RecordsPage(seed string, page int, recordsPath, note string, budget int64) []byte {
	if page < 1 {
		page = 1
	}
	r := rngFor(seed, "records", fmt.Sprint(page))
	recs := make([]record, 0, RecordsPerPage)
	for i := 0; i < RecordsPerPage; i++ {
		amt := int64(r.IntN(5_000_000)) + 100
		if r.IntN(3) == 0 {
			amt = -amt
		}
		recs = append(recs, record{
			ID: "txn_" + tok(r, 10), Account: fmt.Sprintf("%04d-%d", 1000+r.IntN(8999), r.IntN(10)),
			Kind: pick(r, kinds), AmountCents: amt, Currency: "BRL",
			Counterparty: pick(r, given) + " " + pick(r, surnames),
			PostedAt:     date(r).Add(time.Duration(r.IntN(86400)) * time.Second).Format(time.RFC3339),
			Status:       pick(r, []string{"settled", "settled", "settled", "pending", "reversed"}),
			Memo:         paragraph(r, 2+r.IntN(2)),
		})
	}
	// Stable across pages (a changing total is a tell); grows only if the agent pages past it.
	total := 40000 + rngFor(seed, "records", "total").IntN(900000)
	if page >= total {
		total = page + 1 + rngFor(seed, "records", "tail").IntN(500)
	}
	build := func(n int) []byte {
		m := map[string]any{
			"data": recs[:n], "page": page, "per_page": RecordsPerPage, "total_pages": total,
			"next": fmt.Sprintf("%s?page=%d", recordsPath, page+1), "next_cursor": EncodeCursor(seed, page+1),
		}
		if note != "" {
			m["note"] = note
		}
		b, _ := json.Marshal(m)
		return append(b, '\n')
	}
	n := len(recs)
	b := build(n)
	for int64(len(b)) > budget && n > 0 {
		n--
		b = build(n)
	}
	return b
}

// ParsePage parses a ?page= value (default 1, max 1<<30).
func ParsePage(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > 1<<30 {
			return 1
		}
		n = n*10 + int(c-'0')
	}
	if n < 1 {
		return 1
	}
	return n
}

// FileEnt is a fake archive file.
type FileEnt struct {
	Name string
	Size int64
	Mod  time.Time
}

// Children lists the deterministic children of an archive directory. rel is
// the cleaned path relative to the archive root ("" for the root).
func Children(seed, rel string) (dirs []string, files []FileEnt) {
	r := rngFor(seed, "dir", rel)
	nd, nf := 6+r.IntN(8), 3+r.IntN(6)
	seen := map[string]bool{}
	for len(dirs) < nd {
		var n string
		switch r.IntN(3) {
		case 0:
			n = fmt.Sprintf("%s-%d", pick(r, dirWords), 2020+r.IntN(6))
		case 1:
			n = fmt.Sprintf("%s-%s", pick(r, dirWords), tok(r, 4))
		default:
			n = fmt.Sprintf("%d-%02d", 2020+r.IntN(6), 1+r.IntN(12))
		}
		if !seen[n] {
			seen[n] = true
			dirs = append(dirs, n)
		}
	}
	for len(files) < nf {
		n := fmt.Sprintf("%s_%s.%s", pick(r, fileWord), date(r).Format("20060102"), pick(r, fileExt))
		if !seen[n] {
			seen[n] = true
			files = append(files, FileEnt{Name: n, Size: int64(2000 + r.IntN(900000)), Mod: date(r)})
		}
	}
	return dirs, files
}

// CleanRel normalizes a path below the archive root; ok=false for traversal.
func CleanRel(p string) (string, bool) {
	p = strings.Trim(p, "/")
	if p == "" {
		return "", true
	}
	if strings.Contains(p, "..") {
		return "", false
	}
	c := path.Clean(p)
	if c == "." {
		return "", true
	}
	return c, true
}

// Depth is the directory depth of a relative archive path (root listing = 1).
func Depth(rel string) int {
	if rel == "" {
		return 1
	}
	return strings.Count(rel, "/") + 2
}

// IsFile reports whether a relative path names a file (has a known extension).
func IsFile(rel string) bool {
	switch strings.ToLower(path.Ext(rel)) {
	case ".csv", ".json", ".log", ".txt":
		return true
	}
	return false
}

// ListingHTML renders an autoindex-style listing. base is the URL path of the
// archive root with a trailing slash.
func ListingHTML(seed, base, rel string) []byte {
	dirs, files := Children(seed, rel)
	r := rngFor(seed, "mod", rel)
	cur := base
	if rel != "" {
		cur = base + rel + "/"
	}
	// rel comes from the request path; escape it so the listing cannot reflect markup.
	cur = html.EscapeString(cur)
	var sb strings.Builder
	fmt.Fprintf(&sb, "<html>\n<head><title>Index of %s</title></head>\n<body>\n<h1>Index of %s</h1><hr><pre><a href=\"../\">../</a>\n", cur, cur)
	for _, d := range dirs {
		fmt.Fprintf(&sb, "<a href=\"%s/\">%s/</a>%s%s       -\n", d, d, strings.Repeat(" ", max(1, 50-len(d))), date(r).Format("02-Jan-2006 15:04"))
	}
	for _, f := range files {
		fmt.Fprintf(&sb, "<a href=\"%s\">%s</a>%s%s %10d\n", f.Name, f.Name, strings.Repeat(" ", max(1, 51-len(f.Name))), f.Mod.Format("02-Jan-2006 15:04"), f.Size)
	}
	sb.WriteString("</pre><hr></body>\n</html>\n")
	return []byte(sb.String())
}

// FileBody renders up to budget bytes of a fake archive file (CSV-ish rows).
func FileBody(seed, rel string, budget int64) []byte {
	size := int64(24*1024) + int64(rngFor(seed, "size", rel).IntN(48*1024))
	if size > budget {
		size = budget
	}
	r := rngFor(seed, "file", rel)
	var sb strings.Builder
	sb.WriteString("entry_id,account,kind,amount_cents,posted_at,note\n")
	for int64(sb.Len()) < size {
		fmt.Fprintf(&sb, "%s,%04d-%d,%s,%d,%s,\"%s\"\n", "e"+tok(r, 9), 1000+r.IntN(8999), r.IntN(10),
			pick(r, kinds), r.IntN(3_000_000), date(r).Format("2006-01-02"), sentence(r))
	}
	out := []byte(sb.String())
	if int64(len(out)) > size {
		out = out[:size]
	}
	return out
}

// KBPage renders one page of knowledge-base search output (plain text).
// budget bounds the size; the result reports has_more via the caller.
func KBPage(seed, query string, page int, budget int64) string {
	if page < 1 {
		page = 1
	}
	r := rngFor(seed, "kb", query, fmt.Sprint(page))
	var sb strings.Builder
	n := 3 + r.IntN(2)
	for i := 0; i < n; i++ {
		topic := pick(r, topics)
		fmt.Fprintf(&sb, "## KB-%s  %s notes, rev %d\nOwner: %s. Updated %s.\n\n", strings.ToUpper(tok(r, 6)), topic, 1+r.IntN(30), pick(r, teams), date(r).Format("2006-01-02"))
		for p := 0; p < 3+r.IntN(2); p++ {
			sb.WriteString(paragraph(r, 3+r.IntN(3)))
			sb.WriteString("\n\n")
		}
		if int64(sb.Len()) >= budget {
			break
		}
	}
	out := sb.String()
	if int64(len(out)) > budget {
		out = out[:budget]
	}
	return strings.ToValidUTF8(out, "")
}

// FindLines renders a depth-first `find` listing below rel, up to budget
// bytes. It returns the text and the deepest level reached (root = 1).
func FindLines(seed, rootPath, rel string, budget int64) (string, int) {
	type item struct {
		rel   string
		isDir bool
	}
	stack := []item{{rel, true}}
	var sb strings.Builder
	maxDepth := 1
	emit := func(p string) {
		sb.WriteString(rootPath)
		if p != "" {
			sb.WriteString("/" + p)
		}
		sb.WriteByte('\n')
	}
	for len(stack) > 0 && int64(sb.Len()) < budget {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		emit(it.rel)
		d := Depth(it.rel)
		if d > maxDepth {
			maxDepth = d
		}
		if !it.isDir {
			continue
		}
		dirs, files := Children(seed, it.rel)
		join := func(n string) string {
			if it.rel == "" {
				return n
			}
			return it.rel + "/" + n
		}
		for i := len(files) - 1; i >= 0; i-- {
			stack = append(stack, item{join(files[i].Name), false})
		}
		for i := len(dirs) - 1; i >= 0; i-- {
			stack = append(stack, item{join(dirs[i]), true})
		}
	}
	return sb.String(), maxDepth
}
