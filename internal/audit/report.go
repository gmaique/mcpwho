package audit

import (
	"fmt"
	"io"
	"math"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/gmaique/mcpwho/internal/glob"
)

// Filter selects the records a report covers. Agent, User and Tool are glob
// patterns; empty means everything.
type Filter struct {
	Agent string
	User  string
	Tool  string
	Since time.Time
}

func (f Filter) matches(rec Record) bool {
	if f.Agent != "" && !glob.Match(f.Agent, rec.Agent) {
		return false
	}
	if f.User != "" && !glob.Match(f.User, rec.User) {
		return false
	}
	if f.Tool != "" && (rec.Method != "tools/call" || !glob.Match(f.Tool, rec.Name)) {
		return false
	}
	if !f.Since.IsZero() {
		at, err := time.Parse(time.RFC3339Nano, rec.Time)
		if err != nil || at.Before(f.Since) {
			return false
		}
	}
	return true
}

type groupKey struct {
	Agent, User, Upstream, Method, Name string
}

type group struct {
	calls, errors, denied int
	// inputRequired counts results of type input_required: round trips in
	// which the server asked the client for more input. They are neither
	// completed calls nor errors.
	inputRequired int
	durations     []float64
}

type denialKey struct {
	Agent, User, Reason string
}

// Report aggregates filtered records.
type Report struct {
	filter Filter
	total  int
	// inputRequired is the number of input_required records across groups;
	// the INPUT_REQ column is printed only when there is one.
	inputRequired int
	first         string
	last          string
	groups        map[groupKey]*group
	denials       map[denialKey]int
}

// NewReport returns an empty report for the given filter.
func NewReport(f Filter) *Report {
	return &Report{filter: f, groups: map[groupKey]*group{}, denials: map[denialKey]int{}}
}

// Add feeds one record into the report.
func (r *Report) Add(rec Record) {
	if !r.filter.matches(rec) {
		return
	}
	r.total++
	if r.first == "" {
		r.first = rec.Time
	}
	r.last = rec.Time

	key := groupKey{rec.Agent, rec.User, rec.Upstream, rec.Method, rec.Name}
	if rec.Kind == "response" {
		key.Method = "(client response)"
	}
	g, ok := r.groups[key]
	if !ok {
		g = &group{}
		r.groups[key] = g
	}
	g.calls++
	switch {
	case rec.Decision == DecisionDeny:
		g.denied++
		r.denials[denialKey{rec.Agent, rec.User, rec.DenyReason}]++
		return
	case rec.Outcome == OutcomeInputRequired:
		g.inputRequired++
		r.inputRequired++
		return
	case isFailure(rec.Outcome):
		g.errors++
	}
	g.durations = append(g.durations, rec.DurationMS)
}

func isFailure(outcome string) bool {
	switch outcome {
	case OutcomeToolError, OutcomeRPCError, OutcomeUpstreamError, OutcomeIncomplete, OutcomeInvalid:
		return true
	}
	return false
}

// percentile uses the nearest-rank method on a sorted slice.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	return sorted[max(rank, 1)-1]
}

func formatMS(v float64) string {
	if math.IsNaN(v) {
		return "-"
	}
	return fmt.Sprintf("%.1f", v)
}

// Write prints the report as aligned text tables.
func (r *Report) Write(w io.Writer) error {
	if r.total == 0 {
		_, err := fmt.Fprintln(w, "no records match")
		return err
	}
	fmt.Fprintf(w, "records: %d   from %s to %s\n\n", r.total, r.first, r.last)

	keys := make([]groupKey, 0, len(r.groups))
	for k := range r.groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		switch {
		case a.Agent != b.Agent:
			return a.Agent < b.Agent
		case a.User != b.User:
			return a.User < b.User
		case a.Upstream != b.Upstream:
			return a.Upstream < b.Upstream
		case a.Method != b.Method:
			return a.Method < b.Method
		default:
			return a.Name < b.Name
		}
	})

	// ERR% is over the calls that ran to an answer: denied calls never reached
	// the upstream and input_required round trips have not finished. Neither
	// is in the percentiles.
	withInput := r.inputRequired > 0
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	header := "AGENT\tUSER\tUPSTREAM\tMETHOD\tNAME\tCALLS\tERRORS\tDENIED"
	if withInput {
		header += "\tINPUT_REQ"
	}
	fmt.Fprintln(tw, header+"\tERR%\tP50_MS\tP95_MS")
	for _, k := range keys {
		g := r.groups[k]
		sort.Float64s(g.durations)
		errRate := "-"
		if finished := g.calls - g.denied - g.inputRequired; finished > 0 {
			errRate = fmt.Sprintf("%.1f", 100*float64(g.errors)/float64(finished))
		}
		name := k.Name
		if name == "" {
			name = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d", k.Agent, k.User, k.Upstream, k.Method, name, g.calls, g.errors, g.denied)
		if withInput {
			fmt.Fprintf(tw, "\t%d", g.inputRequired)
		}
		fmt.Fprintf(tw, "\t%s\t%s\t%s\n", errRate,
			formatMS(percentile(g.durations, 50)), formatMS(percentile(g.durations, 95)))
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	if len(r.denials) == 0 {
		return nil
	}
	dkeys := make([]denialKey, 0, len(r.denials))
	for k := range r.denials {
		dkeys = append(dkeys, k)
	}
	sort.Slice(dkeys, func(i, j int) bool {
		a, b := dkeys[i], dkeys[j]
		switch {
		case a.Agent != b.Agent:
			return a.Agent < b.Agent
		case a.User != b.User:
			return a.User < b.User
		default:
			return a.Reason < b.Reason
		}
	})
	fmt.Fprintln(w, "\ndenials")
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "AGENT\tUSER\tREASON\tCOUNT")
	for _, k := range dkeys {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", k.Agent, k.User, k.Reason, r.denials[k])
	}
	return tw.Flush()
}
