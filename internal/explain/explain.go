// Package explain формирует человекочитаемое объяснение через text/template.
package explain

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"text/template"

	"soc-mvp/internal/model"
)

const DefaultTemplate = `╔══════════════════════════════════════════════════════════════════════╗
║                     SOC SECURITY MONITOR                             ║
║                       EVENT ANALYSIS                                 ║
╚══════════════════════════════════════════════════════════════════════╝

  DETECTED AT    : {{.Time}}
  SOURCE         : {{upper .Source}}
  STATUS         : {{upper .Status}}

{{line}}
  THREAT DETECTED
{{line}}

  THREAT CLASS   : {{.Class}}
  SEVERITY       : {{upper .Level}}
  PRIORITY SCORE : {{.Score}}/100
  CONFIDENCE     : {{.ConfPct}}%
  MANUAL REVIEW  : {{if .NeedsReview}}REQUIRED (confidence below {{.ThresholdPct}}%){{else}}NOT REQUIRED{{end}}

{{line}}
  TARGET INFORMATION
{{line}}

  Username       : {{if .Username}}{{.Username}}{{else}}N/A{{end}}
  Source IP      : {{.SrcIP}}
  Destination    : {{if .DstHost}}{{.DstHost}}{{else}}N/A{{end}}
  Event Type     : {{.Type}}
  Failed Logins  : {{.Failed}}
  Scanned Ports  : {{.Ports}}

{{line}}
  RISK ANALYSIS
{{line}}

  {{printf "%-40s %8s %14s" "FACTOR" "SCORE" "CONTRIBUTION"}}
  {{dash}}
{{- range .Factors}}
  {{printf "%-40s %+8.1f %13.1f%%" .Name .Points .Share}}
{{- end}}
  {{dash}}
  {{printf "%-40s %8.1f %13.1f%%" "TOTAL" .Total 100.0}}

{{line}}
  DETECTION REASONS
{{line}}

{{range .Reasons}}  [+] {{.}}
{{else}}  [-] none
{{end}}
{{line}}
  MISSING DATA / UNCERTAINTY
{{line}}

{{range .Gaps}}  [!] {{.}}
{{else}}  NONE
{{end}}
{{line}}
  RECOMMENDED ACTIONS
{{line}}

{{range $i, $a := .Actions}}  [{{inc $i}}] {{$a}}
{{end}}
{{line}}
  FINAL ASSESSMENT
{{line}}

  {{.Summary}}

  The event received a {{upper .Level}} priority score ({{.Score}}/100).
  Model classification confidence: {{.ConfPct}}%.
`

type Data struct {
	Time, Source, Status     string
	Username, SrcIP, DstHost string
	Type                     string
	Failed, Ports            int
	Class, ConfPct, Level    string
	Score                    int
	NeedsReview              bool
	ThresholdPct             string
	Factors                  []model.Factor
	Total                    float64
	Reasons, Gaps, Actions   []string
	Summary                  string
}

var actions = map[string][]string{
	model.ClassBruteForce: {
		"Investigate authentication logs.",
		"Verify source IP reputation.",
		"Check for successful logins after failed attempts.",
		"Verify whether activity is legitimate.",
		"Consider blocking the source IP if the attack is confirmed.",
	},
	model.ClassSuspiciousLogin: {
		"Contact the account owner to confirm the login.",
		"Review session activity after the login.",
		"Consider forcing a password reset.",
	},
	model.ClassNetworkScan: {
		"Review firewall logs for the source IP.",
		"Check which ports and hosts were probed.",
		"Consider blocking the source IP.",
	},
	model.ClassNormal: {"No action required."},
}

// Actions возвращает рекомендуемые действия для класса события.
func Actions(class string) []string { return actions[class] }

type Explainer struct{ tpl *template.Template }

// New создаёт объяснитель. Если file пуст — используется шаблон по умолчанию.
func New(file string) (*Explainer, error) {
	text := DefaultTemplate
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("чтение шаблона: %w", err)
		}
		text = string(b)
	}
	t, err := template.New("explain").Funcs(template.FuncMap{
		"line":  func() string { return strings.Repeat("━", 72) },
		"dash":  func() string { return strings.Repeat("─", 70) },
		"upper": strings.ToUpper,
		"inc":   func(i int) int { return i + 1 },
	}).Parse(text)
	if err != nil {
		return nil, fmt.Errorf("разбор шаблона: %w", err)
	}
	return &Explainer{tpl: t}, nil
}

func (x *Explainer) Render(d Data) string {
	var buf bytes.Buffer
	if err := x.tpl.Execute(&buf, d); err != nil {
		return fmt.Sprintf("Class: %s, priority: %d (%s). Template error: %v", d.Class, d.Score, d.Level, err)
	}
	return buf.String()
}
