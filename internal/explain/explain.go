// Package explain формирует человекочитаемое объяснение через text/template.
package explain

import (
	"bytes"
	"fmt"
	"os"
	"text/template"

	"soc-mvp/internal/model"
)

const DefaultTemplate = `Класс события: «{{.Class}}», уверенность модели {{.ConfPct}}%.
Приоритет: {{.Score}}/100 — {{levelRU .Level}} ({{.Level}}){{if .NeedsReview}} [предварительная оценка]{{end}}.
{{if .NeedsReview}}
⚠ ТРЕБУЕТ РУЧНОЙ ПРОВЕРКИ: уверенность ниже порога {{.ThresholdPct}}%, автоматический вердикт не выдаётся.
{{- range .Gaps}}
  • {{.}}
{{- end}}
{{end}}
Вклад факторов в приоритет:
{{- range .Factors}}
  • {{.Name}}: {{printf "%+.1f" .Points}} балл. ({{printf "%.0f" .Share}}%)
{{- end}}
{{if .Reasons}}
Причины изменения приоритета:
{{- range .Reasons}}
  • {{.}}
{{- end}}
{{end}}{{if and .Gaps (not .NeedsReview)}}
Не проверено / ограничения:
{{- range .Gaps}}
  • {{.}}
{{- end}}
{{end}}`

type Data struct {
	Class        string
	ConfPct      string
	Score        int
	Level        string
	NeedsReview  bool
	ThresholdPct string
	Factors      []model.Factor
	Reasons      []string
	Gaps         []string
}

type Explainer struct{ tpl *template.Template }

var levelRU = map[string]string{
	model.LevelLow: "Низкий", model.LevelMedium: "Средний",
	model.LevelHigh: "Высокий", model.LevelCritical: "Критичный",
}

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
		"levelRU": func(l string) string { return levelRU[l] },
	}).Parse(text)
	if err != nil {
		return nil, fmt.Errorf("разбор шаблона: %w", err)
	}
	return &Explainer{tpl: t}, nil
}

func (x *Explainer) Render(d Data) string {
	var buf bytes.Buffer
	if err := x.tpl.Execute(&buf, d); err != nil {
		return fmt.Sprintf("Класс: %s, приоритет: %d (%s). Ошибка шаблона: %v", d.Class, d.Score, d.Level, err)
	}
	return buf.String()
}
