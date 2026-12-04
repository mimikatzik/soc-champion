// Package engine — прозрачная классификация (softmax по взвешенным признакам)
// и расчёт приоритета (сумма вкладов факторов).
package engine

import (
	"fmt"
	"math"
	"sort"

	"soc-mvp/internal/model"
)

// Features — признаки, полученные после нормализации и обогащения.
type Features struct {
	Type     string
	Failed   int // максимум из счётчиков за окно (по IP, по учётке) и значения SIEM
	Ports    int
	Crit     float64
	Rep      float64
	KnownIP  bool
	OffHours bool
}

type Result struct {
	Class       string
	Confidence  float64
	Probs       map[string]float64
	Score       int
	Level       string
	NeedsReview bool
	Factors     []model.Factor
	Reasons     []string
	Conflicts   []string // противоречивые признаки (для A1)
}

type Engine struct {
	ConfThreshold float64
}

const temperature = 4.0

var severity = map[string]float64{
	model.ClassBruteForce:      0.80,
	model.ClassSuspiciousLogin: 0.75,
	model.ClassNetworkScan:     0.50,
	model.ClassNormal:          0.05,
}

func clamp(x float64) float64 { return math.Max(0, math.Min(1, x)) }

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// scores — «сырые» оценки классов по признакам.
func scores(f Features) (map[string]float64, float64) {
	s := map[string]float64{
		model.ClassBruteForce:      0,
		model.ClassSuspiciousLogin: 0,
		model.ClassNetworkScan:     0,
	}
	intensity := 0.0
	switch f.Type {
	case model.TypeLoginFailed:
		if f.Failed >= 3 {
			intensity = clamp(float64(f.Failed) / 15)
			s[model.ClassBruteForce] = 0.7*intensity + 0.2*f.Rep + 0.1*b2f(!f.KnownIP)
		}
	case model.TypeLoginSuccess:
		intensity = clamp(float64(f.Failed) / 5)
		s[model.ClassSuspiciousLogin] = 0.30*f.Rep + 0.25*b2f(!f.KnownIP) + 0.15*b2f(f.OffHours) + 0.30*intensity
		intensity = math.Max(intensity, b2f(f.OffHours)*0.5)
	case model.TypeNetworkScan:
		if f.Ports >= 5 {
			intensity = clamp(float64(f.Ports) / 50)
			s[model.ClassNetworkScan] = 0.8*intensity + 0.2*f.Rep
		}
	}
	maxOther := 0.0
	for _, v := range s {
		maxOther = math.Max(maxOther, v)
	}
	s[model.ClassNormal] = 0.8 * (1 - maxOther)
	return s, intensity
}

func softmax(s map[string]float64) map[string]float64 {
	sum := 0.0
	p := map[string]float64{}
	for k, v := range s {
		p[k] = math.Exp(v * temperature)
		sum += p[k]
	}
	for k := range p {
		p[k] /= sum
	}
	return p
}

func LevelFor(score int) string {
	switch {
	case score >= 75:
		return model.LevelCritical
	case score >= 50:
		return model.LevelHigh
	case score >= 25:
		return model.LevelMedium
	}
	return model.LevelLow
}

func (e Engine) Analyze(f Features) Result {
	raw, intensity := scores(f)
	probs := softmax(raw)

	type kv struct {
		k string
		v float64
	}
	var ranked []kv
	for k, v := range probs {
		ranked = append(ranked, kv{k, v})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].v == ranked[j].v {
			return ranked[i].k < ranked[j].k
		}
		return ranked[i].v > ranked[j].v
	})
	class, conf := ranked[0].k, ranked[0].v

	r := Result{Class: class, Confidence: conf, Probs: probs}
	r.NeedsReview = conf < e.ConfThreshold
	if r.NeedsReview {
		r.Conflicts = append(r.Conflicts, fmt.Sprintf(
			"признаки дали противоречивый сигнал: «%s» (%.0f%%) против «%s» (%.0f%%)",
			ranked[0].k, ranked[0].v*100, ranked[1].k, ranked[1].v*100))
		if f.Type == model.TypeLoginFailed && f.Failed < 8 {
			r.Conflicts = append(r.Conflicts, fmt.Sprintf("мало неудачных попыток за окно (%d) для уверенного вердикта", f.Failed))
		}
	}

	// ---- приоритет ----
	sev := severity[class]
	threat := 1 - probs[model.ClassNormal]
	add := func(name string, pts float64) {
		r.Factors = append(r.Factors, model.Factor{Name: name, Points: round1(pts)})
	}
	add("Тип угрозы (класс события)", 40*sev)
	add("Критичность учётной записи/актива", 25*f.Crit*threat)
	add("Репутация IP", 15*f.Rep*threat)
	add("Интенсивность активности", 15*intensity*threat)
	add("Уверенность модели", 5*conf*sev)

	if class == model.ClassSuspiciousLogin && f.Failed >= 5 {
		add("Правило: успешный вход после серии неудачных", 15)
		r.Reasons = append(r.Reasons, fmt.Sprintf("успешный вход после %d неудачных попыток за окно — возможна компрометация учётной записи", f.Failed))
	}
	if (class == model.ClassBruteForce || class == model.ClassSuspiciousLogin) && f.Crit >= 0.9 {
		add("Правило: привилегированная учётная запись", 10)
		r.Reasons = append(r.Reasons, fmt.Sprintf("целевая учётная запись привилегированная (критичность %.0f%%)", f.Crit*100))
	}
	if class != model.ClassNormal && f.KnownIP {
		add("Снижение: IP ранее успешно входил в эту учётную запись", -8)
		r.Reasons = append(r.Reasons, "с этого IP уже были успешные входы — приоритет снижен на 8 баллов")
	}
	if class != model.ClassNormal && f.Rep >= 0.7 {
		r.Reasons = append(r.Reasons, fmt.Sprintf("IP имеет плохую репутацию (%.0f%%)", f.Rep*100))
	}
	if class == model.ClassBruteForce && f.Failed >= 10 {
		r.Reasons = append(r.Reasons, fmt.Sprintf("высокая интенсивность: %d неудачных попыток за окно", f.Failed))
	}
	if class == model.ClassNetworkScan && f.Ports >= 20 {
		r.Reasons = append(r.Reasons, fmt.Sprintf("просканировано портов: %d", f.Ports))
	}

	pos := 0.0
	total := 0.0
	for _, x := range r.Factors {
		total += x.Points
		if x.Points > 0 {
			pos += x.Points
		}
	}
	for i := range r.Factors {
		if pos > 0 {
			r.Factors[i].Share = round1(r.Factors[i].Points / pos * 100)
		}
	}
	r.Score = int(math.Round(math.Max(0, math.Min(100, total))))
	r.Level = LevelFor(r.Score)
	return r
}

func round1(x float64) float64 { return math.Round(x*10) / 10 }
