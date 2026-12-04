package api

import (
	"fmt"
	"net"
	"strings"
	"time"

	"soc-mvp/internal/ctxstore"
	"soc-mvp/internal/engine"
	"soc-mvp/internal/explain"
	"soc-mvp/internal/model"
)

// Pipeline: нормализация → обогащение → классификация → приоритет → объяснение.
type Pipeline struct {
	Ctx       ctxstore.Source
	Engine    engine.Engine
	Explainer *explain.Explainer
}

type ValidationError string

func (e ValidationError) Error() string { return string(e) }

func normalize(in model.EventInput) (model.Event, error) {
	in.Type = strings.TrimSpace(strings.ToLower(in.Type))
	in.Username = strings.TrimSpace(in.Username)
	in.SrcIP = strings.TrimSpace(in.SrcIP)

	switch in.Type {
	case model.TypeLoginFailed, model.TypeLoginSuccess:
		if in.Username == "" {
			return model.Event{}, ValidationError("username обязателен для событий входа")
		}
	case model.TypeNetworkScan:
	default:
		return model.Event{}, ValidationError("type должен быть: login_failed, login_success или network_scan")
	}
	if net.ParseIP(in.SrcIP) == nil {
		return model.Event{}, ValidationError("src_ip должен быть корректным IP-адресом")
	}
	if in.FailedCount < 0 || in.PortsScanned < 0 {
		return model.Event{}, ValidationError("счётчики не могут быть отрицательными")
	}
	at := time.Now().UTC()
	if in.Timestamp != nil {
		at = in.Timestamp.UTC()
	}
	if in.Source == "" {
		in.Source = "api"
	}
	return model.Event{
		EventTime: at, Source: in.Source, Type: in.Type, Username: in.Username,
		SrcIP: in.SrcIP, DstHost: in.DstHost, Message: in.Message,
		FailedCount: in.FailedCount, PortsScanned: in.PortsScanned, Status: model.StatusNew,
	}, nil
}

// Process обрабатывает событие и возвращает заполненную структуру (без ID).
func (p *Pipeline) Process(in model.EventInput) (model.Event, error) {
	ev, err := normalize(in)
	if err != nil {
		return ev, err
	}

	// Окно счётчиков.
	if ev.Type == model.TypeLoginFailed {
		p.Ctx.RecordFailed(ev.Username, ev.SrcIP, ev.EventTime)
	}
	byIP, byUser := p.Ctx.CountFailed(ev.Username, ev.SrcIP, ev.EventTime)
	failed := max(byIP, byUser, ev.FailedCount)
	ev.FailedCount = failed

	// Контекст (A4: при недоступности — значения по умолчанию, обработка продолжается).
	var missing []string
	c, err := ctxstore.Context{}, error(nil)
	if in.SimulateContextDown {
		err = ctxstore.ErrUnavailable
	} else {
		c, err = p.Ctx.Lookup(ev.Username, ev.SrcIP)
	}
	if err != nil {
		c = ctxstore.Context{Criticality: 0.5, Reputation: 0.5, KnownIP: false}
		missing = append(missing, "context not verified (account criticality, IP reputation, login history): default values used")
	}

	f := engine.Features{
		Type: ev.Type, Failed: failed, Ports: ev.PortsScanned,
		Crit: c.Criticality, Rep: c.Reputation, KnownIP: c.KnownIP,
		OffHours: ev.EventTime.Hour() < 6 || ev.EventTime.Hour() >= 22,
	}
	res := p.Engine.Analyze(f)

	if ev.Type == model.TypeLoginSuccess && err == nil {
		p.Ctx.RecordSuccess(ev.Username, ev.SrcIP)
	}

	missing = append(missing, res.Conflicts...)
	ev.Class = res.Class
	ev.Confidence = round3(res.Confidence)
	ev.Score = res.Score
	ev.Level = res.Level
	ev.NeedsReview = res.NeedsReview
	ev.Factors = res.Factors
	ev.Reasons = res.Reasons
	ev.Missing = missing
	if ev.Reasons == nil {
		ev.Reasons = []string{}
	}
	if ev.Missing == nil {
		ev.Missing = []string{}
	}
	total := 0.0
	for _, f := range ev.Factors {
		total += f.Points
	}
	summary := fmt.Sprintf("Detected: %s.", ev.Class)
	if ev.NeedsReview {
		summary = fmt.Sprintf("Preliminary result: %s. Manual review is required.", ev.Class)
	} else if ev.Level == model.LevelCritical || ev.Level == model.LevelHigh {
		summary += " ACTION REQUIRED: investigate the event immediately."
	}
	ev.Explanation = p.Explainer.Render(explain.Data{
		Time:         ev.EventTime.In(time.FixedZone("UTC+3", 3*3600)).Format("2006-01-02 15:04:05") + " UTC+3",
		Source:       ev.Source,
		Status:       ev.Status,
		Username:     ev.Username,
		SrcIP:        ev.SrcIP,
		DstHost:      ev.DstHost,
		Type:         ev.Type,
		Failed:       ev.FailedCount,
		Ports:        ev.PortsScanned,
		Class:        ev.Class,
		ConfPct:      fmt.Sprintf("%.1f", ev.Confidence*100),
		Level:        ev.Level,
		Score:        ev.Score,
		NeedsReview:  ev.NeedsReview,
		ThresholdPct: fmt.Sprintf("%.0f", p.Engine.ConfThreshold*100),
		Factors:      ev.Factors,
		Total:        total,
		Reasons:      ev.Reasons,
		Gaps:         ev.Missing,
		Actions:      explain.Actions(ev.Class),
		Summary:      summary,
	})
	return ev, nil
}

func round3(x float64) float64 { return float64(int(x*1000+0.5)) / 1000 }
