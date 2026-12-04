package engine

import (
	"testing"

	"soc-mvp/internal/model"
)

var eng = Engine{ConfThreshold: 0.7}

func TestBruteForceAdmin(t *testing.T) {
	r := eng.Analyze(Features{Type: model.TypeLoginFailed, Failed: 15, Crit: 1, Rep: 0.95})
	if r.Class != model.ClassBruteForce || r.NeedsReview {
		t.Fatalf("ожидался уверенный Brute Force, получено %s %.2f review=%v", r.Class, r.Confidence, r.NeedsReview)
	}
	if r.Level != model.LevelCritical {
		t.Fatalf("ожидался Critical, получено %s (%d)", r.Level, r.Score)
	}
}

func TestNormalLogin(t *testing.T) {
	r := eng.Analyze(Features{Type: model.TypeLoginSuccess, Crit: 0.3, Rep: 0.1, KnownIP: true})
	if r.Class != model.ClassNormal || r.Level != model.LevelLow || r.NeedsReview {
		t.Fatalf("ожидалась норма/Low, получено %s %s %.2f", r.Class, r.Level, r.Confidence)
	}
}

func TestLowConfidenceNeedsReview(t *testing.T) {
	r := eng.Analyze(Features{Type: model.TypeLoginFailed, Failed: 5, Crit: 0.3, Rep: 0.5})
	if !r.NeedsReview || r.Confidence >= 0.7 || len(r.Conflicts) == 0 {
		t.Fatalf("ожидалась низкая уверенность, получено %s %.2f", r.Class, r.Confidence)
	}
}

func TestSuccessAfterFailures(t *testing.T) {
	r := eng.Analyze(Features{Type: model.TypeLoginSuccess, Failed: 12, Crit: 1, Rep: 0.9})
	if r.Class != model.ClassSuspiciousLogin || r.Score < 75 {
		t.Fatalf("получено %s %d", r.Class, r.Score)
	}
}

func TestScoreBounds(t *testing.T) {
	r := eng.Analyze(Features{Type: model.TypeLoginFailed, Failed: 1000, Crit: 1, Rep: 1})
	if r.Score < 0 || r.Score > 100 {
		t.Fatalf("балл вне диапазона: %d", r.Score)
	}
}
