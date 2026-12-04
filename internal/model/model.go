// Package model — общие типы данных модуля.
package model

import "time"

const (
	ClassBruteForce      = "Brute Force"
	ClassSuspiciousLogin = "Suspicious Login"
	ClassNetworkScan     = "Network Scan"
	ClassNormal          = "Normal Activity"

	LevelLow      = "Low"
	LevelMedium   = "Medium"
	LevelHigh     = "High"
	LevelCritical = "Critical"

	TypeLoginFailed  = "login_failed"
	TypeLoginSuccess = "login_success"
	TypeNetworkScan  = "network_scan"

	StatusNew             = "new"
	StatusConfirmed       = "confirmed"
	StatusFalsePositive   = "false_positive"
	StatusCorrected       = "corrected"
	StatusIncidentCreated = "incident_created"
	StatusBlocked         = "blocked"
	StatusNeedsCheck      = "needs_check"
)

var Classes = []string{ClassBruteForce, ClassSuspiciousLogin, ClassNetworkScan, ClassNormal}
var Levels = []string{LevelLow, LevelMedium, LevelHigh, LevelCritical}

// EventInput — входное событие ИБ (тело POST /events).
type EventInput struct {
	Source       string     `json:"source"`
	Type         string     `json:"type"` // login_failed | login_success | network_scan
	Username     string     `json:"username"`
	SrcIP        string     `json:"src_ip"`
	DstHost      string     `json:"dst_host"`
	Message      string     `json:"message"`
	FailedCount  int        `json:"failed_count"`  // если SIEM уже агрегировал неудачные входы
	PortsScanned int        `json:"ports_scanned"` // для network_scan
	Timestamp    *time.Time `json:"timestamp"`
	// Тестовый флаг: имитирует недоступность справочников (сценарий A4).
	SimulateContextDown bool `json:"simulate_context_down"`
}

// Factor — вклад одного фактора в итоговый балл приоритета.
type Factor struct {
	Name   string  `json:"name"`
	Points float64 `json:"points"`
	Share  float64 `json:"share"` // доля от суммы положительных вкладов, %
}

// Event — обработанное событие.
type Event struct {
	ID           int64     `json:"id"`
	CreatedAt    time.Time `json:"created_at"`
	EventTime    time.Time `json:"event_time"`
	Source       string    `json:"source"`
	Type         string    `json:"type"`
	Username     string    `json:"username"`
	SrcIP        string    `json:"src_ip"`
	DstHost      string    `json:"dst_host"`
	Message      string    `json:"message"`
	FailedCount  int       `json:"failed_count"`
	PortsScanned int       `json:"ports_scanned"`

	Class       string   `json:"class"`
	Confidence  float64  `json:"confidence"`
	Score       int      `json:"score"`
	Level       string   `json:"level"`
	NeedsReview bool     `json:"needs_review"`
	Factors     []Factor `json:"factors"`
	Reasons     []string `json:"reasons"`
	Missing     []string `json:"missing"`
	Explanation string   `json:"explanation"`

	Status     string `json:"status"`
	FinalClass string `json:"final_class"` // класс после правки аналитика
	FinalLevel string `json:"final_level"` // уровень после правки аналитика
}

// Feedback — решение аналитика по событию.
type Feedback struct {
	ID        int64     `json:"id"`
	EventID   int64     `json:"event_id"`
	Analyst   string    `json:"analyst"`
	Action    string    `json:"action"` // confirm | false_positive | change | incident | block | recheck
	NewClass  string    `json:"new_class"`
	NewLevel  string    `json:"new_level"`
	Comment   string    `json:"comment"`
	CreatedAt time.Time `json:"created_at"`
}

// Filter — параметры GET /events.
type Filter struct {
	Level       string
	Status      string
	NeedsReview *bool
	Limit       int
}
