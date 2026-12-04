package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"soc-mvp/internal/ctxstore"
	"soc-mvp/internal/engine"
	"soc-mvp/internal/explain"
	"soc-mvp/internal/model"
	"soc-mvp/internal/store"
)

func newServer(t *testing.T) *httptest.Server {
	t.Helper()
	ex, err := explain.New("")
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		Store: store.NewMemory(),
		Pipe: &Pipeline{
			Ctx: ctxstore.NewMemory(3*time.Minute, map[string]float64{"admin": 1},
				map[string]float64{"203.0.113.50": 0.95}, map[string][]string{"alice": {"10.0.0.7"}}),
			Engine:    engine.Engine{ConfThreshold: 0.7},
			Explainer: ex,
		},
	}
	s := httptest.NewServer(h.Routes())
	t.Cleanup(s.Close)
	return s
}

func post(t *testing.T, url, body string) (*http.Response, []byte) {
	t.Helper()
	r, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var buf strings.Builder
	b := make([]byte, 4096)
	for {
		n, e := r.Body.Read(b)
		buf.Write(b[:n])
		if e != nil {
			break
		}
	}
	return r, []byte(buf.String())
}

func TestFullFlow(t *testing.T) {
	s := newServer(t)

	r, body := post(t, s.URL+"/events", `{"type":"login_failed","username":"admin","src_ip":"203.0.113.50","failed_count":15}`)
	if r.StatusCode != 201 {
		t.Fatalf("status %d: %s", r.StatusCode, body)
	}
	var ev model.Event
	_ = json.Unmarshal(body, &ev)
	if ev.ID != 1 || ev.Class != model.ClassBruteForce || ev.Explanation == "" {
		t.Fatalf("неожиданный результат: %+v", ev)
	}

	// A4: недоступные справочники
	_, body = post(t, s.URL+"/events", `{"type":"login_failed","username":"x","src_ip":"1.2.3.4","failed_count":10,"simulate_context_down":true}`)
	var ev2 model.Event
	_ = json.Unmarshal(body, &ev2)
	if len(ev2.Missing) == 0 || !strings.Contains(ev2.Explanation, "контекст не проверен") {
		t.Fatalf("A4: нет пометки о непроверенном контексте: %+v", ev2)
	}

	// фильтр
	resp, _ := http.Get(s.URL + "/events?priority=critical")
	var list []model.Event
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if len(list) == 0 || list[0].Level != model.LevelCritical {
		t.Fatalf("фильтр priority не сработал: %+v", list)
	}

	// обратная связь
	r, body = post(t, s.URL+"/events/1/feedback", `{"action":"change","new_class":"suspicious login","new_level":"High","comment":"тест"}`)
	if r.StatusCode != 201 {
		t.Fatalf("feedback status %d: %s", r.StatusCode, body)
	}
	resp, _ = http.Get(s.URL + "/events?status=corrected")
	list = nil
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if len(list) != 1 || list[0].FinalClass != model.ClassSuspiciousLogin || list[0].FinalLevel != model.LevelHigh {
		t.Fatalf("правка не сохранена: %+v", list)
	}

	if r, _ = post(t, s.URL+"/events/999/feedback", `{"action":"confirm"}`); r.StatusCode != 404 {
		t.Fatalf("ожидался 404, получено %d", r.StatusCode)
	}
	if r, _ = post(t, s.URL+"/events", `{"type":"bad","src_ip":"1.1.1.1"}`); r.StatusCode != 422 {
		t.Fatalf("ожидался 422, получено %d", r.StatusCode)
	}
}
