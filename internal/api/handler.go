// Package api — HTTP-эндпоинты и встроенный веб-интерфейс.
package api

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"

	"soc-mvp/internal/model"
	"soc-mvp/internal/store"
	"soc-mvp/web"
)

type Handler struct {
	Pipe  *Pipeline
	Store store.Store
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /events", h.postEvent)
	mux.HandleFunc("GET /events", h.listEvents)
	mux.HandleFunc("POST /events/{id}/feedback", h.postFeedback)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	sub, _ := fs.Sub(web.FS, ".")
	mux.Handle("GET /", http.FileServerFS(sub))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (h *Handler) postEvent(w http.ResponseWriter, r *http.Request) {
	var in model.EventInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "некорректный JSON: "+err.Error())
		return
	}
	ev, err := h.Pipe.Process(in)
	if err != nil {
		var ve ValidationError
		if errors.As(err, &ve) {
			writeErr(w, http.StatusUnprocessableEntity, ve.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.Store.SaveEvent(r.Context(), &ev); err != nil {
		log.Printf("save event: %v", err)
		writeErr(w, http.StatusInternalServerError, "не удалось сохранить событие")
		return
	}
	writeJSON(w, http.StatusCreated, ev)
}

func (h *Handler) listEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := model.Filter{Status: q.Get("status"), Limit: 200}
	if lv := q.Get("priority"); lv != "" {
		f.Level = canonicalLevel(lv)
		if f.Level == "" {
			writeErr(w, http.StatusBadRequest, "priority: Low, Medium, High или Critical")
			return
		}
	}
	if v := q.Get("needs_review"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "needs_review: true или false")
			return
		}
		f.NeedsReview = &b
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeErr(w, http.StatusBadRequest, "limit: число от 1 до 1000")
			return
		}
		f.Limit = n
	}
	list, err := h.Store.ListEvents(r.Context(), f)
	if err != nil {
		log.Printf("list events: %v", err)
		writeErr(w, http.StatusInternalServerError, "не удалось получить события")
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func canonicalLevel(s string) string {
	for _, l := range model.Levels {
		if strings.EqualFold(l, s) {
			return l
		}
	}
	return ""
}

func canonicalClass(s string) string {
	for _, c := range model.Classes {
		if strings.EqualFold(c, s) {
			return c
		}
	}
	return ""
}

var actionStatus = map[string]string{
	"confirm":        model.StatusConfirmed,
	"false_positive": model.StatusFalsePositive,
	"change":         model.StatusCorrected,
	"incident":       model.StatusIncidentCreated,
	"block":          model.StatusBlocked,
	"recheck":        model.StatusNeedsCheck,
}

func (h *Handler) postFeedback(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeErr(w, http.StatusBadRequest, "некорректный id события")
		return
	}
	var fb model.Feedback
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&fb); err != nil {
		writeErr(w, http.StatusBadRequest, "некорректный JSON: "+err.Error())
		return
	}
	status, ok := actionStatus[fb.Action]
	if !ok {
		writeErr(w, http.StatusUnprocessableEntity, "action: confirm, false_positive, change, incident, block или recheck")
		return
	}
	upd := store.Update{Status: status}
	if fb.NewClass != "" {
		if upd.FinalClass = canonicalClass(fb.NewClass); upd.FinalClass == "" {
			writeErr(w, http.StatusUnprocessableEntity, "new_class: неизвестный класс")
			return
		}
		fb.NewClass = upd.FinalClass
	}
	if fb.NewLevel != "" {
		if upd.FinalLevel = canonicalLevel(fb.NewLevel); upd.FinalLevel == "" {
			writeErr(w, http.StatusUnprocessableEntity, "new_level: Low, Medium, High или Critical")
			return
		}
		fb.NewLevel = upd.FinalLevel
	}
	if fb.Action == "change" && upd.FinalClass == "" && upd.FinalLevel == "" {
		writeErr(w, http.StatusUnprocessableEntity, "для action=change укажите new_class и/или new_level")
		return
	}
	if fb.Action == "false_positive" {
		upd.FinalClass = model.ClassNormal
		fb.NewClass = model.ClassNormal
	}
	if fb.Analyst == "" {
		fb.Analyst = "analyst"
	}
	fb.EventID = id
	if err := h.Store.AddFeedback(r.Context(), &fb, upd); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		log.Printf("feedback: %v", err)
		writeErr(w, http.StatusInternalServerError, "не удалось сохранить решение")
		return
	}
	writeJSON(w, http.StatusCreated, fb)
}
