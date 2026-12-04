// Package config читает настройки из переменных окружения (и необязательного .env).
package config

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Addr              string
	DatabaseURL       string
	DBFallbackMemory  bool
	ConfThreshold     float64
	WindowMinutes     int
	CriticalAccounts  map[string]float64
	BadIPs            map[string]float64
	KnownLogins       map[string][]string
	ExplainTemplateFn string
}

// LoadDotEnv подхватывает файл .env (если есть), не перезаписывая уже заданные переменные.
func LoadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
}

func Load() Config {
	LoadDotEnv(".env")
	c := Config{
		Addr:              env("ADDR", ":8080"),
		DatabaseURL:       env("DATABASE_URL", ""),
		DBFallbackMemory:  env("DB_FALLBACK_MEMORY", "true") != "false",
		ConfThreshold:     envFloat("CONF_THRESHOLD", 0.7),
		WindowMinutes:     int(envFloat("WINDOW_MINUTES", 3)),
		CriticalAccounts:  parseFloatMap(env("CRITICAL_ACCOUNTS", "admin:1.0,root:1.0")),
		BadIPs:            parseFloatMap(env("BAD_IPS", "")),
		KnownLogins:       map[string][]string{},
		ExplainTemplateFn: env("EXPLAIN_TEMPLATE_FILE", ""),
	}
	if c.WindowMinutes < 1 {
		c.WindowMinutes = 3
	}
	for _, p := range strings.Split(env("KNOWN_LOGINS", ""), ",") {
		u, ip, ok := strings.Cut(strings.TrimSpace(p), ":")
		if ok && u != "" && ip != "" {
			c.KnownLogins[u] = append(c.KnownLogins[u], ip)
		}
	}
	return c
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func envFloat(k string, def float64) float64 {
	if v, err := strconv.ParseFloat(env(k, ""), 64); err == nil {
		return v
	}
	return def
}

func parseFloatMap(s string) map[string]float64 {
	m := map[string]float64{}
	for _, p := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), ":")
		if !ok {
			continue
		}
		if f, err := strconv.ParseFloat(v, 64); err == nil && k != "" {
			m[k] = f
		}
	}
	return m
}
