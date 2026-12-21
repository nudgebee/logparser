package logparser

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/time/rate"
)

// WithRawBody changes only the text a JSON log is passed on as: its level, pattern hash,
// attributes and the sample its pattern is counted under stay the same.
func TestWithRawBody(t *testing.T) {
	type passedOn struct {
		level Level
		hash  string
		body  string
		attrs map[string]string
	}
	parse := func(line string, limiter *rate.Limiter, opts ...Option) (passedOn, []LogCounter) {
		var got passedOn
		p := NewParser(make(chan LogEntry), nil, func(_ time.Time, level Level, hash, msg string, attrs map[string]string, _ string, _ int64) {
			got = passedOn{level, hash, msg, attrs}
		}, time.Second, 10, true, limiter, SensitiveConfig{}, opts...)
		defer p.Stop()
		p.inc(Message{Timestamp: time.Now(), Content: line})
		return got, p.GetCounters()
	}
	for _, c := range []struct {
		name, line, message string
		limiter             *rate.Limiter
	}{
		{"error", `{"level":"error","msg":"payment failed","user":{"id":"42"}}`, "payment failed", nil},
		{"info", `{"level":"info","msg":"served","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736"}`, "served", nil},
		{"over the pattern limit", `{"level":"error","msg":"payment failed"}`, "payment failed", rate.NewLimiter(0, 0)},
		{"no message", `{"level":"error","err":"disk full"}`, `{"level":"error","err":"disk full"}`, nil},
		{"plain text", `ERROR: disk full`, `ERROR: disk full`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			plain, plainCounters := parse(c.line, c.limiter)
			raw, rawCounters := parse(c.line, c.limiter, WithRawBody())
			assert.Equal(t, c.message, plain.body)
			assert.Equal(t, c.line, raw.body)
			raw.body = plain.body
			assert.Equal(t, plain, raw)
			assert.Equal(t, plainCounters, rawCounters)
		})
	}
}
