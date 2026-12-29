package logparser

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestParser(t *testing.T) {
	ch := make(chan LogEntry)
	parser := NewParser(ch, nil, nil, time.Second, 256, false, nil, SensitiveConfig{
		Enabled:       true,
		MinConfidence: "high",
	})

	ch <- LogEntry{Timestamp: time.Now(), Content: "INFO:root:AWS access key: AKIAIOSFODNN7EXAMPLE", Level: LevelInfo}

	// Wait for multiline collector flush (1s timeout) + processing.
	time.Sleep(3 * time.Second)
	counts := parser.GetSensitiveCounters()
	assert.Equal(t, 1, len(counts))
	parser.Stop()
}

func TestParserSensitiveDisabled(t *testing.T) {
	ch := make(chan LogEntry)
	parser := NewParser(ch, nil, nil, time.Second, 256, false, nil, SensitiveConfig{
		Enabled: false,
	})

	ch <- LogEntry{Timestamp: time.Now(), Content: "INFO:root:AWS access key: AKIAIOSFODNN7EXAMPLE", Level: LevelInfo}
	time.Sleep(3 * time.Second)
	counts := parser.GetSensitiveCounters()
	assert.Equal(t, 0, len(counts))
	parser.Stop()
}

func TestParserSensitiveSampling(t *testing.T) {
	ch := make(chan LogEntry)
	// Sample 1 in 10 lines
	parser := NewParser(ch, nil, nil, time.Second, 256, false, nil, SensitiveConfig{
		Enabled:       true,
		SampleRate:    10,
		MinConfidence: "high",
	})

	// Send 20 lines, only ~2 should be checked (lines 10 and 20).
	for i := 0; i < 20; i++ {
		ch <- LogEntry{Timestamp: time.Now(), Content: "INFO:root:AWS access key: AKIAIOSFODNN7EXAMPLE", Level: LevelInfo}
	}
	time.Sleep(3 * time.Second)
	counts := parser.GetSensitiveCounters()
	// Should detect the pattern, but with fewer messages than 20
	if len(counts) > 0 {
		total := 0
		for _, c := range counts {
			total += c.Messages
		}
		assert.True(t, total < 20, "sampling should reduce detections, got %d", total)
		assert.True(t, total > 0, "should still detect some")
	}
	parser.Stop()
}

func TestParserSensitiveMaxDetections(t *testing.T) {
	ch := make(chan LogEntry)
	parser := NewParser(ch, nil, nil, time.Second, 256, false, nil, SensitiveConfig{
		Enabled:       true,
		MinConfidence: "high",
		MaxDetections: 1,
	})

	ch <- LogEntry{Timestamp: time.Now(), Content: "AWS key: AKIAIOSFODNN7EXAMPLE", Level: LevelError}
	ch <- LogEntry{Timestamp: time.Now(), Content: "GitHub token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh", Level: LevelError}
	time.Sleep(3 * time.Second)
	counts := parser.GetSensitiveCounters()
	// Should stop after first unique detection
	assert.LessOrEqual(t, len(counts), 1)
	parser.Stop()
}

func TestParserMinConfidence(t *testing.T) {
	// Load only high-confidence patterns
	high, err := LoadPatterns("high")
	require.NoError(t, err)
	// Load all patterns (low = include everything)
	all, err := LoadPatterns("low")
	require.NoError(t, err)

	assert.True(t, len(high) < len(all), "high-confidence set should be smaller than full set")
	assert.True(t, len(high) > 0, "should have some high-confidence patterns")

	// Verify all high-confidence patterns are actually marked high
	for _, p := range high {
		assert.Equal(t, "high", p.Confidence, "pattern %s should be high confidence", p.Name)
	}
}

func TestParserJSONLevelOverride(t *testing.T) {
	// Verify that JSON structured level overrides GuessLevel in the full pipeline.
	// An INFO log with "error" in the message must NOT be pattern-grouped as error.
	p := &Parser{
		patterns:              map[patternKey]*patternStat{},
		patternsPerLevel:      map[Level]int{},
		patternsPerLevelLimit: 256,
		sensitivePatterns:     map[sensitivePatternKey]*sensitivePatternStat{},
	}

	// This JSON log has level=INFO but "error" in the msg and "ErrorRate" in type.
	// Old GuessLevel would misclassify based on text scanning.
	p.inc(Message{
		Timestamp: time.Now(),
		Content:   `{"time":"2026-04-05T06:02:13Z","level":"INFO","msg":"anomaly: processing anomaly","type":"ErrorRate"}`,
		Level:     LevelUnknown, // as set by multiline collector's GuessLevel
	})

	// Should be counted as INFO with empty hash (no pattern grouping)
	counters := p.GetCounters()
	require.Equal(t, 1, len(counters))
	assert.Equal(t, LevelInfo, counters[0].Level)
	assert.Equal(t, "", counters[0].Hash, "INFO logs should have empty pattern hash")

	// Verify no error-level patterns were created
	assert.Equal(t, 0, p.patternsPerLevel[LevelError])

	// Now send an actual ERROR JSON log
	p.inc(Message{
		Timestamp: time.Now(),
		Content:   `{"time":"2026-04-05T06:02:14Z","level":"ERROR","msg":"connection timeout","err":"dial tcp: timeout"}`,
		Level:     LevelUnknown,
	})

	counters = p.GetCounters()
	var errorCounters []LogCounter
	for _, c := range counters {
		if c.Level == LevelError {
			errorCounters = append(errorCounters, c)
		}
	}
	require.Equal(t, 1, len(errorCounters))
	assert.NotEmpty(t, errorCounters[0].Hash, "ERROR logs should have a pattern hash")
}

func TestParserJson(t *testing.T) {
	line := `{"level":"error","msg":"payment failed","order_id":"ord-1"}`

	var gotLevel Level
	var gotMsg string
	var gotAttrs map[string]string
	cb := func(ts time.Time, level Level, patternHash string, msg string, attributes map[string]string, _ string, _ int64) {
		gotLevel, gotMsg, gotAttrs = level, msg, attributes
	}

	p := &Parser{
		patterns:              map[patternKey]*patternStat{},
		patternsPerLevel:      map[Level]int{},
		patternsPerLevelLimit: 10,
		parseJson:             true,
		onMsgCb:               cb,
	}
	p.inc(Message{Timestamp: time.Now(), Content: line, Level: LevelUnknown})
	assert.Equal(t, LevelError, gotLevel)
	assert.Equal(t, "payment failed", gotMsg)
	assert.Equal(t, map[string]string{"order_id": "ord-1"}, gotAttrs)

	p = &Parser{
		patterns:              map[patternKey]*patternStat{},
		patternsPerLevel:      map[Level]int{},
		patternsPerLevelLimit: 10,
		onMsgCb:               cb,
	}
	p.inc(Message{Timestamp: time.Now(), Content: line, Level: LevelError})
	assert.Equal(t, LevelError, gotLevel)
	assert.Equal(t, line, gotMsg)
	assert.Nil(t, gotAttrs)
}

func TestParserCardinalityLimit(t *testing.T) {
	p := &Parser{
		patterns:              map[patternKey]*patternStat{},
		patternsPerLevel:      map[Level]int{},
		patternsPerLevelLimit: 2,
		sensitivePatterns:     map[sensitivePatternKey]*sensitivePatternStat{},
	}

	msgs := []string{
		"error alpha beta gamma",
		"error delta epsilon zeta",
		"error eta theta iota",
		"error kappa lambda mu",
	}
	for _, m := range msgs {
		p.inc(Message{Timestamp: time.Now(), Content: m, Level: LevelError})
	}
	assert.Equal(t, 2, p.patternsPerLevel[LevelError])

	fallbackKey := patternKey{level: LevelError, hash: unclassifiedPatternHash}
	stat, ok := p.patterns[fallbackKey]
	require.True(t, ok)
	assert.Equal(t, 2, stat.messages)
	assert.Equal(t, unclassifiedPatternLabel, stat.sample)

	counters := p.GetCounters()
	sort.Slice(counters, func(i, j int) bool { return counters[i].Sample < counters[j].Sample })

	assert.Equal(t, 3, len(counters))
	assert.Equal(t, msgs[0], counters[0].Sample)
	assert.Equal(t, msgs[1], counters[1].Sample)
	assert.Equal(t, unclassifiedPatternLabel, counters[2].Sample)
	assert.Equal(t, unclassifiedPatternHash, counters[2].Hash)
}

func TestParserRateLimit(t *testing.T) {
	calls, sampled := 0, 0
	p := &Parser{
		patterns:              map[patternKey]*patternStat{},
		patternsPerLevel:      map[Level]int{},
		patternsPerLevelLimit: 256,
		limiter:               rate.NewLimiter(0, 3), // never refills
		onMsgCb: func(ts time.Time, level Level, patternHash string, msg string, attributes map[string]string, _ string, _ int64) {
			calls++
			if patternHash == sampledPatternHash {
				sampled++
			}
		},
	}

	for i := 0; i < 10; i++ {
		p.inc(Message{Timestamp: time.Now(), Content: "error" + strings.Repeat(" word", i+1), Level: LevelError})
	}

	assert.Equal(t, 3, p.patternsPerLevel[LevelError])
	// Over the limit, pattern extraction is skipped but every message is
	// still emitted, under the sampled pattern hash.
	assert.Equal(t, 10, calls)
	assert.Equal(t, 7, sampled)

	stat, ok := p.patterns[patternKey{level: LevelError, hash: sampledPatternHash}]
	require.True(t, ok)
	assert.Equal(t, 7, stat.messages)
	assert.Equal(t, sampledPatternLabel, stat.sample)

	total := 0
	for _, c := range p.GetCounters() {
		assert.Equal(t, LevelError, c.Level)
		total += c.Messages
	}
	assert.Equal(t, 10, total)
}

func TestParserRateLimitLevels(t *testing.T) {
	p := &Parser{
		patterns:              map[patternKey]*patternStat{},
		patternsPerLevel:      map[Level]int{},
		patternsPerLevelLimit: 256,
		limiter:               rate.NewLimiter(0, 0), // always over the limit
	}

	p.inc(Message{Timestamp: time.Now(), Content: "some info message", Level: LevelInfo})
	p.inc(Message{Timestamp: time.Now(), Content: "some debug message", Level: LevelDebug})

	assert.Equal(t, 1, p.patterns[patternKey{level: LevelInfo, hash: ""}].messages)
	assert.Equal(t, 1, p.patterns[patternKey{level: LevelDebug, hash: ""}].messages)
	_, ok := p.patterns[patternKey{level: LevelError, hash: sampledPatternHash}]
	assert.False(t, ok)
}

// A line gets no level from its key names: "error" in {"error":""} or error=""
// is a field, not a severity. A level the source reports is kept, and both
// parseJson modes read the same level keys.
func TestParserLevelNotFromKeyNames(t *testing.T) {
	accessLog := `{"time":"2026-11-03T10:00:00Z","method":"GET","uri":"/healthz","status":200,"error":"","latency_human":"41µs"}`
	cases := []struct {
		name    string
		content string // one log entry per line
		source  Level
		want    Level
	}{
		{"error key, no level key", accessLog, LevelUnknown, LevelUnknown},
		{"err key with a value, no level key", `{"method":"POST","status":502,"err":"upstream timeout"}`, LevelUnknown, LevelUnknown},
		{"level word in the message", `{"msg":"error: connection refused","attempt":3}`, LevelUnknown, LevelError},
		{"level word in the error value", `{"status":502,"error":"upstream connect error"}`, LevelUnknown, LevelError},
		{"message without a level word", `{"message":"request served","error":""}`, LevelUnknown, LevelUnknown},
		{"level key still wins", `{"level":"info","msg":"done","error":""}`, LevelUnknown, LevelInfo},
		{"numeric level (pino)", `{"level":50,"msg":"payment declined"}`, LevelUnknown, LevelError},
		{"numeric level written as a float", `{"level":50.0,"msg":"payment declined"}`, LevelUnknown, LevelError},
		{"@l level (Serilog CLEF)", `{"@t":"2026-11-03T10:00:00Z","@l":"Error","@mt":"Payment {Id} declined"}`, LevelUnknown, LevelError},
		{"severity_text level (OTel)", `{"severity_text":"ERROR","body":"payment declined"}`, LevelUnknown, LevelError},
		{"nested level", `{"log":{"level":"error"},"message":"payment declined"}`, LevelUnknown, LevelError},
		{"level in a non-level key", `{"type":"error","text":"payment declined"}`, LevelUnknown, LevelError},
		{"logfmt error key", `method=GET uri=/healthz status=200 error=""`, LevelUnknown, LevelUnknown},
		{"multiline JSON error key", "{\"method\":\"GET\",\"status\":200,\"error\":\"\"}\n  served from cache", LevelUnknown, LevelUnknown},
		{"source level is kept", accessLog, LevelWarning, LevelWarning},
		{"plain text is still guessed", `ERROR failed to connect to db`, LevelUnknown, LevelError},
	}
	for _, parseJson := range []bool{true, false} {
		for _, c := range cases {
			t.Run(fmt.Sprintf("%s/parseJson=%t", c.name, parseJson), func(t *testing.T) {
				levels := make(chan Level, 1)
				cb := func(_ time.Time, level Level, _ string, _ string, _ map[string]string, _ string, _ int64) {
					levels <- level
				}
				ch := make(chan LogEntry)
				p := NewParser(ch, nil, cb, 10*time.Millisecond, 256, parseJson, nil, SensitiveConfig{})
				defer p.Stop()
				for _, line := range strings.Split(c.content, "\n") {
					ch <- LogEntry{Timestamp: time.Now(), Content: line, Level: c.source}
				}
				select {
				case got := <-levels:
					assert.Equal(t, c.want, got)
				case <-time.After(5 * time.Second):
					t.Fatal("no message emitted")
				}
			})
		}
	}
}

// A level the source reports with an entry (journald's priority) is kept, unless the
// line has a level field. Without one it is guessed from the text.
func TestParserSourceLevel(t *testing.T) {
	for _, c := range []struct {
		source  Level
		content string
		want    Level
	}{
		{LevelError, "INFO: task kworker/1:2:4242 blocked for more than 120 seconds.", LevelError},
		{LevelCritical, "watchdog: BUG: soft lockup - CPU#1 stuck for 22s! [foo:123]", LevelCritical},
		{LevelError, "Out of memory: Killed process 42 (systemd-journal) total-vm:1024kB", LevelError},
		{LevelInfo, "EXT4-fs (sda1): error count since last fsck: 0", LevelInfo},
		{LevelInfo, `time="2026-12-28T10:00:00Z" level=error msg="failed to pull image"`, LevelError},
		{LevelInfo, `{"level":"error","msg":"failed to pull image"}`, LevelError},
		{LevelUnknown, "INFO: task kworker/1:2:4242 blocked for more than 120 seconds.", LevelInfo},
		{LevelUnknown, `E1228 10:00:00.000000    1234 kubelet.go:2345] "Error syncing pod"`, LevelError},
		{LevelUnknown, "plain line", LevelUnknown},
	} {
		ch := make(chan LogEntry)
		got := make(chan Level, 1)
		p := NewParser(ch, nil, func(_ time.Time, level Level, _, _ string, _ map[string]string, _ string, _ int64) {
			got <- level
		}, 10*time.Millisecond, 256, true, nil, SensitiveConfig{})
		ch <- LogEntry{Timestamp: time.Now(), Content: c.content, Level: c.source}
		select {
		case level := <-got:
			assert.Equal(t, c.want, level, "%s: %s", c.source, c.content)
		case <-time.After(5 * time.Second):
			t.Fatalf("no message: %s: %s", c.source, c.content)
		}
		p.Stop()
	}
}
