package logparser

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Without WithWholeMessages, digits that look like a time make the entries that follow
// part of the first one, and only the first one's level is counted.
func TestWithWholeMessages(t *testing.T) {
	type passedOn struct {
		level Level
		body  string
	}
	parse := func(entries []LogEntry, opts ...Option) ([]passedOn, map[Level]int) {
		got := make(chan passedOn, len(entries))
		ch := make(chan LogEntry)
		p := NewParser(ch, nil, func(_ time.Time, level Level, _, msg string, _ map[string]string, _ string, _ int64) {
			got <- passedOn{level, msg}
		}, 50*time.Millisecond, 10, true, nil, SensitiveConfig{}, opts...)
		defer p.Stop()
		for _, e := range entries {
			ch <- e
		}
		var res []passedOn
		for {
			select {
			case m := <-got:
				res = append(res, m)
			case <-time.After(300 * time.Millisecond):
				counts := map[Level]int{}
				for _, c := range p.GetCounters() {
					counts[c.Level] += c.Messages
				}
				return res, counts
			}
		}
	}

	oom := "Out of memory: Killed process 42 (java)"
	for name, first := range map[string]string{
		"clock":       "rtc_cmos 00:00: setting system clock to 2026-12-29T06:00:00 UTC (1798524000)",
		"MAC address": "[UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=192.0.2.1 DST=192.0.2.2",
	} {
		t.Run(name, func(t *testing.T) {
			entries := []LogEntry{{Content: first, Level: LevelInfo}, {Content: oom, Level: LevelError}, {Content: "  indented", Level: LevelWarning}}

			joined, counts := parse(entries)
			require.Len(t, joined, 1)
			assert.Zero(t, counts[LevelError])

			whole, counts := parse(entries, WithWholeMessages())
			assert.Equal(t, []passedOn{{LevelInfo, first}, {LevelError, oom}, {LevelWarning, "indented"}}, whole)
			assert.Equal(t, map[Level]int{LevelInfo: 1, LevelError: 1, LevelWarning: 1}, counts)
		})
	}
}
