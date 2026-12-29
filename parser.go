package logparser

import (
	"context"
	_ "embed"
	"encoding/json"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

//go:embed sensitive_patterns.json
var sensitivePatternsJSON []byte

var (
	unclassifiedPatternLabel = "unclassified pattern (pattern limit reached)"
	unclassifiedPatternHash  = "00000000000000000000000000000000"

	sampledPatternLabel = "event was sampled"
	sampledPatternHash  = "11111111111111111111111111111111"
)

// Shared pattern caches: compiled once, shared across all parsers.
// Key is the minConfidence level.
var (
	patternCacheMu sync.Mutex
	patternCache   = map[string][]PrecompiledPattern{}
)

type LogEntry struct {
	Timestamp time.Time
	Content   string
	Level     Level
	// Stream is "stdout" or "stderr" when the source records it, else "".
	Stream string
	// Offset is where the line ends in its source (a file position, for example),
	// 0 when the source does not track one. The parser hands each message the
	// Offset of the last line it consumed, so a reader that records it resumes
	// after the whole message, never inside it. Offsets must only increase within
	// a source: one that restarts (a truncated or rotated file) needs to keep them
	// increasing, e.g. by carrying a file generation in the high bits.
	Offset int64
}

type LogCounter struct {
	Level    Level
	Hash     string
	Sample   string
	Messages int
}

type SensitiveLogCounter struct {
	Sample   string
	Messages int
	Pattern  string
	Regex    string
	Name     string
	Hash     string
}

type PrecompiledPattern struct {
	Name       string
	Pattern    *regexp.Regexp
	Anchors    []string // lowercased literal strings for pre-filtering
	Confidence string   // "high", "medium", "low"
}

// SensitiveConfig controls sensitive data detection behavior.
type SensitiveConfig struct {
	// Enabled turns on sensitive data detection in log lines.
	Enabled bool
	// SampleRate controls how many lines are checked: 1-in-N.
	// 0 or 1 means every line is checked.
	SampleRate int
	// MinConfidence filters patterns by confidence level.
	// "high" = only distinctive-prefix patterns (lowest FP rate)
	// "medium" = high + service-keyword patterns (default)
	// "low" = all patterns including generic ones (highest FP rate)
	MinConfidence string
	// MaxDetections caps unique sensitive patterns tracked per parser.
	// 0 means no limit.
	MaxDetections int
}

type Parser struct {
	decoder Decoder

	patterns              map[patternKey]*patternStat
	patternsPerLevel      map[Level]int
	patternsPerLevelLimit int
	lock                  sync.RWMutex

	multilineCollector *MultilineCollector

	parseJson     bool
	rawBody       bool
	wholeMessages bool

	limiter *rate.Limiter

	stop func()

	onMsgCb                     OnMsgCallbackF
	sensitivePatternDefinitions []PrecompiledPattern

	sensitivePatterns map[sensitivePatternKey]*sensitivePatternStat
	sensitiveConfig   SensitiveConfig
	sensitiveCounter  uint64
}

// OnMsgCallbackF receives every message: its first line's time and stream ("" when
// the source does not record one), its level, pattern hash, text and fields, and the
// Offset of the last line it consumed. Every line read before that one has been
// passed on by then. offset is 0 when there is nothing new to acknowledge: the
// source tracks no offsets, or another stream's split line is still being joined.
type OnMsgCallbackF func(ts time.Time, level Level, patternHash string, msg string, attributes map[string]string, stream string, offset int64)

// Option changes how a Parser passes messages on.
type Option func(*Parser)

// WithRawBody passes a JSON log to OnMsgCallbackF as the line it was written as,
// instead of only its message. Its level, pattern and attributes are still read
// from its fields, and its pattern's sample is still its message.
func WithRawBody() Option {
	return func(p *Parser) { p.rawBody = true }
}

// WithWholeMessages passes every entry on as a message of its own, for a source whose
// entries are messages and not the lines of one, such as the kernel log. By default,
// a line can be joined to the one before it, which then hides its level.
func WithWholeMessages() Option {
	return func(p *Parser) { p.wholeMessages = true }
}

func NewParser(ch <-chan LogEntry, decoder Decoder, onMsgCallback OnMsgCallbackF, multilineCollectorTimeout time.Duration, patternsPerLevelLimit int, parseJson bool, limiter *rate.Limiter, sensitiveCfg SensitiveConfig, opts ...Option) *Parser {
	p := &Parser{
		decoder:               decoder,
		patterns:              map[patternKey]*patternStat{},
		patternsPerLevel:      map[Level]int{},
		patternsPerLevelLimit: patternsPerLevelLimit,
		parseJson:             parseJson,
		limiter:               limiter,
		onMsgCb:               onMsgCallback,
		sensitivePatterns:     map[sensitivePatternKey]*sensitivePatternStat{},
		sensitiveConfig:       sensitiveCfg,
	}
	for _, opt := range opts {
		opt(p)
	}
	if sensitiveCfg.Enabled {
		patterns, err := getOrLoadPatterns(sensitiveCfg.MinConfidence)
		if err != nil {
			log.Printf("Error loading sensitive patterns: %v", err)
		}
		p.sensitivePatternDefinitions = patterns
	}
	ctx, stop := context.WithCancel(context.Background())
	p.stop = stop
	p.multilineCollector = NewMultilineCollector(ctx, multilineCollectorTimeout, multilineCollectorLimit)
	p.multilineCollector.wholeMessages = p.wholeMessages
	go func() {
		var err error
		partials := partialLines{}
		// held is the furthest offset passed on while a split line was pending.
		var held int64
		// acknowledge sets the offset of a line leaving the split-line stage, with
		// pending split lines still waiting. While one is, nothing past its first
		// part may be acknowledged: the line carries 0 and its offset is held.
		// Once none is, every line read so far has been passed on, so the line
		// acknowledges the furthest of them.
		acknowledge := func(entry *LogEntry, pending int) {
			if pending > 0 {
				held = max(held, entry.Offset)
				entry.Offset = 0
				return
			}
			if entry.Offset != 0 {
				entry.Offset = max(entry.Offset, held)
			}
			held = 0
		}
		flush := time.NewTicker(multilineCollectorTimeout)
		defer flush.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-flush.C:
				expired := partials.expired(now.Add(-multilineCollectorTimeout), now.Add(-partialLineMaxAge*multilineCollectorTimeout))
				for i, entry := range expired {
					// Two streams' split lines interleave in the source, so only the
					// last of them can acknowledge.
					acknowledge(&entry, len(expired)-1-i+len(partials))
					p.multilineCollector.Add(entry)
				}
			case entry := <-ch:
				if ed, ok := p.decoder.(EntryDecoder); ok {
					line, err := ed.DecodeEntry(entry.Content)
					if err != nil {
						continue
					}
					entry.Content, entry.Stream = line.Content, line.Stream
					if !line.Timestamp.IsZero() {
						entry.Timestamp = line.Timestamp
					}
					var whole bool
					if entry, whole = partials.add(entry, line.Partial, time.Now()); !whole {
						continue
					}
					// Another stream's split line started earlier in the source and
					// is not passed on yet: acknowledging this line would skip it.
					acknowledge(&entry, len(partials))
				} else if p.decoder != nil {
					if entry.Content, err = p.decoder.Decode(entry.Content); err != nil {
						continue
					}
				}
				p.multilineCollector.Add(entry)
			}
		}
	}()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-p.multilineCollector.Messages:
				p.inc(msg)
			}
		}
	}()

	return p
}

func (p *Parser) Stop() {
	p.stop()
}

func (p *Parser) inc(msg Message) {
	p.lock.Lock()
	defer p.lock.Unlock()

	// Single-pass structured log parsing: extract both normalized message
	// and authoritative level from JSON/logfmt fields. This replaces the
	// unreliable GuessLevel text-scan for structured logs. With parseJson, a
	// JSON line is decoded once, for the pattern content and for the emitted
	// message and attributes alike.
	var normalizedContent string
	var structuredLevel Level
	var jl *JsonLog
	if p.parseJson {
		if fields := decodeJsonObject(msg.Content); fields != nil {
			normalizedContent, structuredLevel = structuredFromJSON(fields)
			jl = jsonLogFromFields(fields)
		}
	}
	if jl == nil {
		// An unstructured line's level is only guessed if its source reported
		// none: "INFO: task foo:42 blocked for more than 120 seconds." is an
		// error to the kernel.
		var structured bool
		normalizedContent, structuredLevel, structured = parseStructuredLog(msg.Content)
		if !structured && msg.Level == LevelUnknown {
			structuredLevel = GuessLevel(msg.Content)
		}
	}
	// structuredLevel already holds the level jsonLogFromFields reads.
	if structuredLevel != LevelUnknown {
		msg.Level = structuredLevel
	}

	// A JSON log is emitted as its message, or with rawBody as the whole line,
	// with the other fields as attributes. Patterns still come from
	// normalizedContent.
	content := msg.Content
	var attributes map[string]string
	if jl != nil {
		if jl.Message != "" {
			content = jl.Message
		}
		attributes = jl.Attributes
	}
	body := content
	if p.rawBody {
		body = msg.Content
	}
	level := msg.Level

	if level == LevelUnknown || level == LevelDebug || level == LevelInfo {
		key := patternKey{level: level, hash: ""}
		if stat := p.patterns[key]; stat == nil {
			p.patterns[key] = &patternStat{}
		}
		p.patterns[key].messages++
		if p.onMsgCb != nil {
			p.onMsgCb(msg.Timestamp, level, "", body, attributes, msg.Stream, msg.Offset)
		}
		pattern := NewPatternFromNormalized(normalizedContent)
		p.processSensitivePattern(msg, pattern)
		return
	}

	// Under a log storm, skip pattern extraction and sensitive-data detection
	// (the CPU-heavy part), counting the message under a dedicated pattern.
	// Unlike upstream, the message is still emitted: the limit caps CPU, it
	// must not drop log records.
	if p.limiter != nil && !p.limiter.Allow() {
		key := patternKey{level: level, hash: sampledPatternHash}
		stat := p.patterns[key]
		if stat == nil {
			stat = &patternStat{sample: sampledPatternLabel}
			p.patterns[key] = stat
		}
		stat.messages++
		if p.onMsgCb != nil {
			p.onMsgCb(msg.Timestamp, level, sampledPatternHash, body, attributes, msg.Stream, msg.Offset)
		}
		return
	}

	pattern := NewPatternFromNormalized(normalizedContent)
	stat, key := p.getPatternStat(level, pattern, content)
	if p.onMsgCb != nil {
		p.onMsgCb(msg.Timestamp, level, key.hash, body, attributes, msg.Stream, msg.Offset)
	}
	stat.messages++
	p.processSensitivePattern(msg, pattern)
}

func (p *Parser) processSensitivePattern(msg Message, pattern *Pattern) {
	if !p.sensitiveConfig.Enabled {
		return
	}

	// Sampling: only check 1-in-N lines.
	p.sensitiveCounter++
	if p.sensitiveConfig.SampleRate > 1 && p.sensitiveCounter%uint64(p.sensitiveConfig.SampleRate) != 0 {
		return
	}

	// Detection cap: stop scanning once we've tracked enough unique patterns.
	if p.sensitiveConfig.MaxDetections > 0 && len(p.sensitivePatterns) >= p.sensitiveConfig.MaxDetections {
		return
	}

	matches := DetectSensitiveData(msg.Content, pattern.Hash(), p.sensitivePatternDefinitions)
	for _, match := range matches {
		sKey := match.sensitivePatternKey
		stat := p.sensitivePatterns[sKey]
		if stat == nil {
			for k, ps := range p.sensitivePatterns {
				if k.pattern == sKey.pattern && ps.pattern.WeakEqual(pattern) {
					stat = ps
					break
				}
			}
			if stat == nil {
				stat = &sensitivePatternStat{pattern: pattern, sample: msg.Content, sensitiveKey: sKey.pattern, regex: match.regex, name: match.name, hash: sKey.hash}
				p.sensitivePatterns[sKey] = stat
			}
		}
		stat.messages++
	}
}

func (p *Parser) getPatternStat(level Level, pattern *Pattern, sample string) (*patternStat, patternKey) {
	key := patternKey{level: level, hash: pattern.Hash()}
	if stat := p.patterns[key]; stat != nil {
		return stat, key
	}
	for k, ps := range p.patterns {
		if k.level != level || ps.pattern == nil {
			continue
		}
		if ps.pattern.WeakEqual(pattern) {
			return ps, k
		}
	}

	if p.patternsPerLevel[level] >= p.patternsPerLevelLimit {
		fallbackKey := patternKey{level: level, hash: unclassifiedPatternHash}
		stat := p.patterns[fallbackKey]
		if stat == nil {
			stat = &patternStat{sample: unclassifiedPatternLabel}
			p.patterns[fallbackKey] = stat
		}
		return stat, fallbackKey
	}

	stat := &patternStat{pattern: pattern, sample: sample}
	p.patterns[key] = stat
	p.patternsPerLevel[level]++
	return stat, key
}

func (p *Parser) GetCounters() []LogCounter {
	p.lock.RLock()
	defer p.lock.RUnlock()
	res := make([]LogCounter, 0, len(p.patterns))
	for k, ps := range p.patterns {
		res = append(res, LogCounter{Level: k.level, Hash: k.hash, Sample: ps.sample, Messages: ps.messages})
	}
	return res
}

func (p *Parser) GetSensitiveCounters() []SensitiveLogCounter {
	p.lock.RLock()
	defer p.lock.RUnlock()
	res := make([]SensitiveLogCounter, 0, len(p.sensitivePatterns))
	for k, ps := range p.sensitivePatterns {
		res = append(res, SensitiveLogCounter{Pattern: k.pattern, Messages: ps.messages, Sample: ps.sample, Regex: ps.regex, Name: ps.name, Hash: ps.hash})
	}
	return res
}

type patternKey struct {
	level Level
	hash  string
}

type patternStat struct {
	pattern  *Pattern
	sample   string
	messages int
}

type sensitivePatternStat struct {
	pattern      *Pattern
	sample       string
	messages     int
	sensitiveKey string
	regex        string
	name         string
	hash         string
}

type sensitivePatternKey struct {
	pattern string
	hash    string
}

type SensitivePattern struct {
	Name       string `json:"name"`
	Pattern    string `json:"pattern"`
	Confidence string `json:"confidence,omitempty"`
}

type SensitivePatternMatch struct {
	sensitivePatternKey sensitivePatternKey
	regex               string
	name                string
	hash                string
}

// confidenceLevel returns a numeric level for sorting: high=3, medium=2, low=1.
func confidenceLevel(c string) int {
	switch c {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 2 // default to medium
	}
}

// DetectSensitiveData scans a log line against precompiled patterns using
// anchor-based pre-filtering to skip patterns that can't possibly match.
func DetectSensitiveData(line string, hash string, precompiledPatterns []PrecompiledPattern) []SensitivePatternMatch {
	var matches []SensitivePatternMatch
	lowerLine := strings.ToLower(line)

	for i := range precompiledPatterns {
		p := &precompiledPatterns[i]

		// Pre-filter: if the pattern has anchors, at least one must appear in the line.
		if len(p.Anchors) > 0 && !anchorMatchesLine(lowerLine, p.Anchors) {
			continue
		}

		if p.Pattern.MatchString(line) {
			sensitivePart := p.Pattern.FindString(line)

			// Post-match validation for low-confidence patterns:
			// reject matches where the captured value doesn't look like a real secret
			// (e.g., SQL table names, cache keys, enum values).
			if p.Confidence == "low" && !looksLikeSecret(sensitivePart) {
				continue
			}

			key := sensitivePatternKey{
				pattern: sensitivePart,
				hash:    hash,
			}
			matches = append(matches, SensitivePatternMatch{name: p.Name, sensitivePatternKey: key, regex: p.Pattern.String(), hash: hash})
			break
		}
	}
	return matches
}

// getOrLoadPatterns returns a shared, cached pattern set for the given
// confidence level. Compiled regexes are loaded once and reused across all
// parsers — avoids duplicating ~2 MB of compiled regex state per container.
func getOrLoadPatterns(minConfidence string) ([]PrecompiledPattern, error) {
	patternCacheMu.Lock()
	defer patternCacheMu.Unlock()

	if cached, ok := patternCache[minConfidence]; ok {
		return cached, nil
	}
	patterns, err := LoadPatterns(minConfidence)
	if err != nil {
		return nil, err
	}
	patternCache[minConfidence] = patterns
	return patterns, nil
}

// LoadPatterns loads and compiles sensitive data patterns, filtering by
// minimum confidence level. Patterns below minConfidence are excluded.
func LoadPatterns(minConfidence string) ([]PrecompiledPattern, error) {
	var patterns []SensitivePattern
	err := json.Unmarshal(sensitivePatternsJSON, &patterns)
	if err != nil {
		return nil, err
	}

	minLevel := confidenceLevel(minConfidence)

	precompiled := make([]PrecompiledPattern, 0, len(patterns))
	for _, pattern := range patterns {
		confidence := pattern.Confidence
		if confidence == "" {
			confidence = "medium"
		}
		if confidenceLevel(confidence) < minLevel {
			continue
		}

		re, err := regexp.Compile(pattern.Pattern)
		if err != nil {
			log.Printf("Error compiling pattern '%s': %v", pattern.Name, err)
			continue
		}
		precompiled = append(precompiled, PrecompiledPattern{
			Name:       pattern.Name,
			Pattern:    re,
			Anchors:    extractAnchors(pattern.Pattern),
			Confidence: confidence,
		})
	}
	return precompiled, nil
}
