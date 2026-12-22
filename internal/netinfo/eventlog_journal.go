package netinfo

import (
	"bufio"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// parseJournalJSON converts `journalctl -o json` output (one JSON object per
// line) into EventLogEntry values, newest first, capped at max entries
// (0 = unlimited). Entries with a non-text MESSAGE (journald encodes binary
// payloads as byte arrays) are skipped.
func parseJournalJSON(text string, max int) []EventLogEntry {
	var out []EventLogEntry
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var rec map[string]any
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		msg, _ := rec["MESSAGE"].(string)
		if msg == "" {
			continue
		}
		src, _ := rec["SYSLOG_IDENTIFIER"].(string)
		if src == "" {
			src, _ = rec["_SYSTEMD_UNIT"].(string)
		}
		var ts string
		if us, err := strconv.ParseInt(strField(rec, "__REALTIME_TIMESTAMP"), 10, 64); err == nil {
			ts = time.UnixMicro(us).UTC().Format(time.RFC3339)
		}
		out = append(out, EventLogEntry{
			Time:    ts,
			Source:  src,
			Log:     "journal",
			Level:   journalLevel(strField(rec, "PRIORITY")),
			Summary: msg,
		})
	}
	// journalctl emits oldest first; present newest first.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

func strField(rec map[string]any, k string) string {
	s, _ := rec[k].(string)
	return s
}

// journalLevel maps a syslog priority (0 emerg .. 7 debug) to the level
// names used by the Windows event log.
func journalLevel(p string) string {
	switch p {
	case "0", "1", "2":
		return "Critical"
	case "3":
		return "Error"
	case "4":
		return "Warning"
	default:
		return "Information"
	}
}
