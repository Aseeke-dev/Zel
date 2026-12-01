package mcp

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

const maxSSELineBytes = 2 << 20 // 2 MiB max frame size for large tools/list payloads

type sseEvent struct {
	Event string
	Data  string
}

// sseReader reads standard W3C Server-Sent Events frames from an HTTP response stream.
type sseReader struct {
	scanner *bufio.Scanner
}

func newSSEReader(r io.Reader) *sseReader {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxSSELineBytes)
	return &sseReader{scanner: sc}
}

func (s *sseReader) Next() (sseEvent, error) {
	var eventName string
	var dataLines []string
	hasContent := false

	for s.scanner.Scan() {
		line := strings.TrimRight(s.scanner.Text(), "\r")

		// Blank line dispatches the accumulated SSE event.
		if line == "" {
			if hasContent {
				name := eventName
				if name == "" {
					name = "message"
				}
				return sseEvent{
					Event: name,
					Data:  strings.Join(dataLines, "\n"),
				}, nil
			}
			continue
		}

		// Comment / heartbeat line
		if strings.HasPrefix(line, ":") {
			continue
		}

		field, value, hasColon := strings.Cut(line, ":")
		if hasColon && strings.HasPrefix(value, " ") {
			value = value[1:]
		}

		switch field {
		case "event":
			eventName = strings.TrimSpace(value)
			hasContent = true
		case "data":
			dataLines = append(dataLines, value)
			hasContent = true
		case "id", "retry":
			// Ignored for JSON-RPC correlation
		}
	}

	if err := s.scanner.Err(); err != nil {
		return sseEvent{}, fmt.Errorf("read sse stream: %w", err)
	}
	if hasContent {
		name := eventName
		if name == "" {
			name = "message"
		}
		return sseEvent{
			Event: name,
			Data:  strings.Join(dataLines, "\n"),
		}, nil
	}
	return sseEvent{}, io.EOF
}
