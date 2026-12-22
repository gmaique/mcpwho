package mcp

// SSEEvent is one server-sent event.
type SSEEvent struct {
	// Raw is the event exactly as received, terminators included. It is only
	// populated when the parser was asked to keep raw bytes.
	Raw []byte
	// Data is the concatenation of the event's data fields.
	Data []byte
	// Oversized is set when the event exceeded the inspection limit; Data is
	// then incomplete and must not be interpreted.
	Oversized bool
}

// SSEParser splits a text/event-stream into events as bytes arrive. It never
// needs the whole stream: feed it each chunk right after forwarding it.
type SSEParser struct {
	keepRaw bool
	limit   int

	raw       []byte
	line      []byte
	data      []byte
	hasData   bool
	oversized bool
	afterCR   bool
}

// NewSSEParser returns a parser. limit bounds how many bytes of a single
// event are buffered for inspection.
func NewSSEParser(keepRaw bool, limit int) *SSEParser {
	return &SSEParser{keepRaw: keepRaw, limit: limit}
}

// Feed consumes a chunk and returns the events it completed.
func (p *SSEParser) Feed(chunk []byte) []SSEEvent {
	var events []SSEEvent
	for _, b := range chunk {
		if p.keepRaw {
			p.raw = append(p.raw, b)
		}
		if b == '\n' && p.afterCR {
			// Second half of a CRLF terminator that was already handled.
			p.afterCR = false
			continue
		}
		p.afterCR = b == '\r'
		if b != '\n' && b != '\r' {
			if len(p.line) < p.limit {
				p.line = append(p.line, b)
			} else {
				p.oversized = true
			}
			continue
		}
		if len(p.line) > 0 {
			p.endLine()
			continue
		}
		if ev, ok := p.endEvent(); ok {
			events = append(events, ev)
		}
	}
	return events
}

func (p *SSEParser) endLine() {
	line := p.line
	p.line = p.line[:0]
	const field = "data"
	if len(line) < len(field) || string(line[:len(field)]) != field {
		return
	}
	value := line[len(field):]
	if len(value) > 0 {
		if value[0] != ':' {
			return
		}
		value = value[1:]
		if len(value) > 0 && value[0] == ' ' {
			value = value[1:]
		}
	}
	if len(p.data)+len(value) > p.limit {
		p.oversized = true
		return
	}
	if p.hasData {
		p.data = append(p.data, '\n')
	}
	p.data = append(p.data, value...)
	p.hasData = true
}

func (p *SSEParser) endEvent() (SSEEvent, bool) {
	ev := SSEEvent{Oversized: p.oversized}
	emit := p.hasData || p.oversized || len(p.raw) > 0
	if p.keepRaw {
		ev.Raw = p.raw
		p.raw = nil
	}
	if p.hasData {
		ev.Data = p.data
		p.data = nil
	}
	p.hasData = false
	p.oversized = false
	return ev, emit
}

// Rest returns raw bytes received after the last complete event. A stream
// that ends cleanly leaves nothing behind.
func (p *SSEParser) Rest() []byte { return p.raw }

// Pending is the number of raw bytes buffered for the event in progress.
func (p *SSEParser) Pending() int { return len(p.raw) }
