package probe

// EdgeClass is the single classification of an edge/WAF rejection. It is
// shared by smuggling.classify, the runner FSM and the daemon audit path so
// the edge-reject decision and its response sequence have one owner.
type EdgeClass struct {
	Reject bool
	WAF    bool
	Seq    int
}

type edgeScanMode int

const (
	// edgeScanResult scans every response of a Result: a 4xx with
	// Connection: close is a reject candidate, and it is admitted when the
	// server carries the kittenx WAF signature or the status is 400.
	edgeScanResult edgeScanMode = iota
	// edgeScanExchange judges one probe exchange: any 4xx with Connection:
	// close is an edge rejection and the WAF signature is reported even when
	// the response is not a rejection.
	edgeScanExchange
)

func responseIsKittenx(r *Response) bool {
	return headerContains(r, "Server", "kittenx")
}

func responseConnectionClosed(r *Response) bool {
	return headerContains(r, "Connection", "close")
}

func isEdgeRejectCandidate(r *Response) bool {
	return r != nil && r.Status >= 400 && r.Status < 500 && responseConnectionClosed(r)
}

func classifyEdge(responses []Response, mode edgeScanMode) EdgeClass {
	if mode == edgeScanExchange {
		if len(responses) == 0 {
			return EdgeClass{}
		}
		r := &responses[0]
		cls := EdgeClass{WAF: responseIsKittenx(r)}
		if isEdgeRejectCandidate(r) {
			cls.Reject = true
			cls.Seq = r.Seq
		}
		return cls
	}
	var reject *Response
	for i := range responses {
		r := &responses[i]
		if isEdgeRejectCandidate(r) {
			reject = r
		}
	}
	if reject == nil {
		return EdgeClass{}
	}
	waf := responseIsKittenx(reject)
	if waf || reject.Status == 400 {
		return EdgeClass{Reject: true, WAF: waf, Seq: reject.Seq}
	}
	return EdgeClass{}
}

// EdgeRejectFP reports whether a result looks like an edge/WAF false positive:
// a 4xx with Connection: close (e.g. Server: kittenx) without strong desync
// evidence such as canary echo or extra responses.
func EdgeRejectFP(res *Result) (edgeReject, waf bool, respSeq int) {
	cls := classifyResultEdge(res)
	return cls.Reject, cls.WAF, cls.Seq
}

func classifyResultEdge(res *Result) EdgeClass {
	if res == nil {
		return EdgeClass{}
	}
	// Strong desync evidence should not be downgraded.
	for _, f := range res.Findings {
		switch f.Kind {
		case "canary_echo", "extra_response":
			return EdgeClass{}
		}
	}
	return classifyEdge(res.Responses, edgeScanResult)
}

// classifyExchangeEdge is the single-exchange form used by smuggling.classify.
func classifyExchangeEdge(probeResp *Response) EdgeClass {
	if probeResp == nil {
		return EdgeClass{}
	}
	return classifyEdge([]Response{*probeResp}, edgeScanExchange)
}

// ParserFault is the single interpretation of a ParserDivergence state for
// the runner FSM and the daemon audit/full-auto paths.
type ParserFault struct {
	State          ParserState
	EdgeReject     bool
	WAF            bool
	EdgeSeq        int
	Desync         bool
	EngineFault    bool
	TransportRetry bool
}

// ClassifyParserFault maps a Result, its parser state and the observed error
// into the edge/engine fault vocabulary. EdgeReject/WAF/EdgeSeq are always
// populated from the result so callers that check edge rejection before the
// state (full-auto) keep their contract.
func ClassifyParserFault(res *Result, state ParserState, observedErr error) ParserFault {
	fault := ParserFault{State: state}
	edge := classifyResultEdge(res)
	fault.EdgeReject = edge.Reject
	fault.WAF = edge.WAF
	fault.EdgeSeq = edge.Seq
	switch state {
	case ParserFEClosedBEWaiting:
		fault.Desync = !edge.Reject
	case ParserEngineFault:
		if hasValidHTTPResponse(res) && isProxyTransportCause(observedErr) {
			fault.TransportRetry = true
		} else {
			fault.EngineFault = true
		}
	}
	return fault
}
