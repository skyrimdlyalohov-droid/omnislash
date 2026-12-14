package probe

import (
	rawhttp "github.com/projectdiscovery/rawhttp/client"
)

// victimSpec is the single input for rendering a victim request. The shared
// framing headers and their order are owned by renderVictimRequest, so the
// smuggle chain and the online CEGIS oracle cannot drift into two renderers.
type victimSpec struct {
	Method            string
	Path              string
	ContentLengthZero bool
	Accept            string
	ExtraHeaders      []rawhttp.Header
}

// renderVictimRequest is the one place in probe that renders a victim request.
// Header order stays byte-exact: Host, User-Agent, optional Content-Length: 0,
// optional Accept, Connection: keep-alive, then caller extras.
func renderVictimRequest(target Target, spec victimSpec) ([]byte, error) {
	method := spec.Method
	if method == "" {
		method = "POST"
	}
	path := spec.Path
	if path == "" {
		path = target.RequestPath()
	}
	headers := make([]rawhttp.Header, 0, 5+len(spec.ExtraHeaders))
	headers = append(headers,
		rawhttp.Header{Key: "Host", Value: target.HostHeader()},
		rawhttp.Header{Key: "User-Agent", Value: "omnislash-probe/1"},
	)
	if spec.ContentLengthZero {
		headers = append(headers, rawhttp.Header{Key: "Content-Length", Value: "0"})
	}
	if spec.Accept != "" {
		headers = append(headers, rawhttp.Header{Key: "Accept", Value: spec.Accept})
	}
	headers = append(headers, rawhttp.Header{Key: "Connection", Value: "keep-alive"})
	headers = append(headers, spec.ExtraHeaders...)
	return render(requestSpec{Method: method, Path: path, Headers: headers})
}
