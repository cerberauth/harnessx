package harnessx

import (
	"io"
	"net/http"
)

// MaxExchangeBodySize caps the bodies an Exchange keeps.
const MaxExchangeBodySize = 16 << 10

// Exchange is one HTTP request and the response it got, kept to prove an
// observation. It holds what was sent, credentials included: whatever writes a
// report redacts it.
type Exchange struct {
	Method         string
	URL            string
	RequestHeader  http.Header
	RequestBody    []byte
	StatusCode     int
	ResponseHeader http.Header
	ResponseBody   []byte
}

// NewExchange records req and the response it got. The request body is read
// again through req.GetBody, which http.NewRequest sets for in-memory bodies.
// A nil req gives nil.
func NewExchange(req *http.Request, status int, header http.Header, body []byte) *Exchange {
	if req == nil {
		return nil
	}
	exchange := &Exchange{
		Method:         req.Method,
		URL:            req.URL.String(),
		RequestHeader:  req.Header.Clone(),
		StatusCode:     status,
		ResponseHeader: header.Clone(),
		ResponseBody:   capBody(body),
	}
	if req.GetBody != nil {
		if reader, err := req.GetBody(); err == nil {
			sent, err := io.ReadAll(io.LimitReader(reader, MaxExchangeBodySize))
			_ = reader.Close()
			if err == nil && len(sent) > 0 {
				exchange.RequestBody = sent
			}
		}
	}
	return exchange
}

func capBody(body []byte) []byte {
	if len(body) == 0 {
		return nil
	}
	return append([]byte(nil), body[:min(len(body), MaxExchangeBodySize)]...)
}
