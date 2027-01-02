package harnessx_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
)

func TestNewExchange(t *testing.T) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.com/a?b=1", strings.NewReader("sent"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Probe", "1")
	body := bytes.Repeat([]byte("a"), harnessx.MaxExchangeBodySize+1)

	exchange := harnessx.NewExchange(req, 201, http.Header{"X-Answer": {"2"}}, body)
	req.Header.Set("X-Probe", "changed")
	body[0] = 'b'

	got := []any{exchange.Method, exchange.URL, exchange.RequestHeader.Get("X-Probe"), string(exchange.RequestBody), exchange.StatusCode, exchange.ResponseHeader.Get("X-Answer"), len(exchange.ResponseBody), exchange.ResponseBody[0]}
	want := []any{http.MethodPost, "https://example.com/a?b=1", "1", "sent", 201, "2", harnessx.MaxExchangeBodySize, byte('a')}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("field %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

func TestNewExchangeWithoutBodyOrRequest(t *testing.T) {
	if harnessx.NewExchange(nil, 200, nil, nil) != nil {
		t.Error("a nil request gives no exchange")
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if exchange := harnessx.NewExchange(req, 204, nil, nil); exchange.RequestBody != nil || exchange.ResponseBody != nil {
		t.Errorf("unexpected bodies in %+v", exchange)
	}
}
