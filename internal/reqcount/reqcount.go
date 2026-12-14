package reqcount

import (
	"context"
	"sync/atomic"
)

type key struct{}

type Counter struct{ n atomic.Int64 }

func (c *Counter) Load() int {
	if c == nil {
		return 0
	}
	return int(c.n.Load())
}

func With(ctx context.Context) (context.Context, *Counter) {
	c := &Counter{}
	return context.WithValue(ctx, key{}, c), c
}

func Add(ctx context.Context, n int) {
	if c, ok := ctx.Value(key{}).(*Counter); ok {
		c.n.Add(int64(n))
	}
}
