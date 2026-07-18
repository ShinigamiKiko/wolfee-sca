package cache

import (
	"sync"
	"time"
)

type entry[V any] struct {
	val    V
	expiry time.Time
}

type TTL[K comparable, V any] struct {
	mu  sync.RWMutex
	m   map[K]entry[V]
	ttl time.Duration
}

func NewTTL[K comparable, V any](ttl time.Duration) *TTL[K, V] {
	return &TTL[K, V]{m: make(map[K]entry[V]), ttl: ttl}
}

func (c *TTL[K, V]) Get(key K) (V, bool) {
	c.mu.RLock()
	e, ok := c.m[key]
	c.mu.RUnlock()
	if !ok || time.Now().After(e.expiry) {
		var zero V
		return zero, false
	}
	return e.val, true
}

func (c *TTL[K, V]) Set(key K, val V) V {
	c.mu.Lock()
	c.m[key] = entry[V]{val: val, expiry: time.Now().Add(c.ttl)}
	c.mu.Unlock()
	return val
}

func (c *TTL[K, V]) Prune() {
	now := time.Now()
	c.mu.Lock()
	for k, e := range c.m {
		if now.After(e.expiry) {
			delete(c.m, k)
		}
	}
	c.mu.Unlock()
}

func (c *TTL[K, V]) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.m)
}
