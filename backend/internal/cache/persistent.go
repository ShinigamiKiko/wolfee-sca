package cache

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Persistent[V any] struct {
	source   string
	db       atomic.Pointer[pgxpool.Pool]
	ttl      time.Duration
	mu       sync.RWMutex
	mem      map[string]persistedEntry[V]
	writeCh  chan writeOp[V]
	wg       sync.WaitGroup
	stopOnce sync.Once
	stopped  chan struct{}
}

type persistedEntry[V any] struct {
	val     V
	expires time.Time
}

type writeOp[V any] struct {
	key string
	val V
	exp time.Time
}

func NewPersistent[V any](db any, source string, ttl time.Duration) *Persistent[V] {
	c := &Persistent[V]{
		source:  source,
		ttl:     ttl,
		mem:     make(map[string]persistedEntry[V]),
		writeCh: make(chan writeOp[V], 512),
		stopped: make(chan struct{}),
	}
	if db != nil {
		if pool, ok := db.(*pgxpool.Pool); ok && c.db.CompareAndSwap(nil, pool) {
			c.wg.Add(1)
			go c.writeLoop()
		}
	}
	return c
}

func (c *Persistent[V]) AttachDB(db any) {
	if db == nil {
		return
	}
	pool, ok := db.(*pgxpool.Pool)
	if !ok {
		return
	}
	if !c.db.CompareAndSwap(nil, pool) {
		return
	}
	c.wg.Add(1)
	go c.writeLoop()
}

func (c *Persistent[V]) Get(key string) (V, bool) {
	c.mu.RLock()
	e, ok := c.mem[key]
	c.mu.RUnlock()
	if ok && time.Now().Before(e.expires) {
		return e.val, true
	}

	var zero V
	db := c.db.Load()
	if db == nil {
		return zero, false
	}
	val, exp, ok := c.loadFromDB(db, key)
	if !ok {
		return zero, false
	}
	c.mu.Lock()
	c.mem[key] = persistedEntry[V]{val: val, expires: exp}
	c.mu.Unlock()
	return val, true
}

func (c *Persistent[V]) Set(key string, val V) V {
	exp := time.Now().Add(c.ttl)
	c.mu.Lock()
	c.mem[key] = persistedEntry[V]{val: val, expires: exp}
	c.mu.Unlock()

	if c.db.Load() != nil {
		select {
		case c.writeCh <- writeOp[V]{key: key, val: val, exp: exp}:
		default:
			log.Printf("[cache %s] write buffer full, skipping DB write for key=%s", c.source, key)
		}
	}
	return val
}

func (c *Persistent[V]) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.mem)
}

func (c *Persistent[V]) Prune() {
	now := time.Now()
	c.mu.Lock()
	for k, e := range c.mem {
		if now.After(e.expires) {
			delete(c.mem, k)
		}
	}
	c.mu.Unlock()
}

func (c *Persistent[V]) Close() {
	c.stopOnce.Do(func() {
		close(c.stopped)
		c.wg.Wait()
	})
}

func (c *Persistent[V]) loadFromDB(db *pgxpool.Pool, key string) (V, time.Time, bool) {
	var zero V
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var raw []byte
	var exp time.Time
	err := db.QueryRow(ctx, `
SELECT value, expires_at
FROM vuln_cache
WHERE source=$1 AND key=$2 AND expires_at > NOW()`, c.source, key).Scan(&raw, &exp)
	if err != nil {
		return zero, time.Time{}, false
	}
	var v V
	if err := json.Unmarshal(raw, &v); err != nil {
		return zero, time.Time{}, false
	}
	return v, exp, true
}

func (c *Persistent[V]) writeLoop() {
	defer c.wg.Done()
	const flushSize = 32
	flushTick := time.NewTicker(500 * time.Millisecond)
	defer flushTick.Stop()

	batch := make([]writeOp[V], 0, flushSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		c.flushBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case <-c.stopped:
			for {
				select {
				case op := <-c.writeCh:
					batch = append(batch, op)
					if len(batch) >= flushSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		case op := <-c.writeCh:
			batch = append(batch, op)
			if len(batch) >= flushSize {
				flush()
			}
		case <-flushTick.C:
			flush()
		}
	}
}

func (c *Persistent[V]) flushBatch(ops []writeOp[V]) {
	db := c.db.Load()
	if db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := db.Begin(ctx)
	if err != nil {
		log.Printf("[cache %s] begin tx: %v", c.source, err)
		return
	}
	defer tx.Rollback(ctx)

	for _, op := range ops {
		raw, err := json.Marshal(op.val)
		if err != nil {
			continue
		}
		_, err = tx.Exec(ctx, `
INSERT INTO vuln_cache (source, key, value, fetched_at, expires_at)
VALUES ($1, $2, $3, NOW(), $4)
ON CONFLICT (source, key) DO UPDATE
  SET value = EXCLUDED.value,
      fetched_at = NOW(),
      expires_at = EXCLUDED.expires_at`,
			c.source, op.key, raw, op.exp)
		if err != nil {
			log.Printf("[cache %s] upsert key=%s: %v", c.source, op.key, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		log.Printf("[cache %s] commit: %v", c.source, err)
	}
}

func (c *Persistent[V]) PruneDB(ctx context.Context) (int64, error) {
	db := c.db.Load()
	if db == nil {
		return 0, nil
	}
	tag, err := db.Exec(ctx, `DELETE FROM vuln_cache WHERE source=$1 AND expires_at < NOW()`, c.source)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
