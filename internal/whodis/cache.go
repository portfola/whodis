package whodis

import (
	"os"
	"path/filepath"
	"time"
)

const cacheDir = ".whodis-cache"
const cacheTTL = time.Hour

// cache is a tiny file-based cache living in the current working directory.
// It exists only to avoid hammering rate-limited WHOIS/RDAP servers across
// back-to-back runs within the TTL window.
type cache struct {
	dir string
	ok  bool
}

func openCache() *cache {
	c := &cache{dir: cacheDir}
	if err := os.MkdirAll(c.dir, 0o755); err == nil {
		c.ok = true
	}
	return c
}

func (c *cache) path(key string) string {
	return filepath.Join(c.dir, key)
}

// get returns cached bytes for key if present and younger than the TTL.
func (c *cache) get(key string) ([]byte, bool) {
	if !c.ok {
		return nil, false
	}
	p := c.path(key)
	info, err := os.Stat(p)
	if err != nil || time.Since(info.ModTime()) > cacheTTL {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	return data, true
}

func (c *cache) put(key string, data []byte) {
	if !c.ok {
		return
	}
	_ = os.WriteFile(c.path(key), data, 0o644)
}
