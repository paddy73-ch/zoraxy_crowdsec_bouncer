// Package decisions maintains the local CrowdSec decision cache used by the
// stream bouncer.
package decisions

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

// Cache applies decision stream updates and offers lock-safe IP lookups.
// CrowdSec sends deleted decisions as well as new decisions, so the cache can
// retain its last known-good state while a later stream update temporarily
// fails.
type Cache struct {
	mu        sync.RWMutex
	decisions map[int64]*models.Decision
	exact     map[netip.Addr]*models.Decision
	ranges    []rangeDecision
}

type rangeDecision struct {
	prefix   netip.Prefix
	decision *models.Decision
}

func NewCache() *Cache {
	return &Cache{
		decisions: make(map[int64]*models.Decision),
		exact:     make(map[netip.Addr]*models.Decision),
	}
}

// Apply updates the cache with one response from /v1/decisions/stream.
func (c *Cache) Apply(update *models.DecisionsStreamResponse) {
	if update == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, decision := range update.Deleted {
		if decision != nil {
			delete(c.decisions, decision.ID)
		}
	}

	for _, decision := range update.New {
		if decision == nil || decision.Type == nil || !strings.EqualFold(*decision.Type, "ban") {
			continue
		}
		c.decisions[decision.ID] = decision
	}
	c.rebuildIndexLocked(time.Now())
}

// GetBan returns the most specific matching IP or CIDR ban decision, if any.
func (c *Cache) GetBan(rawIP string) *models.Decision {
	ip, err := netip.ParseAddr(rawIP)
	if err != nil {
		return nil
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	if decision, ok := c.exact[ip]; ok {
		return decision
	}
	for _, candidate := range c.ranges {
		if candidate.prefix.Contains(ip) {
			return candidate.decision
		}
	}
	return nil
}

// rebuildIndexLocked parses decisions once per stream update instead of once
// per proxied request. It also drops entries whose expiry time has passed in
// case a deletion event was missed.
func (c *Cache) rebuildIndexLocked(now time.Time) {
	exact := make(map[netip.Addr]*models.Decision)
	ranges := make([]rangeDecision, 0)

	for id, decision := range c.decisions {
		if decision == nil || decision.Scope == nil || decision.Value == nil || isExpired(decision, now) {
			delete(c.decisions, id)
			continue
		}

		switch strings.ToLower(*decision.Scope) {
		case "ip":
			if ip, err := netip.ParseAddr(*decision.Value); err == nil {
				if existing, ok := exact[ip]; !ok || decision.ID > existing.ID {
					exact[ip] = decision
				}
				continue
			}
			prefix, err := netip.ParsePrefix(*decision.Value)
			if err == nil {
				ranges = append(ranges, rangeDecision{prefix: prefix, decision: decision})
			}
		case "range":
			prefix, err := netip.ParsePrefix(*decision.Value)
			if err == nil {
				ranges = append(ranges, rangeDecision{prefix: prefix, decision: decision})
			}
		}
	}

	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].prefix.Bits() != ranges[j].prefix.Bits() {
			return ranges[i].prefix.Bits() > ranges[j].prefix.Bits()
		}
		return ranges[i].decision.ID > ranges[j].decision.ID
	})

	c.exact = exact
	c.ranges = ranges
}

func isExpired(decision *models.Decision, now time.Time) bool {
	if decision.Until == "" {
		return false
	}
	until, err := time.Parse(time.RFC3339, decision.Until)
	return err == nil && !until.After(now)
}
