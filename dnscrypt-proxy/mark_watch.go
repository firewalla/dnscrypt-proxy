package main

import (
	"time"

	"github.com/jedisct1/dlog"
)

// The mark is applied when a connection is dialled, and a DoH connection that
// queries keep busy is never dialled again. So when the mark changes - the
// selected VPN client is turned off or on, reconnects, or another one is
// selected - queries would keep going out the old way for as long as the
// connection lives. The watcher looks the mark up on its own schedule, since
// no dial may come to do it, and resets the upstreams when it changes.

// fwmarkWatch reports a change of the mark since its last check, even one
// that has been reversed since: a dial in between may have used the mark it
// changed to. Its first lookup sets the baseline, which the connections
// dialled until then carry already.
type fwmarkWatch struct {
	resolver    *fwmarkResolver
	last        uint32
	lastChanges uint64
}

// The change count starts from the resolver's first lookup, not from the
// watch's: a dial may already have seen a mark the watch's first lookup no
// longer finds, and a reset is cheap.
func newFWMarkWatch(resolver *fwmarkResolver) *fwmarkWatch {
	w := &fwmarkWatch{resolver: resolver}
	w.last, _ = resolver.lookupAndChanges()
	return w
}

func (w *fwmarkWatch) check() (from, to uint32, changed bool) {
	mark, changes := w.resolver.lookupAndChanges()
	if changes == w.lastChanges {
		return mark, mark, false
	}
	from = w.last
	w.last, w.lastChanges = mark, changes
	return from, mark, true
}

func (proxy *Proxy) startFWMarkWatch() {
	resolver := proxy.xTransport.markResolver
	if resolver == nil {
		return
	}
	go func() {
		watch := newFWMarkWatch(resolver)
		ticker := time.NewTicker(fwmarkRefreshInterval)
		for range ticker.C {
			if from, to, changed := watch.check(); changed {
				removed := proxy.resetUpstream()
				dlog.Noticef("Re-dialling the upstreams for fwmark %d (was %d), dropped %d cached entries", to, from, removed)
			}
		}
	}()
}

// resetUpstream makes later queries dial new upstream connections and drops
// the whole cache, whose answers came the old way. Returns the number of cache
// entries removed.
//
// Connections first: a query that starts after the cache is dropped must not
// reach the upstream over an old connection and cache what it gets back.
func (proxy *Proxy) resetUpstream() int {
	if proxy.xTransport != nil {
		// a DoH query is given proxy.timeout, other fetches the transport's own
		drain := max(proxy.timeout, proxy.xTransport.timeout) + time.Second
		proxy.xTransport.resetConnections(drain)
	}
	return flushGuard.flushAll()
}
