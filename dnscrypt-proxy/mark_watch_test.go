package main

import (
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

type markChange struct{ from, to uint32 }

// The watch reports each change once, including to and from no mark at all,
// and nothing while the mark holds.
func TestFWMarkWatchReportsChanges(t *testing.T) {
	reader := newFakeKeyReader(map[string]string{
		fwmarkRedisKey:        "fwmark:vpn:profile1",
		"fwmark:vpn:profile1": "2048",
	})
	clock := time.Unix(1000, 0)
	resolver := newTestFWMark(reader, fwmarkRedisKey, &clock)
	watch := newFWMarkWatch(resolver)

	// each check is a refresh interval later, so the resolver looks the mark up
	expect := func(want *markChange) {
		t.Helper()
		clock = clock.Add(fwmarkRefreshInterval)
		from, to, changed := watch.check()
		switch {
		case want == nil && changed:
			t.Fatalf("got change %v, want none", markChange{from, to})
		case want != nil && !changed:
			t.Fatalf("got no change, want %v", *want)
		case want != nil && (markChange{from, to}) != *want:
			t.Fatalf("got change %v, want %v", markChange{from, to}, *want)
		}
	}

	expect(nil)
	reader.set("fwmark:vpn:profile1", "") // VPN client turned off
	expect(&markChange{2048, 0})
	expect(nil)
	reader.set("fwmark:vpn:profile1", "2048") // and back on
	expect(&markChange{0, 2048})
	reader.set(fwmarkRedisKey, "fwmark:vpn:profile2") // another one selected
	reader.set("fwmark:vpn:profile2", "3072")
	expect(&markChange{2048, 3072})

	// a quick off/on between two checks: a dial saw no mark in between, so
	// the connections still have to be re-dialled although the mark is back
	reader.set("fwmark:vpn:profile2", "")
	clock = clock.Add(fwmarkRefreshInterval)
	resolver.fwmark()
	reader.set("fwmark:vpn:profile2", "3072")
	expect(&markChange{3072, 3072})
	expect(nil)

	// a dial that just refreshed the cache does not delay the watch's lookup
	resolver.fwmark()
	reader.set("fwmark:vpn:profile2", "4096")
	if from, to, changed := watch.check(); !changed || (markChange{from, to}) != (markChange{3072, 4096}) {
		t.Fatalf("got %v changed=%v, want {3072 4096}", markChange{from, to}, changed)
	}
}

func TestResetDropsTheCacheAndFencesInFlightRequests(t *testing.T) {
	resetControlState(t)
	const qname = "firewalla.encipher.io."
	seedCache(t, "a.example.", dns.TypeA, 0, time.Now().Add(time.Hour))
	answer := seedStaleAnswer(qname)
	inFlight, stale := staleFallback(t, qname)

	time.Sleep(time.Millisecond)
	if removed := (&Proxy{}).resetUpstream(); removed != 2 {
		t.Fatalf("reset removed %d entries, want 2", removed)
	}
	if cachedResponses.Len() != 0 {
		t.Fatal("the cache is not empty after a reset")
	}

	// a request that started before the reset must not write its answer back
	if err := new(PluginCacheResponse).Eval(inFlight, stale); err != nil {
		t.Fatal(err)
	}
	if cached(qname, dns.TypeA, 0) {
		t.Fatal("a request that started before the reset was cached")
	}

	time.Sleep(time.Millisecond)
	fresh := dns.NewMsg(qname, dns.TypeA)
	fresh.Response = true
	fresh.Answer = answer.Answer
	if err := new(PluginCacheResponse).Eval(newRequestState(time.Now()), fresh); err != nil {
		t.Fatal(err)
	}
	if !cached(qname, dns.TypeA, 0) {
		t.Fatal("a request that started after the reset must be cached")
	}
}

func TestControlReset(t *testing.T) {
	resetControlState(t)
	seedCache(t, "a.example.", dns.TypeA, 0, time.Now().Add(time.Hour))
	path := socketPath(t)
	if err := (&Proxy{}).startControl(path); err != nil {
		t.Fatal(err)
	}
	if reply, err := sendControlCommand(path, "reset"); err != nil || reply != "ok 1" {
		t.Fatalf("got %q, %v", reply, err)
	}
	if cachedResponses.Len() != 0 {
		t.Fatal("the cache is not empty after a reset")
	}
}

// A reset gives later queries new transports, so none of them reuses a
// connection dialled with the old mark.
func TestResetConnectionsReplacesTheTransports(t *testing.T) {
	xTransport := NewXTransport()
	xTransport.http3 = true
	xTransport.rebuildTransport()
	oldTransport, oldH3Transport := xTransport.transports()

	xTransport.resetConnections(time.Second)
	newTransport, newH3Transport := xTransport.transports()
	if newTransport == oldTransport || newTransport == nil {
		t.Fatal("the HTTP/2 transport was not replaced")
	}
	if newH3Transport == oldH3Transport || newH3Transport == nil {
		t.Fatal("the HTTP/3 transport was not replaced")
	}
}

// A reset reuses the TLS settings loaded with the configuration: a client
// certificate that is being replaced on disk must not stop the proxy.
func TestResetConnectionsDoesNotReloadTLSFiles(t *testing.T) {
	xTransport := NewXTransport()
	xTransport.rebuildTransport()
	xTransport.tlsClientCreds = DOHClientCreds{clientCert: "/nonexistent/cert.pem", clientKey: "/nonexistent/key.pem"}
	before, _ := xTransport.transports()
	xTransport.resetConnections(time.Second)
	after, _ := xTransport.transports()
	if after == before || after.TLSClientConfig == before.TLSClientConfig {
		t.Fatal("expected a new transport with its own copy of the TLS settings")
	}
}

// A change a dial saw before the watch started is not taken as the baseline:
// that dial may have left a connection on the old route.
func TestFWMarkWatchCountsChangesBeforeItStarted(t *testing.T) {
	reader := newFakeKeyReader(map[string]string{fwmarkRedisKey: "fwmark:vpn:profile1"})
	clock := time.Unix(1000, 0)
	resolver := newTestFWMark(reader, fwmarkRedisKey, &clock)
	resolver.fwmark() // a probe dials unmarked
	reader.set("fwmark:vpn:profile1", "2048")
	watch := newFWMarkWatch(resolver)
	if _, to, changed := watch.check(); !changed || to != 2048 {
		t.Fatalf("got to=%d changed=%v, want a change to 2048", to, changed)
	}
	if _, _, changed := watch.check(); changed {
		t.Fatal("the change was reported twice")
	}
}
