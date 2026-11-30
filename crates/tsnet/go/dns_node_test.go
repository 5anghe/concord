//go:build ctstest

package main

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/metacubex/tailscale/net/dns"
	"github.com/metacubex/tailscale/types/dnstype"
	"github.com/metacubex/tailscale/util/dnsname"
	"golang.org/x/net/dns/dnsmessage"
)

const typeHTTPS = dnsmessage.Type(65)

// nameserver answers every question on a loopback port, an A question with `addr` and any
// other with a record of the type asked, and counts what it was asked.
func nameserver(t *testing.T, addr [4]byte) (string, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	asked := new(atomic.Int64)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			header, err := parser.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := parser.Question()
			if err != nil {
				continue
			}
			asked.Add(1)
			header.Response = true
			builder := dnsmessage.NewBuilder(nil, header)
			builder.StartQuestions()
			builder.Question(q)
			builder.StartAnswers()
			record := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}
			if q.Type == dnsmessage.TypeA {
				builder.AResource(record, dnsmessage.AResource{A: addr})
			} else {
				builder.UnknownResource(record, dnsmessage.UnknownResource{Type: q.Type, Data: []byte{0, 1, 0}})
			}
			if answer, err := builder.Finish(); err == nil {
				conn.WriteToUDP(answer, from)
			}
		}
	}()
	return conn.LocalAddr().String(), asked
}

func question(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1dea, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func answerOf(t *testing.T, n *node, name string, kind dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	raw, err := n.queryDNS(question(t, name, kind))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(raw); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if answer.ID != 0x1dea {
		t.Fatalf("%s answered as %#x", name, answer.ID)
	}
	return answer
}

// The node's own query entry, over the DNS manager of a started node: what a split route
// holds is asked of its servers whatever the record type, what the node answers itself is
// answered, and a name of neither is not sent to the tailnet's default resolvers.
func TestAQueryStaysWithWhatTheTailnetHoldsAndNeverReachesItsDefaultResolvers(t *testing.T) {
	testReset()
	h := startNode(t, nodeJSON(t, "", true))
	defer stopAndWatch(t, h)
	n := testNode(h)
	<-n.startDone
	manager, ok := n.server.Sys().DNSManager.GetOK()
	if !n.started || !ok {
		t.Fatalf("the node did not start: %s", testLastFailure())
	}
	split, splitAsked := nameserver(t, [4]byte{10, 1, 0, 9})
	fallback, fallbackAsked := nameserver(t, [4]byte{203, 0, 113, 9})
	err := manager.Set(dns.Config{
		AcceptDNS:        true,
		DefaultResolvers: []*dnstype.Resolver{{Addr: fallback}},
		Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			"corp.example.": {{Addr: split}},
			"tail.example.": nil,
		},
		SearchDomains: []dnsname.FQDN{"unheld.example.", "corp.example."},
		Hosts:         map[dnsname.FQDN][]netip.Addr{"phone.tail.example.": {netip.MustParseAddr("100.64.0.2")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The digest a logged-in node sends is what turns the check on and names what it holds.
	n.cfg.Netmap = true
	n.own.Store(&ownNames{suffixes: []string{"tail.example"}})

	https := answerOf(t, n, "svc.corp.example.", typeHTTPS)
	if len(https.Answers) != 1 || https.Answers[0].Header.Type != typeHTTPS {
		t.Fatalf("an HTTPS record under a split route: %+v", https)
	}
	routed := answerOf(t, n, "db.corp.example.", dnsmessage.TypeA)
	if len(routed.Answers) != 1 || routed.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 1, 0, 9} {
		t.Fatalf("an address under a split route: %+v", routed)
	}
	if splitAsked.Load() != 2 {
		t.Fatalf("the split route's server was asked %d times", splitAsked.Load())
	}
	own := answerOf(t, n, "phone.tail.example.", dnsmessage.TypeA)
	if len(own.Answers) != 1 || own.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{100, 64, 0, 2} {
		t.Fatalf("a name the node answers itself: %+v", own)
	}
	for _, name := range []string{"db.unheld.example.", "example.com.", "gone.tail.example."} {
		if got := answerOf(t, n, name, dnsmessage.TypeA); got.RCode != dnsmessage.RCodeNameError || len(got.Answers) != 0 {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	if fallbackAsked.Load() != 0 {
		t.Fatalf("the default resolvers were asked %d times", fallbackAsked.Load())
	}

	n.cfg.Netmap = false
	if got := answerOf(t, n, "example.com.", dnsmessage.TypeA); len(got.Answers) != 1 || fallbackAsked.Load() != 1 {
		t.Fatalf("a node that sends no digest asks as before: %+v, %d", got, fallbackAsked.Load())
	}
}
