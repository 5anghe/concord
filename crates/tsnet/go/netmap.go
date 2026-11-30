package main

/*
#include "cts.h"
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/tailcfg"
)

// digest is what Concord keeps of the tailnet: who is in it, which names and addresses are its
// own, and where the node stands. It leaves out what changes with every packet (traffic
// counters, endpoints), so it is sent only when the tailnet itself changed.
type digest struct {
	State          string       `json:"state"`
	AuthURL        string       `json:"auth_url,omitempty"`
	Tailnet        string       `json:"tailnet,omitempty"`
	MagicDNSSuffix string       `json:"magic_dns_suffix,omitempty"`
	Self           *digestPeer  `json:"self,omitempty"`
	Peers          []digestPeer `json:"peers"`
	ExitNode       string       `json:"exit_node,omitempty"`
	DNS            digestDNS    `json:"dns"`
}

type digestPeer struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	DNSName    string   `json:"dns_name,omitempty"`
	Addrs      []string `json:"addrs"`
	OS         string   `json:"os,omitempty"`
	Online     bool     `json:"online"`
	ExitOption bool     `json:"exit_option,omitempty"`
	LastSeen   string   `json:"last_seen,omitempty"`
	KeyExpiry  string   `json:"key_expiry,omitempty"`
	// Routes are the subnets the peer routes for this node, present only while the node
	// accepts routes; an exit node's default routes are not among them.
	Routes []string `json:"routes,omitempty"`
}

type digestDNS struct {
	// Search are the tailnet's search domains. Local are the suffixes its resolver answers
	// from its own records alone (MagicDNS), Forward the ones it sends on to the servers the
	// tailnet names for them (split DNS). All three are empty while the node does not take
	// the tailnet's DNS, and the MagicDNS suffix is in Local only while MagicDNS is on, as
	// dnsConfigForNetmap builds the resolver's configuration (ipn/ipnlocal/node_backend.go:1553-1570).
	Search  []string       `json:"search,omitempty"`
	Local   []string       `json:"local,omitempty"`
	Forward []string       `json:"forward,omitempty"`
	Extra   []digestRecord `json:"extra,omitempty"`
}

type digestRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	Value string `json:"value"`
}

func stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

func peerDigest(peer *ipnstate.PeerStatus, acceptRoutes bool) digestPeer {
	out := digestPeer{
		ID:         string(peer.ID),
		Name:       peer.HostName,
		DNSName:    strings.TrimSuffix(peer.DNSName, "."),
		Addrs:      make([]string, 0, len(peer.TailscaleIPs)),
		OS:         peer.OS,
		Online:     peer.Online,
		ExitOption: peer.ExitNodeOption,
		LastSeen:   stamp(peer.LastSeen),
	}
	for _, addr := range peer.TailscaleIPs {
		out.Addrs = append(out.Addrs, addr.String())
	}
	if peer.KeyExpiry != nil {
		out.KeyExpiry = stamp(*peer.KeyExpiry)
	}
	if acceptRoutes && peer.PrimaryRoutes != nil {
		for _, route := range peer.PrimaryRoutes.All() {
			if route.Bits() > 0 && !ownAddress(route, peer.TailscaleIPs) {
				out.Routes = append(out.Routes, route.Masked().String())
			}
		}
		slices.Sort(out.Routes)
	}
	return out
}

func ownAddress(route netip.Prefix, addrs []netip.Addr) bool {
	return route.IsSingleIP() && slices.Contains(addrs, route.Addr())
}

func buildDigest(status *ipnstate.Status, dns *tailcfg.DNSConfig, prefs *ipn.Prefs) digest {
	out := digest{
		State:          status.BackendState,
		AuthURL:        status.AuthURL,
		MagicDNSSuffix: status.MagicDNSSuffix,
		Peers:          make([]digestPeer, 0, len(status.Peer)),
	}
	if status.CurrentTailnet != nil {
		out.Tailnet = status.CurrentTailnet.Name
	}
	acceptRoutes := prefs != nil && prefs.RouteAll
	if status.Self != nil && len(status.Self.TailscaleIPs) > 0 {
		self := peerDigest(status.Self, false)
		out.Self = &self
	}
	for _, peer := range status.Peer {
		if peer.ExitNode {
			out.ExitNode = string(peer.ID)
		}
		out.Peers = append(out.Peers, peerDigest(peer, acceptRoutes))
	}
	slices.SortFunc(out.Peers, func(a, b digestPeer) int { return strings.Compare(a.ID, b.ID) })
	for _, record := range dnsRecords(dns) {
		out.DNS.Extra = append(out.DNS.Extra, digestRecord{
			Name:  strings.TrimSuffix(record.Name, "."),
			Type:  record.Type,
			Value: record.Value,
		})
	}
	if dns == nil || prefs == nil || !prefs.CorpDNS {
		return out
	}
	for _, domain := range dns.Domains {
		out.DNS.Search = append(out.DNS.Search, strings.TrimSuffix(domain, "."))
	}
	if dns.Proxied && status.MagicDNSSuffix != "" {
		out.DNS.Local = append(out.DNS.Local, status.MagicDNSSuffix)
	}
	for suffix, resolvers := range dns.Routes {
		suffix = strings.TrimSuffix(suffix, ".")
		if len(resolvers) == 0 {
			out.DNS.Local = append(out.DNS.Local, suffix)
		} else {
			out.DNS.Forward = append(out.DNS.Forward, suffix)
		}
	}
	slices.Sort(out.DNS.Local)
	out.DNS.Local = slices.Compact(out.DNS.Local)
	slices.Sort(out.DNS.Forward)
	return out
}

func dnsRecords(dns *tailcfg.DNSConfig) []tailcfg.DNSRecord {
	if dns == nil {
		return nil
	}
	return dns.ExtraRecords
}

// ownNames are the names the node's resolver answers from its own records, never asking a
// server: the ones under a suffix it is the authority for, and the hosts it has an address for.
type ownNames struct {
	suffixes []string
	hosts    map[string]struct{}
}

func namesOf(d *digest) *ownNames {
	own := &ownNames{suffixes: d.DNS.Local, hosts: map[string]struct{}{}}
	add := func(name string) {
		if name != "" {
			own.hosts[strings.ToLower(name)] = struct{}{}
		}
	}
	if d.Self != nil {
		add(d.Self.DNSName)
	}
	for _, peer := range d.Peers {
		add(peer.DNSName)
	}
	for _, record := range d.DNS.Extra {
		add(record.Name)
	}
	return own
}

func (o *ownNames) holds(name string) bool {
	if o == nil {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if _, ok := o.hosts[name]; ok {
		return true
	}
	return slices.ContainsFunc(o.suffixes, func(suffix string) bool {
		return name == suffix || strings.HasSuffix(name, "."+suffix)
	})
}

// digestChanged asks for the tailnet to be read again. One request waits at most, so a burst
// of notifications costs one reading after the one in progress.
func (n *node) digestChanged() {
	if !n.cfg.Netmap {
		return
	}
	select {
	case n.digestDue <- struct{}{}:
	default:
	}
}

func (n *node) readDigest(ctx context.Context) ([]byte, error) {
	lc, err := n.server.LocalClient()
	if err != nil {
		return nil, err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		return nil, err
	}
	dns, err := lc.DNSConfig(ctx)
	read, err := checkedDigest(status, dns, err, prefs)
	if err != nil {
		return nil, err
	}
	n.own.Store(namesOf(&read))
	return json.Marshal(read)
}

// checkedDigest refuses a running tailnet whose DNS configuration could not be read: sent
// without it, the digest would give up the names the last one held, and they would go to other
// resolvers. Before the first netmap there is none to read, which is not a failure.
func checkedDigest(status *ipnstate.Status, dns *tailcfg.DNSConfig, dnsErr error, prefs *ipn.Prefs) (digest, error) {
	if dnsErr != nil && status.BackendState == ipn.Running.String() {
		return digest{}, dnsErr
	}
	return buildDigest(status, dns, prefs), nil
}

func (n *node) digestLoop() {
	defer n.wg.Done()
	var last []byte
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-n.digestDue:
		}
		text, err := n.readDigest(n.ctx)
		if err != nil {
			if n.ctx.Err() == nil {
				n.emit(C.CTS_EVENT_DEBUG, "netmap: "+err.Error())
			}
			continue
		}
		if bytes.Equal(text, last) {
			continue
		}
		last = text
		n.emit(C.CTS_EVENT_NETMAP, string(text))
	}
}
