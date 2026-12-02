//go:build ctstest

package main

/*
#include "cts.h"
*/
import "C"

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/tailscale/control/controlclient"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnlocal"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/ipn/store/mem"
	"github.com/metacubex/tailscale/net/dns"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/net/tsdial"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsd"
	"github.com/metacubex/tailscale/types/dnstype"
	"github.com/metacubex/tailscale/types/key"
	"github.com/metacubex/tailscale/types/logid"
	"github.com/metacubex/tailscale/types/netmap"
	"github.com/metacubex/tailscale/types/persist"
	"github.com/metacubex/tailscale/wgengine"
)

func init() {
	testing.Init()
}

type stubControlClient struct {
	obs controlclient.Observer
}

func (*stubControlClient) Shutdown()                          {}
func (*stubControlClient) Login(controlclient.LoginFlags)     {}
func (*stubControlClient) Logout(context.Context) error       { return nil }
func (*stubControlClient) SetPaused(bool)                     {}
func (*stubControlClient) AuthCantContinue() bool             { return false }
func (*stubControlClient) SetHostinfo(*tailcfg.Hostinfo)      {}
func (*stubControlClient) SetNetInfo(*tailcfg.NetInfo)        {}
func (*stubControlClient) SetTKAHead(string)                  {}
func (*stubControlClient) UpdateEndpoints([]tailcfg.Endpoint) {}
func (*stubControlClient) SetDiscoPublicKey(key.DiscoPublic)  {}
func (*stubControlClient) SetIPForwardingBroken(bool)         {}
func (*stubControlClient) ClientID() int64                    { return 1 }

type liveEngine struct {
	wgengine.Engine
}

func (e *liveEngine) SetStatusCallback(cb wgengine.StatusCallback) {
	e.Engine.SetStatusCallback(func(st *wgengine.Status, err error) {
		if st != nil && st.DERPs == 0 {
			cp := *st
			cp.DERPs = 1
			st = &cp
		}
		cb(st, err)
	})
}

type exitFilterHarness struct {
	lb      *ipnlocal.LocalBackend
	manager *dns.Manager
	close   func()
}

const testExitNodeID = tailcfg.StableNodeID("exit-node-1")

func startExitFilterHarness(dropped, kept, exitDNS string) (*exitFilterHarness, error) {
	logf := func(string, ...any) {}
	sys := tsd.NewSystem()
	bus := sys.Bus.Get()
	netMon, err := netmon.New(bus, logf)
	if err != nil {
		bus.Close()
		return nil, err
	}
	sys.Set(netMon)
	dialer := tsdial.NewDialer(netMon)
	dialer.SetBus(bus)
	sys.Set(dialer)
	sys.Set(new(mem.Store))
	eng, err := wgengine.NewUserspaceEngine(logf, wgengine.Config{
		EventBus:      bus,
		NetMon:        netMon,
		Dialer:        dialer,
		SetSubsystem:  sys.Set,
		ControlKnobs:  sys.ControlKnobs(),
		HealthTracker: sys.HealthTracker.Get(),
		Metrics:       sys.UserMetricsRegistry(),
	})
	if err != nil {
		_ = netMon.Close()
		bus.Close()
		return nil, err
	}
	sys.Set(wgengine.Engine(&liveEngine{Engine: eng}))
	lb, err := ipnlocal.NewLocalBackend(logf, logid.PublicID{}, sys, controlclient.LocalBackendStartKeyOSNeutral)
	if err != nil {
		eng.Close()
		_ = netMon.Close()
		bus.Close()
		return nil, err
	}
	cleanup := func() {
		lb.Shutdown()
		eng.Close()
		_ = netMon.Close()
		bus.Close()
	}

	var cc *stubControlClient
	lb.ForTest().SetControlClientGetter(func(opts controlclient.Options) (controlclient.Client, error) {
		cc = &stubControlClient{obs: opts.Observer}
		return cc, nil
	})
	selfPriv := key.NewNode()
	selfKey := selfPriv.Public()
	exitKey := key.NewNode().Public()
	prefs := ipn.NewPrefs()
	prefs.WantRunning = true
	prefs.CorpDNS = true
	prefs.Persist = &persist.Persist{PrivateNodeKey: selfPriv}
	if err := lb.Start(ipn.Options{UpdatePrefs: prefs}); err != nil {
		cleanup()
		return nil, err
	}

	nm := &netmap.NetworkMap{
		NodeKey: selfKey,
		SelfNode: (&tailcfg.Node{
			ID:                1,
			StableID:          "self-1",
			Key:               selfKey,
			MachineAuthorized: true,
			Addresses:         []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:         2,
				StableID:   testExitNodeID,
				Key:        exitKey,
				Cap:        26,
				Addresses:  []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("0.0.0.0/0")},
			}).View(),
		},
		DNS: tailcfg.DNSConfig{
			Resolvers: []*dnstype.Resolver{{Addr: exitDNS, UseWithExitNode: true}},
			Routes: map[string][]*dnstype.Resolver{
				"corp.example.": {{Addr: dropped, UseWithExitNode: false}},
				"keep.example.": {{Addr: kept, UseWithExitNode: true}},
			},
		},
	}
	lb.SetControlClientStatus(cc, controlclient.Status{
		LoggedIn: true,
		NetMap:   nm,
		Persist:  (&persist.Persist{PrivateNodeKey: selfPriv}).View(),
	})
	eng.RequestStatus()
	deadline := time.Now().Add(2 * time.Second)
	for lb.State() != ipn.Running && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		eng.RequestStatus()
	}

	return &exitFilterHarness{
		lb:      lb,
		manager: sys.DNSManager.Get(),
		close:   cleanup,
	}, nil
}

func startTestNode(n *node) bool {
	if !strings.HasPrefix(n.cfg.ControlURL, "https://ctstest.invalid/exit-filter?") {
		return false
	}
	u, err := url.Parse(n.cfg.ControlURL)
	if err != nil {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.finishStart(false)
			n.emit(C.CTS_EVENT_FAILED, "bad test control_url: "+err.Error())
		}()
		return true
	}
	q := u.Query()
	dropped, kept, exitDNS := q.Get("dropped"), q.Get("kept"), q.Get("exit")
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		if n.ctx.Err() != nil {
			n.finishStart(false)
			return
		}
		h, err := startExitFilterHarness(dropped, kept, exitDNS)
		if err != nil {
			n.finishStart(false)
			n.emit(C.CTS_EVENT_FAILED, "test harness: "+err.Error())
			return
		}
		n.dnsMgr = h.manager
		n.statusReader = func(context.Context) (*ipnstate.Status, *ipn.Prefs, error) {
			return h.lb.Status(), h.lb.Prefs().AsStruct(), nil
		}
		n.editExitNode = func(_ context.Context, exitNode string) error {
			_, err := h.lb.EditPrefs(&ipn.MaskedPrefs{
				Prefs:         ipn.Prefs{ExitNodeID: tailcfg.StableNodeID(exitNode)},
				ExitNodeIDSet: true,
			})
			return err
		}
		n.closeBackend = h.close
		if n.cfg.Netmap {
			n.attachDNSConfigHook(h.manager)
			n.wg.Add(1)
			go n.digestLoop()
		}
		n.finishStart(true)
		n.emit(C.CTS_EVENT_ADDRS, `{"ipv4":"100.64.0.1"}`)
	}()
	return true
}
