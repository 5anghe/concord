package main

/*
#include "cts.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/tailcfg"
)

// controlRequest is one thing Concord asks of a running node. Op is "set_exit_node" (ExitNode:
// an IP, a name, "auto:any", or empty for none), "logout", "ping" (Addr: a peer's Tailscale
// IP) or "traffic".
type controlRequest struct {
	Op        string `json:"op"`
	ExitNode  string `json:"exit_node"`
	Addr      string `json:"addr"`
	TimeoutMS int64  `json:"timeout_ms"`
}

type pingReply struct {
	LatencyMS float64 `json:"latency_ms"`
	// Endpoint is the peer's address when the path is direct; otherwise DERP names the relay
	// region, or PeerRelay the relaying peer.
	Endpoint  string `json:"endpoint,omitempty"`
	DERP      string `json:"derp,omitempty"`
	PeerRelay string `json:"peer_relay,omitempty"`
}

type trafficReply struct {
	ID string `json:"id"`
	Rx int64  `json:"rx"`
	Tx int64  `json:"tx"`
}

// cts_control runs a request off the calling thread and answers through `control_reply` with
// the same id; it returns -1, and never answers, when the node is gone.
//
//export cts_control
func cts_control(h C.int64_t, id C.uint64_t, request *C.char, length C.size_t) C.int32_t {
	n := lookup(h)
	if n == nil || !n.gate.enter() {
		return -1
	}
	raw := C.GoBytes(unsafe.Pointer(request), C.int(length))
	go func() {
		defer n.gate.leave()
		reply, err := n.request(raw)
		if err != nil {
			why, whyLen := cstr(err.Error())
			C.cts_call_control_reply(n.cb, id, nil, 0, why, whyLen)
			return
		}
		text, textLen := cstr(string(reply))
		C.cts_call_control_reply(n.cb, id, text, textLen, nil, 0)
	}()
	return 0
}

func (n *node) request(raw []byte) ([]byte, error) {
	var req controlRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	<-n.startDone
	if !n.started {
		return nil, net.ErrClosed
	}
	ctx := n.ctx
	if req.TimeoutMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMS)*time.Millisecond)
		defer cancel()
	}
	switch req.Op {
	case "set_exit_node":
		return []byte("{}"), n.setExitNode(ctx, strings.TrimSpace(req.ExitNode))
	case "logout":
		lc, err := n.server.LocalClient()
		if err != nil {
			return nil, err
		}
		return []byte("{}"), lc.Logout(ctx)
	case "ping":
		return n.ping(ctx, req.Addr)
	case "traffic":
		return n.traffic(ctx)
	}
	return nil, errors.New("unknown control request " + req.Op)
}

func (n *node) setExitNode(ctx context.Context, exitNode string) error {
	if n.editExitNode != nil {
		return n.editExitNode(ctx, exitNode)
	}
	if exitNode != "" {
		if _, auto := ipn.ParseAutoExitNodeString(exitNode); !auto {
			return n.setExitNodeIP(ctx, exitNode)
		}
	}
	lc, err := n.server.LocalClient()
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true, AutoExitNodeSet: true}
	if auto, ok := ipn.ParseAutoExitNodeString(exitNode); ok {
		mp.AutoExitNode = auto
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func (n *node) ping(ctx context.Context, addr string) ([]byte, error) {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, err
	}
	lc, err := n.server.LocalClient()
	if err != nil {
		return nil, err
	}
	result, err := lc.Ping(ctx, ip, tailcfg.PingDisco)
	if err != nil {
		return nil, err
	}
	if result.Err != "" {
		return nil, errors.New(result.Err)
	}
	return json.Marshal(pingReply{
		LatencyMS: result.LatencySeconds * 1000,
		Endpoint:  result.Endpoint,
		DERP:      result.DERPRegionCode,
		PeerRelay: result.PeerRelay,
	})
}

func (n *node) traffic(ctx context.Context) ([]byte, error) {
	if !n.trafficBusy.CompareAndSwap(false, true) {
		return nil, errors.New("traffic sample already in progress")
	}
	defer n.trafficBusy.Store(false)
	status, err := n.readStatus(ctx)
	if err != nil {
		return nil, err
	}
	peers := make([]trafficReply, 0, len(status.Peer))
	for _, peer := range status.Peer {
		peers = append(peers, trafficReply{ID: string(peer.ID), Rx: peer.RxBytes, Tx: peer.TxBytes})
	}
	slices.SortFunc(peers, func(a, b trafficReply) int { return strings.Compare(a.ID, b.ID) })
	return json.Marshal(peers)
}
