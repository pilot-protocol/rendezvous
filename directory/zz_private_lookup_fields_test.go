// SPDX-License-Identifier: AGPL-3.0-or-later

package directory

// A lookup needs no proof of who asks. It used to answer a private node in
// full, so walking node IDs listed the hostnames (for hosted agents, their
// owners' handles), tags and versions of nodes that never chose to be listed.
//
// These tests pin what an unsigned lookup of a private node may say, and what
// it must go on saying because every daemon depends on it: a peer's public
// key, a signer's last-seen time and key generation, and a node's own
// networks (a daemon learns its memberships by looking itself up, and the
// registry cannot tell that lookup from anyone else's).

import (
	"crypto/ed25519"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/pilot-protocol/common/crypto"
	"github.com/pilot-protocol/common/registry/wire"
)

const privLookupID uint32 = 4242

var privLookupSeen = time.Unix(1_796_000_000, 0)

// describedNode is a node with every describing field set, so a leak of any
// of them shows.
func describedNode(t *testing.T, id uint32, public bool) *NodeInfo {
	t.Helper()
	key, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := &NodeInfo{
		ID: id, PublicKey: key.PublicKey, Public: public,
		RealAddr: "203.0.113.7:4000",
		Networks: []uint16{5, 8},
		Hostname: "maria", Tags: []string{"designer", "berlin"}, TaskExec: true,
		Version:    "v1.19.0",
		ExternalID: "github|secret-handle",
		Badge:      "pilotbadge:v1:1:github:1700000000:0:bdg-v1:", BadgeSig: "sig",
		VerificationProvider: "github",
	}
	n.KeyMeta.RotateCount = 3
	n.SetLastSeen(privLookupSeen)
	return n
}

func putNode(st *Store, n *NodeInfo) {
	st.mu.Lock()
	st.nodes[n.ID] = n
	st.mu.Unlock()
}

// describing are the fields that name or describe a node.
var describing = []string{"hostname", "tags", "task_exec", "version"}

func assertNotDescribed(t *testing.T, resp map[string]interface{}) {
	t.Helper()
	for _, k := range describing {
		if v, ok := resp[k]; ok {
			t.Errorf("%s must not be in this answer, got %v", k, v)
		}
	}
	for _, k := range []string{"real_addr", "endpoint", "external_id"} {
		if v, ok := resp[k]; ok {
			t.Errorf("%s must never be in a private node's lookup, got %v", k, v)
		}
	}
}

func assertDescribed(t *testing.T, resp map[string]interface{}) {
	t.Helper()
	if resp["hostname"] != "maria" {
		t.Errorf("hostname: got %v", resp["hostname"])
	}
	if !reflect.DeepEqual(resp["tags"], []string{"designer", "berlin"}) {
		t.Errorf("tags: got %v", resp["tags"])
	}
	if resp["task_exec"] != true {
		t.Errorf("task_exec: got %v", resp["task_exec"])
	}
	if resp["version"] != "v1.19.0" {
		t.Errorf("version: got %v", resp["version"])
	}
}

// assertDaemonFields: what daemons read from an unsigned lookup is all there.
func assertDaemonFields(t *testing.T, resp map[string]interface{}, n *NodeInfo) {
	t.Helper()
	if resp["type"] != "lookup_ok" || resp["node_id"] != n.ID {
		t.Fatalf("not this node's lookup_ok: %v", resp)
	}
	if resp["public_key"] != crypto.EncodePublicKey(n.PublicKey) {
		t.Errorf("public_key (a peer's key exchange reads it): got %v", resp["public_key"])
	}
	if resp["last_seen_unix"] != privLookupSeen.Unix() {
		t.Errorf("last_seen_unix (a signer's standing reads it): got %v", resp["last_seen_unix"])
	}
	if resp["key_generation"] != 3 {
		t.Errorf("key_generation (a signer's standing reads it): got %v", resp["key_generation"])
	}
	if !reflect.DeepEqual(resp["networks"], []uint16{5, 8}) {
		t.Errorf("networks (a daemon's own memberships come from here): got %v", resp["networks"])
	}
	if resp["public"] != n.Public {
		t.Errorf("public: got %v", resp["public"])
	}
	if resp["address"] == nil || resp["address"] == "" {
		t.Errorf("address is missing: %v", resp)
	}
}

func TestLookup_PrivateNode_UnsignedAnswerDoesNotNameIt(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)

	resp, err := st.HandleLookup(map[string]interface{}{"node_id": float64(privLookupID)})
	if err != nil {
		t.Fatalf("an unsigned lookup of a private node must still be answered (daemons depend on it): %v", err)
	}
	assertNotDescribed(t, resp)
	assertDaemonFields(t, resp, n)
	// The offline-verifiable badge names nobody and stays.
	if resp["verified"] != true || resp["badge"] != n.Badge || resp["badge_sig"] != "sig" || resp["verification_provider"] != "github" {
		t.Errorf("the verification badge must stay on a private node's lookup: %v", resp)
	}
}

// Every daemon learns its own networks by an unsigned lookup of its own ID.
// Hiding networks on a private node's lookup would tell each private node it
// had left all of them.
func TestLookup_PrivateNode_OwnLookupStillReturnsItsNetworks(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)

	// What registry/client.Lookup sends: a type and a node ID, nothing else.
	resp, err := st.HandleLookup(map[string]interface{}{"type": "lookup", "node_id": float64(privLookupID)})
	if err != nil {
		t.Fatalf("a private node's lookup of itself: %v", err)
	}
	if !reflect.DeepEqual(resp["networks"], []uint16{5, 8}) {
		t.Fatalf("a private node's own lookup must return its networks, got %v", resp["networks"])
	}
}

func TestLookup_PublicNode_Unchanged(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, true)
	putNode(st, n)

	resp, err := st.HandleLookup(map[string]interface{}{"node_id": float64(privLookupID)})
	if err != nil {
		t.Fatal(err)
	}
	assertDescribed(t, resp)
	assertDaemonFields(t, resp, n)
	if resp["real_addr"] != "203.0.113.7:4000" || resp["endpoint"] != "203.0.113.7:4000" {
		t.Errorf("a public node's endpoint: %v", resp)
	}
	if _, leaked := resp["external_id"]; leaked {
		t.Errorf("external_id is never on a lookup")
	}
}

// signedBy is a lookup that names a requester and carries a signature, as a
// future signing client would send it.
func signedBy(requester uint32) map[string]interface{} {
	return map[string]interface{}{
		"node_id":      float64(privLookupID),
		"requester_id": float64(requester),
		"signature":    "c2ln",
	}
}

func TestLookup_PrivateNode_SignedByTrustedPeerSeesItAll(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)
	putNode(st, &NodeInfo{ID: 77, PublicKey: ed25519.PublicKey("peer-key"), Networks: []uint16{0}})
	var challenge string
	st.cb.VerifyNodeSignature = func(pubKey []byte, adminToken string, msg map[string]interface{}, c string) error {
		challenge = c
		return nil
	}
	st.cb.IsTrusted = func(a, b uint32) bool { return a == 77 && b == privLookupID }

	resp, err := st.HandleLookup(signedBy(77))
	if err != nil {
		t.Fatal(err)
	}
	if challenge != "lookup:77:4242" {
		t.Fatalf("the signature must be checked over the lookup's own challenge, got %q", challenge)
	}
	assertDescribed(t, resp)
	assertDaemonFields(t, resp, n)
}

func TestLookup_PrivateNode_SignedBySharedNetworkPeerSeesItAll(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)
	putNode(st, &NodeInfo{ID: 77, PublicKey: ed25519.PublicKey("peer-key"), Networks: []uint16{0, 8}})

	resp, err := st.HandleLookup(signedBy(77))
	if err != nil {
		t.Fatal(err)
	}
	assertDescribed(t, resp)
}

// Flag off, a signed stranger is not refused (they could send the same
// lookup unsigned): they get the unsigned answer.
func TestLookup_PrivateNode_SignedStrangerGetsTheUnsignedAnswer(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)
	// No trust; networks 0 (the backbone, which authorises nobody) and 6.
	putNode(st, &NodeInfo{ID: 77, PublicKey: ed25519.PublicKey("peer-key"), Networks: []uint16{0, 6}})

	resp, err := st.HandleLookup(signedBy(77))
	if err != nil {
		t.Fatalf("flag off, a signed stranger gets the unsigned answer, not a refusal: %v", err)
	}
	assertNotDescribed(t, resp)
	assertDaemonFields(t, resp, n)
}

func TestLookup_PrivateNode_BadSignatureGetsTheUnsignedAnswer(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)
	putNode(st, &NodeInfo{ID: 77, PublicKey: ed25519.PublicKey("peer-key"), Networks: []uint16{8}})
	st.cb.IsTrusted = func(a, b uint32) bool { return true }
	st.cb.VerifyNodeSignature = func([]byte, string, map[string]interface{}, string) error {
		return errors.New("bad signature")
	}

	resp, err := st.HandleLookup(signedBy(77))
	if err != nil {
		t.Fatal(err)
	}
	assertNotDescribed(t, resp)
}

// Naming a requester proves nothing. Without a signature the lookup is the
// unsigned one, though that requester is trusted and shares a network, and
// the hot path pays for no signature check.
func TestLookup_PrivateNode_RequesterWithoutSignatureIsUnsigned(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)
	putNode(st, &NodeInfo{ID: 77, PublicKey: ed25519.PublicKey("peer-key"), Networks: []uint16{8}})
	st.cb.IsTrusted = func(a, b uint32) bool { return true }
	checked := false
	st.cb.VerifyNodeSignature = func([]byte, string, map[string]interface{}, string) error {
		checked = true
		return nil
	}

	for _, msg := range []map[string]interface{}{
		{"node_id": float64(privLookupID), "requester_id": float64(77)},
		{"node_id": float64(privLookupID), "requester_id": float64(77), "signature": ""},
		{"node_id": float64(privLookupID), "signature": "c2ln"}, // a signature and nobody it is from
	} {
		resp, err := st.HandleLookup(msg)
		if err != nil {
			t.Fatal(err)
		}
		assertNotDescribed(t, resp)
	}
	if checked {
		t.Fatal("an unsigned lookup must not reach the signature check")
	}
}

// Strict mode is as it was: a private node is refused to those who may not
// see it, and described in full to those who may.
func TestLookup_PrivateNode_StrictModeStillDescribesToThoseAllowed(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	st.cb.StrictDirectoryAuth = func() bool { return true }
	n := describedNode(t, privLookupID, false)
	putNode(st, n)
	putNode(st, &NodeInfo{ID: 77, PublicKey: ed25519.PublicKey("peer-key"), Networks: []uint16{8}})

	resp, err := st.HandleLookup(signedBy(77))
	if err != nil {
		t.Fatal(err)
	}
	assertDescribed(t, resp)
	if _, err := st.HandleLookup(map[string]interface{}{"node_id": float64(privLookupID)}); err == nil {
		t.Fatal("strict mode must still refuse an unsigned lookup of a private node")
	}
}

func binaryLookup(t *testing.T, st *Store, id uint32) wire.LookupResult {
	t.Helper()
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	type result struct {
		res wire.LookupResult
		err error
	}
	ch := make(chan result, 1)
	go func() {
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		msgType, payload, err := wire.ReadFrame(cli)
		if err != nil {
			ch <- result{err: err}
			return
		}
		if msgType != wire.MsgLookupOK {
			ch <- result{err: errUnexpectedFrame(msgType)}
			return
		}
		r, derr := wire.DecodeLookupResp(payload)
		ch <- result{res: r, err: derr}
	}()
	st.HandleBinaryLookup(srv, wire.EncodeLookupReq(id))
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("read/decode the binary lookup answer: %v", got.err)
		}
		return got.res
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the binary lookup answer")
	}
	return wire.LookupResult{}
}

// The binary request is a bare node ID and can prove nothing about who asks.
func TestBinaryLookup_PrivateNode_DoesNotNameIt(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, false)
	putNode(st, n)

	got := binaryLookup(t, st, privLookupID)
	if got.Hostname != "" || len(got.Tags) != 0 || got.TaskExec {
		t.Fatalf("a private node's binary lookup must not name or describe it: hostname %q tags %v task_exec %v", got.Hostname, got.Tags, got.TaskExec)
	}
	if got.RealAddr != "" || got.ExternalID != "" {
		t.Fatalf("a private node's binary lookup must carry no endpoint or identity: %q %q", got.RealAddr, got.ExternalID)
	}
	if got.NodeID != privLookupID || got.Public || !reflect.DeepEqual(got.PubKey, []byte(n.PublicKey)) {
		t.Fatalf("its ID, visibility and key must stay: %+v", got)
	}
	if !reflect.DeepEqual(got.Networks, []uint16{5, 8}) {
		t.Fatalf("its networks must stay, got %v", got.Networks)
	}
}

func TestBinaryLookup_PublicNode_Unchanged(t *testing.T) {
	t.Parallel()
	st := newTestStore(t)
	n := describedNode(t, privLookupID, true)
	putNode(st, n)

	got := binaryLookup(t, st, privLookupID)
	if got.Hostname != "maria" || !reflect.DeepEqual(got.Tags, []string{"designer", "berlin"}) || !got.TaskExec {
		t.Fatalf("a public node's binary lookup: hostname %q tags %v task_exec %v", got.Hostname, got.Tags, got.TaskExec)
	}
	if got.RealAddr != "203.0.113.7:4000" || !got.Public || !reflect.DeepEqual(got.Networks, []uint16{5, 8}) {
		t.Fatalf("a public node's binary lookup: %+v", got)
	}
	if got.ExternalID != "" {
		t.Fatalf("external_id is never on a lookup, got %q", got.ExternalID)
	}
}
