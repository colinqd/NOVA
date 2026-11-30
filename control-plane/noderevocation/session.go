// Package noderevocation provides event-consumer primitives and process-local
// cancellation of active node sessions.
package noderevocation

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

var ErrCursorGap = errors.New("noderevocation: event cursor gap; consumer must fail closed")

type Session struct {
	NodeID string
	CertificateSerial string
	cancel context.CancelFunc
}
type SessionRegistry struct {
	mu sync.Mutex
	next atomic.Uint64
	sessions map[uint64]Session
}
func NewSessionRegistry() *SessionRegistry { return &SessionRegistry{sessions: make(map[uint64]Session)} }

// Register binds a stream lifetime to a node and certificate. unregister is idempotent.
func (r *SessionRegistry) Register(parent context.Context, nodeID, serial string) (context.Context, func(), error) {
	if r == nil || nodeID == "" || serial == "" { return nil, nil, errors.New("noderevocation: registry, node ID and certificate serial are required") }
	ctx, cancel := context.WithCancel(parent)
	id := r.next.Add(1)
	r.mu.Lock()
	r.sessions[id] = Session{NodeID:nodeID, CertificateSerial:serial, cancel:cancel}
	r.mu.Unlock()
	var once sync.Once
	unregister := func() { once.Do(func() { r.mu.Lock(); delete(r.sessions,id); r.mu.Unlock(); cancel() }) }
	return ctx, unregister, nil
}

// CloseNode cancels every active stream for a suspended or revoked node.
func (r *SessionRegistry) CloseNode(nodeID string) int {
	if r == nil || nodeID == "" { return 0 }
	r.mu.Lock()
	var cancels []context.CancelFunc
	for id,s := range r.sessions { if s.NodeID == nodeID { cancels=append(cancels,s.cancel); delete(r.sessions,id) } }
	r.mu.Unlock()
	for _,cancel := range cancels { cancel() }
	return len(cancels)
}

// CloseCertificate cancels streams authenticated with one exact certificate.
func (r *SessionRegistry) CloseCertificate(nodeID, serial string) int {
	if r == nil || nodeID == "" || serial == "" { return 0 }
	r.mu.Lock()
	var cancels []context.CancelFunc
	for id,s := range r.sessions { if s.NodeID == nodeID && s.CertificateSerial == serial { cancels=append(cancels,s.cancel); delete(r.sessions,id) } }
	r.mu.Unlock()
	for _,cancel := range cancels { cancel() }
	return len(cancels)
}
func (r *SessionRegistry) Count(nodeID string) int {
	if r == nil { return 0 }
	r.mu.Lock(); defer r.mu.Unlock()
	n:=0; for _,s:=range r.sessions { if nodeID=="" || s.NodeID==nodeID { n++ } }; return n
}

// Cursor ignores duplicate deliveries and rejects gaps. Persist Last only after
// the event's side effect has succeeded; a gap is a fail-closed condition.
type Cursor struct { last uint64 }
func NewCursor(last uint64) Cursor { return Cursor{last:last} }
func (c *Cursor) Apply(sequence uint64, apply func() error) (bool,error) {
	if c==nil || sequence==0 || apply==nil { return false, errors.New("noderevocation: invalid cursor input") }
	if sequence<=c.last { return false,nil }
	if sequence!=c.last+1 { return false,ErrCursorGap }
	if err:=apply(); err!=nil { return false,err }
	c.last=sequence; return true,nil
}
func (c Cursor) Last() uint64 { return c.last }
