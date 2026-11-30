package noderevocation

import (
	"context"
	"errors"
	"sync"
	"testing"
)
func TestCloseNodeCancelsOnlyTargetNode(t *testing.T) {
	r:=NewSessionRegistry()
	ctx1,done1,err:=r.Register(context.Background(),"node-a","serial-1"); if err!=nil { t.Fatal(err) }
	_,done2,err:=r.Register(context.Background(),"node-a","serial-2"); if err!=nil { t.Fatal(err) }
	ctx3,done3,err:=r.Register(context.Background(),"node-b","serial-3"); if err!=nil { t.Fatal(err) }
	if got:=r.CloseNode("node-a"); got!=2 { t.Fatalf("closed %d, want 2",got) }
	select { case <-ctx1.Done(): default: t.Fatal("node-a session not cancelled") }
	select { case <-ctx3.Done(): t.Fatal("unrelated session cancelled"); default: }
	if got:=r.Count(""); got!=1 { t.Fatalf("remaining=%d, want 1",got) }
	done1(); done2(); done3()
}
func TestCloseCertificate(t *testing.T) {
	r:=NewSessionRegistry()
	ctx,done,_:=r.Register(context.Background(),"node-a","old")
	other,doneOther,_:=r.Register(context.Background(),"node-a","new")
	if got:=r.CloseCertificate("node-a","old"); got!=1 { t.Fatalf("closed=%d, want 1",got) }
	select { case <-ctx.Done(): default: t.Fatal("matching stream not cancelled") }
	select { case <-other.Done(): t.Fatal("new certificate stream cancelled"); default: }
	done(); doneOther()
}
func TestCursorReplayAndGap(t *testing.T) {
	c:=NewCursor(4); calls:=0
	applied,err:=c.Apply(5,func()error{calls++;return nil})
	if err!=nil || !applied || c.Last()!=5 { t.Fatalf("apply=%v err=%v last=%d",applied,err,c.Last()) }
	applied,err=c.Apply(5,func()error{calls++;return nil})
	if err!=nil || applied || calls!=1 { t.Fatalf("replay=%v err=%v calls=%d",applied,err,calls) }
	_,err=c.Apply(7,func()error{return nil})
	if !errors.Is(err,ErrCursorGap) { t.Fatalf("gap error=%v",err) }
}
func TestConcurrentRegisterClose(t *testing.T) {
	r:=NewSessionRegistry(); var wg sync.WaitGroup
	for i:=0;i<50;i++ { wg.Add(1); go func(){ defer wg.Done(); _,done,err:=r.Register(context.Background(),"node","serial"); if err==nil { r.CloseNode("node"); done() } }() }
	wg.Wait(); if got:=r.Count("node"); got!=0 { t.Fatalf("leaked %d sessions",got) }
}
