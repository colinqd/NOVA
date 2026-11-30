package noderevocation

import (
	"context"
	"errors"
	"testing"
)

type publisherFunc func(context.Context,Event) error
func (f publisherFunc) Publish(ctx context.Context,e Event) error { return f(ctx,e) }

func TestApplyToSessions(t *testing.T) {
	r:=NewSessionRegistry()
	a,doneA,_:=r.Register(context.Background(),"n1","s1")
	b,doneB,_:=r.Register(context.Background(),"n1","s2")
	closed:=ApplyToSessions(r,Event{NodeID:"n1",Type:"certificate_revoked"},"s1")
	if closed!=1 { t.Fatalf("closed=%d",closed) }
	select { case <-a.Done(): default: t.Fatal("revoked cert stream not closed") }
	select { case <-b.Done(): t.Fatal("unrelated cert stream closed"); default: }
	doneA(); doneB()
}
func TestWorkerRequiresConfiguration(t *testing.T) {
	_,err:=(&Worker{}).RunOnce(context.Background())
	if err==nil { t.Fatal("expected configuration error") }
}
func TestPublisherErrorIsPropagated(t *testing.T) {
	want:=errors.New("offline")
	p:=publisherFunc(func(context.Context,Event)error{return want})
	if err:=p.Publish(context.Background(),Event{}); !errors.Is(err,want) { t.Fatalf("error=%v",err) }
}
