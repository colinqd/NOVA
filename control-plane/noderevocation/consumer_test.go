package noderevocation

import (
	"context"
	"errors"
	"testing"
)

type sliceReader []Event
func (s sliceReader) ReadAfter(_ context.Context,after uint64,limit int)([]Event,error){
	var out []Event
	for _,e:=range s { if e.Sequence>after { out=append(out,e); if len(out)==limit { break } } }
	return out,nil
}
type memoryCursor struct { cursor Cursor }
func (m *memoryCursor) Current(context.Context,string)(uint64,error){return m.cursor.Last(),nil}
func (m *memoryCursor) Apply(_ context.Context,_ string,seq uint64,fn func()error)(bool,error){return m.cursor.Apply(seq,fn)}

func TestConsumerReplaysEventsForEachReplica(t *testing.T){
	events:=sliceReader{
		{Sequence:1,EventID:"e1",NodeID:"node-1",Type:"node_suspended"},
		{Sequence:2,EventID:"e2",NodeID:"node-2",Type:"node_revoked"},
	}
	for _,replica:=range []string{"cp-a","cp-b"}{
		registry:=NewSessionRegistry()
		ctx1,done1,_:=registry.Register(context.Background(),"node-1","serial-1")
		ctx2,done2,_:=registry.Register(context.Background(),"node-2","serial-2")
		cursor:=&memoryCursor{cursor:NewCursor(0)}
		consumer:=Consumer{Reader:events,Cursor:cursor,Registry:registry,Name:replica,BatchSize:10}
		n,err:=consumer.RunOnce(context.Background())
		if err!=nil || n!=2 { t.Fatalf("%s: applied=%d err=%v",replica,n,err) }
		select {case <-ctx1.Done():default:t.Fatalf("%s: suspended node stream survived",replica)}
		select {case <-ctx2.Done():default:t.Fatalf("%s: revoked node stream survived",replica)}
		if cursor.cursor.Last()!=2 {t.Fatalf("%s: cursor=%d",replica,cursor.cursor.Last())}
		done1();done2()
	}
}
func TestConsumerFailsClosedOnGap(t *testing.T){
	registry:=NewSessionRegistry()
	ctx,done,_:=registry.Register(context.Background(),"node-1","serial")
	cursor:=&memoryCursor{cursor:NewCursor(0)}
	consumer:=Consumer{Reader:sliceReader{{Sequence:2,NodeID:"node-1",Type:"node_revoked"}},Cursor:cursor,Registry:registry,Name:"cp-a"}
	n,err:=consumer.RunOnce(context.Background())
	if n!=0 || !errors.Is(err,ErrCursorGap) {t.Fatalf("applied=%d err=%v",n,err)}
	select {case <-ctx.Done():t.Fatal("event applied despite cursor gap");default:}
	done()
}
