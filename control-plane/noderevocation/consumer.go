package noderevocation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type EventReader interface { ReadAfter(context.Context,uint64,int) ([]Event,error) }
type SQLReader struct { DB *sql.DB }

// ReadAfter returns immutable event history, including events already published
// externally. Every Control Plane replica consumes its own durable cursor.
func (r *SQLReader) ReadAfter(ctx context.Context, after uint64, limit int) ([]Event,error) {
	if r==nil || r.DB==nil || limit<=0 || limit>1000 { return nil,errors.New("noderevocation: database and limit in [1,1000] are required") }
	rows,err:=r.DB.QueryContext(ctx,`SELECT sequence_id,event_id::text,node_id::text,organization_id::text,
		event_type,payload,occurred_at FROM nova_control.node_revocation_outbox
		WHERE sequence_id>$1 ORDER BY sequence_id LIMIT $2`,after,limit)
	if err!=nil { return nil,fmt.Errorf("noderevocation: read event history: %w",err) }
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var e Event
		if err=rows.Scan(&e.Sequence,&e.EventID,&e.NodeID,&e.OrganizationID,&e.Type,&e.Payload,&e.OccurredAt); err!=nil {
			return nil,fmt.Errorf("noderevocation: scan event history: %w",err)
		}
		events=append(events,e)
	}
	if err=rows.Err(); err!=nil { return nil,fmt.Errorf("noderevocation: iterate event history: %w",err) }
	return events,nil
}

type CursorStore interface {
	Current(context.Context,string) (uint64,error)
	Apply(context.Context,string,uint64,func()error) (bool,error)
}

type Consumer struct {
	Reader EventReader
	Cursor CursorStore
	Registry *SessionRegistry
	Name string
	BatchSize int
}

// RunOnce replays the durable event log for this replica and cancels local
// sessions. A sequence gap stops processing; operators must reconcile against
// the authoritative node/certificate registry before advancing the cursor.
func (c *Consumer) RunOnce(ctx context.Context) (int,error) {
	if c==nil || c.Reader==nil || c.Cursor==nil || c.Registry==nil || c.Name=="" {
		return 0,errors.New("noderevocation: consumer is not configured")
	}
	batch:=c.BatchSize
	if batch<=0 { batch=100 }
	if batch>1000 { return 0,errors.New("noderevocation: batch size exceeds 1000") }
	last,err:=c.Cursor.Current(ctx,c.Name)
	if err!=nil { return 0,err }
	events,err:=c.Reader.ReadAfter(ctx,last,batch)
	if err!=nil { return 0,err }
	applied:=0
	for _,event:=range events {
		_,err=c.Cursor.Apply(ctx,c.Name,event.Sequence,func()error {
			ApplyToSessions(c.Registry,event,"")
			return nil
		})
		if err!=nil { return applied,fmt.Errorf("noderevocation: consumer %q stopped at sequence %d: %w",c.Name,event.Sequence,err) }
		applied++
	}
	return applied,nil
}

 
// Run polls the durable outbox until cancellation. Any cursor gap or database
// error terminates the loop so the process can fail readiness and alert rather
// than silently continue with stale authorization state.
func (c *Consumer) Run(ctx context.Context, interval time.Duration) error {
	if interval<=0 { interval=500*time.Millisecond }
	ticker:=time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _,err:=c.RunOnce(ctx); err!=nil { return err }
		select {
		case <-ctx.Done(): return ctx.Err()
		case <-ticker.C:
		}
	}
}
