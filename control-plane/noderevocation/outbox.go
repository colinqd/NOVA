package noderevocation

import (
	"context"
	"database/sql"
	"errors"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type Event struct {
	Sequence uint64
	EventID string
	NodeID string
	OrganizationID string
	Type string
	Payload []byte
	OccurredAt time.Time
}
type Publisher interface { Publish(context.Context, Event) error }
type Outbox struct { DB *sql.DB }

func (o *Outbox) Claim(ctx context.Context, worker string, lease time.Duration) (*Event,error) {
	if o==nil || o.DB==nil || strings.TrimSpace(worker)=="" || lease<=0 { return nil,errors.New("noderevocation: database, worker and positive lease are required") }
	tx,err:=o.DB.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelReadCommitted}); if err!=nil { return nil,fmt.Errorf("noderevocation: begin claim: %w",err) }
	defer tx.Rollback()
	// Strict global ordering: never lease sequence N+1 while an earlier event
	// remains unpublished. This deliberately favors correctness over throughput.
	var ev Event
	err=tx.QueryRowContext(ctx,`WITH candidate AS (
		SELECT sequence_id FROM nova_control.node_revocation_outbox
		WHERE published_at IS NULL
		ORDER BY sequence_id
		LIMIT 1 FOR UPDATE
	)
	UPDATE nova_control.node_revocation_outbox o
	SET lease_owner=$1, lease_until=CURRENT_TIMESTAMP + ($2 * INTERVAL '1 second'),
	    attempts=attempts+1
	FROM candidate c
	WHERE o.sequence_id=c.sequence_id
	  AND o.available_at <= CURRENT_TIMESTAMP
	  AND (o.lease_until IS NULL OR o.lease_until < CURRENT_TIMESTAMP)
	RETURNING o.sequence_id,o.event_id::text,o.node_id::text,o.organization_id::text,
	          o.event_type,o.payload,o.occurred_at`,worker,lease.Seconds()).Scan(
		&ev.Sequence,&ev.EventID,&ev.NodeID,&ev.OrganizationID,&ev.Type,&ev.Payload,&ev.OccurredAt)
	if errors.Is(err,sql.ErrNoRows) { if e:=tx.Commit(); e!=nil { return nil,e }; return nil,nil }
	if err!=nil { return nil,fmt.Errorf("noderevocation: claim event: %w",err) }
	if err=tx.Commit(); err!=nil { return nil,fmt.Errorf("noderevocation: commit claim: %w",err) }
	return &ev,nil
}
func (o *Outbox) Ack(ctx context.Context, worker string, sequence uint64) error {
	if o==nil || o.DB==nil { return errors.New("noderevocation: database is required") }
	res,err:=o.DB.ExecContext(ctx,`UPDATE nova_control.node_revocation_outbox
		SET published_at=CURRENT_TIMESTAMP,lease_owner=NULL,lease_until=NULL,last_error=NULL
		WHERE sequence_id=$1 AND lease_owner=$2 AND published_at IS NULL`,sequence,worker)
	if err!=nil { return fmt.Errorf("noderevocation: ack event: %w",err) }
	n,err:=res.RowsAffected(); if err!=nil || n!=1 { return errors.New("noderevocation: event lease lost before ack") }; return nil
}
func (o *Outbox) Retry(ctx context.Context, worker string, sequence uint64, cause error) error {
	if o==nil || o.DB==nil { return errors.New("noderevocation: database is required") }
	msg:="publish failed"; if cause!=nil { msg=cause.Error() }; if len(msg)>1024 { msg=msg[:1024] }
	res,err:=o.DB.ExecContext(ctx,`UPDATE nova_control.node_revocation_outbox
		SET lease_owner=NULL,lease_until=NULL,last_error=$3,
		    available_at=CURRENT_TIMESTAMP + LEAST(POWER(2,LEAST(attempts,10)),900) * INTERVAL '1 second'
		WHERE sequence_id=$1 AND lease_owner=$2 AND published_at IS NULL`,sequence,worker,msg)
	if err!=nil { return fmt.Errorf("noderevocation: schedule retry: %w",err) }
	n,err:=res.RowsAffected(); if err!=nil || n!=1 { return errors.New("noderevocation: event lease lost before retry") }; return nil
}

type Worker struct { Outbox *Outbox; Publisher Publisher; WorkerID string; Lease time.Duration }
func (w *Worker) RunOnce(ctx context.Context) (bool,error) {
	if w==nil || w.Outbox==nil || w.Publisher==nil || w.WorkerID=="" { return false,errors.New("noderevocation: worker is not configured") }
	lease:=w.Lease; if lease<=0 { lease=30*time.Second }
	ev,err:=w.Outbox.Claim(ctx,w.WorkerID,lease); if err!=nil || ev==nil { return false,err }
	if err=w.Publisher.Publish(ctx,*ev); err!=nil {
		if retryErr:=w.Outbox.Retry(ctx,w.WorkerID,ev.Sequence,err); retryErr!=nil { return true,fmt.Errorf("publish failed (%v), retry scheduling failed: %w",err,retryErr) }
		return true,fmt.Errorf("noderevocation: publish event %d: %w",ev.Sequence,err)
	}
	if err=w.Outbox.Ack(ctx,w.WorkerID,ev.Sequence); err!=nil { return true,err }
	return true,nil
}

// ApplyToSessions maps security lifecycle events to immediate local stream
// cancellation. Certificate rotation closes streams using the prior cert only
// when the publisher includes its serial in the event payload; consumers must
// otherwise re-authenticate on their normal session policy.
func ApplyToSessions(registry *SessionRegistry, event Event, previousSerial string) int {
	if registry==nil { return 0 }
	if previousSerial=="" && len(event.Payload)>0 {
		var payload struct { Serial string `json:"serial"` }
		if json.Unmarshal(event.Payload,&payload)==nil { previousSerial=payload.Serial }
	}
	switch event.Type {
	case "node_suspended","node_revoked":
		return registry.CloseNode(event.NodeID)
	case "certificate_revoked":
		return registry.CloseCertificate(event.NodeID,previousSerial)
	default:
		return 0
	}
}
