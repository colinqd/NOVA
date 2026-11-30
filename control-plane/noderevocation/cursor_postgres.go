package noderevocation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PersistentCursor serializes each consumer's checkpoint in PostgreSQL.
// apply must be idempotent: a process can crash after its side effect but
// before the cursor transaction commits, causing a safe at-least-once replay.
type PersistentCursor struct { DB *sql.DB }

func (p *PersistentCursor) Apply(ctx context.Context, consumer string, sequence uint64, apply func() error) (bool,error) {
	if p==nil || p.DB==nil || consumer=="" || sequence==0 || apply==nil {
		return false,errors.New("noderevocation: database, consumer, sequence and apply callback are required")
	}
	tx,err:=p.DB.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable})
	if err!=nil { return false,fmt.Errorf("noderevocation: begin cursor: %w",err) }
	defer tx.Rollback()
	_,err=tx.ExecContext(ctx,`INSERT INTO nova_control.node_revocation_cursors (consumer_name,last_sequence_id)
		VALUES ($1,0) ON CONFLICT (consumer_name) DO NOTHING`,consumer)
	if err!=nil { return false,fmt.Errorf("noderevocation: initialize cursor: %w",err) }
	var last uint64
	if err=tx.QueryRowContext(ctx,`SELECT last_sequence_id FROM nova_control.node_revocation_cursors
		WHERE consumer_name=$1 FOR UPDATE`,consumer).Scan(&last); err!=nil {
		return false,fmt.Errorf("noderevocation: read cursor: %w",err)
	}
	if sequence<=last {
		if err=tx.Commit(); err!=nil { return false,err }
		return false,nil
	}
	if sequence!=last+1 { return false,ErrCursorGap }
	if err=apply(); err!=nil { return false,err }
	_,err=tx.ExecContext(ctx,`UPDATE nova_control.node_revocation_cursors
		SET last_sequence_id=$2,updated_at=CURRENT_TIMESTAMP WHERE consumer_name=$1`,consumer,sequence)
	if err!=nil { return false,fmt.Errorf("noderevocation: persist cursor: %w",err) }
	if err=tx.Commit(); err!=nil { return false,fmt.Errorf("noderevocation: commit cursor: %w",err) }
	return true,nil
}
