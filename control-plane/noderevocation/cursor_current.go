package noderevocation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Current returns the durable checkpoint for this consumer, initializing it
// at zero. Consumer names must be stable and unique per Control Plane replica.
func (p *PersistentCursor) Current(ctx context.Context, consumer string) (uint64,error) {
	if p==nil || p.DB==nil || consumer=="" { return 0,errors.New("noderevocation: database and consumer are required") }
	_,err:=p.DB.ExecContext(ctx,`INSERT INTO nova_control.node_revocation_cursors (consumer_name,last_sequence_id)
		VALUES ($1,0) ON CONFLICT (consumer_name) DO NOTHING`,consumer)
	if err!=nil { return 0,fmt.Errorf("noderevocation: initialize cursor: %w",err) }
	var last uint64
	if err=p.DB.QueryRowContext(ctx,`SELECT last_sequence_id FROM nova_control.node_revocation_cursors WHERE consumer_name=$1`,consumer).Scan(&last); err!=nil {
		return 0,fmt.Errorf("noderevocation: read current cursor: %w",err)
	}
	return last,nil
}

var _ = sql.ErrNoRows
