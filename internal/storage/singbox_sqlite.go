package storage

import (
	"context"
	"database/sql"
	"errors"

	"openwrt-parser-go/internal/domain"
)

func (p *Sqlite) ListSingBoxBlocked(ctx context.Context, find string) ([]domain.SingBoxBlockedDestination, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if find != "" {
		rows, err = p.db.QueryContext(ctx, `
			select id, destination, kind, enabled, comment, created_at, updated_at
			  from singbox_blocked_destinations
			 where lower(destination) like '%' || lower(?) || '%'
			    or lower(comment) like '%' || lower(?) || '%'
			 order by id desc
		`, find, find)
	} else {
		rows, err = p.db.QueryContext(ctx, `
			select id, destination, kind, enabled, comment, created_at, updated_at
			  from singbox_blocked_destinations
			 order by id desc
		`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.SingBoxBlockedDestination, 0)
	for rows.Next() {
		var item domain.SingBoxBlockedDestination
		var enabled int
		if err := rows.Scan(&item.ID, &item.Destination, &item.Kind, &enabled, &item.Comment, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		item.Enabled = enabled != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

func (p *Sqlite) GetSingBoxBlockedByID(ctx context.Context, id int64) (domain.SingBoxBlockedDestination, bool, error) {
	var item domain.SingBoxBlockedDestination
	var enabled int
	err := p.db.QueryRowContext(ctx, `
		select id, destination, kind, enabled, comment, created_at, updated_at
		  from singbox_blocked_destinations
		 where id = ?
	`, id).Scan(&item.ID, &item.Destination, &item.Kind, &enabled, &item.Comment, &item.CreatedAt, &item.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SingBoxBlockedDestination{}, false, nil
	}
	if err != nil {
		return domain.SingBoxBlockedDestination{}, false, err
	}
	item.Enabled = enabled != 0
	return item, true, nil
}

func (p *Sqlite) UpsertSingBoxBlocked(ctx context.Context, destination, kind string, enabled bool, comment string) (domain.SingBoxBlockedDestination, error) {
	en := 0
	if enabled {
		en = 1
	}
	_, err := p.db.ExecContext(ctx, `
		insert into singbox_blocked_destinations (destination, kind, enabled, comment, created_at, updated_at)
		values (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'))
		on conflict(destination) do update set
			kind       = excluded.kind,
			enabled    = excluded.enabled,
			comment    = case when excluded.comment != '' then excluded.comment else singbox_blocked_destinations.comment end,
			updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
	`, destination, kind, en, comment)
	if err != nil {
		return domain.SingBoxBlockedDestination{}, err
	}

	var item domain.SingBoxBlockedDestination
	var enOut int
	err = p.db.QueryRowContext(ctx, `
		select id, destination, kind, enabled, comment, created_at, updated_at
		  from singbox_blocked_destinations
		 where destination = ?
	`, destination).Scan(&item.ID, &item.Destination, &item.Kind, &enOut, &item.Comment, &item.CreatedAt, &item.UpdatedAt)
	if err != nil {
		return domain.SingBoxBlockedDestination{}, err
	}
	item.Enabled = enOut != 0
	return item, nil
}

func (p *Sqlite) UpdateSingBoxBlocked(ctx context.Context, id int64, enabled bool, comment *string) (domain.SingBoxBlockedDestination, error) {
	en := 0
	if enabled {
		en = 1
	}
	var res sql.Result
	var err error
	if comment != nil {
		res, err = p.db.ExecContext(ctx, `
			update singbox_blocked_destinations
			   set enabled = ?, comment = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
			 where id = ?
		`, en, *comment, id)
	} else {
		res, err = p.db.ExecContext(ctx, `
			update singbox_blocked_destinations
			   set enabled = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
			 where id = ?
		`, en, id)
	}
	if err != nil {
		return domain.SingBoxBlockedDestination{}, err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return domain.SingBoxBlockedDestination{}, sql.ErrNoRows
	}
	item, _, err := p.GetSingBoxBlockedByID(ctx, id)
	return item, err
}

func (p *Sqlite) DeleteSingBoxBlocked(ctx context.Context, id int64) error {
	_, err := p.db.ExecContext(ctx, `delete from singbox_blocked_destinations where id = ?`, id)
	return err
}

func (p *Sqlite) DeleteSingBoxBlockedByDestination(ctx context.Context, destination string) error {
	_, err := p.db.ExecContext(ctx, `delete from singbox_blocked_destinations where lower(destination) = lower(?)`, destination)
	return err
}
