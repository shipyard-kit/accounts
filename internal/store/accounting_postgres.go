package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *postgresStore) UpsertTrafficStatCheckpoint(ctx context.Context, checkpoint *TrafficStatCheckpoint) error {
	if checkpoint == nil {
		return errors.New("checkpoint is required")
	}

	const query = `
		INSERT INTO traffic_stat_checkpoints (
			node_id, account_uuid, last_uplink_total, last_downlink_total, last_seen_at, xray_revision, reset_epoch
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (node_id, account_uuid) DO UPDATE SET
			last_uplink_total = EXCLUDED.last_uplink_total,
			last_downlink_total = EXCLUDED.last_downlink_total,
			last_seen_at = EXCLUDED.last_seen_at,
			xray_revision = EXCLUDED.xray_revision,
			reset_epoch = EXCLUDED.reset_epoch,
			updated_at = now()
		RETURNING created_at, updated_at`

	return s.db.QueryRowContext(
		ctx,
		query,
		strings.TrimSpace(checkpoint.NodeID),
		strings.TrimSpace(checkpoint.AccountUUID),
		checkpoint.LastUplinkTotal,
		checkpoint.LastDownlinkTotal,
		checkpoint.LastSeenAt.UTC(),
		strings.TrimSpace(checkpoint.XrayRevision),
		checkpoint.ResetEpoch,
	).Scan(&checkpoint.CreatedAt, &checkpoint.UpdatedAt)
}

func (s *postgresStore) GetTrafficStatCheckpoint(ctx context.Context, nodeID, accountUUID string) (*TrafficStatCheckpoint, error) {
	const query = `
		SELECT node_id, account_uuid, last_uplink_total, last_downlink_total, last_seen_at, xray_revision, reset_epoch, created_at, updated_at
		FROM traffic_stat_checkpoints
		WHERE node_id = $1 AND account_uuid = $2`
	var record TrafficStatCheckpoint
	err := s.db.QueryRowContext(ctx, query, strings.TrimSpace(nodeID), strings.TrimSpace(accountUUID)).Scan(
		&record.NodeID,
		&record.AccountUUID,
		&record.LastUplinkTotal,
		&record.LastDownlinkTotal,
		&record.LastSeenAt,
		&record.XrayRevision,
		&record.ResetEpoch,
		&record.CreatedAt,
		&record.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &record, nil
}

func (s *postgresStore) ListTrafficStatCheckpoints(ctx context.Context) ([]TrafficStatCheckpoint, error) {
	const query = `
		SELECT node_id, account_uuid, last_uplink_total, last_downlink_total, last_seen_at, xray_revision, reset_epoch, created_at, updated_at
		FROM traffic_stat_checkpoints
		ORDER BY node_id ASC, account_uuid ASC`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []TrafficStatCheckpoint
	for rows.Next() {
		var record TrafficStatCheckpoint
		if err := rows.Scan(
			&record.NodeID,
			&record.AccountUUID,
			&record.LastUplinkTotal,
			&record.LastDownlinkTotal,
			&record.LastSeenAt,
			&record.XrayRevision,
			&record.ResetEpoch,
			&record.CreatedAt,
			&record.UpdatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (s *postgresStore) UpsertTrafficMinuteBucket(ctx context.Context, bucket *TrafficMinuteBucket) error {
	if bucket == nil {
		return errors.New("bucket is required")
	}

	status := strings.TrimSpace(bucket.RatingStatus)
	if status == "" {
		status = RatingStatusPending
	}

	const query = `
		INSERT INTO traffic_minute_buckets (
			bucket_start, node_id, account_uuid, region, line_code, routing_pool, uplink_bytes, downlink_bytes, total_bytes, multiplier, rating_status, source_revision
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (bucket_start, node_id, account_uuid, region, line_code) DO UPDATE SET
			routing_pool = CASE WHEN EXCLUDED.routing_pool <> '' THEN EXCLUDED.routing_pool ELSE traffic_minute_buckets.routing_pool END,
			uplink_bytes = EXCLUDED.uplink_bytes,
			downlink_bytes = EXCLUDED.downlink_bytes,
			total_bytes = EXCLUDED.total_bytes,
			multiplier = EXCLUDED.multiplier,
			rating_status = EXCLUDED.rating_status,
			source_revision = EXCLUDED.source_revision,
			updated_at = now()
		RETURNING created_at, updated_at`

	return s.db.QueryRowContext(
		ctx,
		query,
		bucket.BucketStart.UTC(),
		strings.TrimSpace(bucket.NodeID),
		strings.TrimSpace(bucket.AccountUUID),
		strings.TrimSpace(bucket.Region),
		strings.TrimSpace(bucket.LineCode),
		strings.TrimSpace(bucket.RoutingPool),
		bucket.UplinkBytes,
		bucket.DownlinkBytes,
		bucket.TotalBytes,
		bucket.Multiplier,
		status,
		strings.TrimSpace(bucket.SourceRevision),
	).Scan(&bucket.CreatedAt, &bucket.UpdatedAt)
}

func (s *postgresStore) ListTrafficMinuteBucketsByAccount(ctx context.Context, accountUUID string, start, end time.Time) ([]TrafficMinuteBucket, error) {
	query := `
		SELECT bucket_start, node_id, account_uuid, region, line_code, routing_pool, uplink_bytes, downlink_bytes, total_bytes, multiplier, rating_status, source_revision, created_at, updated_at
		FROM traffic_minute_buckets
		WHERE account_uuid = $1`
	args := []any{strings.TrimSpace(accountUUID)}
	if !start.IsZero() {
		query += " AND bucket_start >= $2"
		args = append(args, start.UTC())
	}
	if !end.IsZero() {
		query += " AND bucket_start <= $" + strconv.Itoa(len(args)+1)
		args = append(args, end.UTC())
	}
	query += " ORDER BY bucket_start ASC"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []TrafficMinuteBucket
	for rows.Next() {
		var record TrafficMinuteBucket
		if err := rows.Scan(
			&record.BucketStart,
			&record.NodeID,
			&record.AccountUUID,
			&record.Region,
			&record.LineCode,
			&record.RoutingPool,
			&record.UplinkBytes,
			&record.DownlinkBytes,
			&record.TotalBytes,
			&record.Multiplier,
			&record.RatingStatus,
			&record.SourceRevision,
			&record.CreatedAt,
			&record.UpdatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (s *postgresStore) SummarizeTrafficMinuteBucketsByAccount(ctx context.Context, accountUUID string, start, end time.Time) ([]AccountTrafficNodeSummary, error) {
	query := `
		SELECT
			COALESCE(node_id, ''),
			COALESCE(routing_pool, ''),
			COALESCE(SUM(uplink_bytes), 0)::bigint,
			COALESCE(SUM(downlink_bytes), 0)::bigint,
			COALESCE(SUM(total_bytes), 0)::bigint,
			MAX(bucket_start)
		FROM traffic_minute_buckets
		WHERE account_uuid = $1`
	args := []any{strings.TrimSpace(accountUUID)}
	if !start.IsZero() {
		query += " AND bucket_start >= $" + strconv.Itoa(len(args)+1)
		args = append(args, start.UTC())
	}
	if !end.IsZero() {
		query += " AND bucket_start <= $" + strconv.Itoa(len(args)+1)
		args = append(args, end.UTC())
	}
	query += " GROUP BY COALESCE(node_id, ''), COALESCE(routing_pool, '')"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]AccountTrafficNodeSummary, 0)
	for rows.Next() {
		var item AccountTrafficNodeSummary
		var lastBucket sql.NullTime
		if err := rows.Scan(
			&item.NodeID,
			&item.RoutingPool,
			&item.UplinkBytes,
			&item.DownlinkBytes,
			&item.TotalBytes,
			&lastBucket,
		); err != nil {
			return nil, err
		}
		if lastBucket.Valid {
			ts := lastBucket.Time.UTC()
			item.LastBucketAt = &ts
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *postgresStore) CountTrafficMinuteBuckets(ctx context.Context) (int64, error) {
	// Use pg_class.reltuples estimate to avoid full-table seq scans on large tables;
	// fall back to exact COUNT(*) only when statistics have not been populated yet.
	var count int64
	err := s.db.QueryRowContext(ctx, `
		SELECT CASE
			WHEN c.reltuples >= 0 THEN c.reltuples::bigint
			ELSE (SELECT COUNT(*) FROM public.traffic_minute_buckets)
		END
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relname = 'traffic_minute_buckets'`).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}

func (s *postgresStore) ListCompactTrafficMinuteBucketsByAccount(ctx context.Context, accountUUID string, start, end time.Time, minutePrecisionAfter time.Time) ([]TrafficMinuteBucket, error) {
	baseFilter := "account_uuid = $1 AND (total_bytes > 0 OR uplink_bytes > 0 OR downlink_bytes > 0)"
	args := []any{strings.TrimSpace(accountUUID)}
	if !start.IsZero() {
		baseFilter += " AND bucket_start >= $" + strconv.Itoa(len(args)+1)
		args = append(args, start.UTC())
	}
	if !end.IsZero() {
		baseFilter += " AND bucket_start <= $" + strconv.Itoa(len(args)+1)
		args = append(args, end.UTC())
	}

	var query string
	if minutePrecisionAfter.IsZero() {
		query = `
			SELECT
				bucket_start,
				COALESCE(node_id, ''),
				account_uuid,
				COALESCE(region, ''),
				COALESCE(line_code, ''),
				COALESCE(routing_pool, ''),
				uplink_bytes,
				downlink_bytes,
				total_bytes,
				multiplier,
				COALESCE(rating_status, ''),
				COALESCE(source_revision, ''),
				created_at,
				updated_at
			FROM traffic_minute_buckets
			WHERE ` + baseFilter + `
			ORDER BY bucket_start ASC, node_id ASC`
	} else {
		cutoffParam := "$" + strconv.Itoa(len(args)+1)
		args = append(args, minutePrecisionAfter.UTC().Truncate(time.Hour))
		query = `
			SELECT
				MIN(bucket_start) AS bucket_start,
				COALESCE(node_id, '') AS node_id,
				account_uuid,
				COALESCE(region, '') AS region,
				COALESCE(line_code, '') AS line_code,
				COALESCE(routing_pool, '') AS routing_pool,
				COALESCE(SUM(uplink_bytes), 0)::bigint AS uplink_bytes,
				COALESCE(SUM(downlink_bytes), 0)::bigint AS downlink_bytes,
				COALESCE(SUM(total_bytes), 0)::bigint AS total_bytes,
				COALESCE(MAX(multiplier), 1)::double precision AS multiplier,
				COALESCE(MAX(rating_status), '') AS rating_status,
				''::text AS source_revision,
				MIN(created_at) AS created_at,
				MAX(updated_at) AS updated_at
			FROM traffic_minute_buckets
			WHERE ` + baseFilter + ` AND bucket_start < ` + cutoffParam + `
			GROUP BY date_trunc('hour', bucket_start AT TIME ZONE 'UTC'), COALESCE(node_id, ''), account_uuid, COALESCE(region, ''), COALESCE(line_code, ''), COALESCE(routing_pool, '')
			UNION ALL
			SELECT
				bucket_start,
				COALESCE(node_id, '') AS node_id,
				account_uuid,
				COALESCE(region, '') AS region,
				COALESCE(line_code, '') AS line_code,
				COALESCE(routing_pool, '') AS routing_pool,
				uplink_bytes,
				downlink_bytes,
				total_bytes,
				multiplier,
				COALESCE(rating_status, '') AS rating_status,
				COALESCE(source_revision, '') AS source_revision,
				created_at,
				updated_at
			FROM traffic_minute_buckets
			WHERE ` + baseFilter + ` AND bucket_start >= ` + cutoffParam + `
			ORDER BY bucket_start ASC, node_id ASC`
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	result := make([]TrafficMinuteBucket, 0)
	for rows.Next() {
		var record TrafficMinuteBucket
		if err := rows.Scan(
			&record.BucketStart,
			&record.NodeID,
			&record.AccountUUID,
			&record.Region,
			&record.LineCode,
			&record.RoutingPool,
			&record.UplinkBytes,
			&record.DownlinkBytes,
			&record.TotalBytes,
			&record.Multiplier,
			&record.RatingStatus,
			&record.SourceRevision,
			&record.CreatedAt,
			&record.UpdatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (s *postgresStore) ListTrafficMinuteBuckets(ctx context.Context) ([]TrafficMinuteBucket, error) {
	const query = `
		SELECT bucket_start, node_id, account_uuid, region, line_code, routing_pool, uplink_bytes, downlink_bytes, total_bytes, multiplier, rating_status, source_revision, created_at, updated_at
		FROM traffic_minute_buckets
		ORDER BY bucket_start ASC`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []TrafficMinuteBucket
	for rows.Next() {
		var record TrafficMinuteBucket
		if err := rows.Scan(
			&record.BucketStart,
			&record.NodeID,
			&record.AccountUUID,
			&record.Region,
			&record.LineCode,
			&record.RoutingPool,
			&record.UplinkBytes,
			&record.DownlinkBytes,
			&record.TotalBytes,
			&record.Multiplier,
			&record.RatingStatus,
			&record.SourceRevision,
			&record.CreatedAt,
			&record.UpdatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func (s *postgresStore) InsertBillingLedgerEntry(ctx context.Context, entry *BillingLedgerEntry) error {
	if entry == nil {
		return errors.New("ledger entry is required")
	}
	if strings.TrimSpace(entry.ID) == "" {
		entry.ID = uuid.NewString()
	}

	const query = `
		INSERT INTO billing_ledger (
			id, account_uuid, bucket_start, bucket_end, entry_type, rated_bytes, amount_delta, balance_after, pricing_rule_version
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING created_at`

	return s.db.QueryRowContext(
		ctx,
		query,
		entry.ID,
		strings.TrimSpace(entry.AccountUUID),
		entry.BucketStart.UTC(),
		entry.BucketEnd.UTC(),
		strings.TrimSpace(entry.EntryType),
		entry.RatedBytes,
		entry.AmountDelta,
		entry.BalanceAfter,
		strings.TrimSpace(entry.PricingRuleVersion),
	).Scan(&entry.CreatedAt)
}

// CreditTopUp atomically inserts the idempotency ledger row and increments the
// currency-specific wallet. A duplicate payment reference is a successful
// no-op; the caller can safely acknowledge Stripe's webhook delivery.
func (s *postgresStore) CreditTopUp(ctx context.Context, entry *BillingLedgerEntry) (bool, error) {
	if entry == nil || strings.TrimSpace(entry.ID) == "" || entry.AmountDelta <= 0 {
		return false, errors.New("valid top-up ledger entry is required")
	}
	currency := strings.ToUpper(strings.TrimSpace(entry.Currency))
	if currency != "CNY" && currency != "USD" {
		return false, errors.New("unsupported wallet currency")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO account_quota_states (account_uuid) VALUES ($1) ON CONFLICT (account_uuid) DO NOTHING`, strings.TrimSpace(entry.AccountUUID)); err != nil {
		return false, err
	}
	var cny float64
	if err := tx.QueryRowContext(ctx, `SELECT current_balance FROM account_quota_states WHERE account_uuid = $1 FOR UPDATE`, strings.TrimSpace(entry.AccountUUID)).Scan(&cny); err != nil {
		return false, err
	}
	if currency == "CNY" {
		entry.BalanceAfter = cny + entry.AmountDelta
	} else {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount_delta), 0) FROM billing_ledger WHERE account_uuid=$1 AND entry_type='wallet_usd'`, strings.TrimSpace(entry.AccountUUID)).Scan(&entry.BalanceAfter); err != nil {
			return false, err
		}
		entry.BalanceAfter += entry.AmountDelta
	}
	entry.Currency = currency
	if currency == "USD" {
		entry.EntryType = "wallet_usd"
	} else {
		entry.EntryType = "topup"
	}
	const insert = `INSERT INTO billing_ledger (id, account_uuid, bucket_start, bucket_end, entry_type, rated_bytes, amount_delta, balance_after, pricing_rule_version) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (id) DO NOTHING`
	result, err := tx.ExecContext(ctx, insert, entry.ID, entry.AccountUUID, entry.BucketStart.UTC(), entry.BucketEnd.UTC(), entry.EntryType, entry.RatedBytes, entry.AmountDelta, entry.BalanceAfter, entry.PricingRuleVersion)
	if err != nil {
		return false, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if inserted == 0 {
		return true, nil
	}
	if currency == "CNY" {
		_, err = tx.ExecContext(ctx, `UPDATE account_quota_states SET current_balance=$2::double precision, arrears=CASE WHEN $2::double precision >= 0 THEN false ELSE arrears END, arrears_since=CASE WHEN $2::double precision >= 0 THEN NULL ELSE arrears_since END, effective_at=now(), updated_at=now() WHERE account_uuid=$1`, entry.AccountUUID, entry.BalanceAfter)
	}
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return false, nil
}

func (s *postgresStore) GetWalletBalance(ctx context.Context, accountUUID, currency string) (float64, error) {
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "CNY":
		var balance float64
		err := s.db.QueryRowContext(ctx, `SELECT COALESCE(current_balance, 0) FROM account_quota_states WHERE account_uuid=$1`, strings.TrimSpace(accountUUID)).Scan(&balance)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return balance, err
	case "USD":
		var balance float64
		err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount_delta), 0) FROM billing_ledger WHERE account_uuid=$1 AND entry_type='wallet_usd'`, strings.TrimSpace(accountUUID)).Scan(&balance)
		return balance, err
	default:
		return 0, errors.New("unsupported wallet currency")
	}
}

func (s *postgresStore) ListBillingLedgerByAccount(ctx context.Context, accountUUID string, limit int) ([]BillingLedgerEntry, error) {
	query := `
		SELECT id, account_uuid, bucket_start, bucket_end, entry_type, rated_bytes, amount_delta, balance_after, pricing_rule_version, created_at
		FROM billing_ledger
		WHERE account_uuid = $1
		ORDER BY created_at DESC`
	args := []any{strings.TrimSpace(accountUUID)}
	if limit > 0 {
		query += " LIMIT $2"
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []BillingLedgerEntry
	for rows.Next() {
		var entry BillingLedgerEntry
		if err := rows.Scan(
			&entry.ID,
			&entry.AccountUUID,
			&entry.BucketStart,
			&entry.BucketEnd,
			&entry.EntryType,
			&entry.RatedBytes,
			&entry.AmountDelta,
			&entry.BalanceAfter,
			&entry.PricingRuleVersion,
			&entry.CreatedAt,
		); err != nil {
			return nil, err
		}
		if entry.EntryType == "wallet_usd" {
			entry.Currency = "USD"
		} else {
			entry.Currency = "CNY"
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

func (s *postgresStore) UpsertAccountQuotaState(ctx context.Context, state *AccountQuotaState) error {
	if state == nil {
		return errors.New("quota state is required")
	}

	const query = `
		INSERT INTO account_quota_states (
			account_uuid, remaining_included_quota, remaining_high_speed_quota, current_balance, arrears, arrears_since, throttle_state, suspend_state, proxy_access_state, last_rated_bucket_at, period_start, period_end, effective_at, quota_exhausted_pause
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (account_uuid) DO UPDATE SET
			remaining_included_quota = EXCLUDED.remaining_included_quota,
			remaining_high_speed_quota = EXCLUDED.remaining_high_speed_quota,
			current_balance = EXCLUDED.current_balance,
			arrears = EXCLUDED.arrears,
			arrears_since = EXCLUDED.arrears_since,
			throttle_state = EXCLUDED.throttle_state,
			suspend_state = EXCLUDED.suspend_state,
			proxy_access_state = EXCLUDED.proxy_access_state,
 quota_exhausted_pause = EXCLUDED.proxy_access_state = 'paused' AND EXCLUDED.quota_exhausted_pause,
			last_rated_bucket_at = EXCLUDED.last_rated_bucket_at,
			period_start = EXCLUDED.period_start,
			period_end = EXCLUDED.period_end,
			effective_at = EXCLUDED.effective_at,
			updated_at = now()
		RETURNING updated_at`

	var arrearsSince interface{}
	if state.ArrearsSince != nil {
		arrearsSince = state.ArrearsSince.UTC()
	}
	var periodStart, periodEnd interface{}
	if state.PeriodStart != nil {
		periodStart = state.PeriodStart.UTC()
	}
	if state.PeriodEnd != nil {
		periodEnd = state.PeriodEnd.UTC()
	}
	proxyAccessState := strings.TrimSpace(state.ProxyAccessState)
	if proxyAccessState == "" {
		proxyAccessState = "active"
	}
	throttleState := strings.TrimSpace(state.ThrottleState)
	if throttleState == "" {
		throttleState = "normal"
	}
	suspendState := strings.TrimSpace(state.SuspendState)
	if suspendState == "" {
		suspendState = "active"
	}
	return s.projection(ctx).QueryRowContext(
		ctx,
		query,
		strings.TrimSpace(state.AccountUUID),
		state.RemainingIncludedQuota,
		state.RemainingHighSpeedQuota,
		state.CurrentBalance,
		state.Arrears,
		arrearsSince,
		throttleState,
		suspendState,
		proxyAccessState,
		state.LastRatedBucketAt,
		periodStart,
		periodEnd,
		state.EffectiveAt.UTC(),
		state.QuotaExhaustedPause,
	).Scan(&state.UpdatedAt)
}

func (s *postgresStore) GetAccountQuotaState(ctx context.Context, accountUUID string) (*AccountQuotaState, error) {
	if _, err := s.projection(ctx).ExecContext(ctx, "SELECT public.expire_account_monthly_usage_reset($1, $2)", accountUUID, DualBucketProGateEnabled()); err != nil {
		return nil, err
	}

	query := `
		SELECT account_uuid, remaining_included_quota, remaining_high_speed_quota, current_balance, arrears, arrears_since, throttle_state, suspend_state, proxy_access_state, last_rated_bucket_at, period_start, period_end, effective_at, updated_at, operator_paused, quota_exhausted_pause
		FROM account_quota_states
		WHERE account_uuid = $1`
	if s.appleTx(ctx) != nil {
		query += " FOR UPDATE"
	}
	var state AccountQuotaState
	var arrearsSince, periodStart, periodEnd sql.NullTime
	err := s.projection(ctx).QueryRowContext(ctx, query, strings.TrimSpace(accountUUID)).Scan(
		&state.AccountUUID,
		&state.RemainingIncludedQuota,
		&state.RemainingHighSpeedQuota,
		&state.CurrentBalance,
		&state.Arrears,
		&arrearsSince,
		&state.ThrottleState,
		&state.SuspendState,
		&state.ProxyAccessState,
		&state.LastRatedBucketAt,
		&periodStart,
		&periodEnd,
		&state.EffectiveAt,
		&state.UpdatedAt,
		&state.OperatorPaused,
		&state.QuotaExhaustedPause,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	if arrearsSince.Valid {
		value := arrearsSince.Time
		state.ArrearsSince = &value
	}
	if periodStart.Valid {
		value := periodStart.Time
		state.PeriodStart = &value
	}
	if periodEnd.Valid {
		value := periodEnd.Time
		state.PeriodEnd = &value
	}
	return &state, nil
}

func (s *postgresStore) ListAccountQuotaStates(ctx context.Context, accountUUIDs []string) (map[string]*AccountQuotaState, error) {
	result := make(map[string]*AccountQuotaState, len(accountUUIDs))
	ids := normalizedUniqueIDs(accountUUIDs)
	if len(ids) == 0 {
		return result, nil
	}
	joined := strings.Join(ids, ",")
	if _, err := s.projection(ctx).ExecContext(ctx, `
		SELECT public.expire_account_monthly_usage_reset(q.account_uuid, $2)
		FROM account_quota_states q
		WHERE q.account_uuid = ANY(string_to_array($1, ',')::uuid[])
		  AND q.period_end <= now()
		  AND EXISTS (
		      SELECT 1 FROM audit_logs a
		      WHERE a.action = 'admin.monthly_usage.reset'
		        AND a.details->>'target_uuid' = q.account_uuid::text
		        AND (CASE WHEN a.action = 'admin.monthly_usage.reset' THEN (a.details->'after'->>'period_start')::timestamptz END) = q.period_start
		        AND (CASE WHEN a.action = 'admin.monthly_usage.reset' THEN (a.details->'after'->>'period_end')::timestamptz END) = q.period_end
		  )
		ORDER BY q.account_uuid`, joined, DualBucketProGateEnabled()); err != nil {
		return nil, err
	}

	rows, err := s.projection(ctx).QueryContext(ctx, `
		SELECT account_uuid, remaining_included_quota, remaining_high_speed_quota, current_balance, arrears, arrears_since, throttle_state, suspend_state, proxy_access_state, last_rated_bucket_at, period_start, period_end, effective_at, updated_at, operator_paused, quota_exhausted_pause
		FROM account_quota_states
		WHERE account_uuid = ANY(string_to_array($1, ',')::uuid[])`, joined)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var state AccountQuotaState
		var arrearsSince, periodStart, periodEnd sql.NullTime
		if err := rows.Scan(
			&state.AccountUUID,
			&state.RemainingIncludedQuota,
			&state.RemainingHighSpeedQuota,
			&state.CurrentBalance,
			&state.Arrears,
			&arrearsSince,
			&state.ThrottleState,
			&state.SuspendState,
			&state.ProxyAccessState,
			&state.LastRatedBucketAt,
			&periodStart,
			&periodEnd,
			&state.EffectiveAt,
			&state.UpdatedAt,
			&state.OperatorPaused,
			&state.QuotaExhaustedPause,
		); err != nil {
			return nil, err
		}
		if arrearsSince.Valid {
			value := arrearsSince.Time
			state.ArrearsSince = &value
		}
		if periodStart.Valid {
			value := periodStart.Time
			state.PeriodStart = &value
		}
		if periodEnd.Valid {
			value := periodEnd.Time
			state.PeriodEnd = &value
		}
		copyState := state
		result[state.AccountUUID] = &copyState
	}
	return result, rows.Err()
}

func (s *postgresStore) ListProxyBlockedAccountUUIDs(ctx context.Context) (map[string]bool, error) {
	// An idle, exhausted account might never reach the billing writer or usage API.
	if _, err := s.db.ExecContext(ctx, `SELECT public.expire_account_monthly_usage_reset(q.account_uuid, $1)
		FROM account_quota_states q WHERE q.quota_exhausted_pause AND q.period_end <= now()
		AND EXISTS (SELECT 1 FROM audit_logs a WHERE a.action='admin.monthly_usage.reset'
			AND a.details->>'target_uuid'=q.account_uuid::text
			AND (CASE WHEN a.action='admin.monthly_usage.reset' THEN (a.details->'after'->>'period_start')::timestamptz END)=q.period_start
			AND (CASE WHEN a.action='admin.monthly_usage.reset' THEN (a.details->'after'->>'period_end')::timestamptz END)=q.period_end)
		ORDER BY q.account_uuid`, DualBucketProGateEnabled()); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT q.account_uuid
		FROM account_quota_states q
		WHERE q.suspend_state = 'suspended'
		   OR q.proxy_access_state = 'paused'
		   OR q.operator_paused`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	blocked := make(map[string]bool)
	for rows.Next() {
		var accountUUID string
		if err := rows.Scan(&accountUUID); err != nil {
			return nil, err
		}
		blocked[accountUUID] = true
	}
	return blocked, rows.Err()
}

// ListSuspendedAccountUUIDs returns the set of accounts currently
// suspend_state='suspended', for agent/xray sync filtering.
func (s *postgresStore) ListSuspendedAccountUUIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT account_uuid FROM account_quota_states WHERE suspend_state = 'suspended'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	suspended := make(map[string]bool)
	for rows.Next() {
		var accountUUID string
		if err := rows.Scan(&accountUUID); err != nil {
			return nil, err
		}
		suspended[accountUUID] = true
	}
	return suspended, rows.Err()
}

func (s *postgresStore) UpsertAccountBillingProfile(ctx context.Context, profile *AccountBillingProfile) error {
	if profile == nil {
		return errors.New("billing profile is required")
	}

	const query = `
		INSERT INTO account_billing_profiles (
			account_uuid, package_name, included_quota_bytes, high_speed_quota_bytes, base_price_per_byte, region_multiplier, line_multiplier, peak_multiplier, offpeak_multiplier, pricing_rule_version
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (account_uuid) DO UPDATE SET
			package_name = EXCLUDED.package_name,
			included_quota_bytes = EXCLUDED.included_quota_bytes,
			high_speed_quota_bytes = EXCLUDED.high_speed_quota_bytes,
			base_price_per_byte = EXCLUDED.base_price_per_byte,
			region_multiplier = EXCLUDED.region_multiplier,
			line_multiplier = EXCLUDED.line_multiplier,
			peak_multiplier = EXCLUDED.peak_multiplier,
			offpeak_multiplier = EXCLUDED.offpeak_multiplier,
			pricing_rule_version = EXCLUDED.pricing_rule_version,
			updated_at = now()
		RETURNING created_at, updated_at`

	return s.projection(ctx).QueryRowContext(
		ctx,
		query,
		strings.TrimSpace(profile.AccountUUID),
		strings.TrimSpace(profile.PackageName),
		profile.IncludedQuotaBytes,
		profile.HighSpeedQuotaBytes,
		profile.BasePricePerByte,
		profile.RegionMultiplier,
		profile.LineMultiplier,
		profile.PeakMultiplier,
		profile.OffPeakMultiplier,
		strings.TrimSpace(profile.PricingRuleVersion),
	).Scan(&profile.CreatedAt, &profile.UpdatedAt)
}

func (s *postgresStore) GetAccountBillingProfile(ctx context.Context, accountUUID string) (*AccountBillingProfile, error) {
	query := `
		SELECT account_uuid, package_name, included_quota_bytes, high_speed_quota_bytes, base_price_per_byte, region_multiplier, line_multiplier, peak_multiplier, offpeak_multiplier, pricing_rule_version, created_at, updated_at
		FROM account_billing_profiles
		WHERE account_uuid = $1`
	if s.appleTx(ctx) != nil {
		query += " FOR UPDATE"
	}
	var profile AccountBillingProfile
	err := s.projection(ctx).QueryRowContext(ctx, query, strings.TrimSpace(accountUUID)).Scan(
		&profile.AccountUUID,
		&profile.PackageName,
		&profile.IncludedQuotaBytes,
		&profile.HighSpeedQuotaBytes,
		&profile.BasePricePerByte,
		&profile.RegionMultiplier,
		&profile.LineMultiplier,
		&profile.PeakMultiplier,
		&profile.OffPeakMultiplier,
		&profile.PricingRuleVersion,
		&profile.CreatedAt,
		&profile.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &profile, nil
}

func (s *postgresStore) UpsertAccountPolicySnapshot(ctx context.Context, snapshot *AccountPolicySnapshot) error {
	if snapshot == nil {
		return errors.New("policy snapshot is required")
	}

	groups, err := encodeStringSlice(snapshot.EligibleNodeGroups)
	if err != nil {
		return err
	}

	const query = `
		INSERT INTO account_policy_snapshots (
			account_uuid, policy_version, auth_state, rate_profile, conn_profile, eligible_node_groups, preferred_strategy, degrade_mode, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (account_uuid) DO UPDATE SET
			policy_version = EXCLUDED.policy_version,
			auth_state = EXCLUDED.auth_state,
			rate_profile = EXCLUDED.rate_profile,
			conn_profile = EXCLUDED.conn_profile,
			eligible_node_groups = EXCLUDED.eligible_node_groups,
			preferred_strategy = EXCLUDED.preferred_strategy,
			degrade_mode = EXCLUDED.degrade_mode,
			expires_at = EXCLUDED.expires_at,
			updated_at = now()
		RETURNING created_at, updated_at`

	return s.db.QueryRowContext(
		ctx,
		query,
		strings.TrimSpace(snapshot.AccountUUID),
		strings.TrimSpace(snapshot.PolicyVersion),
		strings.TrimSpace(snapshot.AuthState),
		strings.TrimSpace(snapshot.RateProfile),
		strings.TrimSpace(snapshot.ConnProfile),
		groups,
		strings.TrimSpace(snapshot.PreferredStrategy),
		strings.TrimSpace(snapshot.DegradeMode),
		snapshot.ExpiresAt.UTC(),
	).Scan(&snapshot.CreatedAt, &snapshot.UpdatedAt)
}

func (s *postgresStore) GetLatestAccountPolicySnapshot(ctx context.Context, accountUUID string) (*AccountPolicySnapshot, error) {
	const query = `
		SELECT account_uuid, policy_version, auth_state, rate_profile, conn_profile, eligible_node_groups, preferred_strategy, degrade_mode, expires_at, created_at, updated_at
		FROM account_policy_snapshots
		WHERE account_uuid = $1`
	var snapshot AccountPolicySnapshot
	var groups []byte
	err := s.db.QueryRowContext(ctx, query, strings.TrimSpace(accountUUID)).Scan(
		&snapshot.AccountUUID,
		&snapshot.PolicyVersion,
		&snapshot.AuthState,
		&snapshot.RateProfile,
		&snapshot.ConnProfile,
		&groups,
		&snapshot.PreferredStrategy,
		&snapshot.DegradeMode,
		&snapshot.ExpiresAt,
		&snapshot.CreatedAt,
		&snapshot.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	snapshot.EligibleNodeGroups = decodeStringSlice(groups)
	return &snapshot, nil
}

func (s *postgresStore) UpsertNodeHealthSnapshot(ctx context.Context, snapshot *NodeHealthSnapshot) error {
	if snapshot == nil {
		return errors.New("node health snapshot is required")
	}

	const query = `
		INSERT INTO node_health_snapshots (
			node_id, region, line_code, pricing_group, stats_enabled, xray_revision, healthy, latency_ms, error_rate, active_connections, health_score, sampled_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (node_id) DO UPDATE SET
			region = EXCLUDED.region,
			line_code = EXCLUDED.line_code,
			pricing_group = EXCLUDED.pricing_group,
			stats_enabled = EXCLUDED.stats_enabled,
			xray_revision = EXCLUDED.xray_revision,
			healthy = EXCLUDED.healthy,
			latency_ms = EXCLUDED.latency_ms,
			error_rate = EXCLUDED.error_rate,
			active_connections = EXCLUDED.active_connections,
			health_score = EXCLUDED.health_score,
			sampled_at = EXCLUDED.sampled_at,
			updated_at = now()
		RETURNING created_at, updated_at`

	return s.db.QueryRowContext(
		ctx,
		query,
		strings.TrimSpace(snapshot.NodeID),
		strings.TrimSpace(snapshot.Region),
		strings.TrimSpace(snapshot.LineCode),
		strings.TrimSpace(snapshot.PricingGroup),
		snapshot.StatsEnabled,
		strings.TrimSpace(snapshot.XrayRevision),
		snapshot.Healthy,
		snapshot.LatencyMS,
		snapshot.ErrorRate,
		snapshot.ActiveConnections,
		snapshot.HealthScore,
		snapshot.SampledAt.UTC(),
	).Scan(&snapshot.CreatedAt, &snapshot.UpdatedAt)
}

func (s *postgresStore) ListLatestNodeHealthSnapshots(ctx context.Context) ([]NodeHealthSnapshot, error) {
	const query = `
		SELECT node_id, region, line_code, pricing_group, stats_enabled, xray_revision, healthy, latency_ms, error_rate, active_connections, health_score, sampled_at, created_at, updated_at
		FROM node_health_snapshots
		ORDER BY node_id ASC`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []NodeHealthSnapshot
	for rows.Next() {
		var snapshot NodeHealthSnapshot
		if err := rows.Scan(
			&snapshot.NodeID,
			&snapshot.Region,
			&snapshot.LineCode,
			&snapshot.PricingGroup,
			&snapshot.StatsEnabled,
			&snapshot.XrayRevision,
			&snapshot.Healthy,
			&snapshot.LatencyMS,
			&snapshot.ErrorRate,
			&snapshot.ActiveConnections,
			&snapshot.HealthScore,
			&snapshot.SampledAt,
			&snapshot.CreatedAt,
			&snapshot.UpdatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, snapshot)
	}
	return result, rows.Err()
}

func (s *postgresStore) InsertSchedulerDecision(ctx context.Context, decision *SchedulerDecision) error {
	if decision == nil {
		return errors.New("scheduler decision is required")
	}
	if strings.TrimSpace(decision.ID) == "" {
		decision.ID = uuid.NewString()
	}

	const query = `
		INSERT INTO scheduler_decisions (id, account_uuid, node_group, strategy, decision, generated_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at`

	return s.db.QueryRowContext(
		ctx,
		query,
		decision.ID,
		strings.TrimSpace(decision.AccountUUID),
		strings.TrimSpace(decision.NodeGroup),
		strings.TrimSpace(decision.Strategy),
		strings.TrimSpace(decision.Decision),
		decision.GeneratedAt.UTC(),
	).Scan(&decision.CreatedAt)
}

func (s *postgresStore) ListRecentSchedulerDecisions(ctx context.Context, limit int) ([]SchedulerDecision, error) {
	query := `
		SELECT id, account_uuid, node_group, strategy, decision, generated_at, created_at
		FROM scheduler_decisions
		ORDER BY generated_at DESC`
	args := []any{}
	if limit > 0 {
		query += " LIMIT $1"
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []SchedulerDecision
	for rows.Next() {
		var decision SchedulerDecision
		if err := rows.Scan(
			&decision.ID,
			&decision.AccountUUID,
			&decision.NodeGroup,
			&decision.Strategy,
			&decision.Decision,
			&decision.GeneratedAt,
			&decision.CreatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, decision)
	}
	return result, rows.Err()
}
