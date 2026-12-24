-- =============================================================================
-- ローカル DuckDB 検証用 SQL (本リポジトリの S3 Tables Iceberg スキーマ準拠)
--   1. 手元でダミーイベントを生成し、DuckDB 固有構文 (GROUP BY ALL / QUALIFY) を検証
--   2. 同じ SQL をそのまま Athena DuckDB Workgroup へスケールアウト可能
--
-- 本番クラウド連携 (DuckDB athena 拡張のテンプレート):
--   INSTALL athena FROM aws.amazon.com;
--   LOAD athena;
--   ATTACH 'arn:aws:athena' AS ath (
--       TYPE athena,
--       Region 'ap-northeast-1',
--       WorkGroup 'acme-prod-analytics-duck-wg'
--   );
-- =============================================================================

CREATE OR REPLACE TEMP TABLE events_daily (
    event_id     VARCHAR NOT NULL,
    event_ts     TIMESTAMP NOT NULL,
    event_date   DATE NOT NULL,
    tenant_id    VARCHAR NOT NULL,
    user_id      VARCHAR,
    event_type   VARCHAR NOT NULL,
    amount       DECIMAL(18, 2),
    payload_json VARCHAR
);

INSERT INTO events_daily VALUES
    ('evt-001', TIMESTAMP '2026-12-20 09:00:00', DATE '2026-12-20', 'tenant-a', 'u1', 'purchase', 1200.50, '{"channel":"web"}'),
    ('evt-002', TIMESTAMP '2026-12-20 09:05:00', DATE '2026-12-20', 'tenant-a', 'u1', 'purchase', 800.00,  '{"channel":"app"}'),
    ('evt-002', TIMESTAMP '2026-12-20 09:05:00', DATE '2026-12-20', 'tenant-a', 'u1', 'purchase', 800.00,  '{"channel":"app"}'), -- duplicate event_id
    ('evt-003', TIMESTAMP '2026-12-20 10:15:00', DATE '2026-12-20', 'tenant-b', 'u2', 'purchase', 5000.00, '{"channel":"api"}'),
    ('evt-004', TIMESTAMP '2026-12-21 11:00:00', DATE '2026-12-21', 'tenant-a', 'u3', 'refund',   -200.00, '{"channel":"web"}'),
    ('evt-005', TIMESTAMP '2026-12-21 12:30:00', DATE '2026-12-21', 'tenant-b', 'u2', 'view',        0.00, '{"channel":"app"}');

-- 重複排除 (QUALIFY) + 期間プルーニング + JSON 抽出 + GROUP BY ALL による日次テナント別集計
WITH deduped AS (
    SELECT
        event_id,
        event_ts,
        event_date,
        tenant_id,
        user_id,
        event_type,
        amount,
        json_extract_string(payload_json, '$.channel') AS channel
    FROM events_daily
    WHERE event_date BETWEEN DATE '2026-12-20' AND DATE '2026-12-21'
    QUALIFY ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY event_ts DESC) = 1
)
SELECT
    event_date,
    tenant_id,
    channel,
    COUNT(*) AS event_count,
    ROUND(SUM(amount), 2) AS net_amount
FROM deduped
WHERE event_type IN ('purchase', 'refund')
GROUP BY ALL
ORDER BY event_date, tenant_id, channel;
