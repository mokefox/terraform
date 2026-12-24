-- =============================================================================
-- 本番 Amazon Athena (DuckDB) × S3 Tables (Iceberg) クエリテンプレート
-- 前提: Terraform 出力 iceberg_table_fqdn を置換して実行してください。
--   例: "s3tablescatalog/acme-prod-iceberg-tbl"."analytics"."events_daily"
-- =============================================================================

-- [1] 大規模集計・重複排除 (DuckDB Workgroup 推奨: QUALIFY + GROUP BY ALL)
--     event_date フィルタで Iceberg ファイル統計スキップ & 日次プルーニングを効かせる
WITH deduped AS (
    SELECT
        event_id,
        event_ts,
        event_date,
        tenant_id,
        event_type,
        amount,
        json_extract_string(payload_json, '$.channel') AS channel
    FROM "s3tablescatalog/acme-prod-iceberg-tbl"."analytics"."events_daily"
    WHERE event_date BETWEEN DATE '2026-12-01' AND DATE '2026-12-31'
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
ORDER BY event_date, net_amount DESC;

-- [2] 小規模・定型スポット照会 (Engine v3 Workgroup 推奨: bytes_scanned_cutoff 有効)
--     必要列のみ射影し、SELECT * を避ける
SELECT
    event_id,
    event_ts,
    tenant_id,
    event_type,
    amount
FROM "s3tablescatalog/acme-prod-iceberg-tbl"."analytics"."events_daily"
WHERE event_date = DATE '2026-12-24'
  AND tenant_id = 'tenant-a'
LIMIT 100;

-- [3] コスト・パフォーマンス健全性確認 (DuckDB の DPU / 実行時間は GetQueryExecution API も併用)
--     ※ 小ファイル多発を確認する場合は S3 Tables コンソール/API で Compaction 状態を確認する
SELECT
    event_date,
    COUNT(*) AS row_count,
    COUNT(DISTINCT event_id) AS distinct_events,
    COUNT(*) - COUNT(DISTINCT event_id) AS duplicate_rows
FROM "s3tablescatalog/acme-prod-iceberg-tbl"."analytics"."events_daily"
WHERE event_date >= CURRENT_DATE - INTERVAL '7' DAY
GROUP BY ALL
ORDER BY event_date DESC;
