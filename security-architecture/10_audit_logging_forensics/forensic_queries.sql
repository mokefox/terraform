-- ==============================================================================
-- 🔍 Security Forensic & UEBA Investigation SQL Queries for Amazon Athena
-- 対象: AWS CloudTrail Management & S3 Data Events
-- 目的: インシデント発生時の原因究明、潜伏期間の特定、大量データ持ち出しの立証
-- ==============================================================================

-- ------------------------------------------------------------------------------
-- 1. [アフラック・デンマーク事案対策] 短時間での大量データ照会・ダウンロード調査
-- 目的: 特定のユーザー/IAMロールが短時間に異常な回数の S3 GetObject を実行していないか特定
-- ------------------------------------------------------------------------------
SELECT
    useridentity.principalid AS principal_id,
    useridentity.arn AS user_arn,
    sourceipaddress AS source_ip,
    count(*) AS get_object_count,
    min(eventtime) AS first_access_time,
    max(eventtime) AS last_access_time,
    element_at(requestparameters, 'bucketName') AS target_bucket
FROM cloudtrail_audit_logs
WHERE eventsource = 's3.amazonaws.com'
  AND eventname = 'GetObject'
  AND eventtime >= to_iso8601(current_timestamp - interval '24' hour)
GROUP BY
    useridentity.principalid,
    useridentity.arn,
    sourceipaddress,
    element_at(requestparameters, 'bucketName')
HAVING count(*) > 100 -- 閾値: 24時間で100回以上のダウンロード
ORDER BY get_object_count DESC;

-- ------------------------------------------------------------------------------
-- 2. [デジタル庁GSS・ShinyHunters事案対策] MFA変更 / パスワードリセット後の行動追跡
-- 目的: 認証情報の変更直後(30分以内)に不審な特権昇格やデータアクセスを行っていないかを特定
-- ------------------------------------------------------------------------------
SELECT
    eventtime,
    eventname,
    useridentity.arn AS actor_arn,
    sourceipaddress AS actor_ip,
    useragent,
    requestparameters,
    responseelements
FROM cloudtrail_audit_logs
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN (
    'CreateVirtualMFADevice',
    'EnableMFADevice',
    'ResyncMFADevice',
    'UpdateLoginProfile',
    'AttachUserPolicy',
    'AttachRolePolicy',
    'PutUserPolicy'
  )
  AND eventtime >= to_iso8601(current_timestamp - interval '7' day)
ORDER BY eventtime DESC;

-- ------------------------------------------------------------------------------
-- 3. [セガフェイブ・横展開対策] 内部サーバー間・未知のIPからの管理API呼び出し調査
-- 目的: VPC内部や予期しないCIDRから実行された特権API（EC2, IAM, KMS）を特定
-- ------------------------------------------------------------------------------
SELECT
    eventtime,
    eventname,
    eventsource,
    useridentity.arn AS caller_arn,
    sourceipaddress AS caller_ip,
    recipientaccountid,
    errorcode,
    errormessage
FROM cloudtrail_audit_logs
WHERE eventsource IN ('ec2.amazonaws.com', 'kms.amazonaws.com', 'secretsmanager.amazonaws.com')
  AND eventname NOT LIKE 'Describe%'
  AND eventname NOT LIKE 'Get%'
  AND eventname NOT LIKE 'List%'
  AND (
    -- 拒否された操作(Access Denied) または 不審なIP範囲
    errorcode IN ('AccessDenied', 'UnauthorizedOperation')
    OR sourceipaddress NOT LIKE '10.%' -- 内部プライベートIP以外
  )
  AND eventtime >= to_iso8601(current_timestamp - interval '3' day)
ORDER BY eventtime DESC;

-- ------------------------------------------------------------------------------
-- 4. [改竄・証跡消去対策] ログ設定の変更・停止試行の検知
-- 目的: 攻撃者が自身の足跡を消すために CloudTrail や GuardDuty の停止を試みた形跡を特定
-- ------------------------------------------------------------------------------
SELECT
    eventtime,
    eventname,
    eventsource,
    useridentity.arn AS actor_arn,
    sourceipaddress AS actor_ip,
    errorcode
FROM cloudtrail_audit_logs
WHERE eventname IN (
    'StopLogging',
    'DeleteTrail',
    'UpdateTrail',
    'DeleteDetector',
    'DisassociateFromMasterAccount',
    'DeleteFlowLogs',
    'DeleteRuleGroup'
)
ORDER BY eventtime DESC;
