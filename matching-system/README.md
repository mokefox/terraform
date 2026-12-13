# Low-Latency Secure Matching System (Go + MySQL + Valkey)

Go言語、MySQL、Valkey を組み合わせた**低レイテンシー・疎結合（Queue & Pub/Sub）**かつ**多層アプリセキュリティ対策済み**のマッチングシステムです。

## アーキテクチャ概要（疎結合 & 高速化）

```mermaid
flowchart TD
    Client["Client (HTTPS / TLS 1.2+)"]
    API["API Server (CSRF / XSS / RateLimit / os.Root)"]
    ReqStream["Valkey Stream (stream:match:requests)"]
    Pool["Valkey SortedSet + Lua (match:pool)"]
    Matcher["Matcher Worker Pool"]
    PubSub["Valkey Pub/Sub (pubsub:match:user)"]
    PersistStream["Valkey Stream (stream:match:persist)"]
    Persister["Persister Worker Pool"]
    MySQL["MySQL 8.4 (Parameterized SQL + AES-256-GCM PII)"]

    Client -->|"POST /api/v1/match/enqueue"| API
    API -->|"202 Accepted (MySQL非経由で即返却)"| Client
    API -->|"XADD"| ReqStream
    ReqStream -->|"XREADGROUP"| Matcher
    Matcher <-->|"ZRANGEBYSCORE / ZREM (原子マッチング)"| Pool
    Matcher -->|"PUBLISH"| PubSub
    PubSub -->|"GET /api/v1/match/events (SSEリアルタイム通知)"| Client
    Matcher -->|"XADD"| PersistStream
    PersistStream -->|"XREADGROUP"| Persister
    Persister -->|"INSERT / AES-256-GCM暗号化"| MySQL
```

### 低レイテンシー設計のポイント
1. **書き込み・マッチングの非同期疎結合**: `POST /api/v1/match/enqueue` は MySQL を一切叩かず、Valkey Stream (`stream:match:requests`) に積んで即座に `202 Accepted` を返します。
2. **Valkey Sorted Set + Lua による原子マッチング**: レート（ELO）範囲検索 (`ZRANGEBYSCORE`) と候補取り出し (`ZREM`) を Valkey の単一スレッド Lua スクリプトで原子的に実行し、複数ワーカー間の二重マッチング競合を防ぎます。
3. **Pub/Sub によるリアルタイム通知**: マッチ成立と同時に `pubsub:match:user:{userID}` へ `PUBLISH` し、API の SSE ストリーム (`GET /api/v1/match/events`) 経由でクライアントへ即時配信します。
4. **永続化のオフロード**: MySQL へのマッチ履歴・暗号化監査ログ書き込みは `stream:match:persist` 経由で `Persister` ワーカーが非同期実行します。

## アプリケーション側セキュリティ対策一覧

| 対策領域 | 実装モジュール | 防御メカニズム |
|---|---|---|
| **SQLインジェクション** | `internal/store/mysql_store.go`<br>`internal/security/sqli_guard.go` | 全クエリでプリペアドステートメント/プレースホルダ (`?`) を強制、`multiStatements=false`、動的ソート項目の厳格 Allowlist (`AllowedSortColumn`)、入力型/正規表現検証 |
| **データ暗号化 (At-Rest)** | `internal/security/crypto.go` | HKDF-SHA256 による用途別鍵分離、**AES-256-GCM**（行/列コンテキスト AAD バインディング＋鍵バージョン管理）による PII 暗号化、**HMAC-SHA256 ブラインドインデックス**検索、**Argon2id** パスワードハッシュ化 |
| **通信暗号化 (In-Transit)** | `internal/config/config.go`<br>`internal/queue/valkey_backend.go`<br>`internal/store/mysql_store.go` | HTTPS サーバー TLS 1.2/1.3 + AEAD 暗号スイート強制、HSTS ヘッダー、MySQL / Valkey 接続の TLS 設定サポート |
| **CSRF 対策** | `internal/security/csrf.go` | セッションIDに束縛された **HMAC-SHA256 署名付き CSRF トークン** + Double-Submit Cookie (`__Host-csrf`, `SameSite=Strict`) + `Origin` / `Referer` / `Sec-Fetch-Site` 検証 |
| **XSS 対策** | `internal/security/headers.go`<br>`internal/security/xss_guard.go`<br>`internal/api/templates/index.html` | リクエスト毎の暗号学的 **CSP Nonce** (`script-src 'nonce-...' 'strict-dynamic'`)、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`html/template` 自動エスケープ、HTML エスケープ有効 JSON エンコード、危険タグ/制御文字の入力拒否 |
| **パストラバーサル対策** | `internal/security/pathguard.go` | Go **`os.Root`** (`os.OpenRoot`) による OS レベルのディレクトリ封じ込め（シンボリックリンク脱出・`..` 遮断）、UUID ファイル名生成、Magic Bytes 検査、`Content-Disposition: attachment` 配信 |
| **アクセス制御 / DoS対策** | `internal/api/server.go`<br>`internal/security/ratelimit.go` | マッチ詳細取得の参加者検証 (IDOR 対策)、トークンバケット型レートリミット、リクエストボディ上限 (`http.MaxBytesReader`) |

## クイックスタート

### 1. テスト実行（インメモリ・スタンドアロン検証）
```bash
cd matching-system
go test -v -race ./...
```

### 2. Docker (MySQL + Valkey) を使った起動
```bash
cd matching-system
docker-compose up -d

export STANDALONE_MODE=false
export APP_MASTER_KEY_B64=$(openssl rand -base64 32)
export MYSQL_DSN="matching_app:localdev-app-pass-change-me@tcp(127.0.0.1:3306)/matching_db?parseTime=true&loc=UTC&multiStatements=false"
export VALKEY_ADDR="127.0.0.1:6379"
go run ./cmd/server
```
