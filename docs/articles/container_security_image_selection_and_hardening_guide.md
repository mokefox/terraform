# 【決定版】コンテナ運用のセキュリティ大全
## 〜失敗しないベースイメージの選び方からDockerfileハードニング、ランタイム保護まで〜

---

## 1. はじめに：なぜコンテナのセキュリティは「VMと根本的に違う」のか？

クラウドネイティブ時代のインフラ運用において、Docker や Kubernetes を用いたコンテナ運用は標準となりました。
しかし、従来の仮想マシン（VM: EC2等）の感覚でコンテナを扱っていると、**「一瞬でノード全体やクラスタを乗っ取られる致命的なインシデント」**を引き起こす危険性があります。

```mermaid
flowchart TD
    subgraph VM["仮想マシン (VM) の分離"]
        direction TB
        App1["App A"] --> GuestOS1["Guest OS (Kernel A)"]
        App2["App B"] --> GuestOS2["Guest OS (Kernel B)"]
        GuestOS1 --> Hypervisor["ハイパーバイザー (強固なハードウェア分離)"]
        GuestOS2 --> Hypervisor
        Hypervisor --> HostHardware1["ホスト物理ハードウェア"]
    end

    subgraph Container["コンテナの分離"]
        direction TB
        C1["Container A (App)"] --> HostKernel["共有ホストカーネル (Namespace / cgroups)"]
        C2["Container B (App)"] --> HostKernel
        HostKernel --> HostHardware2["ホスト物理ハードウェア"]
    end
```

### コンテナ特有のセキュリティ脅威
1. **カーネルの共有とコンテナブレイクアウト（Container Escape）**:
   コンテナは独立したOSではなく、**ホストOSの単一カーネルを Namespace や cgroups によってプロセス単位で論理分離しているだけ**です。カーネル脆弱性（Dirty COW、Dirty Pipe等）や不適切な設定（`privileged` モード等）があると、コンテナを突破してホストOSの管理者権限を奪取されます。
2. **サプライチェーン攻撃の温床**:
   外部の Docker Hub などから取得したベースイメージにマルウェアや既知の脆弱性（CVE）が混入している場合、それを自社コードと抱き合わせて本番稼働させてしまうリスクがあります。
3. **攻撃者の「足場」が残存**:
   コンテナ内に `bash`, `curl`, `wget`, パッケージマネージャ（`apt`, `apk`）が残っていると、万が一WebアプリにRCE（リモートコード実行）脆弱性があった際に、攻撃者が即座にリバースシェルを張り、追加のマルウェアをダウンロードして永続化を図ります。

本ドキュメントでは、**「堅牢なベースイメージの選び方」「Dockerfileの徹底的なハードニング」「ランタイムセキュリティ」「サプライチェーン保護」**まで、現場で即導入できる実践手法を体系化して解説します。

---

## 2. 失敗しないベースイメージの選び方：4大分類と選定マトリクス

コンテナセキュリティの第一歩は、**「どのベースイメージを採用するか」**です。イメージの選定によって、内在する脆弱性（CVE）の数と攻撃対象領域（Attack Surface）が劇的に変わります。

```mermaid
flowchart LR
    subgraph LowSec["高リスク / 攻撃面 大"]
        direction TB
        FullOS["① フルOS (Ubuntu, Debian, AL2023) - サイズ大 / CVE多 / シェルあり"]
        Alpine["② 軽量Linux (Alpine Linux) - 5MB軽量 / musl libc互換性に注意"]
    end

    subgraph HighSec["堅牢 / 攻撃面 最小化 (推奨)"]
        direction TB
        Distroless["③ Distroless (Google / Chainguard) - シェルなし / パッケージ管理なし"]
        Scratch["④ Scratch (完全空イメージ) - CVEゼロ / 静的リンクバイナリのみ"]
    end

    LowSec -->|段階的なハードニング| HighSec
```

### 2.1. 4大ベースイメージの徹底比較

| 分類 | 代表的なイメージ | パッケージマネージャ | シェル | CVEの傾向 | メリット | デメリット・注意点 |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| **① フルOS** | `ubuntu:24.04`<br/>`debian:bookworm-slim`<br/>`al2023:latest` | あり (`apt`, `dnf`) | あり (`bash`, `sh`) | **多** (数十〜数百件) | ライブラリ互換性が高く、デバッグやトラブルシュートが容易 | イメージサイズが巨大（数百MB〜GB）。不要なツールが攻撃者の足場になる |
| **② 軽量Linux** | `alpine:3.20` | あり (`apk`) | あり (`sh`, busybox) | **中〜少** (数件〜十数件) | 軽量（~5MB）。手軽にサイズを削減できる | **musl libc 採用による互換性問題**。DNS名前解決の挙動差やC拡張ライブラリのビルド失敗に注意 |
| **③ Distroless** | `gcr.io/distroless/static`<br/>`cgr.dev/chainguard/...` | **なし** | **なし** | **極小** (0〜数件) | **シェルもパッケージマネージャも皆無**。攻撃者がコマンドを実行・ツール導入できない | `docker exec` でコンテナに入れない（Ephemeral Containerの利用が必須） |
| **④ Scratch** | `scratch` | **なし** | **なし** | **ゼロ** | 完全な空イメージ。究極の最小化（バイナリ1ファイルのみ） | 静的リンク必須。CAルート証明書やタイムゾーンデータの自前コピーが必要 |

### 2.2. プログラミング言語・用途別の選定推奨マトリクス

```mermaid
flowchart TD
    Start["ベースイメージ選定開始"] --> Q1{"静的バイナリを生成できる言語か？ (Go, Rust, C++)"}
    
    Q1 -- Yes --> Q2{"外部ライブラリ依存 (glibc等) があるか？"}
    Q2 -- No (完全静的リンク) --> OptScratch["最優先: scratch または distroless/static:nonroot"]
    Q2 -- Yes --> OptDistrolessBase["推奨: distroless/base:nonroot または chainguard"]
    
    Q1 -- No (ランタイム必要) --> Q3{"ランタイム種別 (Java, Node.js, Python)"}
    Q3 -- Java または Node --> OptDistrolessLang["推奨: distroless/java, nodejs または chainguard"]
    Q3 -- Python または Ruby --> Q4{"C拡張モジュールや複雑な依存が多いか？"}
    Q4 -- Yes --> OptSlim["推奨: debian-slim / AL2023-minimal (マルチステージビルド)"]
    Q4 -- No --> OptDistrolessPy["推奨: distroless/python3 または chainguard-python"]
```

### 2.3. ベースイメージ取得元の信頼性基準
* **Docker Hub の個人リポジトリ（未認証イメージ）は絶対に使用しない**:
  バックドアやクリプトマイナーが埋め込まれているリスクがあります。
* **Docker Official Images または検証済みパブリッシャー（Verified Publisher）のみを採用する**:
* **クラウドプロバイダ管理のミラー/ベースイメージを活用する**:
  AWS ECR Public（`public.ecr.aws/amazonlinux/...`）や Google Artifact Registry（`gcr.io/distroless/...`）など、SLAと検証体制が明確なレジストリを利用します。

---

## 3. Dockerfile ハードニングの鉄則

セキュアなイメージを構築するために、Dockerfile に適用すべき必須原則です。

### 3.1. SHA256 ダイジェスト固定（Digest Pinning）
タグ（`:latest` や `:1.23`）は **可変（Mutable）** です。攻撃者によるタグの差し替え攻撃（Tag Mutating Attack）や、意図しないライブラリ更新による予期せぬ障害を防ぐため、**SHA256ダイジェスト**でピン留めします。

```dockerfile
# ❌ BAD: 可変タグ指定（タグが改ざんされたり更新されるリスク）
FROM golang:1.23-alpine

# ✅ GOOD: 不変ダイジェストによる完全ピン留め
FROM golang:1.23.0-alpine3.20@sha256:405f694e923e51a66a12b23a9d20c5c0d5cb2e32f7a4e69a0b0d343469e382d3 AS builder
```

### 3.2. マルチステージビルドによる「ビルド環境」と「実行環境」の完全分離
コンパイラ（`gcc`, `go`, `javac`）、SDK、中間ファイル、秘密情報を実行環境に持ち込んではいけません。

以下は本リポジトリの [`Dockerfile.hardened`](file:///Users/hasegawa/Public/workspace/github/terraform/security-architecture/05_container_hardening/Dockerfile.hardened) をベースにした、本番環境向けの実装例です：

```dockerfile
# ==============================================================================
# 本番向け堅牢化 Dockerfile の実装例 (Go言語の場合)
# ==============================================================================

# --- Stage 1: ビルド環境 (SDK・ビルドツールを含む) ---
FROM golang:1.23.0-alpine3.20@sha256:405f694e923e51a66a12b23a9d20c5c0d5cb2e32f7a4e69a0b0d343469e382d3 AS builder
WORKDIR /build

# 依存関係のチェックサム検証 (go.sum の真正性確認)
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .

# 静的バイナリの生成（CGO無効化、デバッグシンボル・パス情報の削除）
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -trimpath \
    -ldflags="-s -w -extldflags '-static'" \
    -o /build/server .

# 最小限の非rootユーザー定義を作成 (UID: 65532, シェルログイン不可)
RUN echo "appuser:x:65532:65532:appuser:/:/sbin/nologin" > /build/passwd.minimal

# --- Stage 2: 実行環境 (Distroless: シェルなし・パッケージマネージャなし) ---
FROM gcr.io/distroless/static:nonroot@sha256:6ec5aa99dc33c56d5b79dc1a68d6a14fc66367ccd8581314f324c7250f2b861a

WORKDIR /app

# CA証明書と最小限のユーザー情報のみを転送
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /build/passwd.minimal /etc/passwd

# 静的バイナリのみ配置（所有者を非rootに設定）
COPY --from=builder --chown=65532:65532 /build/server /app/server

# 非rootユーザーでの実行を強制
USER 65532:65532

EXPOSE 8080
ENTRYPOINT ["/app/server"]
```

### 3.3. 非root実行の徹底（Non-Root Execution）
コンテナ内のプロセスが `root (UID 0)` で動作している場合、コンテナエスケープが発生した際に**ホストOS上でも直接 root 権限を掌握**されてしまいます。

* **UID 10000 以上の非特権ユーザー** または Distroless 標準の `nonroot (UID 65532)` を明示的に指定します。
* `/etc/passwd` 内でログインシェルを `/sbin/nologin` または `/bin/false` に設定し、シェルへのログインを無効化します。

### 3.4. シークレット（秘密情報）の漏洩防止
* **`.dockerignore` の完全適用**: `.git`, `.env`, `*.pem`, `credentials` 等をビルドコンテキストから除外。
* **BuildKit シークレットマウントの活用**:
  ビルド時にプライベートリポジトリやトークンが必要な場合は、`ENV` や `ARG` に渡さず、`RUN --mount=type=secret` を使用してイメージレイヤに履歴を残さないようにします。

```dockerfile
# ✅ GOOD: シークレットが最終イメージのレイヤに残らない
RUN --mount=type=secret,id=github_token \
    GITHUB_TOKEN=$(cat /run/secrets/github_token) \
    git clone https://${GITHUB_TOKEN}@github.com/org/private-repo.git
```

---

## 4. コンテナ実行時（ランタイム）のセキュリティ設定

どんなに堅牢にビルドされたイメージであっても、実行環境（Docker / Kubernetes）の設定が甘ければ意味がありません。

```mermaid
flowchart TD
    subgraph ContainerRuntime["ランタイム保護の4大防壁"]
        R1["1. Read-Only ルートファイルシステム: マルウェア設置・設定改ざんの物理的遮断"]
        R2["2. Linux Capabilities 全ドロップ: 不要な特権システムコールを遮断"]
        R3["3. 非特権・特権昇格防止: allowPrivilegeEscalation=false, privileged=false"]
        R4["4. Seccomp / AppArmor: RuntimeDefault プロファイルで危険なカーネル呼出を制限"]
    end
```

### 4.1. Kubernetes でのセキュアな Pod マニフェスト (`securityContext`)

本番環境で適用すべき `SecurityContext` の標準構成です（本リポジトリの [`pod-security.yaml`](file:///Users/hasegawa/Public/workspace/github/terraform/security-architecture/05_container_hardening/pod-security.yaml) より抜粋）：

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-backend-api
  namespace: production
spec:
  replicas: 3
  template:
    metadata:
      labels:
        app: backend-api
    spec:
      # Pod レベルのセキュリティ設定
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault  # デフォルトの seccomp プロファイルを適用

      containers:
        - name: app
          image: myregistry.azurecr.io/backend-api@sha256:6ec5aa99...
          
          # コンテナ レベルのセキュリティ設定
          securityContext:
            readOnlyRootFilesystem: true  # ルートFSへの書き込みを全面禁止
            allowPrivilegeEscalation: false # SUIDによる特権昇格を禁止
            privileged: false              # 特権モード禁止
            capabilities:
              drop:
                - ALL                     # すべての Linux Capabilities を剥奪

          # アプリケーションが書き込みを必要とする一時領域のみ tmpfs で提供
          volumeMounts:
            - name: tmp-volume
              mountPath: /tmp

      volumes:
        - name: tmp-volume
          emptyDir:
            medium: Memory
            sizeLimit: 64Mi
```

### なぜ `readOnlyRootFilesystem: true` が強力なのか？
WebアプリケーションにRCE（リモートコード実行）やファイルアップロード脆弱性が存在した場合でも、**攻撃者はコンテナ内に Webシェルや実行ファイルを保存できません**。インメモリの攻撃以外は即座にファイル書き込みエラーで失敗します。

---

## 5. サプライチェーンセキュリティ：CI/CDパイプラインへの組み込み

セキュリティを開発の後工程（運用）ではなく、CI/CD パイプライン内で自動検証する **「Shift-Left」** を実現します。

```mermaid
sequenceDiagram
    autonumber
    actor Dev as 開発者
    participant Git as GitHub (PR)
    participant CI as GitHub Actions CI
    participant Reg as Container Registry
    participant K8s as Kubernetes (Admission Controller)

    Dev->>Git: コード Push / PR 作成
    CI->>CI: ① Multi-Stage Dockerfile ビルド
    CI->>CI: ② 脆弱性スキャン (Trivy / Grype)
    Note over CI: High/Critical CVE 検出時はビルド中断！
    CI->>CI: ③ SBOM (ソフトウェア部品表) 生成 (Syft)
    CI->>CI: ④ イメージ署名 (Cosign / Sigstore)
    CI->>Reg: 署名付きイメージ & SBOM をプッシュ
    Reg-->>K8s: デプロイ要求
    K8s->>K8s: ⑤ アドミッション制御 (Kyverno / Gatekeeper)
    Note over K8s: 署名の真正性 & root実行ポリシーを検証
    K8s-->>Dev: 安全なPodのみ稼働開始
```

### 5.1. CI での脆弱性スキャン（Trivy）
ビルド時に自動でイメージをスキャンし、修正パッチが存在する高深刻度の脆弱性（High / Critical）があればパイプラインを失敗させます。

```yaml
- name: Scan image for vulnerabilities
  uses: aquasecurity/trivy-action@master
  with:
    image-ref: 'myapp:${{ github.sha }}'
    format: 'table'
    exit-code: '1'             # 脆弱性検知時にCIを異常終了させる
    ignore-unfixed: true       # 修正パッチのないものは除外（ノイズ低減）
    severity: 'CRITICAL,HIGH'
```

### 5.2. コンテナイメージ署名と検証（Cosign）
コンテナレジストリ内のイメージが「自社の正規CIパイプラインでビルドされたものか」を数学的に証明するため、**Cosign** で署名します。

```bash
# ビルド完了後に署名
cosign sign --yes --key env://COSIGN_PRIVATE_KEY myregistry/myapp@sha256:...
```

### 5.3. アドミッションコントローラによる強制（Kyverno / OPA Gatekeeper）
Kubernetesクラスタ側で、未署名のイメージや `privileged: true`、`runAsRoot` の Pod を**Admissionフェーズで物理的に拒絶（Reject）**します。

---

## 6. ランタイム監視：eBPFによる異常検知（Falco）

どれほど防御を固めても、ゼロデイ脆弱性や未知の脅威を100%防ぐことは不可能です。
カーネルレベルで動作する **Falco (eBPF)** を導入し、コンテナ内の不審な挙動をミリ秒で検知・隔離します。

### 検知すべき典型的な異常シナリオ
1. **本番コンテナ内で予期せぬシェル（`/bin/sh`, `/bin/bash`）が起動された**
2. **システムディレクトリ（`/bin`, `/sbin`, `/etc`）への書き込みが発生した**
3. **既知のマイニングプールや Tor ノードへのアウトバウンド通信が発生した**
4. **機密ファイル（`/etc/shadow`, Kubernetes Service Account Token）への読み取り試行**

```mermaid
flowchart LR
    E["異常発生: コンテナ内で bash 起動"] --> F["Falco (eBPF カーネル監視)"]
    F -->|Alert 通知| S["FalcoSidekick"]
    S -->|即時隔離| K["Kubernetes API (Pod ネットワーク遮断 / 削除)"]
    S -->|通知| M["Slack / SIEM / SOAR"]
```

---

## 7. コンテナ運用セキュリティ 実践チェックリスト（保存版）

実案件のリリース前や運用レビューでそのまま使えるチェックリストです。

### 【フェーズ 1: イメージ選定とDockerfile】
- [ ] **ベースイメージ**: 必要最小限のイメージ（Distroless / Scratch / Slim）を選択しているか？
- [ ] **ダイジェスト固定**: 全ての `FROM` 句で SHA256 ダイジェスト（`@sha256:...`）を指定しているか？
- [ ] **マルチステージ**: ビルドツール（コンパイラ・ヘッダ等）が本番イメージから完全に排除されているか？
- [ ] **非rootユーザー**: `USER` 句で非root（UID >= 10000 または 65532）を指定しているか？
- [ ] **シェル・ツール排除**: 本番イメージ内に `curl`, `wget`, `nc`, `bash` などの足場ツールが残っていないか？
- [ ] **シークレット**: APIキーやパスワードが Dockerfile やビルドレイヤに焼き込まれていないか？

### 【フェーズ 2: CI/CD & サプライチェーン】
- [ ] **CI スキャン**: PRおよびコミット時に Trivy 等で Critical/High CVE を検知し遮断しているか？
- [ ] **SBOM 管理**: ビルド時に Syft 等で SBOM を生成・保管しているか？
- [ ] **イメージ署名**: ビルドされたイメージに Cosign 等で署名を行っているか？

### 【フェーズ 3: ランタイム（Kubernetes / ECS）】
- [ ] **読み取り専用FS**: `readOnlyRootFilesystem: true` が有効になっているか？（書き込みは tmpfs のみか？）
- [ ] **Capabilities**: `capabilities.drop: ["ALL"]` を設定しているか？
- [ ] **特権禁止**: `privileged: false` および `allowPrivilegeEscalation: false` が設定されているか？
- [ ] **ホスト共有禁止**: `hostNetwork`, `hostPID`, `hostIPC` が `false` になっているか？
- [ ] **Seccomp**: `seccompProfile.type: RuntimeDefault` が設定されているか？
- [ ] **デプロイ前検査**: 未署名イメージや危険なマニフェストを Kyverno / OPA で拒否しているか？
- [ ] **ランタイム監視**: Falco 等でシェルの不正起動や異常通信をリアルタイム検知できるか？

---

## 8. まとめ

コンテナセキュリティは、「何かひとつのツールを入れれば解決する」ものではありません。

1. **小さく作る（Distroless / Scratch と SHA256 ピン留め）**
2. **権限を奪う（非root実行、ReadOnlyRootFS、Capabilities Drop）**
3. **改ざんを防ぐ（CIスキャン、SBOM、Cosign署名）**
4. **逃さず監視する（FalcoによるeBPFランタイム検知）**

この4つの階層を組み合わせた**多層防御（Defense in Depth）**を徹底することで、万が一アプリに未知の脆弱性があった場合でも、被害を最小限に封じ込めることができます。

本ガイドのコードやマニフェスト例は、本リポジトリの [`security-architecture/05_container_hardening/`](file:///Users/hasegawa/Public/workspace/github/terraform/security-architecture/05_container_hardening) にも実装テンプレートとして格納されています。ぜひ安全なコンテナ基盤づくりの参考にしてください。
