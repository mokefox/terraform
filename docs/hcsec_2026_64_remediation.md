# HCSEC-2026-64 (HashiCorp GitHub リポジトリ侵害) 対応レポート

- **参照アドバイザリ / 記事**: [GMO Flatt Security Blog - HashiCorp GitHub リポジトリ群へのソフトウェアサプライチェーン攻撃の概要と対応指針](https://blog.flatt.tech/entry/hashicorp_repo_compromise) / HashiCorp Advisory `HCSEC-2026-64`
- **発生日**: 2026年12月5日 (UTC) / 公式アドバイザリ公開: 2026年12月7日 (UTC)

## 1. 脅威モデルとこのリポジトリへの影響

HashiCorp の自動化用 Bot アカウント侵害および CI 環境からの機密情報窃取（リリース署名鍵 `HC_RELEASES_KEY_PROD` / `HC_RELEASES_KEY_STAGING`、Terraform Registry 同期トークン等）に伴い、**侵害された正規鍵で署名された将来の不正リリースを自動取得してしまうサプライチェーンリスク**に対処しました。

```mermaid
flowchart TD
    Risk["HCSEC-2026-64 リスク: 盗まれた署名鍵による不正リリース配信"]
    Pin["1. Provider バージョン厳密固定 (= X.Y.Z / <= 上限)"]
    Lock["2. .terraform.lock.hcl 完備 & h1/zh ハッシュ検証"]
    CI["3. CI バイナリ SHA-256 検証 & -lockfile=readonly"]
    OPA["4. OPA / Rego & Pre-Apply Gate 自動遮断"]

    Risk --> Pin
    Risk --> Lock
    Risk --> CI
    Risk --> OPA
```

## 2. 実施した対策一覧

1. **Provider バージョン制約の厳密固定 (`~>` 排除)**
   - ルート / スタンドアロン構成の `required_providers` を既存の検証済みロックバージョンに完全固定 (`= 6.49.0`, `= 3.9.1`, `= 5.100.0`, `= 2.8.1`) し、対応する `.terraform.lock.hcl` の `constraints` を整合させました。
   - テストや親スタックから参照される子モジュール (`aws/stacks/application`, `aws/modules/backup`, `database`, `fis`, `network`) には、インシデント前バージョンを超えない明示的上限 (`<= 6.49.0`, `<= 3.9.1`) を設定しました。
2. **欠落していたロックファイルの補完**
   - `security-architecture/08_soar_incident_response/.terraform.lock.hcl` を追加し、事前検証済みの `hashicorp/aws` `5.100.0` (`h1:` / `zh:`) ハッシュを固定しました。
3. **CI/CD バイナリダウンロードと `terraform init` のハードニング**
   - `.github/workflows/aws-emulator-terraform-ci.yml`: `terraform_1.17.1_linux_amd64.zip`（2026年10月28日リリース）のダウンロード後に公式 SHA-256 チェックサム (`4638628058e71a55212b1c563712eac03b902128f40740f3dc8174df12135061`) を `sha256sum -c` で検証するよう修正しました。
   - `examples/aws_emulator_poc/scripts/test_lifecycle.sh` および `scripts/tf_safe_apply.sh`: `terraform init` に `-lockfile=readonly` を強制しました。
4. **OPA (`policy/supply_chain.rego`) と Gate による継続的防止**
   - `policy/supply_chain.rego` を更新し、全プロバイダで `~>` および上限なし `>=`・制約未指定を拒否するようにしました。
   - `scripts/verify_terraform_supply_chain.py` を新規作成し、`scripts/pre_apply_gate.sh` (Gate 5/5) と `.github/workflows/ci.yml` に組み込みました。

## 3. 検証コマンド

```bash
python3 scripts/verify_terraform_supply_chain.py --target-dir . --exit-code
python3 -m unittest discover -s tests/ -v
conftest test --rego-version v0 --all-namespaces --policy policy policy/encrypted_resources.json
```
