# gcptest: Cloud Run Jobs + Cloud Logging 検証ツール

`github.com/taomics/go-pkg/log` の出力が Cloud Run 上で Cloud Logging にどうパースされるかを実環境で検証するためのツールです。

## 検証する項目

1. `log.Log(&log.Entry{...})` の全 9 種類の `Severity`（`DEFAULT` 〜 `EMERGENCY`）が、`stderr` 出力でも Cloud Logging のトップレベル `severity` として認識されるか
2. `log.Entry.Labels`（JSON キー `"labels"`）と、比較用の `"logging.googleapis.com/labels"` で Cloud Logging の格納先（トップレベル `labels` vs `jsonPayload.labels`）がどう違うか
3. `EnableStructuredLogging(true)` 時の `Println` / `Printf` / `Errorln` / `Errorf` が `jsonPayload` かつ期待通りの `severity`（`INFO` / `ERROR`）になるか
4. `EnableStructuredLogging(false)` 時のプレーンテキスト出力（`Lshortfile` 付き）が `textPayload` になるか
5. `MaskEmail` / `MaskIPAddress` のマスク結果
6. `log.Entry.StackTrace` による Cloud Error Reporting への自動取り込みとエラーグループ化（Cloud Logging での `stack_trace` 保持および Error Reporting `groupStats` API でのグループ検出）

※ `Fatalln` / `Fatalf` は `os.Exit(1)` で Job 自体を失敗させるため、この検証バイナリでは実行していません。

## 実行方法

`gcptest/` ディレクトリから `make` で実行します。

```sh
make PROJECT_ID=<YOUR_GCP_PROJECT_ID>
```

### ターゲット

* `make`（`deploy` → `run` → `verify` を一括実行）
* `make deploy`: Cloud Run Job のビルド＆デプロイ
* `make run`: Cloud Run Job の実行（完了待機）
* `make verify`: 最新実行のログを Cloud Logging から取得して検証
* `make cleanup`: Cloud Run Job を削除

### 主な変数

* `PROJECT_ID`: GCP プロジェクト ID（必須）
* `REGION`: リージョン（デフォルト: `asia-northeast1`）
* `JOB_NAME`: Cloud Run Job 名（デフォルト: `go-pkg-log-gcptest`）
* `AR_REPO`: Artifact Registry のリポジトリ名（デフォルト: `cloud-run-source-deploy`）
* `OUT_JSON`: 指定した場合、`gcloud logging read --format=json` の生出力を保存

```sh
# 既存 Job を再実行して生 JSON を保存しつつ検証
make run verify PROJECT_ID=<YOUR_GCP_PROJECT_ID> OUT_JSON=/tmp/cloud_logging.json

# 後片付け
make cleanup PROJECT_ID=<YOUR_GCP_PROJECT_ID>
```
