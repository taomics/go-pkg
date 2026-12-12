# OIDC for Go

OpenID Connect Discovery 1.0 の `ProviderMetadata` 定義・検証、および ID Token の署名検証・クレーム検証を行う Go パッケージです。

- OpenID Connect Discovery 1.0 Provider Metadata: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
- Azure AD B2C Tokens Overview: https://learn.microsoft.com/en-us/azure/active-directory-b2c/tokens-overview
- Sign in with Apple: https://developer.apple.com/documentation/sign_in_with_apple

## インストール

```sh
go get github.com/taomics/go-pkg/oidc
```

Go 1.27 以上が必要です。

## 使い方

`NewVerifier` で許可するプロバイダと Audience（Client ID）を登録し、`Parse` で ID Token を検証します。
バックグラウンドの JWKS 自動更新ワーカーを解放するため、不要になったタイミングで `Shutdown` を呼び出してください。

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/taomics/go-pkg/oidc"
)

func main() {
	ctx := context.Background()

	v, err := oidc.NewVerifier(ctx,
		oidc.WithGoogle("your-google-client-id"),
		oidc.WithApple("your-apple-client-id"),
		oidc.WithAzureADB2C("your-b2c-tenant", "your-b2c-client-id"),
		// 共通認証局 (https://login.microsoftonline.com/common) を使う場合は tenant に "common" を明示指定
		// oidc.WithAzureADB2C("common", "your-client-id"),
		// 任意の OIDC プロバイダを追加する場合
		// oidc.WithProvider("https://issuer.example.com/.well-known/openid-configuration", "your-client-id"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = v.Shutdown(ctx) }()

	token, err := v.Parse(ctx, []byte(rawIDToken))
	if err != nil {
		log.Fatal(err)
	}

	email, err := oidc.Email(token)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("email:", email)
}
```

## オプション

- `WithGoogle(audiences ...string)`: Google (`https://accounts.google.com`) を許可プロバイダとして登録します。
- `WithApple(audiences ...string)`: Apple (`https://appleid.apple.com`) を許可プロバイダとして登録します。
- `WithAzureADB2C(tenant string, audiences ...string)`: Azure AD B2C テナント（または共通認証局 `"common"` / `"organizations"` / `"consumers"`）を登録します（空文字は設定エラーになります）。
  - 個別テナント指定時はトークンの `tfp` / `acr` クレームからポリシー別 Discovery URI を組み立てます。
  - 共通認証局指定時はメタデータの `{tenantid}` プレースホルダをトークンの `tid`（UUID）で展開して `iss` と照合します。
- `WithProvider(cfgURI string, audiences ...string)`: 任意の HTTPS Discovery URI を持つ OIDC プロバイダを登録します。
- `WithHTTPClient(client *http.Client)`: メタデータおよび JWKS 取得に使う HTTP クライアントを指定します（カスタム `CheckRedirect` 設定時も含め HTTPS のみに制限、`Timeout` 未設定時はデフォルト 10 秒を適用）。

## セキュリティ仕様

- **Audience 検証必須・Provider 分離**: 全プロバイダで 1 つ以上の Audience 指定が必須です。未登録の Issuer や、別プロバイダ向け Audience のトークンは拒否されます。
- **HTTPS 強制**: Discovery URI、`ProviderMetadata.Valid()` のエンドポイント URL、`jwks_uri`、HTTP リダイレクト先はすべて `https` スキームを強制します。
- **署名アルゴリズム・鍵制限**: 単一署名の非対称アルゴリズム（RS/PS/ES/EdDSA および耐量子署名 ML-DSA-44/65/87）かつプロバイダの `id_token_signing_alg_values_supported` に含まれるアルゴリズムのみを許可し、JWKS 内の対称鍵（`kty: "oct"`）、署名用以外の鍵、未対応の未知 `kty` を除外します（未知 `kty` が既知鍵と混在していても認証を継続できます）。
- **メールアドレス抽出 (`Email`)**:
  - Google / Apple は `email` クレーム、Azure AD B2C は `preferred_username` / `emails` から抽出します。
  - RFC 5322 表示名付き形式（例: `Admin <user@example.com>`）や前後空白を拒否し、元の文字列を変換せずそのまま返します（`email_verified` の検証や大文字小文字の正規化は呼び出し側アプリケーションで行ってください）。

## テスト・Lint

```sh
# オフライン単体テスト
make test-unit

# Lint
make lint

# 実ネットワーク結合テスト（要インターネット接続・環境変数）
RUN_LIVE_TESTS=1 make test
```
