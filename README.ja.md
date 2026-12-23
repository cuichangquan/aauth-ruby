# AAuth Ruby

[English](README.md) · [変更履歴](CHANGELOG.md) · [開発ロードマップ](https://github.com/cuichangquan/aauth-ruby/blob/main/ROADMAP.md)

[Agent Auth（AAuth）](https://openid.net/wg/aauth/)の署名付きリクエストを
RubyのAPIで検証する独立SDKです。**Gemはエージェントの身元を確認し、
操作を許可するかはアプリが判断します。**

**公開状況：** [v0.9.0](https://rubygems.org/gems/aauth/versions/0.9.0)を公開し、配布物が検証済みビルドと一致することを確認しました。v0.10.0は未公開です。
Gemに同梱されるREADMEはビルド時点の公開状況を示します。現在の状況は[リリース一覧](https://github.com/cuichangquan/aauth-ruby/releases)で確認してください。

## Federated Authorization Access

Person Serverから、事前に信頼先として設定したAccess Serverへ認可を委譲できます。
[導入ガイド](docs/FEDERATED_AUTHORIZATION_ACCESS.md)と[4者間Dockerデモ](examples/federated_authorization/README.md)を参照してください。
既存の3者間APIは変更していません。[公開v0.7.0と外部Person Serverの検証](research/hosted_ps_070/README.md)は、
3者間の読み取りに限ります。[公開v0.8.0の外部4者間検証](https://github.com/cuichangquan/aauth-ruby/tree/main/research/hosted_federation_080)では合成データの読み取りと即時発行を確認しました。
承認待ち・Resource側の保留は外部では未検証です。v0.9.0では[明示的に有効化した場合](docs/FEDERATED_AUTHORIZATION_ACCESS.md#deferred-resource-delivery-v090)に元のPOSTを再送せず、署名付きGETで結果を取得できます。

## PS Authorization Access

信頼済みのPerson Serverが発行した認可を、署名付きHTTPS GET・JSON POSTで検証します。
注文の所有者や操作の可否はアプリが判断します。
[日英の組み込みガイド](docs/PS_AUTHORIZATION_ACCESS.md)と
[RailsのDockerデモ](examples/ps_authorization_rails/README.md)を参照してください。

## Person Identity Access

信頼済みのPerson Serverが、このAPI向けに示した人物識別子を検証します。
アカウントへの紐付けと操作の許可はアプリで判断してください。
[導入ガイド](docs/PERSON_IDENTITY_ACCESS.md)と
[DockerのRails会員特典デモ](examples/person_identity_rails/README.md)を参照してください。
既存APIやResource-Managedセッションとは独立した、明示的に使う機能です。

## Resource-Managed Access

Resource側のポリシーで許可するか、ログイン済みの利用者に操作の承認を求めます。
発行されたセッションは、Agentが同じ鍵で署名した後続リクエストでのみ使えます。
[RailsのHTTPS注文参照デモ](examples/resource_managed_rails/README.md)と
[組み込み手順](docs/RESOURCE_MANAGED_ACCESS.md)を参照してください。
[仕様の対応範囲と安全性の設計](docs/V0_5_0_RESOURCE_MANAGED_ACCESS.md)、
[Goとの独立した相互運用手順](research/resource_managed_wire/README.md)も掲載しています。

## Dockerで試す

DockerとComposeが使える環境で、このリポジトリのルートから
[RubyGemsの公開版](https://rubygems.org/gems/aauth/versions/0.9.0)を試せます。

```sh
AAUTH_INSTALL_SOURCE=rubygems docker compose -f examples/price_lookup/compose.yml run --build --rm demo
```

リポジトリのコードはビルドせず、公開Gemをインストールして、実行ごとに生成するテスト鍵と模擬の
発行者データでGET 5ケースと、Python・Goで作成した固定のPOST 4ケースを確認します。[サンプル](examples/price_lookup/demo.rb)は
HTTPステータスを返すアプリ処理を同じプロセス内で検証します。実行時のネットワーク接続、ポート公開、
ホストへのRuby導入は不要です。**注文や決済は行いません。**

| お茶の価格照会 | 期待する結果 |
| --- | --- |
| 許可済みエージェントが3袋で署名 | 200、1,500円 |
| 再署名せずに数量を4袋へ変更 | 401、署名検証失敗 |
| 許可済みエージェントが4袋で再署名 | 200、2,000円 |
| 署名は有効だがアプリで許可されていない | 403 |
| 資格情報を送っていない初回照会 | 401、`AAuth-Requirement: requirement=agent-token` |

結果が異なれば終了コードは0以外になります。開発中の候補版を試すには
`AAUTH_INSTALL_SOURCE=rubygems` を外します。検証結果は
[リリースノート](https://github.com/cuichangquan/aauth-ruby/releases/tag/v0.9.0)で確認できます。

## Railsで試す

[価格照会のRailsサンプル](https://github.com/cuichangquan/aauth-ruby/tree/main/examples/rails)では、
署名付きGETをローカルHTTPSで受け取り、Rails側で閲覧権限を確認します。
POSTの例では、PostgreSQLを共有する2つのプロセスで同じ署名付きリクエストを1回だけ受理します。
[A2A連携例](https://github.com/cuichangquan/aauth-ruby/tree/main/examples/rails#signed-a2a-task)では、
お茶の数量を聞き返してから同じTaskで価格を返します。
Gem本体にRails依存はありません。Docker Composeが使える環境で、リポジトリのルートから
次のコマンドを実行すると、GET・POST・A2Aの順に確認し、検証用DBを終了時に削除します。

```sh
sh examples/rails/run.sh
```

`aauth 0.9.0` をインストール済みなら、リポジトリを取得せずに
[同梱のサンプル](examples/rails/README.md)を実行できます。Gem内のDockerfileは公開準備時点のv0.8.0が既定なので、次のようにv0.9.0を明示してください。

```sh
root="$(ruby -e 'puts Gem::Specification.find_by_name("aauth", "= 0.9.0").full_gem_path')"
AAUTH_RAILS_VERSION=0.9.0 sh "$root/examples/rails/run.sh"
```

## 署名を生成する

v0.3.0から利用できる `AAuth::Signer` は、
外部発行済みAgent TokenとEd25519鍵を使ってGET・JSON POSTに署名します。
送信する原文とヘッダーを返し、トークン発行、HTTP通信、アプリの認可は行いません。
[署名ガイド](docs/SIGNING.md)と[ローカルHTTPSのDockerデモ](examples/signed_requests/README.md)を参照してください。

## RubyのAPIに組み込む

MRI Ruby 3.4または4.0、RubyGems 3.5.3以上、Ed25519対応のOpenSSLが必要です。公開版を使うにはGemfileに
`gem "aauth", "= 0.9.0"` を追加し、`bundle install` を実行してください。
[英語READMEのコード例](README.md#add-verification-to-a-ruby-api)では
`AAuth::Verifier` の入力と結果の使い方を確認できます。

発行者は、アプリがエージェントの身元の証明を任せられる相手だけを登録します。
信頼設定ごとに同じ検証器を使い続けます。キャッシュと更新間隔の制御は他の検証器やプロセスとは共有されません。
アプリに設定した正規のauthorityと、受信したパス・クエリの原文を使います。
デコードや並べ替えで、クエリの順序・重複・エンコードを変えないでください。
検証成功時のみ発行者とエージェントIDを返します。失敗時はエラーと該当する
応答ヘッダーを返し、身元は返しません。発行者の鍵を一時的に取得できない場合も操作は許可せず、
無効な資格情報とは別に扱えます。HTTP応答と操作の許可はアプリが決めます。

| 結果 | アプリ側の応答例 |
| --- | --- |
| `:challenge`、`:invalid_signature` | 401。結果に応答ヘッダーがあれば添付 |
| `:unsupported_request` | 対象外の入力を拒否。身元は返りません |
| `:key_unavailable` | 操作を許可せず、一時的な障害として503などを返す |
| 身元確認済みだがアプリが拒否 | 403。署名エラーや方式の案内は返さない |

## v0.2.0のPOST

v0.2.0では、明示的に設定したときだけ
サイズ制限付きJSONのPOSTを検証します。署名対象の `Content-Digest` と
`Content-Type`、共有ストアによる再送判定のすべてに通った場合だけ、検証済みの
本文を返します。既存GETのAPIは変わらず、アプリの認可は別です。

設定と信頼済み受信基盤の条件は[POST導入ガイド](docs/POST_INTEGRATION.md)を参照してください。
Dockerコマンドの `AAUTH_INSTALL_SOURCE=rubygems` を外すと、手元の候補Gemで
GETとPython・Goの署名付きPOSTを検証できます。Gemの公開や実発行者への接続は行いません。

## 公開版の範囲

- [AAuth Protocol 1.0 draft 00](https://openid.net/specs/aauth-protocol-1_0-00.html) と
  [OpenID Signature Keys 1.0 draft 00](https://openid.net/specs/openid-signature-keys-1_0-00.html)
  の Agent Identity Accessを受けるAPI側。本文なしGET、明示的に有効化したJSONのPOST、Ed25519、信頼済みHTTPS発行者に限定します。
- GETのHTTP署名の対象は `@method`、`@authority`、`@path`、`@query`、`signature-key` です。
  各対象へのパラメータ指定は未対応で、クエリがあるときは `@query` の署名が必須です。
- HTTP署名に `keyid` を付ける場合は、検証済みの確認用JWKの `kid` と一致させます。HTTP署名の `alg` はアルゴリズムの選択に使いません。
- 標準の鍵取得はHTTPSの接続先を検査し、検査した公開IPへ接続しながらTLSのホスト名を照合します。リダイレクトには従いません。`transport:` で差し替えると、この保護も置き換わります。実環境では同じ制限を守る信頼済みコードだけを指定してください。JWKSの取得は検証器ごとに発行者につき1分に1回までです。キャッシュ不可や短い有効期間の指定によって、一時的に鍵を取得できないことがあります。
- HTTP署名の鮮度とAgent Tokenの有効期限は別の検査です。GETは鮮度の範囲内での
  再送を検出しません。POSTは設定した共有ストアで再送を検出します。`revoked:` を設定すれば、アプリが把握している失効済み
  トークンを発行者とトークンIDで拒否できます。組み込みの失効フィードはなく、
  鍵の変更はキャッシュ更新時に反映されます。
- 人の身元確認・委任、ES256、A2A・AP2連携、仕様全体への準拠は対象外です。
  価格照会の身元確認は、購入や決済の承認ではありません。
- アプリやプロキシのログに生のトークンや署名ヘッダーを残さないでください。
  Docker例の発行者は模擬です。[Phase 1のPython検証](https://github.com/cuichangquan/aauth-ruby/tree/main/research/phase1)は旧草案と
  draft 00の共通範囲に限られます。

## 外部実装との相互運用性

[v0.4.0の検証記録](https://github.com/cuichangquan/aauth-ruby/blob/main/research/external_040/README.md)に、Sidecatの
公開環境でのToken発行とRust・Go APIへの署名付きGET、ローカルの
Ruby・Python・GoでのGET／POSTの結果を分けて記載しています。
再現手順と未検証の範囲も確認できます。
