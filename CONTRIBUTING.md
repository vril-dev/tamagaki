# Contributing

## コミットの決まり

- コミットの作成者（author）とコミッター（committer）は、メンテナーのgit設定の名前とメールアドレスに揃えます。
- コミットメッセージ、PRのタイトルと本文、ブランチ名には、`Co-Authored-By` などの共同作成者の行、「Generated with」のようなツールの署名行、支援ツールの名前を入れません。
- 鍵、トークン、パスワードなどの秘密情報はコミットしません。

これらはpush前フックとPRのチェックで機械的に確かめます。

## push前フックの有効化

クローンごとに一度だけ実行します。

```sh
sh scripts/install-hooks.sh
```

`core.hooksPath` が `scripts/git-hooks` になり、push のたびに次を確かめます。

- 送るコミットの作成者・コミッターが、このクローンの `git config user.name` / `user.email`（`guard.name` / `guard.email` があればそちら）と一致するか
- コミットメッセージとブランチ名に、禁止している語や署名行がないか
- ローカルの禁止語リストがあれば、その語がメッセージ、ファイル名、追加した行にないか
- [gitleaks](https://github.com/gitleaks/gitleaks) が入っていれば、秘密情報らしい文字列がないか

ローカルの禁止語リストは、既定では `${XDG_CONFIG_HOME:-~/.config}/git-guard/denylist` に置きます（1行に1語、`#` で始まる行はコメント）。別の場所に置くときは `git config guard.denylist <path>` で指定します。このリストはリポジトリには入れません。

## PRのチェック

`.github/workflows/commit-guard.yml` が、PRのすべてのコミットと、PRのタイトル、本文、ブランチ名を同じ基準で確かめ、gitleaksで秘密情報を探します。

- 許可する作成者は、リポジトリ変数 `ALLOWED_AUTHOR_NAME` と `ALLOWED_AUTHOR_EMAIL` から読みます（未設定ならチェックは失敗します）
- 禁止語リストは、リポジトリのシークレット `DENYLIST` から読みます（未設定なら警告を出して、その項目だけ飛ばします）
- Dependabot のPRは対象外です

チェックの中身を変えたいときは `scripts/guard/` を直し、`sh scripts/guard/test-guard.sh` でテストを通してください。
