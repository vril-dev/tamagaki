# Buildrootによるイメージ

`buildroot/` は、Buildrootの外部ツリー（br2-external）です。tamagakidを組み込んだLinuxイメージを作ります。

0.1.0で用意しているのは、QEMUのaarch64仮想機（`virt`）向けの構成だけです。実機を使わずに、起動からフィルタの取り付け、遮断までを通しで確かめるためのものです。パーティション構成、更新（OTA）、改ざん検知はまだ入っていません。

## 構成

| 項目 | 内容 |
|---|---|
| Buildroot | 2025.02.x（LTS）。CIは2025.02.21で確かめている |
| カーネル | Linux 6.18 LTS（6.18.68）。Buildroot付属のQEMU用設定に、`buildroot/board/tamagaki/linux.fragment` を重ねる |
| ツールチェーン | Bootlinのビルド済みツールチェーン（aarch64、musl） |
| Go | Buildrootのビルド済みhost Go |
| ルートファイルシステム | ext4、128MB |

カーネルに足している主な設定は、BPFとそのJIT、BTF（CO-RE用。ビルド時にpaholeを使う）、TCのフック、netfilter（conntrack、nftables）、AF_PACKETです。

## ファイル

| パス | 内容 |
|---|---|
| `buildroot/configs/tamagaki_qemu_aarch64_defconfig` | QEMU aarch64向けの構成 |
| `buildroot/board/tamagaki/linux.fragment` | どのボードでも足すカーネル設定 |
| `buildroot/board/qemu-aarch64/readme.txt` | QEMUでの起動方法 |
| `buildroot/package/tamagakid/` | tamagakidのパッケージと起動スクリプト `S50tamagakid` |
| `buildroot/test/` | CIで使う起動時の自己テスト |

## ビルド

Buildroot 2025.02.xを取得し、出力先はこのリポジトリの外に置きます（tamagakidのパッケージはリポジトリ全体をビルド元として使うため）。

```sh
git clone --branch 2025.02.21 https://github.com/buildroot/buildroot
make -C buildroot BR2_EXTERNAL=$PWD/tamagaki/buildroot O=$PWD/output \
    tamagaki_qemu_aarch64_defconfig
make -C output
```

ビルド中にネットワークからソース、ツールチェーン、Goのモジュールを取得します。

## 起動

```sh
qemu-system-aarch64 -M virt -cpu cortex-a53 -smp 2 -m 512 -nographic \
    -kernel output/images/Image \
    -append "rootwait root=/dev/vda console=ttyAMA0" \
    -netdev user,id=eth0 -device virtio-net-device,netdev=eth0 \
    -drive file=output/images/rootfs.ext4,if=none,format=raw,id=hd0 \
    -device virtio-blk-device,drive=hd0
```

`root` でパスワードなしにログインできます（検証用の構成のため）。

## 機器の上でのtamagakid

- 起動時に `/etc/init.d/S50tamagakid` がtamagakidを起動します。`eth0` に取り付け、フィルタを固定します
- 設定は `/etc/tamagaki/tamagakid.conf` です。初回の起動時に、例 `/usr/share/tamagaki/tamagakid.conf.example` を写して作ります
- 起動スクリプトは、tamagakidがフィルタを取り付け終えるまで待ち、`OK` か `FAIL` を表示します
- ログは `/var/log/tamagakid.log` に出ます

| 操作 | 動作 |
|---|---|
| `/etc/init.d/S50tamagakid reload` | 設定を読み直し、ルールを入れ替える |
| `/etc/init.d/S50tamagakid stop` | tamagakidを止める。フィルタは付いたまま残る |
| `/etc/init.d/S50tamagakid restart` | 止めて起動し直す。固定したフィルタを引き継ぐ |
| `/etc/init.d/S50tamagakid detach` | tamagakidを止め、フィルタを外す |

## CIでの確認

`.github/workflows/buildroot.yml` がイメージをビルドし、QEMUで起動して自己テストを走らせます。自己テストは、カーネルのコマンドラインに `tamagaki.selftest=1` があるときだけ動き、次を確かめます。

1. 起動時にtamagakidが動き、`eth0` への取り付けが固定されている
2. 設定に `deny 10.0.2.2`（QEMUのユーザーネットワークでのホスト側）を足して読み直すと、ホストに届かなくなる
3. tamagakidを強制終了しても遮断が続く
4. 起動し直すと、固定したフィルタを引き継ぐ
5. ルールを消して読み直すと、また届く
6. `detach` でフィルタが外れる
7. 設定したインターフェースの1つがないと、起動スクリプトが失敗を知らせ、残りのインターフェースは守られる
8. tamagakidのテスト（`internal/xdpfilter`）を、イメージのカーネルの上でも実行する

カーネル設定の断片の項目がすべて有効になっているかも、ビルド後に確かめます。
