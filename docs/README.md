# WCECL-and-PELauncher-for-ARMNT Documentation (ARMNT バックエンド)

Windows 10/11 on ARM (**SysArm32 / ARMNT**) および**ネイティブ ARM32 Windows**（A32 カーネル）上で、未改変の **Windows CE ARM (`ARMv4` / `ARMv4I`)** アプリケーションを CPU エミュレータなしでネイティブ実行するための詳細ドキュメントです。

> **Windows x64 (`SysCEa32` / `wcecl_x64`) バックエンド** の詳細ドキュメントは [`x64/docs_x64/README.md`](../x64/docs_x64/README.md) を参照してください。プロジェクト全体の概要は [`README.md`](../README.md) にまとめています。

## ドキュメント一覧

| ドキュメント | 内容 |
|---|---|
| [Windows RT 8.1 導入ガイド](WINDOWS_RT81_SETUP.md) | Windows RT 8.1（ネイティブ ARM32）向けの前提条件、UCRT 導入用更新プログラム適用順序、およびデバッグ有効状態での Canchan 適用手順をまとめています。 |
| [Windows CE PE 読み込み・ネイティブ実行の基本原理](pe_loading_principles.md) | ARMv4 (`0x01C0`) / ARMv4I (`0x01C2`) / ARMNT (`0x01C4`) の違い、RunPE プロセスホロウイング、インメモリ・再帰 DLL PE パッチ、`.wce_tr` `DllMain` トランポリン、20 バイト整列 / 12 バイト直接 A32 インターワーキング veneer、VEH 命令エミュレーションの原理を詳解します。 |
| [全体設計アーキテクチャ](architecture.md) | 全体構成、`dist/` 配下の 18 個のネイティブ ARMNT DLL（`COREDLL.dll` + 17 シム、`commdlg.dll` / `doclist.dll` を含む）+ 3 つのローダー実行ファイル、ABI／セマンティクス変換ブリッジ、仮想ファイルシステム（VFS）、`HKLM` VirtualStore レジストリオーバーレイ、DLL 探索・7 つのシステム DLL 衝突回避・2 層永続 DLL キャッシュ、デバイス情報・OS バージョン・High-DPI 設定（`wcecl.ini` / 環境変数）、ホストプロファイル（`WCECL_HOST_PROFILE` / `WCECL_HOST_QUIRKS_ADD` / `WCECL_HOST_QUIRKS_CLEAR`）、ビルド・静的検証パイプラインを解説します。 |
| [API 互換性レポート (自動生成)](API_COMPATIBILITY.md) | `wcecl/*/*.def` と [`compatibility/api_status.json`](../compatibility/api_status.json) から自動生成された対応状態・実装方式・差分検証状況・スタブ・延期一覧です。 |
| [Windows CE 差分テストガイド](DIFFERENTIAL_TESTING.md) | 実 Windows CE（実機 / Device Emulator）と ARMNT + WCECL で同一バイナリを実行し、挙動差分を JSONL 比較する手順を解説します。 |
| [実 Windows CE DLL 持ち込み（BYOD）ガイド](BYOD_WINCE_DLLS.md) | シムなしでそのまま動作する実 WinCE DLL（`mmtimer.dll`, `msasn1.dll`, `imgdecmp.dll` 等）の配置方法と、WCECL シムが必要な DLL との切り分け方針を解説します。 |

## 関連ファイル

| ファイル | 内容 |
|---|---|
| [wcecl.ini.example](../wcecl.ini.example) | `[Device]` / `[Version]` / `[App:<ExeName>]` の全キーを既定値付きで解説した設定テンプレート（High-DPI・デバイス情報・OS バージョン・アイドルタイムアウト）。 |
| [scripts/check_wce_imports.py](../scripts/check_wce_imports.py) | WinCE PE 単体のヘッダ、`.pdata`、空 IAT、依存 DLL、未解決 `COREDLL.dll` エクスポートを検査する静的インポートチェッカー。 |
| [scripts/wce_static_audit.py](../scripts/wce_static_audit.py) | WinCE PE コーパスを実行せずに走査し、シムのエクスポート表に対する未解決インポート・序数欠落・A32/Thumb 候補・動的ルックアップ文字列をランキングする静的互換性監査ツール（`--md` / `--json` レポート対応）。 |
| [scripts/api_audit.py](../scripts/api_audit.py) | [`scripts/wce_compat.py`](../scripts/wce_compat.py) の WinCE API カタログと各シム `.def` を突き合わせ、未実装・スタブ・延期 API を監査するリポジトリ全体の静的互換性監査ツール。 |
| [README: 共通ランタイム設定 (High-DPI / ウィンドウ化 / VFS)](../README.md#shared-runtime-features-wceclini--environment-variables) | `HighDpi`（既定 OFF）・`ForceWindowed`・`ScreenSize`・VFS・`HKLM` VirtualStore など ARMNT / x64 共通設定の概要。 |

## 対象範囲と開発方針

- **対象**: ネイティブ Windows CE ARM (`Machine=0x01C0` / `0x01C2`, `Subsystem=9`) PE32 実行ファイルおよび同梱 WinCE DLL。
- **対象外**:
  - **`.NET Compact Framework` (`IMAGE_COR20_HEADER` / `ILONLY` CLR) アプリ**: CLR ランタイムを持たないため非対応（起動前に `ERROR_NOT_SUPPORTED` として明示終了）。
  - **単一アプリ固有の事象・欠損アセット**: 汎用的な WinCE 互換性に寄与しない個別対応は対象外とし、複数アプリに共通する課題解決を優先しています。
- **長期ロードマップ（基盤確立後に検討）**:
  - WinCE カーネルドライバ／物理メモリ直叩きエミュレーション → [Issue #51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51)
  - 未移植 WinCE 固有サブシステム／深い CE COM スタック（CEDB, DirectShow, PIM/HTMLView 等） → [Issue #52](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/52)
