# WCECL-and-PELauncher-for-ARMNT Documentation

Windows 11 on ARM (**SysArm32 / ARMNT**) 上で、未改変の **Windows CE ARM (`ARMv4` / `ARMv4I`)** アプリケーションを CPU エミュレータなしでネイティブ実行するための基本原理と設計アーキテクチャの公開ドキュメントです。

## ドキュメント一覧

| ドキュメント | 内容 |
|---|---|
| [Windows CE PE 読み込み・ネイティブ実行の基本原理](pe_loading_principles.md) | ARMv4 (`0x01C0`) / ARMv4I (`0x01C2`) / ARMNT (`0x01C4`) の違い、RunPE プロセスホロウイング、インメモリ・再帰 DLL PE パッチ、`.wce_tr` `DllMain` トランポリン、12 バイト A32 インターワーキング veneer、VEH 命令エミュレーションの原理を詳解します。 |
| [全体設計アーキテクチャ](architecture.md) | 全体構成、`dist/` 配下の 16 のネイティブ ARMNT シム DLL + 3 つのローダー実行ファイル、ABI／セマンティクス変換ブリッジ、仮想ファイルシステム（VFS）、`HKLM` VirtualStore レジストリオーバーレイ、DLL 探索・7 つのシステム DLL 衝突回避・2 層永続 DLL キャッシュ、デバイス情報・OS バージョン設定（`wcecl.ini` / 環境変数）、ビルド・静的検証パイプラインを解説します。 |
| [API 互換性レポート (自動生成)](API_COMPATIBILITY.md) | `wcecl/*/*.def` と [`compatibility/api_status.json`](../compatibility/api_status.json) から自動生成された対応状態・実装方式・差分検証状況・スタブ・延期一覧です。 |
| [Windows CE 差分テストガイド](DIFFERENTIAL_TESTING.md) | 実 Windows CE（実機 / Device Emulator）と ARMNT + WCECL で同一バイナリを実行し、挙動差分を JSONL 比較する手順を解説します。 |
| [実 Windows CE DLL 持ち込み（BYOD）ガイド](BYOD_WINCE_DLLS.md) | シムなしでそのまま動作する実 WinCE DLL（`commdlg.dll`, `mmtimer.dll`, `msasn1.dll`, `imgdecmp.dll` 等）の配置方法と、WCECL シムが必要な DLL との切り分け方針を解説します。 |
| [オープン Issue 優先順位・予想難易度一覧](ISSUE_PRIORITIES.md) | 全オープン Issue の優先度（`P1`〜`P3`・長期課題）、5 段階の予想難易度、および推奨着手順をまとめています。 |

## 対象範囲と開発方針

- **対象**: ネイティブ Windows CE ARM (`Machine=0x01C0` / `0x01C2`, `Subsystem=9`) PE32 実行ファイルおよび同梱 WinCE DLL。
- **対象外**:
  - **`.NET Compact Framework` (`IMAGE_COR20_HEADER` / `ILONLY` CLR) アプリ**: CLR ランタイムを持たないため非対応（起動前に `ERROR_NOT_SUPPORTED` として明示終了）。
  - **単一アプリ固有の事象・欠損アセット**: 汎用的な WinCE 互換性に寄与しない個別対応は対象外とし、複数アプリに共通する課題解決を優先しています。
- **長期ロードマップ（基盤確立後に検討）**:
  - WinCE カーネルドライバ／物理メモリ直叩きエミュレーション → [Issue #51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51)
  - 未移植 WinCE 固有サブシステム／深い CE COM スタック（CEDB, DirectShow, PIM/HTMLView 等） → [Issue #52](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/52)
