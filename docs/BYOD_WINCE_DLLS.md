# 実 Windows CE DLL の持ち込み（BYOD）ガイド

Windows 11 on ARM (**SysArm32 / ARMNT**) 上の `pelauncher` + WCECL 環境では、**標準 Windows CE の一部システム DLL は、ユーザーが実 Windows CE デバイス／ROM から取得した未改変の ARMv4 / ARMv4I DLL をアプリと同じディレクトリ（または `--dll-dir` / `WCECL_DLL_PATHS` で指定した共有ディレクトリ）に配置するだけで、WCECL シムなしで動作します。**

これは、`pelauncher` と `COREDLL.dll` がアプリ本体だけでなく、依存する WinCE DLL も自動的に再帰パッチ・キャッシュ・A32 インターワーキング処理するためです。

> **注意:** 本リポジトリには著作権のある実 Windows CE バイナリは一切含まれていません。実 Windows CE DLL の持ち込みは、正規に所有するデバイス／SDK 環境からユーザー自身が用意してください。

---

## 1. 持ち込み（BYOD）でそのまま動作する主な WinCE DLL

以下は **Desktop ARMNT のシステム DLL とファイル名が衝突せず**、かつ **主に `COREDLL.dll` 等の WCECL 実装済みユーザーモード API のみに依存する** ため、現時点では専用シムを作成せず、実 WinCE DLL の持ち込みで対応する方針としています。

| WinCE DLL | 役割 | Desktop ARMNT との衝突 | 実 CE 6.0 ROM 依存分析 / 補足 |
|---|---|---|---|
| `commdlg.dll` | コモンダイアログ（ファイル選択・色選択等） | なし（Desktop は `comdlg32.dll`） | `COREDLL.dll` の 138/138 依存がすべて `IMPLEMENTED`（スタブ 0 件）。`COREDLL` 側のファイル選択ダイアログとは別に `commdlg.dll` を直接インポートするアプリで有効。 |
| `mmtimer.dll` | マルチメディアタイマ（`timeSetEvent` / `timeGetTime` 等） | なし（Desktop は `winmm.dll`） | `COREDLL.dll` への主要依存が実装済み。 |
| `msasn1.dll` | ASN.1 エンコード／デコードライブラリ | なし（Desktop と別名・アプリ同梱優先） | 純ユーザーモード処理であり `COREDLL.dll` 依存がほぼ完全に実装済み。 |
| `imgdecmp.dll` | Pocket PC 画像デコーダ（BMP/JPG/GIF 等） | なし | ユーザーモード画像デコーダ。実 WinCE DLL の持ち込みで動作（`COREDLL` / `aygshell` の `SHLoadImageFile` は WCECL 側で WIC 実装済み）。 |

> 上記以外のサードパーティ／アプリ同梱 DLL（例: `zlibce.dll`, `mfcce*.dll`, `atlce*.dll`, 各種コーデック DLL）も、カーネルドライバや未対応サブシステムを直接叩かない限り同様に自動パッチされて動作します。

---

## 2. 配置方法

### 方法 A: アプリと同じフォルダに置く（推奨・最簡単）

```text
MyWinCEApp/
├── MyWinCEApp.exe
├── commdlg.dll      <-- 実 Windows CE ARMv4/ARMv4I DLL
└── imgdecmp.dll     <-- 実 Windows CE ARMv4/ARMv4I DLL
```

### 方法 B: 共有 WinCE DLL ディレクトリを指定する（複数アプリで共有）

複数アプリで共通の WinCE DLL を使い回したい場合は、任意のフォルダにまとめて `--dll-dir` または環境変数 `WCECL_DLL_PATHS`（`;` 区切り）で指定します。

```bat
pelauncher_cli.exe --dll-dir "C:\WinCE_BYOD_DLLs" "C:\path\to\MyWinCEApp.exe"
```

```bat
set WCECL_DLL_PATHS=C:\WinCE_BYOD_DLLs
pelauncher.exe "C:\path\to\MyWinCEApp.exe"
```

> 持ち込んだ WinCE DLL は初回起動時に `pelauncher` が自動パッチして永続 DLL キャッシュ（`%LOCALAPPDATA%\WCECL\dllcache`）へ保存するため、2 回目以降は高速に起動します。実 DLL を差し替えた場合もサイズ・更新時刻・ファイルインデックスで自動再パッチされます。

---

## 3. 持ち込みでは動作しない（WCECL シムが必要な）WinCE DLL

以下のカテゴリに該当する WinCE DLL は、実 DLL をそのまま持ち込んでも正常に動作しない（またはセキュリティ・互換性上の問題がある）ため、WCECL 側のネイティブ ARMNT シム（`dist/`）で提供・管理しています。

1. **Desktop ARMNT の `SysArm32` システム DLL と名前が衝突するもの（PELauncher がインポート名をインプレース書換え）**
   - `shcore.dll` → `wceshc.dll`
   - `iphlpapi.dll` → `wceiphlp.dll`（Phase 5 Wave 1）
   - `wininet.dll` → `wceinet.dll`（Phase 5 Wave 1）
   - `shlwapi.dll` → `wceshlw.dll`（Phase 5 Wave 2）
   - `ole32.dll` → `wce32.dll`（Phase 5 Wave 2）
   - `oleaut32.dll` → `wceoleau.dll`（Phase 5 Wave 2）
   - `urlmon.dll` → `wceurl.dll`（Issue #101）
2. **WinCE 固有のカーネル／ドライバ／未移植サブシステムに依存するもの**
   - `COREDLL.dll`, `commctrl.dll`, `aygshell.dll`, `gx.dll`, `ws2.dll`, `winsock.dll`, `toolhelp.dll`
   - `ceshell.dll`（実 CE6 ROM 版が CEDB 等の未移植 API に依存するためシム提供 — Phase 5 Wave 1）
   - `cellcore.dll`（Connection Manager は常時接続 NIC としてエミュレーション実装済み、実機セルラー RIL 依存 API は安全な失敗スタブをシム提供 — Phase 5 Wave 1 / PR #100 / Issue #101）
   - カーネルドライバ系（`ceddk.dll`, `ndis.dll`, `pm.dll`, `usbd.dll` 等 → [Issue #51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51)）
3. **セキュリティ・暗号スタック上のリスクから当面後回し（低優先）としているもの**
   - `crypt32.dll`, `secur32.dll`（依存アプリ数が少なく、古い CE の暗号・証明書／TLS スタックの持ち込みや不完全な ABI ブリッジはリスクが高いため、Phase 5 の後続フェーズで慎重に検討予定）

---

## 4. 持ち込んだ DLL の依存関係を確認する

持ち込んだ WinCE DLL が未実装 API や別 DLL を要求しているかどうかは、ビルドホスト側で `scripts/check_wce_imports.py` を使って事前診断できます。

```sh
python3 scripts/check_wce_imports.py --coredll dist/COREDLL.dll /path/to/commdlg.dll
```
