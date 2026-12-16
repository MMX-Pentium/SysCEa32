# SysCEa32

[English](README.md) | **日本語**

**SysCEa32** は、モダンな Windows 上で未改変の **Windows CE ARM (`ARMv4` `0x01C0` / `ARMv4I` `0x01C2`)** アプリケーションを実行するための互換レイヤーおよびランチャー群です。単一リポジトリ内で **2 つのバックエンド** を提供します。

1. **Windows x64 バックエンド — `SysCEa32` / `wcecl_x64`** (`x64/`) — 一般的な **Windows 10/11 x64** PC 上で、ユーザーモード ARMv4T 動的再コンパイラ（`azahar-emu/dynarmic` + `fastmem` + `.pdata` SEH）と 18 個の仮想 WinCE DLL を内蔵した 32-bit↔64-bit Win32 HLE ブリッジにより実行します。
2. **ARMNT ネイティブバックエンド — `WCECL-and-PELauncher-for-ARMNT`** (`pelauncher/` + `wcecl/`) — Windows 10/11 on ARM64 (**SysArm32**) および **ネイティブ ARM32 Windows**（Canchan 等の外部 A32 有効化ドライバを導入した Windows RT 8.1 等）上で、**CPU エミュレーションなしのネイティブ実行**を行います。

---

## バックエンド比較

| 観点 | Windows x64 バックエンド — `SysCEa32` (`x64/`) | ARMNT ネイティブバックエンド — `WCECL-and-PELauncher-for-ARMNT` (`pelauncher/` + `wcecl/`) |
|---|---|---|
| **対象ホスト OS** | 一般的な **Windows 10/11 x64 (AMD64)** | Windows 10/11 on ARM64 (SysArm32)、ネイティブ ARM32 Windows（RT 8.1 / IoT / Mobile） |
| **実行方式** | ユーザーモード ARMv4T JIT（`azahar-emu/dynarmic` + `fastmem`）+ `.pdata` SEH 巻戻し | ハードウェアネイティブ実行（RunPE + PE パッチ + A32 veneer + VEH） |
| **出力バイナリ** | **`SysCEa32.exe`**（GUI ランチャー）+ **`wcecl_x64.exe`**（18 仮想 DLL 内蔵の単一 CLI ランタイム） | `pelauncher.exe`、`pelauncher_cli.exe`、`pelauncher_stub.exe` + **18 個のネイティブ ARMNT DLL**（`COREDLL.dll` + 17 シム） |
| **ビルド環境** | Visual Studio 2022/2026 (MSVC x64 C++20、静的 CRT `/MT`) + CMake 3.24+ + Ninja + Python 3 + Git | `llvm-mingw` (`armv7-w64-mingw32`, `-static`) + GNU Make + Python 3 |
| **詳細ドキュメント** | [x64 / SysCEa32 ドキュメント索引 (`x64/docs_x64/README.md`)](x64/docs_x64/README.md) | [ARMNT ドキュメント索引 (`docs/README.md`)](docs/README.md) |

両バックエンドは [`common/`](common/) 配下のポータブル互換コア（256 色 CE システムパレット・2bpp/パレット DIB 変換、VFS ルール、`wcecl.ini`・ウィンドウ化設定、ARM ソフト浮動小数点演算、`.pdata` SEH 解析、ポータブル PE 解析）を共有し、CI 上で実 Windows CE 6.0 差分ベースライン（`ce_diff_probe.exe` 全 12 グループ / 133 ケース）に対して継続検証されています。

---

## クイックスタート

### 方法 A: Windows x64 (`SysCEa32` / `wcecl_x64`)

**ビルドとテスト**（Windows 10/11 x64 上で MSVC x64・CMake・Ninja・Python 3・Git を使用。ヘッダオンリー Boost 1.87.0 と固定リビジョンの Dynarmic は初回構成時に自動取得されます）:

```powershell
.\x64\build.ps1 -Test
```

**実行**:
- GUI ランチャー **`x64\build\SysCEa32.exe`** を起動、または
- コマンドラインから実行:

```powershell
.\x64\build\wcecl_x64.exe --windowed --screen-size 800x480 "C:\path\to\WinCEApp.exe"
```

実行原理・設計・CLI オプション（`--high-dpi`, `--trace-unimpl` 等）の詳細は [`x64/docs_x64/README.md`](x64/docs_x64/README.md) を参照してください。

### 方法 B: Windows on ARM — `WCECL-and-PELauncher-for-ARMNT` (SysArm32 / ネイティブ ARM32)

**ビルド**（`/opt/llvm-mingw` または `LLVM_MINGW=/path/to/llvm-mingw` を使用）:

```sh
make -j4
make test
```

すべての成果物は `-static` リンクで `dist/`（18 DLL + 3 ランチャー EXE）に出力されます。`dist/` のファイルを対象 Windows on ARM 実機の同一フォルダへコピーし、起動します:

```bat
pelauncher.exe
```
またはコマンドラインから:
```bat
pelauncher_cli.exe "C:\path\to\WinCEApp.exe"
```

ARMNT 固有の PE ローディング原理・永続 DLL キャッシュ・ホストプロファイル（`WCECL_HOST_PROFILE`）・BYOD 実 WinCE DLL 運用は [`docs/README.md`](docs/README.md) を、Windows RT 8.1 への導入手順は [`docs/WINDOWS_RT81_SETUP.md`](docs/WINDOWS_RT81_SETUP.md) を参照してください。

---

## 共通ランタイム機能（`wcecl.ini` / 環境変数）

ARMNT / x64 の両バックエンドで、[`wcecl.ini.example`](wcecl.ini.example)・CLI 引数・`WCECL_*` 環境変数による統一設定に対応しています。

- **仮想ファイルシステム（VFS）と `HKLM` VirtualStore**:
  - WinCE のルートパス（`\Windows`, `\Program Files`, `\My Documents`, `\Temp`, `\Storage Card`, `\Host\<Drive>`）を `%LOCALAPPDATA%\WCECL\root`（`WCECL_ROOT` で変更可）へマッピングします。
  - アクセス拒否された `HKEY_LOCAL_MACHINE` への書き込みを `HKCU\Software\WCECL\VirtualStore\HKLM` へ自動リダイレクトし、読み取り・列挙時に透過的にマージします。
- **デバイス情報・OS バージョン偽装**:
  - 既定の報告 OS バージョンは **Windows CE 6.0.0**（`dwPlatformId = 3`）。`wcecl.ini` の `[App:<ExeName>]` / `[Version]` / `[Device]` または `WCECL_OS_*` / `WCECL_PLATFORM_*` 環境変数でアプリ単位に上書き可能です。
- **High-DPI 対応（既定: OFF）**:
  - 固定ピクセル前提の WinCE アプリ表示崩れを防ぐため既定では無効です（`--high-dpi` / `--no-high-dpi`、GUI チェックボックス、`WCECL_HIGH_DPI=1/0`、`HighDpi=1/0` で切替可能）。
- **強制ウィンドウ化・仮想画面解像度（既定: OFF）**:
  - 全画面・最前面固定を抑止して通常のデスクトップウィンドウとして表示します（`--windowed` / `--no-windowed`、`--screen-size 800x480` や `qvga`/`vga`/`wvga` プリセット、`WCECL_FORCE_WINDOWED`、`WCECL_SCREEN_SIZE`）。

---

## リポジトリ構成

```text
.
├── pelauncher/     # ARMNT 用 PE ローダー (pelauncher.exe, pelauncher_cli.exe, pelauncher_stub.exe)
├── wcecl/          # ARMNT 用 18 個のネイティブ WinCE シム DLL (COREDLL + 17 サブシステム DLL)
├── x64/            # Windows x64 バックエンド (SysCEa32.exe GUI + wcecl_x64.exe Dynarmic HLE + テスト)
├── common/         # 共通ポータブル C++ ヘッダ (パレット/DIB、ARM soft-float、VFS、INI、SEH .pdata、ホスト判定)
├── compatibility/  # 機械可読な API 互換性マニフェスト (api_status.json) と差分許可リスト
├── scripts/        # 静的インポート/コーパス監査、API 監査、DEF/エクスポート表生成、CE 差分比較ツール
├── tests/          # ホスト単体テストおよび実 WinCE ARMv4 差分プローブ (tests/ce_diff/)
├── docs/           # ARMNT バックエンド詳細ドキュメント・RT 8.1 導入ガイド・自動生成 API 互換性レポート
└── wcecl.ini.example
```

---

## 詳細ドキュメント

### ARMNT ネイティブバックエンド — `WCECL-and-PELauncher-for-ARMNT` (`docs/`)
- [ARMNT ドキュメント索引](docs/README.md)
- [Windows RT 8.1 導入ガイド](docs/WINDOWS_RT81_SETUP.md)
- [Windows CE ARM PE 読み込み・ネイティブ実行の基本原理](docs/pe_loading_principles.md)
- [ARMNT 全体設計アーキテクチャ](docs/architecture.md)
- [API 互換性レポート（自動生成）](docs/API_COMPATIBILITY.md)
- [Windows CE 差分テストガイド](docs/DIFFERENTIAL_TESTING.md)
- [実 Windows CE DLL 持ち込み（BYOD）ガイド](docs/BYOD_WINCE_DLLS.md)

### Windows x64 バックエンド — `SysCEa32` (`x64/docs_x64/`)
- [x64 / SysCEa32 ドキュメント索引](x64/docs_x64/README.md)
- [x64 実行原理](x64/docs_x64/execution_principles.md)
- [x64 アーキテクチャ設計](x64/docs_x64/architecture_x64.md)

### 共通設定・静的解析ツール
- [設定ファイルテンプレート (`wcecl.ini.example`)](wcecl.ini.example)
- [静的 PE インポートチェッカー (`scripts/check_wce_imports.py`)](scripts/check_wce_imports.py)
- [コーパス静的互換性監査ツール (`scripts/wce_static_audit.py`)](scripts/wce_static_audit.py)
- [API カタログ監査ツール (`scripts/api_audit.py`)](scripts/api_audit.py)

---

## 既知の制約・対象外

- **Windows 11 24H2 以降の ARM64 環境**: 24H2 で `SysArm32` サブシステムが廃止されたため、ARMNT ネイティブバックエンド（`WCECL-and-PELauncher-for-ARMNT`）は 23H2 以前（またはネイティブ ARM32 Windows）が必要です。x64 PC では `SysCEa32` (`x64/`) バックエンドを使用してください（ARM64 ネイティブ JIT 対応は [Issue #60](https://github.com/MMX-Pentium/SysCEa32/issues/60) で追跡）。
- **SysArm32（ARMNT）環境での日本語入力 IME**: 32-bit ARM (`SysArm32`) 非対応のサードパーティ製 IME（**Google 日本語入力**等）は SysArm32 プロセスへアタッチできず半角固定になります。標準の **Microsoft IME** を使用してください。
- **アンチウイルス / SmartScreen**: 未署名の RunPE (`pelauncher`) や JIT バイナリは Windows Defender / SmartScreen の誤検知対象となる場合があります。
- **対象外**: **`.NET Compact Framework`** (`.NET CF` / `ILONLY`) マネージドアセンブリ、単一アプリ固有の欠損アセット、WinCE カーネルドライバ／物理メモリ直マップ（[Issue #51](https://github.com/MMX-Pentium/SysCEa32/issues/51)）、CEDB / DirectShow / PIM 等の深い CE 固有 COM スタック（[Issue #52](https://github.com/MMX-Pentium/SysCEa32/issues/52)）。

---

## ライセンス・クレジット

**MIT License** — [LICENSE](LICENSE) および [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) を参照してください。

ベース・主要依存プロジェクト:
- [gweslab/wcecl](https://github.com/gweslab/wcecl) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
- [dz333n/pelauncher](https://github.com/dz333n/pelauncher) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
- [azahar-emu/dynarmic](https://github.com/azahar-emu/dynarmic) (0BSD License, x64 バックエンド JIT)
