# WCECL x64 Backend Documentation (`docs_x64`)

通常の **Windows 10 / 11 x64（AMD64）** 上で、未改変の **Windows CE ARM (`ARMv4` / `ARMv4I`)** アプリケーションを実行するための **WCECL x64 バックエンド（`wcecl_x64.exe`）** の基本原理と設計アーキテクチャの公開ドキュメントです。

Windows on ARM（SysArm32 / ARMNT）向けのネイティブ実行ドキュメントについては [docs/README.md](../../docs/README.md) を参照してください。

---

## ドキュメント一覧

| ドキュメント | 内容 |
|---|---|
| [Windows x64 上での WinCE ARM 実行の基本原理](execution_principles.md) | なぜ x64 ではユーザーモード JIT + HLE モデルを採るのか、4 GiB ゲスト仮想アドレス空間と 8 MiB ソフトウェアページテーブル、`Dynarmic` (`ArchVersion::v4T`) の非再入 `SVC → HaltExecution → HLE → CallGuest` 実行モデル、`SWP`/`SWPB` アトミックエミュレーション、スレッドローカル `KDataStruct` (`0xFFFFC800`) と PSL カーネルトラップ（`0xF000F7F8` 等）、WinCE MSVC ARM の 4 バイトフラットスロット ABI、ゲスト PE32 ローダと 18 仮想 DLL テーブルの仕組みを詳解します。 |
| [WCECL x64 バックエンド 全体設計アーキテクチャ](architecture_x64.md) | システム全体構成、`x64/src/` 各モジュールの責務、`abi_marshal.h` による 32-bit ↔ 64-bit マーシャリング、完全ロックフリーな `WceHostWndProc` / `WceHostDlgProc` / `WceHostTimerProc` 再入機構と `ActiveMessageFrame` 双方向メッセージ追跡、`CreateDIBSection` ゲストシャドウバッファ双方向同期・2bpp DIB エミュレーション、32-bit インラインマクロ互換 `GuestDpa`/`GuestDsa`、同期・VFS・`HKLM` VirtualStore、ARMNT バックエンドとの共有境界 (`common/`)、ビルドおよび 133 ケース差分 CI パイプラインを解説します。 |

---

## ARMNT バックエンドと x64 バックエンドの位置付け

本リポジトリは、同一の WinCE ARM バイナリを 2 つの異なるホストアーキテクチャで動かす **マルチバックエンド構成** を採用しています。

| 観点 | ARMNT バックエンド (`pelauncher/` + `wcecl/`) | x64 バックエンド (`x64/`) |
|---|---|---|
| 対象ホスト | Windows on ARM (SysArm32 / ARMNT)、ネイティブ ARM32 Windows | 一般の **Windows 10 / 11 x64 (AMD64)** |
| CPU 実行方式 | ハードウェア直接実行（RunPE + PE パッチ + A32 veneer + VEH） | ユーザーモード動的再コンパイラ（`azahar-emu/dynarmic` `ArchVersion::v4T`） |
| WinCE API 実装 | 18 個のネイティブ ARMNT シム DLL（`COREDLL.dll` 等） | 単一実行ファイル `wcecl_x64.exe` 内の HLE（High-Level Emulation）＋ 18 仮想 DLL |
| ポインタ幅の差 | 32-bit ↔ 32-bit（構造体・ポインタを直接共有） | **32-bit ゲスト ↔ 64-bit ホスト**（明示マーシャリング・シャドウバッファ同期） |
| 既存バイナリの扱い | インメモリ／キャッシュ上で PE ヘッダを `0x01C4` へ変換 | **未改変の PE32 (`0x01C0` / `0x01C2`) をそのままゲスト空間へロード** |
| 互換性検証 | 実 CE 6.0 ベースラインとの差分テスト (`ce_diff_probe.exe`) | 同一 `ce_diff_probe.exe` 全 12 グループ（133 ケース）を `windows-latest` CI で毎コミット検証 |

---

## クイックスタート（ビルドと実行）

### 必要環境

- Windows 10 / 11 x64
- Visual Studio 2022 / 2026（Desktop development with C++、MSVC x64）
- CMake 3.24+ / Ninja / Python 3.10+ / Git（初回ビルド時にヘッダオンリー Boost 1.87.0 と `azahar-emu/dynarmic` を自動取得）

### ビルドとテスト

```powershell
# ビルドのみ
.\x64\build.ps1

# ビルド + 全 CTest 実行（ce_diff_probe.exe があれば全 12 グループ差分検証も実行）
.\x64\build.ps1 -Test
```

### WinCE ARM アプリの実行

```powershell
# 基本実行
.\x64\build\wcecl_x64.exe "C:\path\to\WinCEApp.exe"

# ウィンドウ化 + 仮想画面サイズ 800x480 + 未実装 API 診断ログ付き
.\x64\build\wcecl_x64.exe --verbose --windowed --screen-size 800x480 "C:\path\to\WinCEApp.exe"
```

---

## 対象範囲とライセンス

- **対象**: ネイティブ Windows CE ARM (`Machine=0x01C0` / `0x01C2`, `Subsystem=9`) の PE32 実行ファイルおよび同梱 WinCE ARM DLL（UPX 等の自己展開パック済みバイナリを含む）。
- **対象外**: `.NET Compact Framework` (`ILONLY` CLR) アセンブリ、カーネルモードドライバ・物理ハードウェアレジスタ直叩きバイナリ。
- **ライセンス**: WCECL x64 ランタイム本体は MIT ライセンス、JIT エンジンとして利用する `azahar-emu/dynarmic` は 0BSD ライセンス、Boost ヘッダは BSL-1.0 ライセンスです。詳細はリポジトリ直下の [THIRD_PARTY_LICENSES.md](../../THIRD_PARTY_LICENSES.md) を参照してください。
