# Windows RT 8.1 導入ガイド（ARMNT バックエンド）

Windows RT 8.1（ネイティブ ARM32 Windows）上で WCECL / PELauncher（ARMNT バックエンド）を動作させるための事前導入手順です。

---

## 1. 前提条件

以下の設定があらかじめ完了している必要があります。

- **脱獄（Jailbreak）** が有効化されていること
- **テストモード（Test Signing）** が有効化されていること
- **UMCI 監査モード** が有効化されていること

> **注意**: 脱獄・テストモード・UMCI 監査モードの有効化手順については本ドキュメントでは説明しません。各環境に応じた手順で事前に準備してください。

---

## 2. 更新プログラムの適用（順序厳守）

UCRT（Universal C Runtime）を導入するため、**必ず以下の順序**で更新プログラムを適用してください（必要に応じて各適用後に再起動してください）。

1. **KB2919442**  
   http://download.windowsupdate.com/c/msdownload/update/software/crup/2014/02/windows8.1-kb2919442-arm_506ed7113697c597c2859d295d562fa4311834ec.msu
2. **KB2932046**  
   http://download.windowsupdate.com/c/msdownload/update/software/crup/2014/02/windows8.1-kb2932046-arm_fe6acf558880d127aef1a759a8c2539afc67b5fb.msu
3. **KB2919355**  
   http://download.windowsupdate.com/c/msdownload/update/software/crup/2014/02/windows8.1-kb2919355-arm_a6119d3e5ddd1a233a09dd79d91067de7b826f85.msu
4. **Universal C Runtime (UCRT for Windows RT 8.1)**  
   https://www.microsoft.com/ja-jp/download/details.aspx?id=50410

---

## 3. Canchan の適用

Windows RT 8.1 の標準カーネルはユーザーモードでの ARM（A32）命令実行を制限しているため、上記の更新プログラムをすべて適用した後、**デバッグを有効にした状態**で外部 A32 有効化ドライバ **Canchan** https://github.com/MMX-Pentium/Canchan を適用してください。

---

## 4. WCECL / PELauncher の実行

1. ARMNT バックエンドのビルド成果物（`dist/` 配下の 18 DLL + 3 EXE）を任意の同一フォルダへ配置します。
2. `pelauncher.exe` または `pelauncher_cli.exe` から WinCE ARM 実行ファイル（`0x01C0` / `0x01C2`）を起動します。
   - ホスト環境は [`common/wce_host_platform.h`](../common/wce_host_platform.h) により自動的に **Windows RT 8.1 (`NativeArm32`)** として検出され、RT 8.1 向けの互換設定が適用されます。
