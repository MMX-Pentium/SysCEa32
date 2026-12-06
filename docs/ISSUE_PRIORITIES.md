# オープン Issue 優先順位・予想難易度一覧

本ドキュメントは、**2026-12-07 時点** でオープン中の全 **30 件** の GitHub Issue（`MMX-Pentium/WCECL-and-PELauncher-for-ARMNT`）について、互換性インパクト・修正コスト・設計リスクを踏まえた **優先順位** と **予想難易度** を整理した作業ガイドです。

---

## 1. 評価基準

### 優先度
- **`P1`（最優先）**: クラッシュ・例外処理・ローダー安定性・主要 UI/IPC ブロッカー
- **`P2`（通常優先）**: アプリ互換性の底上げ・テスト／解析効率向上・スタブ/部分実装の計画的解消
- **`P3`（低優先）**: 必要時対応・実害顕在化時の切り出し・検証対象拡張
- **`Roadmap / 長期`**: 親ロードマップトラッカーおよび長期研究課題

### 予想難易度（5 段階）
| レベル | 目安規模・性質 |
|---|---|
| **Lv.1（低）** | 局所修正・単一ファイル／API で完結（数時間〜1 日目安） |
| **Lv.2（中低）** | 既存基盤の延長・定型テスト／棚卸し中心（1〜2 日目安） |
| **Lv.3（中）** | 複数 API・構造体 ABI・WinCE/Desktop 挙動調整・実機回帰検証（数日〜1 週間目安） |
| **Lv.4（高）** | VEH/SEH・PEB/ローダー低レイヤ・IPC 刷新など高リスク設計変更（1〜数週間目安） |
| **Lv.5（極高）** | OS 世代移行・ドライバ層・大規模独自サブシステム再実装（長期研究） |

---

## 2. `P1`（最優先: 4 件）

| 順位 | Issue | 予想難易度 | 主な対象・理由 |
|---:|---|---|---|
| 1 | [#33](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/33) `CommandBar_InsertComboBox / InsertControl が iButton を無視しツールバー内に配置しない` | **Lv.3（中）** | 既存 `ToolbarWindow32` ベースの CommandBar 位置制御修正（関連: [#77](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/77)）。`P1` の中で最も独立性が高く実アプリ UI 改善に直結。 |
| 2 | [#66](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/66) `A32 VEH の二次例外・再入・エミュレーション対象判定を堅牢化する` | **Lv.4（高）** | 例外処理コア（`a32_veh_wcecl.cpp`）。再入・ネスト例外誤判定は即クラッシュに繋がるため慎重な検証が必須（[#39](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/39) の前提基盤）。 |
| 3 | [#64](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/64) `ARMNT ローダーの PEB64 レイアウト依存と更新失敗時の処理を堅牢化する` | **Lv.4（高）** | RunPE 時の非公開 PEB64 構造依存・OS ビルド差耐性向上。診断・フォールバック設計を含め実機リグレッション検証が重い。 |
| 4 | [#11](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/11) `WinCE Message Queue がプロセスローカル実装のため IPC が成立しない` | **Lv.4（高）** | Named Pipe / 共有メモリ＋イベントによるプロセス間リングバッファ再設計が必要。単一プロセス内既存テストとの互換維持も必須。 |

---

## 3. `P2`（通常優先: 14 件・着手しやすい順／重要度考慮）

| 順位 | Issue | 予想難易度 | 主な対象・理由 |
|---:|---|---|---|
| 1 | [#89](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/89) `#81 Wave 4: ホスト転送不可・危険な 26 API の DEFERRED / 互換スタブ整理` | **Lv.1（低）** | 既存実装の安全性確認と `api_status.json` の `DEFERRED` 整理中心で最も低リスク。 |
| 2 | [#87](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/87) `#81 Wave 3a: KernelIoControl の実ホスト CPU・UUID 情報転送強化` | **Lv.1〜2（低〜中低）** | Wave 3 から先行対応。`phasef_core_wcecl.cpp` 単一箇所のホストレジストリ/SystemInfo 参照強化。 |
| 3 | [#84](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/84) `#81 Wave 1: 直接ホスト状態転送（オーディオ・ストレージ・電源・スレッド優先度・入力/IME/ImageList 等 17 API）` | **Lv.2〜3（中低〜中）** | 擬似値捏造を廃止し実ホスト API へ転送。モジュール別独立性が高く OpenCode CLI 並列化向き。 |
| 4 | [#73](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/73) `差分プローブを非 COREDLL シム DLL へ拡張する` | **Lv.2〜3（中低〜中）** | `build.py` の複数 DLL インポート対応＋`commctrl` / `ws2` / `toolhelp` / `shcore` / `aygshell` / `gx` プローブ拡張。実 CE 6.0 差分基盤の横展開。 |
| 5 | [#42](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/42) `CreateWindowExW が枠なしトップレベルウィンドウへ WS_OVERLAPPEDWINDOW を強制付与しクライアント領域が縮む` | **Lv.3（中）** | 全 GUI アプリ共通経路のため、既存ゲーム・ツールバーアプリの表示崩れを起こさない回帰検証が重要。 |
| 6 | [#35](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/35) `子プロセスの作業ディレクトリと PEB ProcessParameters がスタブのまま引き継がれる` | **Lv.3（中）** | `CreateProcessW_WCECL` と `pelauncher` 間の VFS カレントディレクトリ／パラメータ受け渡し設計。 |
| 7 | [#77](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/77) `CommandBar / CommandBands および DPA の未実装・部分実装 API 群を補完する` | **Lv.3（中）** | `#33` と合わせて進めると効率的。`DPA_CreateEx` (`hheap`) や `CommandBar_InsertMenubar` (`iButton`) 等を含む。 |
| 8 | [#78](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/78) `ダイアログのキャプション OK ボタン（WS_EX_CAPTIONOKBTN）および aygshell ダイアログ/SIP 補助 API の部分実装を補完する` | **Lv.3（中）** | `CreateDialogIndirectParamW` の OK ボタン生成＋`SHInitDialog` / `SHDoneButton` 等の Pocket PC UI 連携。 |
| 9 | [#45](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/45) `GetOpenFileNameW/GetSaveFileNameW が OFN_ALLOWMULTISELECT とフック／テンプレートを黙って剥がす` | **Lv.3（中）** | コモンダイアログのマルチセレクト／WinCE カスタムフック互換。必要アプリが現れた際に効果大。 |
| 10 | [#47](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/47) `aygshell の「成功を返す無実装スタブ」群で機能が黙って死ぬ` | **Lv.3（中）** | 18 API が対象。`DEFERRED` 分類可能な項目と実機能（ショートカット・タスク切替等）が必要な項目の切り分けを含む。 |
| 11 | [#79](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/79) `GAPI (gx.dll) のディスプレイフラグ・入力フックおよび ExtEscape(GETRAWFRAMEBUFFER) 対応` | **Lv.3（中）** | フルスクリーン・キーフック・直接フレームバッファを使うゲーム／マルチメディア向け互換改善。 |
| 12 | [#85](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/85) `#81 Wave 2a: WinSock2（WSCEnumProtocols / WSAAsyncGetAddrInfo）およびタッチジェスチャ 7 API のホスト転送` | **Lv.3（中）** | 実ホスト `WSCEnumProtocols` / `getaddrinfo` 非同期通知 / `user32` Gesture 構造体変換。 |
| 13 | [#74](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/74) `COREDLL オプトイン API トレーシング基盤を実装する` | **Lv.3〜4（中〜高）** | ARMv4 呼出規約・構造体ポインタダンプ・ローダーロック配慮と `wcecl.ini` 連動が必要。デバッグ効率を大きく引き上げる。 |
| 14 | [#39](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/39) `_except_handler4_common と _XcptFilter が無条件 ContinueSearch のスタブで、ゲストのSEH/CRT例外変換が成立しない` | **Lv.4（高）** | `#66`（VEH 堅牢化）および MSVC ARM SEH コンテキスト・`__try/__except` との整合設計が必要。 |

---

## 4. `P3`（低優先・必要時対応: 5 件）

| 順位 | Issue | 予想難易度 | 主な対象・理由 |
|---:|---|---|---|
| 1 | [#82](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/82) `実 Windows CE 6.0 差分テストで検出された低優先度エラーコード・挙動差の追跡` | **Lv.1〜2（低〜中低）** | 現状 `diff_allowlist.json` 登録済み（互換性優先の案 1）。アプリ側の依存が見つかった項目だけ局所修正すればよい。 |
| 2 | [#86](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/86) `#81 Wave 2b: Credential Manager（Cred* 4 API）および RAS（RasEnumConnections / RasDial）のホスト転送` | **Lv.3（中）** | WinCE `CRED` / `RASCONNW` / `RASDIALPARAMSW` ↔ Desktop 構造体変換。必要性が低いため `P3`。 |
| 3 | [#88](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/88) `#81 Wave 3b: CeGetFileNotificationInfo・ユーザー通知スケジューラ 5 API・SetDialogAutoScrollBar の検討・実装` | **Lv.3（中）** | ファイル通知詳細・通知スケジューラ・自動スクロール。実害顕在化時に対応/分類。 |
| 4 | [#75](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/75) `差分テストランナーのクラッシュ隔離（SEH/タイムアウト）および CE 5.0 / Windows Mobile 基準ログ対応` | **Lv.3（中）** | 例外境界ケース・別 OS バージョン（CE 5.0 / WM 6.x）の追加検証が必要になった段階で着手。 |
| 5 | [#5](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/5) `検証環境の拡充` | **Lv.2〜3（中低〜中）** | Windows 11 ARM 23H2+・Win10 on ARM 等、他ホスト環境での回帰検証。実機調達・テスト実施に依存。 |

---

## 5. トラッキングロードマップ & 長期課題（7 件）

| 区分 | Issue | 予想難易度 | 位置づけ・備考 |
|---|---|---|---|
| ロードマップ（継続中） | [#59](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/59) `API compatibility manifest, coverage tracking and automated regression audits` | **Lv.2（中低・残作業）** | MVP（`api_status.json`, `api_audit.py`, CI）および `#76`（全 8 シム DLL `UNKNOWN=0` 達成）は完了。残は CE 基準エクスポート比較の拡充等。 |
| ロードマップ（継続中） | [#72](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/72) `Improve Windows CE API behavioral compatibility through differential testing` | **Lv.3（中・継続）** | MVP・Wave 1〜3（133 ケース `MISMATCH=0`）・CI 統合まで完了。子タスクは `#73`, `#74`, `#75`, `#82` へ分割済み。 |
| 親トラッカー | [#81](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/81) `COREDLL / SHCORE / WS2 の未分類部分実装・スタブ群の整理と方針決定` | **Lv.2〜3（親管理）** | 全 66 API を Wave 別サブ Issue（`#84`〜`#89`）へ分割済み。 |
| 長期課題 | [#58](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/58) `Windows RT 8.1対応` | **Lv.4〜5（高〜極高）** | RT 8.1 固有の API セット・ARMv7 Thumb-2 環境差・デプロイ制約・署名要件の調査とビルド分離。 |
| 長期課題 | [#52](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/52) `Unported WinCE proprietary subsystems and deep CE COM stacks (CEDB, DirectShow, PIM/HTMLView)` | **Lv.5（極高）** | CEDB/EDB エンジン・DirectShow フィルタ・POOM/HTMLView の独自再実装が必要（29 API 紐付け済み）。 |
| 長期課題 | [#51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51) `WinCE kernel driver and physical memory emulation (VirtualCopy / hardware driver DLLs)` | **Lv.5（極高）** | カーネル権限・物理メモリマップ・デバイスドライバモデルエミュレーション（4 API 紐付け済み）。原則非対象領域。 |
| 長期課題 | [#60](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/60) `ロードマップ:24H2以降の対応およびaarch64ネイティブ対応の構想` | **Lv.5（極高）** | Windows 11 24H2+ の WOW/ARM32 状況を見据えた AArch64 上での A32 動的バイナリ変換・インタプリタ構想。 |

---

## 6. 推奨着手順（実践ガイド）

1. **まず低コスト・高効果で片付くもの（Quick Wins）**: `#89`（Wave 4 `DEFERRED` 整理）→ `#87`（Wave 3a `KernelIoControl`）→ `#84`（Wave 1 直接ホスト転送 17 API）→ `#73`（他シム DLL の差分プローブ追加）（`#50` / `#15` / `#76` / `#80` 完了済み）
2. **中核安定化・実アプリ互換強化**: `#33`（+ `#77` CommandBar 系）→ `#66`（→ `#39`）→ `#42` → `#35` → `#64` → `#11` → `#78` / `#85` / `#74`
3. **実アプリ遭遇時・環境追加時のオンデマンド対応**: `#45`, `#47`, `#79`, `#86`, `#88`, `#75`, `#82`, `#5`
4. **基盤完成後の長期研究**: `#58`, `#52`, `#51`, `#60`
