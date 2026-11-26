# Dots Reviewer 라이브 활성화 및 복구 런북

이 문서는 소유자가 `piomo-dots-reviewer` 브릿지와 PiOMO 확장을 이용해 ChatGPT Pro(`세미dot`)와 연결하고, 상태를 진단하며, 문제 시 안전하게 복구하는 절차를 안내합니다.

> **중요 보안 원칙:** 이 문서의 모든 예시는 `<secret>` 같은 자리표시자만 사용합니다. 실제 `/mcp-<secret>` 경로, 전체 커넥터 URL, `bridge.secret` 값은 채팅, 로그, 스크린샷, 이슈 본문에 절대 남기지 마세요.

---

## 1. 준비 및 점검

라이브 연결 전 로컬 환경과 단계 구분을 먼저 확인합니다.

### Stage-1(오프라인) vs Stage-2(Gate B 라이브) 구분

| 단계 | 목적 | 라이브 `~/.omo-stable-500` 및 실계정 변경 여부 |
| --- | --- | --- |
| Stage-1 (오프라인 격리 검증) | 타입체크, 빌드, 단위 테스트, `os.tmpdir()` 격리 SDK E2E, 설치기 기본 `--dry-run` 확인 | 변경 없음 (0 writes) |
| Stage-2 (Gate B 라이브 활성화) | 소유자 Gate B 승인 후 `ngrok` 터널, `chatgpt.com/plugins` 커넥터 등록, 1회 라이브 왕복 확인 및 선택적 라이브 설정 반영 | 승인된 단계에서만 변경 |

### 사전 점검 명령

프로젝트 루트(`piomo-dots-reviewer`)에서 로컬 상태와 SQLite·권한을 점검합니다.

```bash
node dist/src/cli.js doctor
```

(`cli doctor` 명령은 상태 디렉터리 권한(`windowsAcl`), `probe.sqlite` 초기화(`sqlite`), 이미 실행 중인 브릿지 응답(`bridge`)을 점검해 JSON으로 출력합니다. `--state-dir <path>`로 별도 상태 경로를 지정할 수 있습니다.)

터널 도구도 함께 확인해 둡니다.

```bash
ngrok version
```

- 기본 상태 디렉터리: `DOTS_REVIEWER_STATE_DIR` 환경변수가 있으면 그 경로를 쓰고, 없으면 Windows에서는 `%LOCALAPPDATA%\dots-reviewer`, 그 외 환경에서는 `~/.dots-reviewer`를 사용합니다.
- `~/.omo-stable-500`, `~/.omo`, `~/.somo`, `LIVEHOME` 아래 경로를 상태 디렉터리로 지정하면 보안상 즉시 거부됩니다.

---

## 2. 터널 및 서버 실행

로컬 루프백 브릿지(`127.0.0.1:47399`)와 공개 HTTPS 터널을 함께 켭니다.

```bash
node dist/src/cli.js serve --tunnel ngrok
```

- **중요 (`--inspect=false` 자동 전달):** 소유자가 `--inspect` 없이 `cli serve --tunnel ngrok`만 실행해도 브릿지(`src/tunnel.ts`)가 내부적으로 `ngrok` 프로세스에 `--inspect=false`를 자동 전달합니다. 따라서 `127.0.0.1:4040` 검사 웹 화면이 열리지 않아 비밀 MCP 경로가 로컬 검사 화면에 노출되지 않습니다. (`--inspect=false`는 `cli serve`에 사용자가 직접 넘기는 CLI 플래그가 아닙니다.)
- **고정 도메인 vs 임시 도메인:**
  - 고정 도메인이 있다면 `--ngrok-url <고정도메인>`을 함께 전달합니다. 재시작해도 공개 주소가 바뀌지 않으므로 기존 커넥터를 그대로 유지할 수 있습니다.
    ```bash
    node dist/src/cli.js serve --tunnel ngrok --ngrok-url <고정도메인>
    ```
  - `--ngrok-url` 없이 실행하면 재시작할 때마다 새 `https://*.ngrok-free.dev` 주소가 발급됩니다. 터널 URL이 바뀌면 `chatgpt.com/plugins`의 커넥터 URL을 새 주소로 다시 등록하고 재페어링해야 합니다.
- **외부 HTTPS 터널 대안:** 이미 다른 공식 HTTPS 터널이나 리버스 프록시를 실행 중이라면 `--external-url` 옵션을 사용합니다.
  ```bash
  node dist/src/cli.js serve --tunnel external --external-url <https-url>
  ```
- **포트·경로 변경(선택):** `--port <n>`, `--state-dir <path>`를 추가로 지정할 수 있습니다.
- **서버 및 터널 종료:** 실행 중인 터미널에서 `Ctrl+C`를 누르거나, Windows에서 브릿지와 하위 `ngrok` 프로세스 트리를 한꺼번에 종료하려면 PID를 확인해 아래 명령을 실행합니다.
  ```cmd
  taskkill /PID <pid> /T /F
  ```

---

## 3. 페어링 및 커넥터 등록

### 3-1. 페어링 창 열기

`serve`가 실행 중인 상태에서 새 터미널을 열고 페어링 창을 엽니다(예: 5분).

```bash
node dist/src/cli.js pair --window 5m
```

(`cli pair`는 신규 구독 허용 시간 `activePairingUntil`을 열고 마스킹된 경로 `/mcp-****`만 출력합니다.)

### 3-2. 로컬 ACL 보호 DB에서 시크릿 경로 꺼내기

CLI는 보안상 전체 시크릿 경로를 터미널에 출력하지 않습니다. 커넥터 URL은 `serve`가 출력한 `publicUrl`과 `/mcp-<secret>` 경로를 합친 `https://<publicUrl-host>/mcp-<secret>`입니다.

최초 등록 시에는 로컬 ACL 보호 DB(`<stateDir>/probe.sqlite`의 `bridge_meta` 테이블, 키 `mcp.secret`)에서 직접 읽어 결합합니다. 아래 검증된 명령을 실행하면 `/mcp-<64자리 hex>` 경로를 출력합니다.

```bash
node --input-type=module -e "import { DatabaseSync } from 'node:sqlite'; import { homedir } from 'node:os'; import { join } from 'node:path'; const dir = process.env.DOTS_REVIEWER_STATE_DIR || (process.platform === 'win32' && process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'dots-reviewer') : join(homedir(), '.dots-reviewer')); const db = new DatabaseSync(join(dir, 'probe.sqlite'), { readOnly: true }); console.log('/mcp-' + db.prepare('SELECT value FROM bridge_meta WHERE key = ?').get('mcp.secret').value); db.close();"
```

(`--state-dir`로 별도 경로를 썼다면 위 명령 실행 전에 `DOTS_REVIEWER_STATE_DIR` 환경변수를 해당 경로로 맞추세요.)

> **주의:** 위 명령으로 출력된 `/mcp-<secret>` 값과 조합한 전체 커넥터 URL은 절대 채팅, 로그 파일, 스크린샷에 붙여넣거나 남기지 마세요.

### 3-3. `chatgpt.com/plugins`에 No-auth MCP 커넥터 등록

1. 브라우저에서 `chatgpt.com/plugins`로 이동해 새 MCP 커넥터 추가를 엽니다.
2. 인증 방식은 **No-auth**(인증 없음)로 선택합니다.
3. URL 칸에 `serve`가 출력한 `publicUrl`과 방금 조회한 `/mcp-<secret>`을 합친 전체 주소(`https://<publicUrl-host>/mcp-<secret>`)를 입력하고 저장합니다.

---

## 4. 세미dot 구독 지시

커넥터가 연결된 `세미dot` 세션에서 아래와 같이 이벤트 구독을 지시합니다.

- 이벤트 이름: `review.requested`
- 구독 인자: `{"channel":"dots-reviewer"}`

지시 예시(그대로 전달):

> 연결된 `dots-reviewer-bridge` 커넥터에서 `review.requested` 이벤트를 인자 `{"channel":"dots-reviewer"}`로 구독해 주세요. 이후 `review.requested` 알림이 오면 `get_review_payload`로 현재 턴의 모든 청크(`part`)를 끝까지 조회한 뒤, 필요한 읽기 전용 도구 호출 또는 최종 리뷰를 `submit_review`로 제출하세요.

**반드시 지킬 규칙:**
- **재연결이나 구독 갱신(`refreshBefore`) 때도 인자 `{"channel":"dots-reviewer"}`를 절대 바꾸지 마세요.** 브릿지는 `(url, secret, eventName, canonicalArguments)` 조합으로부터 내부 구독 식별자(`run_id`)를 파생합니다. 인자가 달라지면 기존 구독과 다른 별도 구독으로 간주되어 갱신이 거부될 수 있습니다.
- 페어링 창(`--window 5m`)은 **신규 구독**만 제한합니다. 페어링 창이 닫힌 뒤에도 이미 활성화된 구독의 `refreshBefore` 갱신은 대기 중인 큐를 보존한 채 계속 수락됩니다.

---

## 5. 상태 진단 및 오류 분류

### 상태 확인 명령

- 터미널에서 전체 상태 조회(시크릿 마스킹됨):
  ```bash
  node dist/src/cli.js status
  ```
- 환경·SQLite·브릿지 헬스 재점검:
  ```bash
  node dist/src/cli.js doctor
  ```
- PiOMO 세션 내부에서 확인: `/dots-status` 입력(비밀 경로는 `/mcp-****`로 마스킹되어 표시됨).
- 멈춘 리뷰 요청 수동 취소:
  ```bash
  node dist/src/cli.js cancel --request-id <request_id>
  ```

### 오류 코드별 의미와 다음 행동

| 오류 코드 | 의미 | 다음 행동 |
| --- | --- | --- |
| `bridge_unreachable` | 루프백 브릿지 데몬(`127.0.0.1:<port>`)이 꺼져 있거나 `bridge.json` / `bridge.secret`을 읽을 수 없음 | `node dist/src/cli.js serve --tunnel ngrok`으로 브릿지를 시작한 뒤 `cli doctor`로 연결 확인 |
| `health_auth_mismatch` | 대상 포트의 리스너가 현재 `stateDir`의 `bridge.secret` 상호 HMAC 챌린지를 통과하지 못함(다른 프로세스 충돌 또는 오래된 `bridge.json` 잔류) | 충돌 프로세스를 확인·종료하거나 다른 `--port`를 지정해 `serve` 재기동 |
| `no_active_subscription` | 활성화된 `review.requested` 웹훅 구독이 0건임 | `cli pair --window 5m` 실행 후 세미dot에 `review.requested` (`{"channel":"dots-reviewer"}`) 구독 재지시 |
| `subscription_disabled` | 웹훅 콜백 전송 시 상대 엔드포인트가 `410`을 반환해 구독이 비활성화됨 | `chatgpt.com/plugins`에서 커넥터 상태를 확인하고, 필요 시 커넥터 재등록 후 `cli pair`로 다시 구독 |
| `pairing_window_closed` | 페어링 창이 닫힌 상태에서 신규 `events/subscribe` 요청이 도착함 | `node dist/src/cli.js pair --window 5m`으로 창을 연 뒤 구독 재시도 |
| `anti_echo_rejected` | 세미dot이 `"auto"`, `"ping"`, `"hello"`, `"test"`, 빈 문자열 또는 지시문을 그대로 되풀이해 `submit_review`가 거부됨 | `get_review_payload` 전체 청크를 읽고 실제 파일 인용과 `verdict`를 포함해 다시 제출하도록 확인 |

---

## 6. 시크릿 회전

노출이 의심되거나 주기적 교체가 필요할 때 두 비밀값을 구분해 회전합니다. 실행 중인 데몬이 자동으로 동기화됩니다.

1. **커넥터 MCP 경로 시크릿 회전 (`mcpSecret`):**
   ```bash
   node dist/src/cli.js rotate-secret
   ```
   - `/mcp-<secret>` 경로가 즉시 새 값으로 바뀌며 기존 커넥터 URL은 바로 무효화됩니다.
   - 회전 후에는 `cli pair --window 5m`을 열고 3-2절의 DB 조회 명령으로 새 `/mcp-<secret>`을 확인해 `chatgpt.com/plugins` 커넥터를 재등록·재페어링해야 합니다.

2. **로컬 루프백 Bearer 시크릿만 회전 (`--bridge-secret`):**
   ```bash
   node dist/src/cli.js rotate-secret --bridge-secret
   ```
   - 로컬 CLI·PiOMO 확장이 브릿지와 통신할 때 쓰는 `bridge.secret`만 교체합니다.
   - 외부 `/mcp-<secret>` 경로와 세미dot 구독은 그대로 유지되므로 커넥터 재등록이 필요 없습니다.

---

## 7. Stage-2 설치 및 복구

> **경고:** `scripts/install-live.mjs`의 라이브 반영(`--apply`, `--apply-omo-jsonc`, `--rollback`)은 **Stage-2 Gate B 소유자 승인을 받은 뒤에만** 실행하세요. 승인 없이 라이브 `~/.omo-stable-500` 경로를 수정하지 마세요.

### 7-1. 1단계: 드라이런으로 변경 내용 먼저 확인(기본값, 0 writes)

`--apply`나 `--apply-omo-jsonc` 없이 실행하면 파일을 전혀 수정하지 않고 변경 예정 hunk와 `pre-sha256` / `post-sha256`만 출력합니다.

```bash
node scripts/install-live.mjs --settings <settings.json 경로> --omo-jsonc <omo.jsonc 경로>
```

### 7-2. 2단계: 승인 후 두 개의 별도 명령으로 적용

`--gate-b-receipt`로 넘기는 영수증은 **전용 Gate B 승인 영수증**이어야 하며, 아래 필드를 모두 갖춰야 합니다. 하나라도 빠지거나 값이 다르면 설치기는 파일을 쓰기 전에 거부합니다.

- `"gate": "B"` - 전용 Gate B 마커(이 값이 없으면 거부)
- `"status": "approved"` (또는 `"verdict": "OKAY"`)
- `"planSha256": "39a9c081e8461e6ad8af4e0f6f0dea9bb735b33ee0fce261d79c0ebb6da4f6cc"`
- `"planPath": "<계획 파일 경로>"`

계획 검토(plan-review) 결과 영수증은 Gate B 승인 영수증이 아닙니다. `"gate": "B"` 마커가 없으므로 설치기가 거부합니다.

설치기는 안전상 `--apply`와 `--apply-omo-jsonc`를 한 명령에 섞어 실행하는 것을 거부합니다. 반드시 **두 개의 별도 명령**으로 실행하세요.

1. `settings.json`에 확장 패키지 등록(`packages` 배열에만 추가):
   ```bash
   node scripts/install-live.mjs --settings <settings.json 경로> --apply --confirm-live --gate-b-receipt <승인_receipt.json 경로>
   ```
2. `omo.jsonc`에 `"[native]".models["dots-reviewer"]` 및 양쪽 `[native].agents`의 리뷰어 3종(`plan-reviewer`, `omo-native-code-reviewer`, `omo-native-gate-reviewer`) 연결(주석 보존 텍스트 패치, `omo-native-qa-executor`는 그대로 유지):
   ```bash
   node scripts/install-live.mjs --omo-jsonc <omo.jsonc 경로> --apply-omo-jsonc --confirm-live --gate-b-receipt <승인_receipt.json 경로>
   ```

### 7-3. 백업·매니페스트 위치와 해시 확인

적용이 끝나면 각 대상 파일과 같은 디렉터리에 두 파일이 생성됩니다.
- 원본 백업: `<target>.bak-dots-reviewer-<iso>`
- 매니페스트: `<target>.dots-reviewer-manifest.json` (`preSha256`, `postSha256`, `backupPath` 포함)

라이브 파일의 실제 SHA-256 해시는 아래 명령으로 대조할 수 있습니다.

```powershell
Get-FileHash -Algorithm SHA256 <대상_파일_경로>
```

### 7-4. 복구(`--rollback`) 및 드리프트 대응(`--force`)

원본 상태로 되돌리려면 `--rollback`을 실행합니다.

```bash
node scripts/install-live.mjs --settings <settings.json 경로> --omo-jsonc <omo.jsonc 경로> --rollback --confirm-live --gate-b-receipt <승인_receipt.json 경로>
```

- 매니페스트의 `postSha256`과 현재 파일 해시가 일치할 때만 원본 `preSha256` 바이트로 복원합니다.
- 적용 후 소유자가 파일을 직접 수정해 드리프트가 발생했다면 수동 편집 유실을 막기 위해 롤백이 거부됩니다. 수동 수정본을 따로 백업(`.bak-dots-reviewer-rollback-<iso>`)하고 되돌리려면 `--force`를 함께 전달하세요.

---

## 8. 장애 복구 및 종료 체크리스트

### 장애별 원인 및 조치 표

| 증상 / 상황 | 주요 원인 | 조치 방법 |
| --- | --- | --- |
| 세미dot이 이벤트를 못 받음 | 터널 URL 변경, 페어링 창 닫힘, 구독 비활성(`410`) | `cli status`로 `state` 확인 -> 필요 시 `cli pair --window 5m` 후 커넥터 URL 재확인 및 `review.requested` 재구독 |
| `bridge_unreachable` | `serve` 미실행 또는 중단 | `node dist/src/cli.js serve --tunnel ngrok` 재시작 후 `cli doctor` 재확인 |
| `health_auth_mismatch` | 포트 충돌 또는 다른 `stateDir`의 `bridge.secret` 불일치 | 기존 리스너 종료(`taskkill /PID <pid> /T /F`) 또는 `--port` 변경 후 재시작 |
| `anti_echo_rejected` / `missing_citations` | 세미dot이 청크를 다 안 읽었거나 플레이스홀더·미관측 경로 제출 | 세미dot에 `get_review_payload` 전 청크 조회 및 실제 읽은 경로 인용을 명시해 재시도 |
| 리뷰 요청이 장시간 멈춤 | VM 응답 지연 또는 취소 필요 | `node dist/src/cli.js cancel --request-id <id>`로 현재 요청 중단 |
| `--rollback` 거부됨 | 적용 이후 파일이 수동 편집되어 해시 불일치 | 변경 유지 여부를 먼저 검토한 뒤 덮어쓰기로 복원하려면 `--force` 추가 |
| `/mcp-<secret>` 유출 의심 | 로그·채팅·스크린샷에 경로 노출 | 즉시 `node dist/src/cli.js rotate-secret` 실행 후 `cli pair` 및 커넥터 재등록 |

### 라이브 검증·사용 종료 체크리스트

1. `node dist/src/cli.js status`에서 활성 페어링 창이 닫혔는지(`activePairingUntil: null`) 확인합니다.
2. 실행 중인 브릿지와 터널을 종료합니다(`Ctrl+C` 또는 `taskkill /PID <pid> /T /F`).
3. 프로세스가 완전히 내려가 `pid_alive: false` 상태인지 확인합니다.
   - PowerShell: `Get-Process -Id <pid> -ErrorAction SilentlyContinue` 실행 시 아무 출력도 없어야 합니다.
   - `node dist/src/cli.js doctor` 실행 시 `bridge` 항목이 `"bridge_unreachable"`로 표시되어야 합니다.
4. 터미널 기록, 증빙 파일, 공유 로그에 `/mcp-<secret>`이나 `bridge.secret` 원문이 남지 않았는지 확인합니다.
