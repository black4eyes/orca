# 업스트림 동기화 전 공급망 검사

관리자 Mac에서 다음 명령을 한 번 실행한다. 기본값은 공식 main의 현재 커밋이다. 지난 결과를 재검사하려면 `--candidate`와 전체 40자리 SHA를 전달한다.

```sh
~/.local/bin/orca-upstream-audit
```

설치된 검사기는 두 저장소의 작업 파일 밖에서 실행된다. 매번 격리된 bare 저장소로 공식 브랜치를 조회하고 `~/workspace/orca`의 Git 객체를 재사용한다. 후보의 락파일과 매니페스트만 꺼내 검사한다. [검사기 소스](../../config/scripts/dependency-security/upstream/audit-upstream.py)

| 판정 대상      | 출처와 기준                                                                                                                                                                                                                                                                         |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 후보·비교 기준 | 후보는 HTTPS `stablyai/orca`의 main 이력에 있어야 한다. 마지막 수용 SHA는 HTTPS `black4eyes/orca`의 main에 기록된 `config/fork-upstream.sha`에서 읽는다. 기록된 기준부터 후보까지 선조 관계를 확인한다.                                                                             |
| 검사 정책      | 포크에서 검토한 커밋 `80832916863c79a02e62b597e6ccecb314005ace`의 검사기·예외 목록·Rust 정책을 사용한다. 포크 기본 브랜치에서 해당 도구나 정책이 달라지면 관리자가 차이를 검토하고 로컬 검사기 기준을 갱신한다.                                                                     |
| JavaScript     | pnpm 12.18.0이 npm 공식 레지스트리에 5개 워크스페이스의 락파일을 조회한다. high·critical은 차단한다. 예외 적용에는 포크 정책의 패키지·버전·권고 ID·범위·유효기간 및 패치 해시가 일치해야 한다. 불완전한 응답은 검사 오류다.                                                         |
| Rust           | 각 네이티브 Cargo 매니페스트를 cargo-deny 0.20.2의 `--locked` 모드와 포크의 `config/cargo-deny.toml`로 검사한다. RustSec 권고 검사 전체가 성공해야 한다. 정책 오류와 실패 내역은 크레이트별 로그에 남긴다.                                                                          |
| Ruby           | 모바일 배포 도구의 `mobile/Gemfile.lock`을 bundler-audit 0.9.3으로 검사한다. RubySec DB의 커밋을 기록한다. 도구가 미패치 젬이나 안전하지 않은 출처를 보고하면 로컬 채택을 보류한다. [RubySec 권고 DB](https://github.com/rubysec/ruby-advisory-db)                                  |
| 코드·검사 범위 | 설치 훅, 매니페스트, 네이티브 코드, Actions, 빌드 설정 등 기존 포크 정책의 보호 경로가 바뀌면 해당 SHA에 대한 검토가 필요하다. 스크립트가 인식한 락파일 형식에서 감사 범위 밖의 파일을 발견하면 검사 오류로 기록한다. 소스 변경 의도와 보안 정책 완화의 필요성은 관리자가 판단한다. |

표준 출력은 실행당 JSON 한 줄이다. 원본 로그는 `~/.local/share/orca-upstream-audit/reports/<실행>/`에 남긴다. 우선 `summary.json`의 상태·차단 권고·보호 경로 수만 읽고 필요한 파일을 연다. `changes.json`은 보호 경로 목록, `tmp/dependency-security/*.json`은 워크스페이스별 npm 결과, `*.log`는 도구별 실행 로그, `ruby.json`은 Ruby 권고다. 재검사 시점에 권고 DB가 갱신되면 같은 SHA에서도 결과가 달라질 수 있다.

| 종료 코드 | 상태                    | 처리                                                                                                                        |
| --------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| 0         | AUTOMATED_CHECKS_PASSED | 자동 검사 통과. 실제 기능 diff 검토와 통합 PR 검증을 진행한다.                                                              |
| 1         | BLOCKED                 | 차단 권고가 있다. 수정된 후보를 새로 검사한다.                                                                              |
| 2         | REVIEW_REQUIRED         | 의존성 검사가 통과했고 보호 경로가 바뀌었다. 해당 SHA의 변경을 검토한다.                                                    |
| 3         | ERROR                   | 감사 입력 누락, 정책 불일치, 네트워크·도구 오류 또는 Rust 검사 실패 등으로 통과를 확인할 수 없다. 로그에서 원인을 확인한다. |

이 명령은 업스트림 채택 전의 로컬 판정을 담당한다. 포크 통합 PR에서는 별도의 필수 GitHub 상태 `orca-fork/supply-chain`이 해당 PR head SHA를 검사한다. 현재 배포된 GitHub 게이트의 락파일 검사는 JavaScript와 Rust를 대상으로 한다.

## 검사 환경

로컬 설치 위치는 `~/.local/bin/orca-upstream-audit` 및 `~/.local/share/orca-upstream-audit/runtime`이다. 런처를 수정할 때 검토한 사본을 재설치한다. 후보 브랜치의 스크립트로 기존 설치를 자동 교체하지 않는다.

- Python 3.11 이상과 Git, Node를 사용한다. `runtime/bin`에 Git·Node·pnpm·Cargo·rustc·cargo-deny가 있다.
- `runtime/node_modules`에는 포크 기준 커밋에서 빌드한 `@orca/process-host`와 기준 락파일의 `yaml@2.9.1`, `zod@4.6.7`을 사용한다. npm 도구와 라이브러리 배포본은 공식 레지스트리 무결성 값으로 확인한다.
- 이 Mac의 Cargo와 rustc는 공식 Rust 배포본 1.100.1이고 cargo-deny는 공식 릴리스 체크섬으로 확인했다. `runtime/gems`는 시스템 Ruby에 맞춘 Bundler 2.4.22, Thor 1.5.0 및 bundler-audit 0.9.3을 사용한다. 젬 파일은 RubyGems 배포본 SHA-256으로 확인했다.
