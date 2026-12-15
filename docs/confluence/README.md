# Confluence 공유본

팀원과 공유하려고 저장소 문서를 Confluence 페이지 단위로 다시 정리한 것이다(2026-12-11). 원본은 저장소 `docs/`이고, 내용이 다르면 원본이 맞다. 원본을 바꾸면 이 페이지들도 함께 고친다.

## 페이지 트리

| 파일 | Confluence 페이지 제목 | 원본 |
| --- | --- | --- |
| `00-home.md` | sipstack (상위 페이지) | README.md, HANDOFF.md |
| `01-architecture.md` | 1. 구조 | architecture.md, media-process.md, mctl-protocol.md |
| `02-history.md` | 2. 마일스톤 이력 | m1-plan.md ~ m6-sprints.md, m*-gate.md |
| `03-quality.md` | 3. 품질과 검증 | requirements/, evidence.md, review-*.md, soak.md, interop.md |
| `04-operations.md` | 4. 설치와 운영 | quickstart.md, runbook.md, sizing.md, flags.md |
| `05-decisions.md` | 5. 주요 결정 | decisions.md |
| `06-release-v0.6.0.md` | 6. 릴리스 노트 v0.6.0 | releases/v0.6.0.md |
| `07-roadmap.md` | 7. 고도화 계획 | enhancement/stack-roadmap.md |

## 올리는 법

1. Confluence 스페이스에 `sipstack` 상위 페이지를 만들고 `00-home.md`를 붙인다.
2. 그 아래에 01~07을 하위 페이지로 만든다.
3. 편집기에 Markdown을 그대로 붙이면 표와 코드 블록이 변환된다. 변환이 깨지면 `/markdown` 매크로에 넣는다.
4. 페이지 안의 `저장소: docs/...` 표기는 GitHub 링크로 바꾼다(`https://github.com/kchul199/sipstack/blob/main/docs/...`). 저장소는 비공개라 권한이 있는 사람만 열린다.

## 아직 비어 있는 곳

- `03-quality.md` 4장과 `00-home.md`의 6시간 소크 결과: 17:07 판정 뒤 채운다.
- M6 게이트 판정: `m6-gate.md`를 쓴 뒤 채운다.
