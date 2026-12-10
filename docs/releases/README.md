# 릴리스 노트 쓰는 법 (PKG-009)

태그 `vX.Y.Z`마다 이 디렉터리에 `vX.Y.Z.md`를 둔다. 노트가 없으면 릴리스 작업(`.github/workflows/release.yml`)이 아무것도 올리지 않고 실패한다. 아래 틀을 복사해 쓴다. 첫 릴리스는 M6 게이트 뒤 `v0.6.0`이다(D-58 ①).

```markdown
# sipstack vX.Y.Z (YYYY-MM-DD)

## 요약
한두 문장: 이 판에서 무엇이 되는가.

## 바뀐 동작
| 무엇 | 전 | 지금 | 운영자가 할 일 |
| --- | --- | --- | --- |

## 새 플래그와 기본값
| 실행 파일 | 플래그 | 기본값 | 뜻 |
| --- | --- | --- | --- |
(전체는 docs/flags.md)

## 올리는 순서
1. vbgw-media를 먼저 한 노드씩(runbook.md 2장의 롤링 교체).
2. 그다음 vbgw.
3. mctl 규격이 바뀌었으면 여기에 적는다(바뀌지 않았으면 "mctl 호환").

## 되돌리는 법
이전 태그의 이미지나 실행 파일로 같은 순서로 바꾼다. 되돌릴 수 없는 변경(파일 형식, 저장 데이터)이 있으면 여기에 적는다.

## 닫은 요구사항
ID 목록과 증빙(docs/evidence.md).

## 알려진 한계
열린 요구사항(-skip)과 이유.

## 받기
- 이미지: ghcr.io/kchul199/sipstack-{vbgw,vbgw-media,sipproxy}:X.Y.Z
- 실행 파일: 릴리스의 sipstack-vX.Y.Z-linux-{amd64,arm64}.tar.gz와 sha256sums.txt
```
