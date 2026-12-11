# 보안뉴스 + 데일리시큐 자동수집 전환

이 패키지는 GitHub의 `nazombwa/cyber_watch`에 덮어쓸 파일만 담았습니다. HTML과 승인된 사고(`data/incidents.json`)는 변경하지 않습니다.

## GitHub에 반영할 파일 (6개)
- `data/feeds.json` (교체): 보안뉴스 2개 + 데일리시큐 2개 공식 RSS.
- `scripts/collect.py` (교체): RSS 기사 후보 저장.
- `scripts/search_collect.py` (신규): 두 매체 검색, 2026-10-01부터 소급수집.
- `scripts/triage.py` (신규 또는 교체): 키워드 기준 기사 후보 분류.
- `.github/workflows/hourly.yml` (교체): 매시간 RSS + 최근 검색 + 저장 + 배포.
- `.github/workflows/backfill.yml` (신규): 10월 이후 과거 기사 후보 1회 검색.

저장소에서 각 경로를 열어 내용 교체/생성 후 Commit. 모든 파일을 등록한 뒤 `Actions > Cyber Watch Historical Search > Run workflow`를 한 번 실행하세요. 다음으로 `Cyber Watch Hourly > Run workflow`를 실행하여 RSS 수집 수와 오류를 확인하세요.

## 주의
- RSS 4개에는 서로 중복되는 기사가 있을 수 있으며, 후보가 곧 실제 사고 건수는 아닙니다.
- 소급 검색은 Google 뉴스 검색의 색인 범위에 의존하므로 10월 이후 전수 수집을 보장하지 않습니다.
- 신규 기사는 `data/candidates.json`과 `data/review_queue.json`에만 저장됩니다. 공개용 사고 목록(`data/incidents.json`)에는 자동 확정 반영하지 않습니다.
- GitHub Pages는 공개 웹사이트이며, 후보 데이터가 저장된 Public 저장소 자체도 공개됩니다. 기사 본문, 계정정보, 내부 검토 내용이나 비공개 정보는 저장하지 마세요.
- 언론사 콘텐츠 이용 조건을 별도로 확인해야 합니다.
