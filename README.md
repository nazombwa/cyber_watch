# 금융권 사이버 사고 상황판 · 단기 운영 배포판

## 지금 제공되는 것

- 웹 페이지 `index.html` + 승인한 사고 데이터 `data/incidents.json`
- 신문 RSS에서 새 기사 **검토 후보만** 수집하는 `scripts/collect.py`
- 매시간 약 17분(UTC)에 기사 후보 수집 후 사이트를 재배포하는 GitHub Actions (`.github/workflows/hourly.yml`)
- `scripts/build_site.py`는 일반 방문자에게 HTML·승인 사고 JSON·수집상태만 제공. **검토 전 기사 목록은 웹사이트에 공개하지 않음.**
- 로그인/DB/유료 외부 API 없음. 대상: 특정 기간 동안 공개 운영하는 간단한 안내 사이트.

**주의:** 매시간 수집/재배포와 신규 사고의 자동 확정 게시 기능은 다릅니다. 현재 **사고 등록은 사람이 검증해** `data/incidents.json`을 변경해야 합니다. 보안뉴스 RSS를 통한 실시간 수집은 배포 환경에서 첫 실행 후 확인해야 합니다. 디지털데일리의 수집 주소/허용조건은 아직 확인하지 못해 비활성 상태입니다. 원문 이용조건을 확인하세요.

## A. 가장 간단한 외부 공개 (GitHub Pages)

준비물: GitHub 계정, Git(설치: https://git-scm.com/downloads ), Python 3.10+는 **로컬 시험 시에만** 필요.

1. GitHub에서 **New repository** 클릭 → 이름 `cyber-watch` → **Public** 선택 → `Create repository`. (GitHub Pages 공개 프로젝트를 만들기 위한 예시입니다. 파일과 기사 후보 목록은 저장소에서 공개됩니다. 내부자료 업로드 금지.)
2. 이 ZIP을 원하는 폴더에 압축 해제합니다. `cyber-watch` 폴더 안에 `index.html`, `data`, `scripts`, `.github` 폴더가 있는지 확인합니다. `.github`는 숨김 폴더이므로 반드시 포함해야 합니다.
3. Windows PowerShell에서 해당 폴더로 이동하여 아래 명령을 실행합니다. **`YOUR_ID`를 본인의 GitHub 사용자명으로 수정**하세요.

```powershell
cd C:\path\to\cyber-watch
git init
git branch -M main
git add .
git commit -m "Initial cyber incident dashboard"
git remote add origin https://github.com/YOUR_ID/cyber-watch.git
git push -u origin main
```

4. GitHub 저장소 → **Settings → Pages → Build and deployment → Source: GitHub Actions**로 설정합니다.
5. GitHub 저장소 → **Actions → Publish cyber incident watch and collect new articles → Run workflow**를 한 번 실행합니다.
6. Actions의 실행 결과가 성공인지 확인한 뒤 **Settings → Pages**에 표시된 실제 URL로 접속합니다. 일반적 주소 형식은 `https://YOUR_ID.github.io/cyber-watch/`이지만, 정확한 주소는 GitHub 화면에서 확인하세요.
7. **Settings → Actions → General → Workflow permissions**에서 기본 `GITHUB_TOKEN`의 저장소 쓰기 권한이 제한돼 있다면 변경하거나, 후보 목록 자동 커밋 단계가 실패할 수 있습니다. Pages 배포 자체와 후보 목록 저장은 별도 단계입니다.

*Pages URL은 공개입니다. 공유 전에 웹페이지에 등록된 사고 내용·출처를 검토하세요.*

## B. 기사 수집/갱신 확인

- **Actions 탭**에서 수집 실행 성공 여부와 RSS 오류 로그를 확인합니다.
- `data/collection_status.json` : 마지막 수집 시도와 성공 시각. 성공 시각은 사이트에 반영되지만 **사고 등록 시각이 아닙니다.**
- `data/candidates.json` : AI 추출이 아니라 **RSS 제목 키워드로 걸러낸 기사 검토 후보**. 이 목록을 열어서 실제 사고인지 확인합니다.
- `data/incidents.json` : 검증된 사고만 기록하는 **공개용 데이터**. 기사 후속보도는 같은 사고의 `articles`/`updates`에 추가합니다.
- 수정할 때는 GitHub 웹 화면에서 `data/incidents.json` 편집→Commit changes, 또는 로컬 `git add .; git commit ...; git push` 합니다. `main`에 적용하면 사이트가 재배포됩니다.
- **GitHub Actions 정기 실행은 정확히 1시간마다 보장되지 않습니다.** 지연/실행 누락이 있을 수 있습니다.
- 웹페이지는 열려 있는 동안 5분마다 승인 사고 JSON을 다시 불러옵니다. 새로 배포된 정보를 보려면 새로고침해도 됩니다.

## C. 로컬 미리보기

Python 3.10 이상에서 프로젝트 폴더를 열고:

```powershell
python scripts/validate.py
python scripts/build_site.py
python -m http.server 8080 --directory _site
```

브라우저 주소: `http://localhost:8080/`. 종료: PowerShell에서 `Ctrl+C`.

## D. 운영 종료

1. GitHub 저장소 → **Settings → Pages**에서 사이트 배포를 비활성화하거나 저장소를 삭제합니다.
2. **Actions**에서 워크플로를 비활성화하여 예약 수집을 중지합니다.
3. 임시 운영 후에도 공개 기사 URL/사고 데이터가 저장소에 남아 있을 수 있으므로 저장소 공개 여부 및 보존 필요성을 확인합니다.

## 공개 전 점검

- 웹페이지에 올리는 모든 내용은 보도 등 공개된 근거만 사용합니다.
- 실제 사고발생일 미확인 시 `occurred`를 빈 문자열로 두고 `disclosed`로 정렬합니다.
- 숫자 단위(`명` / `건` / `계정`)를 혼합해 합계로 만들지 않습니다.
- AI 또는 키워드가 탐지한 사고 후보를 **자동으로 사실 확정해 공개하지 않습니다.**
- 사고원인, 유출규모, 사실 확정 여부는 기사를 통해 확인된 것만 게시하고 미확인은 `알 수 없음` 표시.
- 허용되지 않은 기사 크롤링/본문 재배포를 하지 않습니다. 사이트에는 짧은 독립 요약과 원문 링크만 사용합니다.

## 파일 구성

```text
index.html                         대시보드
 data/incidents.json               공개 승인 사고
 data/candidates.json              검토 후보 (사이트에는 미배포)
 data/feeds.json                   RSS 주소 설정
 data/collection_status.json       마지막 수집 시각 및 오류 상태
 scripts/collect.py                RSS 후보 수집
 scripts/validate.py               승인 데이터 형식 검사
 scripts/build_site.py             공개파일 패키징
 .github/workflows/hourly.yml      자동 수집 및 Pages 배포
```
