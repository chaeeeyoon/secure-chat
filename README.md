# 매우 안전한 채팅 서비스

개발 편의를 위해 HTTP로 구동(`cookie_secure=0`). 실제 배포 시엔 HTTPS + `cookie_secure=1` + HSTS 적용 필요함

PHP 게시판을 확장한 실시간 채팅 서비스. APM(Apache+PHP+MySQL) + WebSocket(PHP/Ratchet)으로 구성.

## 실행 방법

```bash
docker compose up --build
```

- 게시판/채팅: http://localhost:8080
- WebSocket: ws://localhost:8081 (브라우저 JS가 자동으로 연결함)

최초 실행 시 `db/init.sql`이 자동으로 실행되어 스키마가 생성됩니다.

## 사용 흐름

1. `/register.php` 회원가입 → `/login.php` 로그인
2. `/index.php` 게시판 글쓰기/조회
3. `/friends.php` 아이디로 친구 요청 보내기·수락
4. `/chat.php?with=친구아이디` 실시간 채팅 (텍스트/이미지/파일/URL 미리보기)

## 구조

```
secure-chat/
├── docker-compose.yml
├── db/init.sql              # DB 스키마
├── web/                     # Apache + PHP 앱
│   ├── Dockerfile
│   └── public/
│       ├── config.php       # 세션/보안 헤더/환경설정
│       ├── db.php           # PDO 연결
│       ├── auth.php         # 로그인 상태/브루트포스 방지
│       ├── csrf.php         # CSRF 토큰 발급·검증
│       ├── security.php     # SSRF 방지, 파일 업로드 검증, XSS escape 헬퍼
│       ├── register.php / login.php / logout.php
│       ├── index.php        # 게시판
│       ├── friends.php      # 친구 추가/수락
│       ├── chat.php         # 채팅 UI + ws 토큰 발급
│       ├── download.php     # 업로드 파일 다운로드 (권한 검사)
│       ├── api/
│       │   ├── messages.php     # 대화 이력 조회
│       │   ├── upload.php       # 이미지/파일 업로드
│       │   └── url_preview.php  # URL 미리보기 (SSRF-safe curl)
│       └── assets/
└── websocket/                # PHP Ratchet 기반 WebSocket 서버 (별도 컨테이너)
    ├── Dockerfile
    ├── composer.json
    └── server.php
```
## AI 도움 관련
본 프로젝트는 코드 작성 및 보안 검토 과정에서 Claude(Anthropic)의 도움을 받았습니다.
- 초기 구현(게시판 확장, 인증, 친구추가, WebSocket 채팅, 파일/URL 첨부) 설계 및 코드 작성
- 완성된 코드에 대한 보안 취약점 리뷰 및 수정 