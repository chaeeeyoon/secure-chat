<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';
require_once __DIR__ . '/security.php';

$uid = require_login();
$withUsername = trim((string)($_GET['with'] ?? ''));
$peer = null;

if ($withUsername !== '' && is_valid_username($withUsername)) {
    $stmt = db()->prepare('SELECT id, username FROM users WHERE username = :u');
    $stmt->execute([':u' => $withUsername]);
    $candidate = $stmt->fetch();
    if ($candidate) {
        // Authorization check: you may only open a chat with an ACCEPTED friend.
        $check = db()->prepare(
            'SELECT 1 FROM friends WHERE status = "accepted" AND
             ((requester_id = :me AND addressee_id = :them) OR (requester_id = :them AND addressee_id = :me))'
        );
        $check->execute([':me' => $uid, ':them' => (int)$candidate['id']]);
        if ($check->fetch()) {
            $peer = $candidate;
        }
    }
}

// One-time, 60-second token used only to authenticate the websocket handshake.
// (The websocket server runs on a different port and can't read the PHP session cookie
//  directly, so we hand it a short-lived opaque token instead of, say, trusting a
//  client-supplied user_id.)
$wsToken = null;
if ($peer) {
    $wsToken = bin2hex(random_bytes(32));
    $stmt = db()->prepare('INSERT INTO ws_tokens (token, user_id, expires_at) VALUES (:t, :u, DATE_ADD(NOW(), INTERVAL 60 SECOND))');
    $stmt->execute([':t' => $wsToken, ':u' => $uid]);
}

$friends = db()->prepare(
    'SELECT u.username FROM friends f
     JOIN users u ON u.id = IF(f.requester_id = :me, f.addressee_id, f.requester_id)
     WHERE (f.requester_id = :me OR f.addressee_id = :me) AND f.status = "accepted"
     ORDER BY u.username'
);
$friends->execute([':me' => $uid]);
$friends = $friends->fetchAll();
?>
<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8"><title>채팅</title>
<link rel="stylesheet" href="/assets/css/style.css"></head>
<body>
<nav class="topnav">
  <a href="/index.php">게시판</a>
  <a href="/friends.php">친구</a>
  <span>채팅</span>
</nav>
<div class="chat-layout">
  <aside class="friend-list">
    <h2>친구</h2>
    <?php foreach ($friends as $f): ?>
      <a class="friend-link <?= ($peer && $peer['username'] === $f['username']) ? 'active' : '' ?>"
         href="/chat.php?with=<?= urlencode($f['username']) ?>"><?= e($f['username']) ?></a>
    <?php endforeach; ?>
    <?php if (!$friends): ?><p>친구를 먼저 추가하세요.</p><?php endif; ?>
  </aside>

  <main class="chat-main">
    <?php if (!$peer): ?>
      <p>왼쪽에서 대화할 친구를 선택하세요.</p>
    <?php else: ?>
      <h2>with <?= e($peer['username']) ?></h2>
      <div id="messages" class="messages"></div>
      <form id="chat-form">
        <input type="text" id="msg-input" placeholder="메시지를 입력하세요" autocomplete="off">
        <label class="filebtn">📎<input type="file" id="file-input" hidden></label>
        <button type="submit">보내기</button>
      </form>
      <form id="url-form">
        <input type="url" id="url-input" placeholder="공유할 URL 붙여넣기">
        <button type="submit">미리보기 보내기</button>
      </form>
    <?php endif; ?>
  </main>
</div>

<?php if ($peer): ?>
<script id="chat-config" type="application/json"><?= json_encode([
    'wsUrl' => 'ws://' . WS_HOST . ':' . WS_PORT,
    'wsToken' => $wsToken,
    'peerUsername' => $peer['username'],
    'myUsername' => $_SESSION['username'],
    'csrfToken' => csrf_token(),
]) ?></script>
<script src="/assets/js/chat.js"></script>
<?php endif; ?>
</body></html>
