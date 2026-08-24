<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';
require_once __DIR__ . '/security.php';

$uid = require_login();
$notice = null;
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_verify();
    $action = (string)($_POST['action'] ?? '');

    if ($action === 'add') {
        $target = trim((string)($_POST['username'] ?? ''));
        if (!is_valid_username($target)) {
            $error = '아이디 형식이 올바르지 않습니다.';
        } elseif ($target === $_SESSION['username']) {
            $error = '자기 자신은 추가할 수 없습니다.';
        } else {
            $stmt = db()->prepare('SELECT id FROM users WHERE username = :u');
            $stmt->execute([':u' => $target]);
            $row = $stmt->fetch();
            if (!$row) {
                $error = '존재하지 않는 사용자입니다.';
            } else {
                $targetId = (int)$row['id'];
                try {
                    // ordering doesn't matter for the unique constraint check below,
                    // we just always store requester=me, addressee=them for a fresh request
                    $stmt = db()->prepare(
                        'INSERT INTO friends (requester_id, addressee_id, status) VALUES (:r, :a, "pending")'
                    );
                    $stmt->execute([':r' => $uid, ':a' => $targetId]);
                    $notice = '친구 요청을 보냈습니다.';
                } catch (PDOException $ex) {
                    $error = $ex->getCode() === '23000' ? '이미 요청을 보냈거나 이미 친구입니다.' : '요청 처리 중 오류가 발생했습니다.';
                }
            }
        }
    } elseif ($action === 'accept') {
        $reqId = (int)($_POST['request_id'] ?? 0);
        // Only the addressee of a pending request may accept it.
        $stmt = db()->prepare('UPDATE friends SET status="accepted" WHERE id = :id AND addressee_id = :me AND status = "pending"');
        $stmt->execute([':id' => $reqId, ':me' => $uid]);
        $notice = $stmt->rowCount() ? '친구 요청을 수락했습니다.' : '요청을 찾을 수 없습니다.';
    } elseif ($action === 'remove') {
        $reqId = (int)($_POST['request_id'] ?? 0);
        // Only a participant of the row (requester or addressee) may delete/decline it.
        $stmt = db()->prepare('DELETE FROM friends WHERE id = :id AND (requester_id = :me OR addressee_id = :me)');
        $stmt->execute([':id' => $reqId, ':me' => $uid]);
        $notice = '처리되었습니다.';
    }
}

$friends = db()->prepare(
    'SELECT f.id, u.username FROM friends f
     JOIN users u ON u.id = IF(f.requester_id = :me, f.addressee_id, f.requester_id)
     WHERE (f.requester_id = :me OR f.addressee_id = :me) AND f.status = "accepted"
     ORDER BY u.username'
);
$friends->execute([':me' => $uid]);
$friends = $friends->fetchAll();

$incoming = db()->prepare(
    'SELECT f.id, u.username FROM friends f JOIN users u ON u.id = f.requester_id
     WHERE f.addressee_id = :me AND f.status = "pending"'
);
$incoming->execute([':me' => $uid]);
$incoming = $incoming->fetchAll();

$outgoing = db()->prepare(
    'SELECT f.id, u.username FROM friends f JOIN users u ON u.id = f.addressee_id
     WHERE f.requester_id = :me AND f.status = "pending"'
);
$outgoing->execute([':me' => $uid]);
$outgoing = $outgoing->fetchAll();
?>
<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8"><title>친구</title>
<link rel="stylesheet" href="/assets/css/style.css"></head>
<body>
<nav class="topnav">
  <a href="/index.php">게시판</a>
  <span>친구</span>
  <a href="/chat.php">채팅</a>
</nav>
<div class="box">
  <h1>친구 추가</h1>
  <?php if ($notice): ?><p class="notice"><?= e($notice) ?></p><?php endif; ?>
  <?php if ($error): ?><p class="error"><?= e($error) ?></p><?php endif; ?>
  <form method="post" action="/friends.php">
    <?= csrf_field() ?>
    <input type="hidden" name="action" value="add">
    <input type="text" name="username" placeholder="아이디로 검색" required>
    <button type="submit">요청 보내기</button>
  </form>

  <h2>받은 요청</h2>
  <?php foreach ($incoming as $r): ?>
    <div class="row">
      <span><?= e($r['username']) ?></span>
      <form method="post" action="/friends.php" style="display:inline">
        <?= csrf_field() ?><input type="hidden" name="action" value="accept"><input type="hidden" name="request_id" value="<?= (int)$r['id'] ?>">
        <button type="submit">수락</button>
      </form>
      <form method="post" action="/friends.php" style="display:inline">
        <?= csrf_field() ?><input type="hidden" name="action" value="remove"><input type="hidden" name="request_id" value="<?= (int)$r['id'] ?>">
        <button type="submit">거절</button>
      </form>
    </div>
  <?php endforeach; ?>

  <h2>보낸 요청</h2>
  <?php foreach ($outgoing as $r): ?>
    <div class="row"><span><?= e($r['username']) ?> (대기중)</span></div>
  <?php endforeach; ?>

  <h2>내 친구 목록</h2>
  <?php foreach ($friends as $f): ?>
    <div class="row">
      <span><?= e($f['username']) ?></span>
      <a href="/chat.php?with=<?= urlencode($f['username']) ?>">채팅하기</a>
    </div>
  <?php endforeach; ?>
</div>
</body></html>
