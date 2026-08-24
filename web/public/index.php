<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';
require_once __DIR__ . '/security.php';

$uid = require_login();
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_verify();
    $title = trim((string)($_POST['title'] ?? ''));
    $body = trim((string)($_POST['body'] ?? ''));
    if ($title === '' || mb_strlen($title) > 200) {
        $error = '제목을 확인해주세요.';
    } elseif ($body === '') {
        $error = '내용을 입력해주세요.';
    } else {
        $stmt = db()->prepare('INSERT INTO posts (author_id, title, body) VALUES (:a, :t, :b)');
        $stmt->execute([':a' => $uid, ':t' => $title, ':b' => $body]);
        header('Location: /index.php');
        exit;
    }
}

$posts = db()->query(
    'SELECT p.id, p.title, p.body, p.created_at, u.username
     FROM posts p JOIN users u ON u.id = p.author_id
     ORDER BY p.id DESC LIMIT 50'
)->fetchAll();
?>
<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8"><title>게시판</title>
<link rel="stylesheet" href="/assets/css/style.css"></head>
<body>
<nav class="topnav">
  <span>안녕하세요, <b><?= e($_SESSION['username']) ?></b>님</span>
  <a href="/friends.php">친구</a>
  <a href="/chat.php">채팅</a>
  <form method="post" action="/logout.php" style="display:inline"><?= csrf_field() ?><button class="linklike" type="submit">로그아웃</button></form>
</nav>
<div class="box">
  <h1>게시판</h1>
  <?php if ($error): ?><p class="error"><?= e($error) ?></p><?php endif; ?>
  <form method="post" action="/index.php" class="post-form">
    <?= csrf_field() ?>
    <input type="text" name="title" placeholder="제목" maxlength="200" required>
    <textarea name="body" placeholder="내용" required></textarea>
    <button type="submit">등록</button>
  </form>
  <hr>
  <?php foreach ($posts as $p): ?>
    <article class="post">
      <h3><?= e($p['title']) ?></h3>
      <p class="meta"><?= e($p['username']) ?> · <?= e($p['created_at']) ?></p>
      <p><?= nl2br(e($p['body'])) ?></p>
    </article>
  <?php endforeach; ?>
</div>
</body></html>
