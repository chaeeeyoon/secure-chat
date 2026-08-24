<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/csrf.php';
require_once __DIR__ . '/security.php';

$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_verify();
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if (login_is_throttled($username)) {
        $error = '로그인 시도가 너무 많습니다. 잠시 후 다시 시도하세요.';
    } else {
        $stmt = db()->prepare('SELECT id, password_hash FROM users WHERE username = :u');
        $stmt->execute([':u' => $username]);
        $row = $stmt->fetch();

        // Always run password_verify, even on unknown username, so response
        // timing doesn't reveal whether the account exists (anti user-enumeration).
        $hashToCheck = $row['password_hash'] ?? '$2y$10$invalidsaltinvalidsaltinvalidsal.u';
        $ok = password_verify($password, $hashToCheck) && $row !== false;

        if ($ok) {
            login_clear_failures($username);
            $_SESSION['user_id'] = (int)$row['id'];
            $_SESSION['username'] = $username;
            session_regenerate_id(true); // rotate session id on privilege change -> anti session fixation
            header('Location: /index.php');
            exit;
        } else {
            login_register_failure($username);
            $error = '아이디 또는 비밀번호가 올바르지 않습니다.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8"><title>로그인</title>
<link rel="stylesheet" href="/assets/css/style.css"></head>
<body>
<div class="box">
  <h1>로그인</h1>
  <?php if ($error): ?><p class="error"><?= e($error) ?></p><?php endif; ?>
  <form method="post" action="/login.php">
    <?= csrf_field() ?>
    <label>아이디<input type="text" name="username" maxlength="20" required autofocus></label>
    <label>비밀번호<input type="password" name="password" required></label>
    <button type="submit">로그인</button>
  </form>
  <p><a href="/register.php">계정이 없으신가요? 회원가입</a></p>
</div>
</body></html>
