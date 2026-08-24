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
    $password2 = (string)($_POST['password2'] ?? '');

    if (!is_valid_username($username)) {
        $error = '아이디는 3~20자의 영문/숫자/밑줄만 가능합니다.';
    } elseif (!is_valid_password($password)) {
        $error = '비밀번호는 8자 이상이어야 합니다.';
    } elseif ($password !== $password2) {
        $error = '비밀번호가 일치하지 않습니다.';
    } else {
        // password_hash uses bcrypt with a per-password random salt -> safe storage.
        $hash = password_hash($password, PASSWORD_BCRYPT);
        try {
            $stmt = db()->prepare('INSERT INTO users (username, password_hash) VALUES (:u, :p)');
            $stmt->execute([':u' => $username, ':p' => $hash]);
            $_SESSION['user_id'] = (int)db()->lastInsertId();
            $_SESSION['username'] = $username;
            session_regenerate_id(true);
            header('Location: /index.php');
            exit;
        } catch (PDOException $ex) {
            // 23000 = integrity constraint violation (duplicate username)
            $error = $ex->getCode() === '23000' ? '이미 사용 중인 아이디입니다.' : '가입 중 오류가 발생했습니다.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8"><title>회원가입</title>
<link rel="stylesheet" href="/assets/css/style.css"></head>
<body>
<div class="box">
  <h1>회원가입</h1>
  <?php if ($error): ?><p class="error"><?= e($error) ?></p><?php endif; ?>
  <form method="post" action="/register.php">
    <?= csrf_field() ?>
    <label>아이디<input type="text" name="username" maxlength="20" required></label>
    <label>비밀번호<input type="password" name="password" required></label>
    <label>비밀번호 확인<input type="password" name="password2" required></label>
    <button type="submit">가입하기</button>
  </form>
  <p><a href="/login.php">이미 계정이 있으신가요? 로그인</a></p>
</div>
</body></html>
