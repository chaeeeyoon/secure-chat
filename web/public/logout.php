<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/csrf.php';

// Logout is a state change, so require it to be a POST with a valid CSRF token
// (prevents an attacker embedding <img src="/logout.php"> to force-logout a victim
//  — a minor example of why CSRF protection should not be limited to "important" forms).
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_verify();
}

$_SESSION = [];
if (ini_get('session.use_cookies')) {
    $p = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
}
session_destroy();
header('Location: /login.php');
exit;
