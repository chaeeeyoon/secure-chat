<?php
declare(strict_types=1);
require_once __DIR__ . '/db.php';

function current_user_id(): ?int {
    return $_SESSION['user_id'] ?? null;
}

function require_login(): int {
    $uid = current_user_id();
    if ($uid === null) {
        http_response_code(401);
        header('Location: /login.php');
        exit;
    }
    return $uid;
}

/** Very small login throttle to slow down brute force, keyed by username+ip in session. */
function login_is_throttled(string $username): bool {
    $key = 'fail_' . hash('sha256', $username . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''));
    $entry = $_SESSION[$key] ?? ['count' => 0, 'until' => 0];
    return $entry['count'] >= 5 && time() < $entry['until'];
}

function login_register_failure(string $username): void {
    $key = 'fail_' . hash('sha256', $username . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''));
    $entry = $_SESSION[$key] ?? ['count' => 0, 'until' => 0];
    $entry['count']++;
    $entry['until'] = time() + 30 * $entry['count']; // increasing backoff
    $_SESSION[$key] = $entry;
}

function login_clear_failures(string $username): void {
    $key = 'fail_' . hash('sha256', $username . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''));
    unset($_SESSION[$key]);
}

/** Username policy: 3-20 chars, alphanumeric + underscore only (prevents weird injection-adjacent input). */
function is_valid_username(string $u): bool {
    return (bool) preg_match('/^[A-Za-z0-9_]{3,20}$/', $u);
}

/** Basic password strength check. */
function is_valid_password(string $p): bool {
    return strlen($p) >= 8 && strlen($p) <= 200;
}
