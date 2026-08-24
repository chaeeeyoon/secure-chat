<?php
declare(strict_types=1);

// --- Session hardening: configure BEFORE session_start() ---
ini_set('session.use_strict_mode', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Lax');
// cookie_secure left off because this runs over plain HTTP locally via docker-compose.
// In a real deployment behind HTTPS, set session.cookie_secure = 1.

session_name('CHATSESSID');
session_start();

// Regenerate the session id periodically to reduce session fixation / hijack risk.
if (empty($_SESSION['_created'])) {
    $_SESSION['_created'] = time();
} elseif (time() - $_SESSION['_created'] > 900) {
    session_regenerate_id(true);
    $_SESSION['_created'] = time();
}

define('DB_HOST', getenv('DB_HOST') ?: 'db');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_chat');
define('DB_USER', getenv('DB_USER') ?: 'chatapp');
define('DB_PASS', getenv('DB_PASS') ?: '');

define('WS_HOST', getenv('WS_HOST') ?: 'localhost');
define('WS_PORT', getenv('WS_PORT') ?: '8081');

define('UPLOAD_DIR', '/var/www/uploads/');       // outside the web root, never directly served
define('MAX_UPLOAD_BYTES', 8 * 1024 * 1024);      // 8MB
define('ALLOWED_IMAGE_MIME', ['image/jpeg', 'image/png', 'image/gif', 'image/webp']);
define('ALLOWED_FILE_MIME', [
    'application/pdf', 'text/plain',
    'application/zip',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// Security-relevant response headers on every request.
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("Referrer-Policy: same-origin");
header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://" . WS_HOST . ":" . WS_PORT . " http://" . WS_HOST . ":" . WS_PORT . ";");
