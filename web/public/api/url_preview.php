<?php
declare(strict_types=1);
require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../auth.php';
require_once __DIR__ . '/../csrf.php';
require_once __DIR__ . '/../security.php';

header('Content-Type: application/json; charset=utf-8');
$uid = current_user_id();
if ($uid === null) {
    http_response_code(401);
    echo json_encode(['error' => 'login required']);
    exit;
}
csrf_verify();

$input = json_decode(file_get_contents('php://input'), true) ?: [];
$url = trim((string)($input['url'] ?? ''));
if ($url === '' || mb_strlen($url) > 2000) {
    http_response_code(400);
    echo json_encode(['error' => 'invalid url']);
    exit;
}

// All SSRF validation + the actual cURL fetch happens inside fetch_url_preview()
// in security.php — this endpoint never fetches an unvalidated URL itself.
$preview = fetch_url_preview($url);
if (!$preview['ok']) {
    http_response_code(400);
}
echo json_encode($preview);
