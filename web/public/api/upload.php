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

$with = trim((string)($_POST['with'] ?? ''));
$kind = (string)($_POST['kind'] ?? '');
if (!is_valid_username($with) || !in_array($kind, ['image', 'file'], true)) {
    http_response_code(400);
    echo json_encode(['error' => 'bad request']);
    exit;
}

$stmt = db()->prepare('SELECT id FROM users WHERE username = :u');
$stmt->execute([':u' => $with]);
$peer = $stmt->fetch();
if (!$peer) {
    http_response_code(404);
    echo json_encode(['error' => 'not found']);
    exit;
}

// Authorization: can only send files to accepted friends.
$check = db()->prepare(
    'SELECT 1 FROM friends WHERE status = "accepted" AND
     ((requester_id = :me AND addressee_id = :them) OR (requester_id = :them AND addressee_id = :me))'
);
$check->execute([':me' => $uid, ':them' => (int)$peer['id']]);
if (!$check->fetch()) {
    http_response_code(403);
    echo json_encode(['error' => 'not friends']);
    exit;
}

if (!isset($_FILES['file'])) {
    http_response_code(400);
    echo json_encode(['error' => 'no file']);
    exit;
}

$allowed = $kind === 'image' ? ALLOWED_IMAGE_MIME : array_merge(ALLOWED_IMAGE_MIME, ALLOWED_FILE_MIME);

try {
    $stored = store_uploaded_file($_FILES['file'], $allowed);
    echo json_encode([
        'ok' => true,
        'stored' => $stored['stored'],
        'original' => $stored['original'],
        'mime' => $stored['mime'],
        'type' => str_starts_with($stored['mime'], 'image/') ? 'image' : 'file',
    ]);
} catch (RuntimeException $ex) {
    http_response_code(400);
    echo json_encode(['error' => $ex->getMessage()]);
}
