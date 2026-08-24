<?php
declare(strict_types=1);
require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/../db.php';
require_once __DIR__ . '/../auth.php';
require_once __DIR__ . '/../security.php';

header('Content-Type: application/json; charset=utf-8');
$uid = current_user_id();
if ($uid === null) {
    http_response_code(401);
    echo json_encode(['error' => 'login required']);
    exit;
}

$with = trim((string)($_GET['with'] ?? ''));
if (!is_valid_username($with)) {
    http_response_code(400);
    echo json_encode(['error' => 'invalid peer']);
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
$peerId = (int)$peer['id'];

// Authorization: only accepted friends may view each other's message history.
$check = db()->prepare(
    'SELECT 1 FROM friends WHERE status = "accepted" AND
     ((requester_id = :me AND addressee_id = :them) OR (requester_id = :them AND addressee_id = :me))'
);
$check->execute([':me' => $uid, ':them' => $peerId]);
if (!$check->fetch()) {
    http_response_code(403);
    echo json_encode(['error' => 'not friends']);
    exit;
}

$stmt = db()->prepare(
    'SELECT id, sender_id, type, content, file_path, file_original_name, created_at
     FROM messages
     WHERE (sender_id = :me AND receiver_id = :them) OR (sender_id = :them AND receiver_id = :me)
     ORDER BY id DESC LIMIT 50'
);
$stmt->execute([':me' => $uid, ':them' => $peerId]);
$rows = array_reverse($stmt->fetchAll());

$out = array_map(function ($r) use ($uid) {
    return [
        'id' => (int)$r['id'],
        'mine' => (int)$r['sender_id'] === $uid,
        'type' => $r['type'],
        'content' => $r['content'],
        'file_url' => $r['file_path'] ? '/download.php?f=' . urlencode($r['file_path']) : null,
        'file_name' => $r['file_original_name'],
        'created_at' => $r['created_at'],
    ];
}, $rows);

echo json_encode($out);
