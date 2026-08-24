<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/auth.php';

$uid = require_login();

$f = (string)($_GET['f'] ?? '');
// Stored filenames are always <32 hex chars>.<ext>; reject anything else
// outright (also blocks path traversal like ../../etc/passwd).
if (!preg_match('/^[a-f0-9]{32}\.[a-z0-9]{2,4}$/', $f)) {
    http_response_code(400);
    exit('invalid file');
}

// Authorization: only the sender or receiver of the message that references
// this file are allowed to download it.
$stmt = db()->prepare(
    'SELECT file_original_name FROM messages WHERE file_path = :f AND (sender_id = :me OR receiver_id = :me) LIMIT 1'
);
$stmt->execute([':f' => $f, ':me' => $uid]);
$row = $stmt->fetch();
if (!$row) {
    http_response_code(403);
    exit('forbidden');
}

$path = UPLOAD_DIR . $f;
if (!is_file($path)) {
    http_response_code(404);
    exit('not found');
}

$finfo = new finfo(FILEINFO_MIME_TYPE);
$mime = $finfo->file($path);
$isImage = str_starts_with($mime, 'image/');

header('Content-Type: ' . $mime);
header('X-Content-Type-Options: nosniff');
// Force download for non-images so a malicious HTML/SVG upload can never be
// rendered inline by the browser in our origin (stored-XSS-via-upload defence).
if (!$isImage) {
    header('Content-Disposition: attachment; filename="' . rawurlencode($row['file_original_name'] ?? $f) . '"');
} else {
    header('Content-Disposition: inline');
}
header('Content-Length: ' . filesize($path));
readfile($path);
