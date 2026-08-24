<?php
declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Ratchet\MessageComponentInterface;
use Ratchet\ConnectionInterface;
use Ratchet\Server\IoServer;
use Ratchet\Http\HttpServer;
use Ratchet\WebSocket\WsServer;

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $host = getenv('DB_HOST') ?: 'db';
        $name = getenv('DB_NAME') ?: 'secure_chat';
        $user = getenv('DB_USER') ?: 'chatapp';
        $pass = getenv('DB_PASS') ?: '';
        $pdo = new PDO("mysql:host=$host;dbname=$name;charset=utf8mb4", $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => true,
        ]);
    }
    return $pdo;
}

function are_friends(int $a, int $b): bool {
    $stmt = db()->prepare(
        'SELECT 1 FROM friends WHERE status = "accepted" AND
         ((requester_id = :a AND addressee_id = :b) OR (requester_id = :b AND addressee_id = :a))'
    );
    $stmt->execute([':a' => $a, ':b' => $b]);
    return (bool) $stmt->fetch();
}

final class ChatServer implements MessageComponentInterface {
    /** @var array<int, ConnectionInterface> resourceId => connection */
    private array $conns = [];
    /** @var array<int, int> resourceId => user_id */
    private array $userOf = [];
    /** @var array<int, array<int,bool>> user_id => set of resourceIds (multi-tab support) */
    private array $connsOfUser = [];
    /** @var array<int, int> resourceId => peer user_id */
    private array $peerOf = [];
    /** @var array<int, array{count:int, windowStart:int}> resourceId => rate limit state */
    private array $rate = [];

    public function onOpen(ConnectionInterface $conn): void {
        $this->conns[$conn->resourceId] = $conn;
    }

    public function onMessage(ConnectionInterface $from, $msg): void {
        $data = json_decode($msg, true);
        if (!is_array($data) || !isset($data['type'])) {
            return;
        }

        if ($data['type'] === 'auth') {
            $this->handleAuth($from, $data);
            return;
        }

        // Every other frame type requires a prior successful auth.
        if (!isset($this->userOf[$from->resourceId])) {
            $from->send(json_encode(['type' => 'error', 'message' => 'not authenticated']));
            return;
        }

        if (!$this->checkRate($from->resourceId)) {
            $from->send(json_encode(['type' => 'error', 'message' => 'rate limit exceeded']));
            return;
        }

        $userId = $this->userOf[$from->resourceId];
        $peerId = $this->peerOf[$from->resourceId] ?? null;
        if ($peerId === null) {
            $from->send(json_encode(['type' => 'error', 'message' => 'no peer set']));
            return;
        }

        // Re-check the friendship on every message, not just at auth time,
        // in case it changed (e.g. one side removed the other) mid-session.
        if (!are_friends($userId, $peerId)) {
            $from->send(json_encode(['type' => 'error', 'message' => 'not friends']));
            return;
        }

        $this->handleChatFrame($from, $userId, $peerId, $data);
    }

    private function handleAuth(ConnectionInterface $conn, array $data): void {
        $token = (string)($data['token'] ?? '');
        $peerUsername = (string)($data['peer'] ?? '');

        if ($token === '' || !preg_match('/^[a-f0-9]{64}$/', $token)) {
            $conn->send(json_encode(['type' => 'error', 'message' => 'invalid token']));
            $conn->close();
            return;
        }

        $stmt = db()->prepare('SELECT user_id FROM ws_tokens WHERE token = :t AND used = 0 AND expires_at > NOW()');
        $stmt->execute([':t' => $token]);
        $row = $stmt->fetch();
        if (!$row) {
            $conn->send(json_encode(['type' => 'error', 'message' => 'token invalid or expired']));
            $conn->close();
            return;
        }
        // one-time use: burn the token immediately so it can't be replayed
        db()->prepare('UPDATE ws_tokens SET used = 1 WHERE token = :t')->execute([':t' => $token]);

        $userId = (int)$row['user_id'];

        $stmt = db()->prepare('SELECT id FROM users WHERE username = :u');
        $stmt->execute([':u' => $peerUsername]);
        $peer = $stmt->fetch();
        if (!$peer) {
            $conn->send(json_encode(['type' => 'error', 'message' => 'unknown peer']));
            $conn->close();
            return;
        }
        $peerId = (int)$peer['id'];

        if (!are_friends($userId, $peerId)) {
            $conn->send(json_encode(['type' => 'error', 'message' => 'not friends']));
            $conn->close();
            return;
        }

        $this->userOf[$conn->resourceId] = $userId;
        $this->peerOf[$conn->resourceId] = $peerId;
        $this->connsOfUser[$userId][$conn->resourceId] = true;

        $conn->send(json_encode(['type' => 'auth_ok']));
    }

    private function handleChatFrame(ConnectionInterface $from, int $userId, int $peerId, array $data): void {
        $type = (string)$data['type'];
        $content = '';
        $filePath = null;
        $fileOriginal = null;

        if ($type === 'text') {
            $content = trim((string)($data['content'] ?? ''));
            if ($content === '' || mb_strlen($content) > 4000) {
                $from->send(json_encode(['type' => 'error', 'message' => 'invalid text']));
                return;
            }
        } elseif ($type === 'image' || $type === 'file') {
            $stored = (string)($data['stored'] ?? '');
            // Must match the exact pattern produced by store_uploaded_file() in the web app.
            if (!preg_match('/^[a-f0-9]{32}\.[a-z0-9]{2,4}$/', $stored)) {
                $from->send(json_encode(['type' => 'error', 'message' => 'invalid file reference']));
                return;
            }
            $filePath = $stored;
            $fileOriginal = mb_substr((string)($data['original'] ?? $stored), 0, 200);
        } elseif ($type === 'url') {
            $url = trim((string)($data['url'] ?? ''));
            if ($url === '' || mb_strlen($url) > 2000) {
                $from->send(json_encode(['type' => 'error', 'message' => 'invalid url']));
                return;
            }
            $title = mb_substr((string)($data['title'] ?? $url), 0, 300);
            $desc = mb_substr((string)($data['description'] ?? ''), 0, 500);
            $content = json_encode(['url' => $url, 'title' => $title, 'description' => $desc], JSON_UNESCAPED_UNICODE);
        } else {
            $from->send(json_encode(['type' => 'error', 'message' => 'unknown type']));
            return;
        }

        $stmt = db()->prepare(
            'INSERT INTO messages (sender_id, receiver_id, type, content, file_path, file_original_name)
             VALUES (:s, :r, :t, :c, :fp, :fo)'
        );
        $stmt->execute([
            ':s' => $userId, ':r' => $peerId, ':t' => $type,
            ':c' => $content, ':fp' => $filePath, ':fo' => $fileOriginal,
        ]);
        $id = (int)db()->lastInsertId();

        $stmt = db()->prepare('SELECT username FROM users WHERE id = :id');
        $stmt->execute([':id' => $userId]);
        $fromUsername = $stmt->fetchColumn();

        $stmt = db()->prepare('SELECT created_at FROM messages WHERE id = :id');
        $stmt->execute([':id' => $id]);
        $createdAt = $stmt->fetchColumn();

        $out = [
            'id' => $id,
            'from' => $fromUsername,
            'type' => $type,
            'content' => $content,
            'file_url' => $filePath ? '/download.php?f=' . urlencode($filePath) : null,
            'file_name' => $fileOriginal,
            'created_at' => $createdAt,
        ];
        $payload = json_encode($out);

        // Echo to every connection of the sender (multi-tab) ...
        foreach (array_keys($this->connsOfUser[$userId] ?? []) as $rid) {
            $this->conns[$rid]?->send($payload);
        }
        // ... and relay to every connection of the peer that has this same conversation open.
        foreach (array_keys($this->connsOfUser[$peerId] ?? []) as $rid) {
            if (($this->peerOf[$rid] ?? null) === $userId) {
                $this->conns[$rid]?->send($payload);
            }
        }
    }

    private function checkRate(int $resourceId): bool {
        $now = time();
        $state = $this->rate[$resourceId] ?? ['count' => 0, 'windowStart' => $now];
        if ($now - $state['windowStart'] > 10) {
            $state = ['count' => 0, 'windowStart' => $now];
        }
        $state['count']++;
        $this->rate[$resourceId] = $state;
        return $state['count'] <= 20; // 20 messages / 10s per connection
    }

    public function onClose(ConnectionInterface $conn): void {
        $rid = $conn->resourceId;
        $userId = $this->userOf[$rid] ?? null;
        if ($userId !== null) {
            unset($this->connsOfUser[$userId][$rid]);
        }
        unset($this->conns[$rid], $this->userOf[$rid], $this->peerOf[$rid], $this->rate[$rid]);
    }

    public function onError(ConnectionInterface $conn, \Exception $e): void {
        error_log('WS error: ' . $e->getMessage());
        $conn->close();
    }
}

$server = IoServer::factory(
    new HttpServer(new WsServer(new ChatServer())),
    8081,
    '0.0.0.0'
);
echo "Chat websocket server listening on :8081\n";
$server->run();
