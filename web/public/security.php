<?php
declare(strict_types=1);

/** Shorthand output-encoding helper. Always use this instead of echoing raw values -> mitigates XSS. */
function e(string $s): string {
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Decide whether an IP address is allowed to be reached for a server-side URL fetch.
 * Blocks loopback, private, link-local (incl. the 169.254.169.254 cloud metadata address),
 * and other reserved ranges, for both IPv4 and IPv6. This is the core SSRF defence.
 */
function ip_is_blocked(string $ip): bool {
    // Reject anything that isn't a public, routable, unicast address.
    $publicOk = filter_var(
        $ip,
        FILTER_VALIDATE_IP,
        FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
    );
    return $publicOk === false;
}

/**
 * Validate a user-supplied URL before it is ever fetched server-side.
 * Returns an error string, or null if the URL looks safe to fetch.
 */
function validate_outbound_url(string $url): ?string {
    $parts = parse_url($url);
    if ($parts === false || empty($parts['host']) || empty($parts['scheme'])) {
        return '잘못된 URL 형식입니다.';
    }
    if (!in_array(strtolower($parts['scheme']), ['http', 'https'], true)) {
        return 'http/https URL만 허용됩니다.';
    }
    // Block credentials-in-url tricks like http://trusted@evil.com
    if (!empty($parts['user']) || !empty($parts['pass'])) {
        return 'URL에 인증 정보를 포함할 수 없습니다.';
    }
    // Block non-standard ports commonly used to reach internal services.
    $port = $parts['port'] ?? (strtolower($parts['scheme']) === 'https' ? 443 : 80);
    if (!in_array($port, [80, 443], true)) {
        return '허용되지 않은 포트입니다.';
    }

    $host = $parts['host'];
    if (strtolower($host) === 'localhost') {
        return '내부 호스트로의 요청은 허용되지 않습니다.';
    }

    // Resolve ALL A/AAAA records and reject if any resolve to a private/blocked range
    // (prevents DNS rebinding tricks where the hostname later resolves elsewhere).
    $ips = [];
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips[] = $host;
    } else {
        $records = @dns_get_record($host, DNS_A + DNS_AAAA);
        if ($records === false || count($records) === 0) {
            return '호스트를 확인할 수 없습니다.';
        }
        foreach ($records as $r) {
            if (!empty($r['ip'])) $ips[] = $r['ip'];
            if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
        }
    }
    if (empty($ips)) {
        return '호스트를 확인할 수 없습니다.';
    }
    foreach ($ips as $ip) {
        if (ip_is_blocked($ip)) {
            return '내부/사설 IP 대역으로의 요청은 차단됩니다.';
        }
    }
    return null; // safe
}

/**
 * SSRF-safe URL preview fetch. Uses PHP's cURL extension (not shell_exec) so the
 * target URL can never be interpreted as a shell command. Redirects are followed
 * manually (max 3 hops) and each hop is re-validated with validate_outbound_url().
 */
function fetch_url_preview(string $url): array {
    $maxHops = 3;
    $current = $url;
    $bytesLimit = 512 * 1024; // 512KB cap on what we read

    for ($hop = 0; $hop <= $maxHops; $hop++) {
        $err = validate_outbound_url($current);
        if ($err !== null) {
            return ['ok' => false, 'error' => $err];
        }

        $ch = curl_init($current);
        $body = '';
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false, // we handle + revalidate redirects ourselves
            CURLOPT_TIMEOUT        => 5,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_USERAGENT      => 'SecureChatLinkPreview/1.0',
            CURLOPT_HEADER         => true,
            CURLOPT_NOBODY         => false,
            CURLOPT_WRITEFUNCTION  => function ($ch, $chunk) use (&$body, $bytesLimit) {
                $body .= $chunk;
                return strlen($chunk) > 0 && strlen($body) < $bytesLimit ? strlen($chunk) : 0;
            },
        ]);
        $result = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);

        if ($result === false) {
            return ['ok' => false, 'error' => '요청에 실패했습니다.'];
        }

        if (in_array($status, [301, 302, 303, 307, 308], true)) {
            $headers = substr($body, 0, $headerSize);
            if (preg_match('/^Location:\s*(.+)$/mi', $headers, $m)) {
                $current = trim($m[1]);
                continue; // re-validate the new target on the next loop iteration
            }
            return ['ok' => false, 'error' => '리다이렉트 대상이 없습니다.'];
        }

        $html = substr($body, $headerSize);
        $title = null;
        if (preg_match('/<title[^>]*>(.*?)<\/title>/is', $html, $m)) {
            $title = trim(html_entity_decode(strip_tags($m[1])));
        }
        $desc = null;
        if (preg_match('/<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']/is', $html, $m)) {
            $desc = trim(html_entity_decode(strip_tags($m[1])));
        }
        return [
            'ok'    => true,
            'url'   => $current,
            'title' => $title ?: $current,
            'description' => $desc ?: '',
        ];
    }
    return ['ok' => false, 'error' => '리다이렉트가 너무 많습니다.'];
}

/**
 * Validate + store an uploaded file safely:
 * - checks PHP upload error code and size
 * - checks the REAL mime type via finfo (not the client-supplied Content-Type)
 * - generates a random filename with a safe extension (never trusts the original name)
 * - stores it outside the web root
 * Returns [storedName, originalName, mime] on success, throws RuntimeException on failure.
 */
function store_uploaded_file(array $file, array $allowedMime): array {
    if (!isset($file['error']) || is_array($file['error'])) {
        throw new RuntimeException('잘못된 업로드 요청입니다.');
    }
    if ($file['error'] !== UPLOAD_ERR_OK) {
        throw new RuntimeException('업로드 오류 (code ' . $file['error'] . ')');
    }
    if ($file['size'] <= 0 || $file['size'] > MAX_UPLOAD_BYTES) {
        throw new RuntimeException('파일 크기가 허용 범위를 벗어났습니다.');
    }
    if (!is_uploaded_file($file['tmp_name'])) {
        throw new RuntimeException('업로드 검증에 실패했습니다.');
    }

    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file($file['tmp_name']);
    if (!in_array($mime, $allowedMime, true)) {
        throw new RuntimeException('허용되지 않은 파일 형식입니다: ' . $mime);
    }

    $extMap = [
        'image/jpeg' => 'jpg', 'image/png' => 'png', 'image/gif' => 'gif', 'image/webp' => 'webp',
        'application/pdf' => 'pdf', 'text/plain' => 'txt', 'application/zip' => 'zip',
        'application/msword' => 'doc',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => 'docx',
    ];
    $ext = $extMap[$mime] ?? 'bin';

    $storedName = bin2hex(random_bytes(16)) . '.' . $ext; // never derived from user input
    $dest = UPLOAD_DIR . $storedName;
    if (!move_uploaded_file($file['tmp_name'], $dest)) {
        throw new RuntimeException('파일 저장에 실패했습니다.');
    }
    chmod($dest, 0640); // not executable

    $originalName = mb_substr(basename($file['name']), 0, 200); // display-only, always escaped with e() on output

    return ['stored' => $storedName, 'original' => $originalName, 'mime' => $mime];
}
