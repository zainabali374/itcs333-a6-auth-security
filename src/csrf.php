<?php
declare(strict_types=1);

/** Start a hardened session (idempotent). */
function start_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $https,   // Secure flag only when served over HTTPS
        'httponly' => true,     // JS cannot read the cookie
        'samesite' => 'Lax',    // mitigates cross-site POSTs
    ]);
    session_start();
}

/** Return the session's CSRF token, creating it if needed. */
function csrf_token(): string
{
    start_secure_session();
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/** Hidden input to embed in forms. */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="'
        . htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8') . '">';
}

/** Constant-time check of a submitted token. */
function csrf_verify(?string $token): bool
{
    start_secure_session();
    return is_string($token)
        && !empty($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $token);
}

/** Reject the request with 403 unless the POST carries a valid token. */
function csrf_require(): void
{
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        echo 'Invalid or missing CSRF token.';
        exit;
    }
}
