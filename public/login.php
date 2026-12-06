<?php
declare(strict_types=1);
require __DIR__ . '/../src/csrf.php';
require __DIR__ . '/../src/users.php';
start_secure_session();

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    $user = find_user($username);
    // Verify against a dummy hash when user is missing to keep timing similar.
    $hash = $user['password_hash'] ?? password_hash('dummy-password', PASSWORD_DEFAULT);
    $ok = password_verify($password, $hash) && $user !== null;

    if ($ok) {
        session_regenerate_id(true);               // prevent session fixation
        $_SESSION['user_id']  = (int)$user['id'];
        $_SESSION['username'] = $user['username'];
        unset($_SESSION['csrf_token']);            // fresh token for the new session
        header('Location: dashboard.php', true, 302);
        exit;
    }
    http_response_code(401);
    $error = 'Invalid username or password.';      // generic message
}
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
<h1>Login</h1>
<?php if (isset($_GET['registered'])): ?><p>Registration successful. Please log in.</p><?php endif; ?>
<?php if ($error): ?><p style="color:red"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p><?php endif; ?>
<form method="post" action="login.php">
  <?= csrf_field() ?>
  <label>Username <input name="username" required></label><br>
  <label>Password <input type="password" name="password" required></label><br>
  <button type="submit">Log in</button>
</form>
<p><a href="register.php">Register</a></p>
</body></html>
