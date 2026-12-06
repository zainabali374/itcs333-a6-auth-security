<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';

session_start();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_validate($_POST['csrf'] ?? null)) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }

    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    $user = user_find($username);

    if (
        $user !== null &&
        password_verify($password, $user['password_hash'])
    ) {

        session_regenerate_id(true);

        $_SESSION['user_id'] = $user['id'];

        header('Location: dashboard.php');
        exit;
    }

    http_response_code(401);
    echo 'Invalid credentials';
    exit;
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Login</title>
</head>
<body>

<h1>Login</h1>

<form method="post" action="login.php">

    <input
        type="hidden"
        name="csrf"
        value="<?= htmlspecialchars(csrf_token()) ?>"
    >

    <label>
        Username
        <input name="username" required>
    </label>
    <br>

    <label>
        Password
        <input type="password" name="password" required>
    </label>
    <br>

    <button type="submit">Login</button>

</form>

</body>
</html>
