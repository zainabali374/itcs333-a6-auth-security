<?php
declare(strict_types=1); 
require __DIR__ . '/../src/csrf.php';
start_secure_session();

if (empty($_SESSION['user_id'])) {
    header('Location: login.php', true, 302);
    exit;
}
header('Cache-Control: no-store');
?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
<h1>Dashboard</h1>
<p>Welcome, <?= htmlspecialchars((string)$_SESSION['username'], ENT_QUOTES, 'UTF-8') ?>!</p>
<p><a href="logout.php">Log out</a></p>
</body></html>
