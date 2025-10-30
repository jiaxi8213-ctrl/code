<?php
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/middleware.php';

require_guest();

$errors = [];
$username = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = isset($_POST['_token']) ? $_POST['_token'] : '';
    if (!verify_csrf($token)) {
        $errors[] = '非法请求，请刷新后重试';
    }

    $username = isset($_POST['username']) ? validate_username($_POST['username'], $errors) : '';
    $password = isset($_POST['password']) ? validate_password($_POST['password'], $errors) : '';
    $password_confirm = isset($_POST['password_confirm']) ? (string)$_POST['password_confirm'] : '';
    if ($password !== $password_confirm) {
        $errors[] = '两次输入的密码不一致';
    }

    if (empty($errors)) {
        $pdo = db();
        // Uniqueness check
        $stmt = $pdo->prepare('SELECT COUNT(*) AS c FROM users WHERE username = :u');
        $stmt->bindValue(':u', $username, PDO::PARAM_STR);
        $stmt->execute();
        $row = $stmt->fetch();
        if ($row && (int)$row['c'] > 0) {
            $errors[] = '用户名已存在';
        } else {
            $hash = password_hash($password, PASSWORD_DEFAULT);
            $now = date('Y-m-d H:i:s');
            $display = $username;
            $ins = $pdo->prepare('INSERT INTO users (username, password_hash, email, display_name, avatar_path, created_at, updated_at) VALUES (:u, :ph, NULL, :dn, NULL, :c, :u2)');
            $ins->bindValue(':u', $username, PDO::PARAM_STR);
            $ins->bindValue(':ph', $hash, PDO::PARAM_STR);
            $ins->bindValue(':dn', $display, PDO::PARAM_STR);
            $ins->bindValue(':c', $now, PDO::PARAM_STR);
            $ins->bindValue(':u2', $now, PDO::PARAM_STR);
            $ins->execute();
            $id = (int)$pdo->lastInsertId();
            session_regenerate_id(true);
            set_current_user(['id' => $id, 'username' => $username, 'display_name' => $display, 'avatar_path' => null]);
            flash('success', '注册成功，已自动登录', 'success');
            redirect('index.php');
        }
    }

    if (!empty($errors)) {
        foreach ($errors as $err) {
            flash('error', $err, 'error');
        }
    }
}

include __DIR__ . '/../templates/header.php';
?>
<div class="form">
    <h2>注册</h2>
    <form method="post" action="">
        <?php echo csrf_field(); ?>
        <div class="form-group">
            <label for="username">用户名</label>
            <input type="text" id="username" name="username" value="<?php echo e($username); ?>" required>
        </div>
        <div class="form-group">
            <label for="password">密码</label>
            <input type="password" id="password" name="password" required>
            <small>至少 8 位，包含字母与数字</small>
        </div>
        <div class="form-group">
            <label for="password_confirm">确认密码</label>
            <input type="password" id="password_confirm" name="password_confirm" required>
        </div>
        <div class="form-actions">
            <button type="submit" class="btn btn-primary">注册</button>
            <a class="btn btn-link" href="<?php echo e(BASE_URL); ?>login.php">已有账号？去登录</a>
        </div>
    </form>
</div>
<?php include __DIR__ . '/../templates/footer.php'; ?>
