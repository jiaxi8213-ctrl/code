<?php
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/middleware.php';

require_guest();

$errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = isset($_POST['_token']) ? $_POST['_token'] : '';
    if (!verify_csrf($token)) {
        $errors[] = '非法请求，请刷新后重试';
    }

    $username = isset($_POST['username']) ? trim($_POST['username']) : '';
    $password = isset($_POST['password']) ? (string)$_POST['password'] : '';

    if ($username === '' || $password === '') {
        $errors[] = '请输入用户名和密码';
    }

    if (empty($errors)) {
        $pdo = db();
        $stmt = $pdo->prepare('SELECT id, username, password_hash, display_name, avatar_path FROM users WHERE username = :u LIMIT 1');
        $stmt->bindValue(':u', $username, PDO::PARAM_STR);
        $stmt->execute();
        $user = $stmt->fetch();
        if ($user && password_verify($password, $user['password_hash'])) {
            session_regenerate_id(true);
            set_current_user($user);
            flash('success', '登录成功', 'success');
            redirect('index.php');
        } else {
            $errors[] = '用户名或密码错误';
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
    <h2>登录</h2>
    <form method="post" action="">
        <?php echo csrf_field(); ?>
        <div class="form-group">
            <label for="username">用户名</label>
            <input type="text" id="username" name="username" required>
        </div>
        <div class="form-group">
            <label for="password">密码</label>
            <input type="password" id="password" name="password" required>
        </div>
        <div class="form-actions">
            <button type="submit" class="btn btn-primary">登录</button>
            <a class="btn btn-link" href="<?php echo e(BASE_URL); ?>register.php">没有账号？去注册</a>
        </div>
    </form>
</div>
<?php include __DIR__ . '/../templates/footer.php'; ?>
