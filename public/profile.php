<?php
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/middleware.php';

require_login();

$pdo = db();
$userId = current_user_id();
$user = current_user();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = isset($_POST['_token']) ? $_POST['_token'] : '';
    if (!verify_csrf($token)) {
        flash('error', '非法请求，请刷新后重试', 'error');
        redirect('profile.php');
    }

    $action = isset($_POST['action']) ? $_POST['action'] : '';
    if ($action === 'update_profile') {
        $display_name = isset($_POST['display_name']) ? trim($_POST['display_name']) : '';
        $errs = [];
        if ($display_name === '') {
            $errs[] = '昵称不能为空';
        } elseif (mb_strlen($display_name, 'UTF-8') > 50) {
            $errs[] = '昵称长度不能超过 50 个字符';
        }
        if (empty($errs)) {
            $stmt = $pdo->prepare('UPDATE users SET display_name = :dn, updated_at = :u WHERE id = :id');
            $stmt->bindValue(':dn', $display_name, PDO::PARAM_STR);
            $stmt->bindValue(':u', date('Y-m-d H:i:s'), PDO::PARAM_STR);
            $stmt->bindValue(':id', $userId, PDO::PARAM_INT);
            $stmt->execute();
            $_SESSION['user']['display_name'] = $display_name;
            flash('success', '资料已更新', 'success');
        } else {
            foreach ($errs as $e) flash('error', $e, 'error');
        }
        redirect('profile.php');
    } elseif ($action === 'change_password') {
        $old = isset($_POST['old_password']) ? (string)$_POST['old_password'] : '';
        $new = isset($_POST['new_password']) ? (string)$_POST['new_password'] : '';
        $confirm = isset($_POST['new_password_confirm']) ? (string)$_POST['new_password_confirm'] : '';
        $errs = [];
        $new = validate_password($new, $errs);
        if ($new !== $confirm) {
            $errs[] = '两次输入的新密码不一致';
        }
        if (empty($errs)) {
            $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
            $stmt->bindValue(':id', $userId, PDO::PARAM_INT);
            $stmt->execute();
            $row = $stmt->fetch();
            if (!$row || !password_verify($old, $row['password_hash'])) {
                $errs[] = '旧密码不正确';
            } else {
                $hash = password_hash($new, PASSWORD_DEFAULT);
                $up = $pdo->prepare('UPDATE users SET password_hash = :ph, updated_at = :u WHERE id = :id');
                $up->bindValue(':ph', $hash, PDO::PARAM_STR);
                $up->bindValue(':u', date('Y-m-d H:i:s'), PDO::PARAM_STR);
                $up->bindValue(':id', $userId, PDO::PARAM_INT);
                $up->execute();
                flash('success', '密码已更新', 'success');
                redirect('profile.php');
            }
        }
        if (!empty($errs)) {
            foreach ($errs as $e) flash('error', $e, 'error');
            redirect('profile.php');
        }
    } elseif ($action === 'upload_avatar') {
        if (!isset($_FILES['avatar']) || !is_uploaded_file($_FILES['avatar']['tmp_name'])) {
            flash('error', '未选择文件', 'error');
            redirect('profile.php');
        }
        $file = $_FILES['avatar'];
        if ($file['error'] !== UPLOAD_ERR_OK) {
            flash('error', '上传失败，错误码：' . $file['error'], 'error');
            redirect('profile.php');
        }
        if ($file['size'] > 2 * 1024 * 1024) { // 2MB
            flash('error', '文件过大，最大 2MB', 'error');
            redirect('profile.php');
        }
        $info = @getimagesize($file['tmp_name']);
        if ($info === false) {
            flash('error', '仅支持上传图片文件', 'error');
            redirect('profile.php');
        }
        $mime = isset($info['mime']) ? $info['mime'] : '';
        $ext = '';
        if ($mime === 'image/jpeg') $ext = '.jpg';
        elseif ($mime === 'image/png') $ext = '.png';
        elseif ($mime === 'image/gif') $ext = '.gif';
        else {
            flash('error', '仅支持 JPG/PNG/GIF 图片', 'error');
            redirect('profile.php');
        }
        $name = bin2hex(random_bytes(16)) . $ext;
        $target = AVATAR_UPLOAD_DIR . '/' . $name;
        if (!@move_uploaded_file($file['tmp_name'], $target)) {
            flash('error', '保存文件失败', 'error');
            redirect('profile.php');
        }
        $rel = 'uploads/avatars/' . $name;
        $stmt = $pdo->prepare('UPDATE users SET avatar_path = :ap, updated_at = :u WHERE id = :id');
        $stmt->bindValue(':ap', $rel, PDO::PARAM_STR);
        $stmt->bindValue(':u', date('Y-m-d H:i:s'), PDO::PARAM_STR);
        $stmt->bindValue(':id', $userId, PDO::PARAM_INT);
        $stmt->execute();
        $_SESSION['user']['avatar_path'] = $rel;
        flash('success', '头像已上传（存储于非公开目录，接口预留）', 'success');
        redirect('profile.php');
    }
}

include __DIR__ . '/../templates/header.php';
?>
<div class="card">
    <h2>个人资料</h2>
    <form method="post" action="" class="form">
        <?php echo csrf_field(); ?>
        <input type="hidden" name="action" value="update_profile">
        <div class="form-group">
            <label for="display_name">昵称</label>
            <input type="text" id="display_name" name="display_name" value="<?php echo e($user['display_name']); ?>" required>
        </div>
        <div class="form-actions">
            <button type="submit" class="btn btn-primary">保存资料</button>
        </div>
    </form>
</div>

<div class="card">
    <h2>修改密码</h2>
    <form method="post" action="" class="form">
        <?php echo csrf_field(); ?>
        <input type="hidden" name="action" value="change_password">
        <div class="form-group">
            <label for="old_password">旧密码</label>
            <input type="password" id="old_password" name="old_password" required>
        </div>
        <div class="form-group">
            <label for="new_password">新密码</label>
            <input type="password" id="new_password" name="new_password" required>
            <small>至少 8 位，包含字母与数字</small>
        </div>
        <div class="form-group">
            <label for="new_password_confirm">确认新密码</label>
            <input type="password" id="new_password_confirm" name="new_password_confirm" required>
        </div>
        <div class="form-actions">
            <button type="submit" class="btn btn-primary">更新密码</button>
        </div>
    </form>
</div>

<div class="card">
    <h2>头像上传（接口预留）</h2>
    <form method="post" action="" class="form" enctype="multipart/form-data">
        <?php echo csrf_field(); ?>
        <input type="hidden" name="action" value="upload_avatar">
        <div class="form-group">
            <label for="avatar">选择图片（JPG/PNG/GIF，最大 2MB）</label>
            <input type="file" id="avatar" name="avatar" accept="image/*">
        </div>
        <div class="form-actions">
            <button type="submit" class="btn">上传</button>
        </div>
    </form>
</div>

<?php include __DIR__ . '/../templates/footer.php'; ?>
