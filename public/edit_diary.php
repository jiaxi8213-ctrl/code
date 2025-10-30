<?php
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/middleware.php';

require_login();

$pdo = db();
$userId = current_user_id();

$id = isset($_GET['id']) ? (int)$_GET['id'] : (isset($_POST['id']) ? (int)$_POST['id'] : 0);
$isEdit = $id > 0;

$title = '';
$content = '';
$entry_date = date('Y-m-d');

if ($isEdit && $_SERVER['REQUEST_METHOD'] === 'GET') {
    $stmt = $pdo->prepare('SELECT id, title, content, entry_date FROM diaries WHERE id = :id AND user_id = :uid AND is_deleted = 0 LIMIT 1');
    $stmt->bindValue(':id', $id, PDO::PARAM_INT);
    $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
    $stmt->execute();
    $row = $stmt->fetch();
    if (!$row) {
        flash('error', '未找到该日记或无权访问', 'error');
        redirect('index.php');
    }
    $title = $row['title'];
    $content = $row['content'];
    $entry_date = $row['entry_date'];
}

$errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = isset($_POST['_token']) ? $_POST['_token'] : '';
    if (!verify_csrf($token)) {
        $errors[] = '非法请求，请刷新后重试';
    }

    $title = validate_title(isset($_POST['title']) ? $_POST['title'] : '', $errors);
    $entry_date = validate_date(isset($_POST['entry_date']) ? $_POST['entry_date'] : '', $errors);
    $content = validate_content(isset($_POST['content']) ? $_POST['content'] : '', $errors);

    if (empty($errors)) {
        if ($isEdit) {
            $sql = 'UPDATE diaries SET title = :t, content = :c, entry_date = :d, updated_at = :u WHERE id = :id AND user_id = :uid';
            $stmt = $pdo->prepare($sql);
            $stmt->bindValue(':t', $title, PDO::PARAM_STR);
            $stmt->bindValue(':c', $content, PDO::PARAM_STR);
            $stmt->bindValue(':d', $entry_date, PDO::PARAM_STR);
            $stmt->bindValue(':u', date('Y-m-d H:i:s'), PDO::PARAM_STR);
            $stmt->bindValue(':id', $id, PDO::PARAM_INT);
            $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
            $stmt->execute();
            flash('success', '更新成功', 'success');
        } else {
            $sql = 'INSERT INTO diaries (user_id, title, content, entry_date, is_deleted, created_at, updated_at) VALUES (:uid, :t, :c, :d, 0, :cAt, :uAt)';
            $stmt = $pdo->prepare($sql);
            $now = date('Y-m-d H:i:s');
            $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
            $stmt->bindValue(':t', $title, PDO::PARAM_STR);
            $stmt->bindValue(':c', $content, PDO::PARAM_STR);
            $stmt->bindValue(':d', $entry_date, PDO::PARAM_STR);
            $stmt->bindValue(':cAt', $now, PDO::PARAM_STR);
            $stmt->bindValue(':uAt', $now, PDO::PARAM_STR);
            $stmt->execute();
            flash('success', '创建成功', 'success');
        }
        redirect('index.php');
    } else {
        foreach ($errors as $err) {
            flash('error', $err, 'error');
        }
    }
}

include __DIR__ . '/../templates/header.php';
?>
<div class="form">
    <h2><?php echo $isEdit ? '编辑日记' : '新建日记'; ?></h2>
    <form method="post" action="">
        <?php echo csrf_field(); ?>
        <?php if ($isEdit): ?>
            <input type="hidden" name="id" value="<?php echo (int)$id; ?>">
        <?php endif; ?>
        <div class="form-group">
            <label for="title">标题</label>
            <input type="text" id="title" name="title" value="<?php echo e($title); ?>" required>
        </div>
        <div class="form-group">
            <label for="entry_date">日期</label>
            <input type="date" id="entry_date" name="entry_date" value="<?php echo e($entry_date); ?>" required>
        </div>
        <div class="form-group">
            <label for="content">内容</label>
            <textarea id="content" name="content" rows="8" required><?php echo e($content); ?></textarea>
        </div>
        <div class="form-actions">
            <button type="submit" class="btn btn-primary"><?php echo $isEdit ? '保存' : '创建'; ?></button>
            <a class="btn" href="<?php echo e(BASE_URL); ?>index.php">取消</a>
        </div>
    </form>
</div>
<?php include __DIR__ . '/../templates/footer.php'; ?>
