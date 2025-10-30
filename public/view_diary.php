<?php
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/middleware.php';

require_login();

$id = isset($_GET['id']) ? (int)$_GET['id'] : 0;
if ($id <= 0) {
    flash('error', '参数错误', 'error');
    redirect('index.php');
}

$pdo = db();
$stmt = $pdo->prepare('SELECT id, user_id, title, content, entry_date, created_at, updated_at FROM diaries WHERE id = :id AND user_id = :uid AND is_deleted = 0 LIMIT 1');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->bindValue(':uid', current_user_id(), PDO::PARAM_INT);
$stmt->execute();
$row = $stmt->fetch();
if (!$row) {
    flash('error', '未找到该日记或无权访问', 'error');
    redirect('index.php');
}

include __DIR__ . '/../templates/header.php';
?>
<div class="card">
    <h2 class="card-title"><?php echo e($row['title']); ?></h2>
    <div class="card-meta">日期：<?php echo e($row['entry_date']); ?></div>
    <div class="card-content"><?php echo nl2br_e($row['content']); ?></div>
    <div class="card-actions" style="margin-top:8px;">
        <a class="btn" href="<?php echo e(BASE_URL); ?>index.php">返回列表</a>
        <a class="btn" href="<?php echo e(BASE_URL); ?>edit_diary.php?id=<?php echo (int)$row['id']; ?>">编辑</a>
    </div>
</div>
<?php include __DIR__ . '/../templates/footer.php'; ?>
