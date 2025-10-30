<?php
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/middleware.php';

require_login();

$pdo = db();
$userId = current_user_id();

$q = isset($_GET['q']) ? trim($_GET['q']) : '';
$from = isset($_GET['from']) ? trim($_GET['from']) : '';
$to = isset($_GET['to']) ? trim($_GET['to']) : '';
$page = isset($_GET['page']) ? (int)$_GET['page'] : 1;
$perPage = 10;

$where = ['user_id = :uid', 'is_deleted = 0'];
$params = [':uid' => $userId];

if ($q !== '') {
    $where[] = '(title LIKE :like OR content LIKE :like)';
    $params[':like'] = '%' . $q . '%';
}
if ($from !== '') {
    $where[] = 'entry_date >= :from';
    $params[':from'] = $from;
}
if ($to !== '') {
    $where[] = 'entry_date <= :to';
    $params[':to'] = $to;
}

$whereSql = implode(' AND ', $where);

// Count total
$countSql = 'SELECT COUNT(*) AS cnt FROM diaries WHERE ' . $whereSql;
$countStmt = $pdo->prepare($countSql);
foreach ($params as $k => $v) {
    $type = is_int($v) ? PDO::PARAM_INT : PDO::PARAM_STR;
    $countStmt->bindValue($k, $v, $type);
}
$countStmt->execute();
$total = (int)$countStmt->fetchColumn();

$pg = paginate($total, $perPage, $page);

// Fetch list
$listSql = 'SELECT id, title, content, entry_date, created_at, updated_at FROM diaries WHERE ' . $whereSql . ' ORDER BY entry_date DESC, id DESC LIMIT :limit OFFSET :offset';
$listStmt = $pdo->prepare($listSql);
foreach ($params as $k => $v) {
    $type = is_int($v) ? PDO::PARAM_INT : PDO::PARAM_STR;
    $listStmt->bindValue($k, $v, $type);
}
$listStmt->bindValue(':limit', (int)$pg['limit'], PDO::PARAM_INT);
$listStmt->bindValue(':offset', (int)$pg['offset'], PDO::PARAM_INT);
$listStmt->execute();
$rows = $listStmt->fetchAll();

include __DIR__ . '/../templates/header.php';
?>
<div class="card">
    <form method="get" class="form-inline">
        <div class="form-group">
            <label for="q">关键词</label>
            <input type="text" id="q" name="q" value="<?php echo e($q); ?>" placeholder="标题或内容">
        </div>
        <div class="form-group">
            <label for="from">从</label>
            <input type="date" id="from" name="from" value="<?php echo e($from); ?>">
        </div>
        <div class="form-group">
            <label for="to">到</label>
            <input type="date" id="to" name="to" value="<?php echo e($to); ?>">
        </div>
        <div class="form-actions">
            <button type="submit" class="btn btn-primary">搜索</button>
            <a href="<?php echo e(BASE_URL); ?>edit_diary.php" class="btn">新建日记</a>
        </div>
    </form>
</div>

<?php if (empty($rows)): ?>
    <div class="card">暂无日记</div>
<?php endif; ?>

<?php foreach ($rows as $row): ?>
    <div class="card">
        <h3 class="card-title"><a href="<?php echo e(BASE_URL); ?>view_diary.php?id=<?php echo (int)$row['id']; ?>"><?php echo e($row['title']); ?></a></h3>
        <div class="card-meta">日期：<?php echo e($row['entry_date']); ?></div>
        <div><?php echo e(excerpt($row['content'])); ?></div>
        <div class="card-actions" style="margin-top:8px;">
            <a class="btn" href="<?php echo e(BASE_URL); ?>view_diary.php?id=<?php echo (int)$row['id']; ?>">查看</a>
            <a class="btn" href="<?php echo e(BASE_URL); ?>edit_diary.php?id=<?php echo (int)$row['id']; ?>">编辑</a>
            <form method="post" action="<?php echo e(BASE_URL); ?>delete_diary.php" style="display:inline;" onsubmit="return confirm('确定要删除这条日记吗？');">
                <?php echo csrf_field(); ?>
                <input type="hidden" name="id" value="<?php echo (int)$row['id']; ?>">
                <button type="submit" class="btn btn-danger">删除</button>
            </form>
        </div>
    </div>
<?php endforeach; ?>

<?php if ($pg['total_pages'] > 1): ?>
<div class="pagination">
    <?php
        $qs = $_GET;
        $qs['page'] = 1;
        $base = BASE_URL . 'index.php?';
    ?>
    <?php if ($pg['has_prev']): $qs['page'] = $pg['page'] - 1; ?>
        <a href="<?php echo e($base . http_build_query($qs)); ?>">上一页</a>
    <?php else: ?>
        <span>上一页</span>
    <?php endif; ?>

    <?php for ($i = 1; $i <= $pg['total_pages']; $i++): $qs['page'] = $i; ?>
        <?php if ($i == $pg['page']): ?>
            <span class="active"><?php echo $i; ?></span>
        <?php else: ?>
            <a href="<?php echo e($base . http_build_query($qs)); ?>"><?php echo $i; ?></a>
        <?php endif; ?>
    <?php endfor; ?>

    <?php if ($pg['has_next']): $qs['page'] = $pg['page'] + 1; ?>
        <a href="<?php echo e($base . http_build_query($qs)); ?>">下一页</a>
    <?php else: ?>
        <span>下一页</span>
    <?php endif; ?>
</div>
<?php endif; ?>

<?php include __DIR__ . '/../templates/footer.php'; ?>
