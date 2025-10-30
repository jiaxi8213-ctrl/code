<?php
require_once __DIR__ . '/../includes/config.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/db.php';
require_once __DIR__ . '/../includes/middleware.php';

require_login();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    flash('error', '非法请求方式', 'error');
    redirect('index.php');
}

$token = isset($_POST['_token']) ? $_POST['_token'] : '';
if (!verify_csrf($token)) {
    flash('error', '非法请求，请刷新后重试', 'error');
    redirect('index.php');
}

$id = isset($_POST['id']) ? (int)$_POST['id'] : 0;
if ($id <= 0) {
    flash('error', '参数错误', 'error');
    redirect('index.php');
}

$pdo = db();
$stmt = $pdo->prepare('DELETE FROM diaries WHERE id = :id AND user_id = :uid LIMIT 1');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->bindValue(':uid', current_user_id(), PDO::PARAM_INT);
$stmt->execute();

if ($stmt->rowCount() > 0) {
    flash('success', '删除成功', 'success');
} else {
    flash('warning', '未找到该日记或无权删除', 'warning');
}

redirect('index.php');
