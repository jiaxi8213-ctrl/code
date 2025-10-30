<?php
if (!defined('BASE_URL')) {
    require_once __DIR__ . '/../includes/config.php';
}
require_once __DIR__ . '/../includes/functions.php';
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo e(APP_NAME); ?></title>
    <link rel="stylesheet" href="<?php echo e(BASE_URL); ?>assets/css/style.css">
</head>
<body>
<header class="site-header">
    <div class="container header-inner">
        <div class="brand"><a href="<?php echo e(BASE_URL); ?>"><?php echo e(APP_NAME); ?></a></div>
        <nav class="nav">
            <?php if (is_logged_in()): $user = current_user(); ?>
                <a href="<?php echo e(BASE_URL); ?>index.php">首页</a>
                <a href="<?php echo e(BASE_URL); ?>edit_diary.php">新建</a>
                <a href="<?php echo e(BASE_URL); ?>profile.php">个人</a>
                <span class="nav-user">你好，<?php echo e($user['display_name']); ?></span>
                <a href="<?php echo e(BASE_URL); ?>logout.php">退出</a>
            <?php else: ?>
                <a href="<?php echo e(BASE_URL); ?>login.php">登录</a>
                <a href="<?php echo e(BASE_URL); ?>register.php">注册</a>
            <?php endif; ?>
        </nav>
    </div>
</header>

<div class="container messages">
    <?php foreach (['success','error','warning','info'] as $key): ?>
        <?php $msgs = get_flash($key); if (!empty($msgs)): ?>
            <?php foreach ($msgs as $m): ?>
                <div class="alert alert-<?php echo e($m['type']); ?>"><?php echo e($m['message']); ?></div>
            <?php endforeach; ?>
        <?php endif; ?>
    <?php endforeach; ?>
</div>

<main class="container">
