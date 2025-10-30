<?php
require_once __DIR__ . '/functions.php';

function require_login()
{
    if (!is_logged_in()) {
        flash('warning', '请先登录后再访问', 'warning');
        redirect('login.php');
    }
}

function require_guest()
{
    if (is_logged_in()) {
        redirect('index.php');
    }
}
