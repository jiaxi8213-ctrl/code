<?php
require_once __DIR__ . '/config.php';

function e($str)
{
    return htmlspecialchars((string)$str, ENT_QUOTES, 'UTF-8');
}

function nl2br_e($str)
{
    return nl2br(e($str));
}

function csrf_token()
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_field()
{
    return '<input type="hidden" name="_token" value="' . e(csrf_token()) . '">';
}

function verify_csrf($token)
{
    if (!isset($_SESSION['csrf_token'])) {
        return false;
    }
    return is_string($token) && hash_equals($_SESSION['csrf_token'], $token);
}

function is_logged_in()
{
    return isset($_SESSION['user']) && isset($_SESSION['user']['id']);
}

function current_user_id()
{
    return is_logged_in() ? (int)$_SESSION['user']['id'] : null;
}

function current_user()
{
    return is_logged_in() ? $_SESSION['user'] : null;
}

function set_current_user($user)
{
    $_SESSION['user'] = [
        'id' => (int)$user['id'],
        'username' => $user['username'],
        'display_name' => isset($user['display_name']) ? $user['display_name'] : $user['username'],
        'avatar_path' => isset($user['avatar_path']) ? $user['avatar_path'] : null,
    ];
}

function flash($key, $message, $type = 'success')
{
    if (!isset($_SESSION['flash'])) {
        $_SESSION['flash'] = [];
    }
    if (!isset($_SESSION['flash'][$key])) {
        $_SESSION['flash'][$key] = [];
    }
    $_SESSION['flash'][$key][] = ['message' => (string)$message, 'type' => (string)$type];
}

function get_flash($key)
{
    if (!isset($_SESSION['flash'][$key])) {
        return [];
    }
    $messages = $_SESSION['flash'][$key];
    unset($_SESSION['flash'][$key]);
    return $messages;
}

function redirect($path)
{
    if (preg_match('#^https?://#i', $path)) {
        header('Location: ' . $path);
    } else {
        header('Location: ' . BASE_URL . ltrim($path, '/'));
    }
    exit;
}

function validate_username($username, &$errors)
{
    $username = trim((string)$username);
    if ($username === '') {
        $errors[] = '用户名不能为空';
    } elseif (!preg_match('/^[A-Za-z0-9_]{3,20}$/', $username)) {
        $errors[] = '用户名需为 3-20 位字母、数字或下划线';
    }
    return $username;
}

function validate_password($password, &$errors)
{
    $password = (string)$password;
    if (strlen($password) < 8) {
        $errors[] = '密码至少 8 位';
    }
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/\d/', $password)) {
        $errors[] = '密码需包含字母与数字';
    }
    return $password;
}

function validate_title($title, &$errors)
{
    $title = trim((string)$title);
    if ($title === '') {
        $errors[] = '标题不能为空';
    } elseif (mb_strlen($title, 'UTF-8') > 255) {
        $errors[] = '标题长度不能超过 255 个字符';
    }
    return $title;
}

function validate_date($date, &$errors)
{
    $date = trim((string)$date);
    if ($date === '') {
        $errors[] = '日期不能为空';
        return $date;
    }
    $d = DateTime::createFromFormat('Y-m-d', $date);
    if (!$d || $d->format('Y-m-d') !== $date) {
        $errors[] = '日期格式应为 YYYY-MM-DD';
    }
    return $date;
}

function validate_content($content, &$errors)
{
    $content = trim((string)$content);
    if ($content === '') {
        $errors[] = '内容不能为空';
    }
    return $content;
}

function paginate($total, $perPage, $page)
{
    $perPage = (int)$perPage;
    if ($perPage < 1) $perPage = 10;
    if ($perPage > 100) $perPage = 100;
    $total = (int)$total;
    $totalPages = max(1, (int)ceil($total / $perPage));
    $page = (int)$page;
    if ($page < 1) $page = 1;
    if ($page > $totalPages) $page = $totalPages;
    $offset = ($page - 1) * $perPage;
    return [
        'total' => $total,
        'per_page' => $perPage,
        'page' => $page,
        'total_pages' => $totalPages,
        'offset' => $offset,
        'limit' => $perPage,
        'has_prev' => $page > 1,
        'has_next' => $page < $totalPages,
    ];
}

function excerpt($text, $length = 180)
{
    $text = trim((string)$text);
    if (mb_strlen($text, 'UTF-8') <= $length) return $text;
    return mb_substr($text, 0, $length, 'UTF-8') . '…';
}
