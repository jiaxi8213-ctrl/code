<?php
// Basic configuration and secure session setup
// PHP 7.3 compatible

// Security-focused session settings
ini_set('session.cookie_httponly', '1');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.cookie_samesite', 'Lax');

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// Application name
if (!defined('APP_NAME')) {
    define('APP_NAME', 'Simple Diary');
}

// Database configuration (env first, fallback to defaults)
if (!defined('DB_HOST')) {
    define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
}
if (!defined('DB_NAME')) {
    define('DB_NAME', getenv('DB_NAME') ?: 'diary_app');
}
if (!defined('DB_USER')) {
    define('DB_USER', getenv('DB_USER') ?: 'root');
}
if (!defined('DB_PASS')) {
    define('DB_PASS', getenv('DB_PASS') ?: '');
}

// Compute BASE_URL dynamically so the app works under subdirectories
if (!defined('BASE_URL')) {
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host = isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : 'localhost';
    $dir = rtrim(str_replace('\\', '/', dirname(isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '/')), '/');
    $basePath = $dir === '' ? '/' : $dir . '/';
    define('BASE_URL', $scheme . '://' . $host . $basePath);
}

// Paths
if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__));
}
if (!defined('STORAGE_PATH')) {
    define('STORAGE_PATH', BASE_PATH . '/storage');
}
if (!defined('AVATAR_UPLOAD_DIR')) {
    define('AVATAR_UPLOAD_DIR', STORAGE_PATH . '/uploads/avatars');
}

// Ensure upload directory exists (best-effort)
if (!is_dir(AVATAR_UPLOAD_DIR)) {
    @mkdir(AVATAR_UPLOAD_DIR, 0755, true);
}

// Timezone
if (!ini_get('date.timezone')) {
    date_default_timezone_set('UTC');
}
