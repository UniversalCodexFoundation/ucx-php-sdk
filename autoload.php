<?php

/**
 * Unicodex UCX SDK — 独立 PSR-4 自动加载器
 *
 * 用途：在没有 Composer 的环境下也能加载本 SDK（例如直接 `require autoload.php`）。
 * 若你用 Composer，请改用 vendor/autoload.php，本文件可忽略。
 *
 * 映射：命名空间前缀 `Unicodex\Ucx\` → `src/` 目录（PSR-4）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    // 仅处理本 SDK 的命名空间前缀。
    $prefix = 'Unicodex\\Ucx\\';
    $baseDir = __DIR__ . '/src/';

    $len = strlen($prefix);
    if (strncmp($class, $prefix, $len) !== 0) {
        return;
    }

    // 去掉前缀后的相对类名，转为文件路径（\ → /）。
    $relative = substr($class, $len);
    $file = $baseDir . str_replace('\\', '/', $relative) . '.php';

    if (is_file($file)) {
        require $file;
    }
});
