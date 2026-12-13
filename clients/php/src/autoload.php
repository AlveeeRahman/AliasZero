<?php

// For sites without Composer, such as a WordPress plugin:
// require __DIR__ . '/path/to/clients/php/src/autoload.php';
spl_autoload_register(static function (string $class): void {
    if (!str_starts_with($class, 'AliasZero\\')) {
        return;
    }
    $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen('AliasZero\\'))) . '.php';
    if (is_file($file)) {
        require $file;
    }
});
