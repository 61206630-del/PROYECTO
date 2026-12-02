<?php
declare(strict_types=1);

date_default_timezone_set('America/Lima');
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/mongo.php';
require_once __DIR__ . '/funciones.php';
require_once __DIR__ . '/fotos.php';
require_once __DIR__ . '/operaciones.php';

function iniciar_sesion(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_set_cookie_params([
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }
    session_start();
    $_SESSION['csrf'] ??= bin2hex(random_bytes(32));
}

function usuario_autenticado(): bool
{
    return isset($_SESSION['usuario']) && is_array($_SESSION['usuario']);
}

function requerir_sesion(): void
{
    if (!usuario_autenticado()) {
        header('Location: /login.php', true, 303);
        exit;
    }
}
