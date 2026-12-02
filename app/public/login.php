<?php
declare(strict_types=1);
require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/../src/vistas.php';
iniciar_sesion();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!is_string($_POST['csrf'] ?? null) || !hash_equals($_SESSION['csrf'], $_POST['csrf'])) {
        http_response_code(403);
        exit('Formulario vencido. Recargue la página y vuelva a intentarlo.');
    }

    if (($_POST['accion'] ?? '') === 'logout') {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $parametros = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $parametros['path'], $parametros['domain'], $parametros['secure'], $parametros['httponly']);
        }
        session_destroy();
        header('Location: /login.php', true, 303);
        exit;
    }

    try {
        $usuario = texto($_POST, 'usuario', 1, 80);
        $contrasena = texto($_POST, 'contrasena', 1, 200);
        $fila = consulta(
            'SELECT usuario, contrasena_hash, nombre, rol FROM personas.usuario WHERE usuario = ? AND activo = TRUE',
            [$usuario]
        )->fetch();

        if (!$fila || !password_verify($contrasena, $fila['contrasena_hash'])) {
            throw new InvalidArgumentException('Usuario o contraseña incorrectos.');
        }

        session_regenerate_id(true);
        $_SESSION['usuario'] = [
            'usuario' => $fila['usuario'],
            'nombre' => $fila['nombre'],
            'rol' => $fila['rol'],
        ];
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
        header('Location: /index.php', true, 303);
        exit;
    } catch (Throwable $error) {
        $_SESSION['mensaje'] = ['error', mensaje_error($error)];
    }
}

if (usuario_autenticado()) {
    header('Location: /index.php', true, 303);
    exit;
}
?>
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Iniciar sesión · Soporte PHP</title>
    <link rel="stylesheet" href="/vendor/bootstrap/bootstrap.min.css">
    <link rel="stylesheet" href="/styles.css?v=4">
</head>
<body class="login-page">
<main class="login-card" aria-labelledby="titulo-login">
    <div class="login-brand"><span class="brand-mark"><?= icono('equipo') ?></span><span>Soporte PHP</span></div>
    <p class="eyebrow">ACCESO AL SISTEMA</p>
    <h1 id="titulo-login">Iniciar sesión</h1>
    <p class="intro">Ingresa tus credenciales para administrar las atenciones técnicas.</p>
    <?php if (isset($_SESSION['mensaje'])): [$tipo, $mensaje] = $_SESSION['mensaje']; unset($_SESSION['mensaje']); ?>
        <div class="alert <?= $tipo === 'ok' ? 'alert-success' : 'alert-danger' ?>" role="alert"><?= e($mensaje) ?></div>
    <?php endif ?>
    <form method="post" action="/login.php">
        <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
        <label for="usuario">Usuario
            <input class="form-control" id="usuario" name="usuario" autocomplete="username" maxlength="80" required autofocus>
        </label>
        <label for="contrasena">Contraseña
            <input class="form-control" id="contrasena" name="contrasena" type="password" autocomplete="current-password" maxlength="200" required>
        </label>
        <button class="btn btn-primary" type="submit">Ingresar</button>
    </form>
    <div class="login-hint">Cuenta inicial: <strong>admin</strong> / <strong>admin123</strong></div>
</main>
</body>
</html>
