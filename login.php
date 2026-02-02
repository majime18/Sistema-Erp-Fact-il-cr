<?php
// login.php
declare(strict_types=1);
session_start();
require_once __DIR__ . "/config/db.php";

if (!empty($_SESSION['usuario_id'])) {
    header("Location: dashboard.php");
    exit;
}

function ensure_csrf(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function audit(PDO $pdo, int $empresa_id, ?int $usuario_id, string $modulo, string $accion, string $descripcion, ?string $antes_json=null, ?string $despues_json=null): void {
    $ip = $_SERVER['REMOTE_ADDR'] ?? null;
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? null;
    try {
        $st = $pdo->prepare("INSERT INTO auditoria (empresa_id, usuario_id, modulo, accion, descripcion, antes_json, despues_json, ip, user_agent)
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
        $st->execute([$empresa_id, $usuario_id, $modulo, $accion, $descripcion, $antes_json, $despues_json, $ip, $ua]);
    } catch (Throwable $e) {
        // No romper login si falta tabla o permisos
    }
}

$csrf = ensure_csrf();
$mensaje = "";
$tipo = "ok";

$MAX_INTENTOS = 5;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = (string)($_POST['csrf_token'] ?? '');
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $token)) {
        $mensaje = "Solicitud inválida (CSRF).";
        $tipo = "err";
    } else {
        $ident = trim((string)($_POST['email'] ?? ''));
        $pass  = (string)($_POST['password'] ?? '');

        if ($ident === '' || $pass === '') {
            $mensaje = "Complete correo y contraseña.";
            $tipo = "warn";
        } else {
            $ident_lower = mb_strtolower($ident);
            // Permite iniciar sesión por email o por nombre de usuario (si no incluye @)
            if (strpos($ident_lower, '@') !== false) {
                $st = $pdo->prepare("SELECT id, empresa_id, sucursal_id, rol_id, nombre, email, password, estado, intentos_fallidos
                                     FROM usuarios WHERE LOWER(email) = ? LIMIT 1");
                $st->execute([$ident_lower]);
            } else {
                $st = $pdo->prepare("SELECT id, empresa_id, sucursal_id, rol_id, nombre, email, password, estado, intentos_fallidos
                                     FROM usuarios WHERE LOWER(email) = ? OR LOWER(nombre) = ? LIMIT 1");
                $st->execute([$ident_lower, $ident_lower]);
            }
            $u = $st->fetch();

            if (!$u) {
                audit($pdo, 1, null, "AUTH", "LOGIN_FAIL", "Usuario no existe: {$ident}");
                $mensaje = "Credenciales inválidas.";
                $tipo = "err";
            } else {
                $uid = (int)$u['id'];
                $empresa_id = (int)$u['empresa_id'];
                $estado = (int)$u['estado'];
                $intentos = (int)$u['intentos_fallidos'];

                if ($estado !== 1) {
                    audit($pdo, $empresa_id, $uid, "AUTH", "LOGIN_BLOCK", "Usuario inactivo");
                    $mensaje = "Usuario inactivo. Contacte al administrador.";
                    $tipo = "warn";
                } elseif ($intentos >= $MAX_INTENTOS) {
                    audit($pdo, $empresa_id, $uid, "AUTH", "LOGIN_BLOCK", "Bloqueado por intentos fallidos");
                    $mensaje = "Usuario bloqueado por seguridad. Contacte al administrador.";
                    $tipo = "err";
                } else {
                    if (password_verify($pass, (string)$u['password'])) {
                        // Reset intentos + último login
                        $upd = $pdo->prepare("UPDATE usuarios SET intentos_fallidos = 0, ultimo_login = NOW() WHERE id = ?");
                        $upd->execute([$uid]);

                        // Cargar permisos del rol (si existe tabla permisos)
                        $permisos = [];
                        try {
                            if (!empty($u['rol_id'])) {
                                $pr = $pdo->prepare("SELECT modulo, puede_ver, puede_crear, puede_editar, puede_eliminar
                                                     FROM permisos
                                                     WHERE empresa_id = ? AND rol_id = ?");
                                $pr->execute([$empresa_id, (int)$u['rol_id']]);
                                foreach ($pr->fetchAll() as $p) {
                                    $permisos[$p['modulo']] = [
                                        'ver' => (int)$p['puede_ver'],
                                        'crear' => (int)$p['puede_crear'],
                                        'editar' => (int)$p['puede_editar'],
                                        'eliminar' => (int)$p['puede_eliminar'],
                                    ];
                                }
                            }
                        } catch (Throwable $e) {
                            $permisos = [];
                        }

                        session_regenerate_id(true);
                        $_SESSION['usuario_id'] = $uid;
                        $_SESSION['empresa_id'] = $empresa_id;
                        $_SESSION['sucursal_id'] = (int)($u['sucursal_id'] ?? 0);
                        $_SESSION['rol_id'] = (int)($u['rol_id'] ?? 0);
                        $_SESSION['nombre'] = (string)$u['nombre'];
                        $_SESSION['email'] = (string)$u['email'];
                        $_SESSION['permisos'] = $permisos;

                        // nuevo csrf post-login
                        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                        audit($pdo, $empresa_id, $uid, "AUTH", "LOGIN_OK", "Acceso exitoso");
                        header("Location: dashboard.php");
                        exit;
                    } else {
                        $intentos++;
                        $upd = $pdo->prepare("UPDATE usuarios SET intentos_fallidos = ? WHERE id = ?");
                        $upd->execute([$intentos, $uid]);

                        audit($pdo, $empresa_id, $uid, "AUTH", "LOGIN_FAIL", "Contraseña inválida. Intentos: {$intentos}");

                        if ($intentos >= $MAX_INTENTOS) {
                            $mensaje = "Usuario bloqueado por seguridad. Contacte al administrador.";
                            $tipo = "err";
                        } else {
                            $mensaje = "Credenciales inválidas. Intento {$intentos} de {$MAX_INTENTOS}.";
                            $tipo = "err";
                        }
                    }
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>FAC-IL-CR • Login</title>
<style>

:root{
  --azul:#0b5ed7;
  --azul-metal:#084298;
  --amarillo:#ffc107;
  --amarillo-metal:#ffca2c;
  --fondo:#0b1220;
  --panel:rgba(255,255,255,.06);
  --borde:rgba(255,255,255,.10);
  --texto:#e5e7eb;
  --muted:rgba(229,231,235,.70);
  --shadow:0 18px 60px rgba(0,0,0,.55);
  --ok:rgba(34,197,94,.22);
  --warn:rgba(255,193,7,.16);
  --err:rgba(239,68,68,.16);
}
*{box-sizing:border-box}
body{
  margin:0; min-height:100vh;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial;
  color:var(--texto);
  background:
    radial-gradient(1200px 600px at 15% 15%, rgba(11,94,215,.35), transparent 60%),
    radial-gradient(900px 500px at 85% 20%, rgba(255,193,7,.18), transparent 60%),
    linear-gradient(180deg, #070b14, var(--fondo));
}
a{color:inherit}
.container{width:min(1150px,100%); margin:0 auto; padding:22px}
.shell{display:grid; grid-template-columns: 265px 1fr; gap:16px; align-items:start}
.sidebar{
  position:sticky; top:16px;
  border:1px solid var(--borde);
  background:linear-gradient(180deg, rgba(255,255,255,.07), rgba(255,255,255,.03));
  border-radius:18px;
  padding:16px;
  box-shadow:var(--shadow);
}
.brand{display:flex; align-items:center; gap:10px; font-weight:1000; letter-spacing:.4px}
.dot{width:10px;height:10px;border-radius:999px;background:linear-gradient(180deg,var(--amarillo),#ffe08a);box-shadow:0 0 0 4px rgba(255,193,7,.15)}
.sub{margin-top:6px; color:var(--muted); font-size:12px}
.nav{margin-top:14px; display:flex; flex-direction:column; gap:8px}
.nav a{
  text-decoration:none;
  padding:10px 12px;
  border-radius:14px;
  border:1px solid rgba(255,255,255,.10);
  background:rgba(255,255,255,.05);
  display:flex; justify-content:space-between; align-items:center;
  font-weight:900;
}
.nav a:hover{filter:brightness(1.06)}
.pill{
  font-size:12px; font-weight:1000;
  padding:4px 8px; border-radius:999px;
  background:rgba(255,193,7,.14);
  border:1px solid rgba(255,193,7,.35);
}
.main{
  border:1px solid var(--borde);
  background:linear-gradient(180deg, rgba(255,255,255,.06), rgba(255,255,255,.03));
  border-radius:18px;
  padding:18px;
  box-shadow:var(--shadow);
  overflow:hidden;
}
.topbar{display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap}
.h1{margin:0; font-size:22px; font-weight:1000}
.p{margin:6px 0 0; color:var(--muted); line-height:1.5}
.actions{display:flex; gap:10px; flex-wrap:wrap}
.btn{
  border:0; cursor:pointer;
  border-radius:14px;
  padding:10px 12px;
  font-weight:1000;
  text-decoration:none;
  display:inline-flex; align-items:center; gap:8px;
}
.btn-primary{color:#fff;background:linear-gradient(180deg,var(--azul),var(--azul-metal));box-shadow:0 10px 24px rgba(11,94,215,.25)}
.btn-warning{color:#111827;background:linear-gradient(180deg,var(--amarillo),var(--amarillo-metal));box-shadow:0 10px 24px rgba(255,193,7,.22)}
.grid{margin-top:14px; display:grid; grid-template-columns: repeat(3,1fr); gap:12px}
.card{
  border:1px solid rgba(255,255,255,.10);
  background:rgba(255,255,255,.05);
  border-radius:16px;
  padding:14px;
}
.k{font-size:12px; color:var(--muted); font-weight:1000; letter-spacing:.3px; text-transform:uppercase}
.v{margin-top:8px; font-size:26px; font-weight:1000}
.small{margin-top:6px; color:var(--muted); font-size:12px}
.table{
  width:100%;
  border-collapse:separate; border-spacing:0;
  border:1px solid rgba(255,255,255,.10);
  border-radius:16px; overflow:hidden;
  margin-top:12px;
  background:rgba(10,15,28,.55);
}
.table th,.table td{padding:12px; border-bottom:1px solid rgba(255,255,255,.10); text-align:left}
.table th{
  background:rgba(255,255,255,.06);
  font-size:12px; color:rgba(229,231,235,.85);
  letter-spacing:.35px; text-transform:uppercase;
}
.table tr:last-child td{border-bottom:0}
.input, .select{
  width:100%;
  padding:10px 12px;
  border-radius:12px;
  border:1px solid rgba(255,255,255,.12);
  outline:none;
  background:rgba(10,15,28,.65);
  color:var(--texto);
}
.input:focus, .select:focus{border-color:rgba(11,94,215,.70); box-shadow:0 0 0 4px rgba(11,94,215,.18)}
.alert{
  margin-top:12px;
  border-radius:14px;
  padding:10px 12px;
  border:1px solid rgba(255,255,255,.12);
  background:rgba(255,255,255,.05);
}
.alert.ok{background:var(--ok); border-color:rgba(34,197,94,.35)}
.alert.warn{background:var(--warn); border-color:rgba(255,193,7,.45)}
.alert.err{background:var(--err); border-color:rgba(239,68,68,.45)}
hr{border:0; border-top:1px solid rgba(255,255,255,.10); margin:14px 0}
@media (max-width: 980px){
  .shell{grid-template-columns:1fr}
  .sidebar{position:relative; top:auto}
  .grid{grid-template-columns:1fr}
}

/* Ajuste vista login */
.container{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}
.wrap{width:min(980px,100%);display:grid;grid-template-columns:1.1fr .9fr;gap:16px}
.panel{border:1px solid var(--borde);background:linear-gradient(180deg, rgba(255,255,255,.07), rgba(255,255,255,.03));
border-radius:18px;padding:22px;box-shadow:var(--shadow)}
.badge{display:inline-flex;align-items:center;gap:10px;padding:8px 12px;border-radius:999px;background:rgba(11,94,215,.15);
border:1px solid rgba(11,94,215,.35);font-weight:1000}
h1{margin:14px 0 8px;font-size:34px;line-height:1.1}
p{margin:0;color:var(--muted);line-height:1.55}
.kpis{margin-top:16px;display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.kpi{border:1px solid var(--borde);background:rgba(255,255,255,.04);border-radius:14px;padding:12px}
.kpi .t{font-size:12px;color:var(--muted);margin-bottom:6px}
.kpi .v{font-size:16px;font-weight:1000}
.btn{width:100%}
@media (max-width: 860px){.wrap{grid-template-columns:1fr}.kpis{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="container">
  <div class="wrap">
    <section class="panel">
      <span class="badge"><span class="dot"></span> FAC-IL-CR • ERP + Facturación CR</span>
      <h1>Control empresarial con auditoría y rentabilidad.</h1>
      <p>Acceso seguro por roles y permisos, listo para vender como SaaS o licencia empresarial.</p>
      <div class="kpis">
        <div class="kpi"><div class="t">Enfoque</div><div class="v">Rentabilidad</div></div>
        <div class="kpi"><div class="t">Cumplimiento</div><div class="v">Hacienda CR</div></div>
        <div class="kpi"><div class="t">Control</div><div class="v">Auditoría total</div></div>
      </div>
      <div class="alert warn" style="margin-top:14px">
        Usuario demo: <b>admin@facilcr.local</b> • Pass: <b>Admin1234!</b> (cambiar al instalar)
      </div>
    </section>

    <section class="panel">
      <div class="h1" style="font-size:18px">Iniciar sesión</div>
      <div class="p">Sesiones seguras + prepared statements + bloqueo por intentos.</div>

      <?php if ($mensaje): ?>
        <div class="alert <?= htmlspecialchars($tipo) ?>"><?= htmlspecialchars($mensaje) ?></div>
      <?php endif; ?>

      <form method="POST" style="margin-top:12px">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>">

        <div style="margin-top:12px">
          <div class="k" style="text-transform:none">Correo</div>
          <input class="input" type="email" name="email" placeholder="correo@empresa.com" required>
        </div>

        <div style="margin-top:12px">
          <div class="k" style="text-transform:none">Contraseña</div>
          <input class="input" type="password" name="password" placeholder="••••••••" required>
        </div>

        <button class="btn btn-primary" type="submit" style="margin-top:14px">Entrar</button>

        <div class="small" style="margin-top:10px">
          Si fallas muchos intentos, el usuario queda bloqueado por seguridad.
        </div>
      </form>
    </section>
  </div>
</div>
</body>
</html>
