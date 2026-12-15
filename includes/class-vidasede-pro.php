<?php
/**
 * Vidal Security Decoy — el nivel PRO (0.4.0).
 *
 * El free caza y registra en local. El Pro avisa, informa y
 * contraataca:
 *  - Alertas por correo al dueño cuando un canario canta o una IP
 *    cae en la trampa (con freno: maximo un correo por tipo y hora).
 *  - Modo Escudo: bloqueo REAL del login para las IPs marcadas
 *    (la contraseña correcta de una cuenta real siempre pasa y
 *    bendice la IP: el escudo tampoco atrapa al dueño).
 *  - Cuarentena de la red cada hora y paquete extendido (lo mueve
 *    el bootstrap y VIDASEDE_Red leyendo es_pro()).
 *  - Trampa extra: el wp-config.bak falso, con credenciales canario.
 *  - Exportacion del registro forense con un clic.
 *  - Retencion de evidencia extendida (filtro vidasede_log_max).
 *
 * El plan vive en la licencia (lo manda la central en la activacion
 * y en cada latido): sin licencia o con licencia free, es_pro() es
 * falso y nada de esto se mueve. El plugin free queda intacto.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Pro
{
    const SLUG = 'vidal-security-decoy';

    public static function es_pro()
    {
        if (!class_exists('Vidal_Contador')) {
            return false;
        }
        // El contador es un modulo COMPARTIDO: en un sitio con varios
        // plugins de Vidal manda la primera copia que carga, y puede
        // ser una vieja sin plan() (paso en Hanoi el 2026-11-12 con la
        // 0.4.0: fatal en admin_init). Sin el metodo, este sitio se
        // trata como free y JAMAS se tumba el panel por preguntar.
        if (!method_exists('Vidal_Contador', 'plan')) {
            return false;
        }
        return Vidal_Contador::plan(self::SLUG) === 'pro';
    }

    // ---------------------------------------------------------------
    // Modo Escudo: decision pura + filtro authenticate (prioridad 0)
    // ---------------------------------------------------------------

    /** Decision pura: bloquear solo si marcada, no blanca y clave mala. */
    public static function decidir_escudo($marcada, $en_blanca, $clave_ok)
    {
        if (!$marcada || $en_blanca) {
            return false;
        }
        return !$clave_ok;
    }

    public static function escudo($user, $username, $password)
    {
        if (!self::es_pro() || !get_option('vidasede_escudo', 0)) {
            return $user;
        }
        if (!is_string($username) || $username === '' || !is_string($password) || $password === '') {
            return $user;
        }
        if (!isset($GLOBALS['pagenow']) || $GLOBALS['pagenow'] !== 'wp-login.php') {
            return $user;
        }
        if ((isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '') !== 'POST') {
            return $user;
        }
        $ip = VIDASEDE_Store::ip();
        if ($ip === '' || !VIDASEDE_Store::esta_marcada($ip)) {
            return $user;
        }
        if (VIDASEDE_Store::en_blanca($ip)) {
            return $user;
        }
        // La clave correcta de una cuenta real pasa siempre (y la
        // trampa, en la prioridad siguiente, bendice la IP).
        $real = get_user_by('login', $username);
        if (!$real && strpos($username, '@') !== false) {
            $real = get_user_by('email', $username);
        }
        $clave_ok = $real && wp_check_password($password, $real->user_pass, $real->ID);
        if (!self::decidir_escudo(true, false, (bool) $clave_ok)) {
            return $user;
        }
        VIDASEDE_Store::registrar('escudo_bloqueo', array('usuario' => sanitize_user($username)));
        self::quiza_alertar('escudo_bloqueo', array('usuario' => sanitize_user($username)));
        // Mensaje generico, el mismo que daria un fallo normal: el
        // escudo no anuncia que la IP esta marcada.
        return new WP_Error('vidasede_escudo', '<strong>Error:</strong> The password you entered is incorrect.');
    }

    // ---------------------------------------------------------------
    // Alertas por correo (freno: 1 por tipo y hora)
    // ---------------------------------------------------------------

    /** Decide si toca alertar: Pro, ajuste activo y freno vencido. */
    public static function toca_alertar($tipo, $es_pro, $activo, $ultima, $ahora)
    {
        if (!$es_pro || !$activo) {
            return false;
        }
        return ((int) $ahora - (int) $ultima) >= HOUR_IN_SECONDS;
    }

    public static function quiza_alertar($tipo, array $datos = array())
    {
        if (!self::es_pro() || !get_option('vidasede_alertas', 1)) {
            return;
        }
        $clave = 'vidasede_alerta_' . $tipo;
        $ultima = (int) get_transient($clave);
        if (!self::toca_alertar($tipo, true, true, $ultima, time())) {
            return;
        }
        set_transient($clave, time(), HOUR_IN_SECONDS);
        $para = (string) get_option('admin_email', '');
        if ($para === '' || !is_email($para)) {
            return;
        }
        $titulos = array(
            'ip_marcada'        => 'Una IP ha caído en la trampa de tu señuelo',
            'honeytoken_backup' => '¡Canario! Alguien ha descargado tu copia de seguridad falsa',
            'honeytoken_wpconfig' => '¡Canario! Alguien ha descargado tu wp-config falso',
            'regalo_visto'      => '¡Canario! El regalito de tu señuelo ha llamado a casa: alguien ha abierto el botín falso',
            'escudo_bloqueo'    => 'El Modo Escudo ha bloqueado un intento de acceso',
            // 0.7.17: los intentos contra la puerta real avisan por
            // esta misma ruta Pro (puerta y freno intactos). La
            // entrada del dueño NO está aquí a propósito: no avisa.
            'login_real_fallido' => 'Han intentado entrar por tu puerta real',
            'puerta_real_tocada' => 'Han tocado tu puerta real (estaba invisible)',
        );
        $asunto = '[Vidal Security Decoy] ' . ($titulos[$tipo] ?? 'Actividad en tu señuelo');
        $lineas = array(
            'Sitio: ' . home_url(),
            'Hora (UTC): ' . gmdate('Y-m-d H:i:s'),
            'IP: ' . ($datos['ip'] ?? VIDASEDE_Store::ip()),
        );
        if (!empty($datos['usuario'])) {
            $lineas[] = 'Usuario intentado: ' . $datos['usuario'];
        }
        $lineas[] = '';
        $lineas[] = 'Detalle completo en tu panel: Vidal Decoy.';
        $lineas[] = 'Aviso de tu licencia Pro: como mucho recibes un correo por tipo y hora.';
        wp_mail($para, $asunto, implode("\n", $lineas));
    }

    // ---------------------------------------------------------------
    // Trampa extra (Pro): el wp-config.bak falso
    // ---------------------------------------------------------------

    public static function honeytoken_wpconfig()
    {
        if (!isset($_GET['vidasede_wpconfig'])) {
            return;
        }
        $tok = sanitize_text_field((string) wp_unslash($_GET['vidasede_wpconfig']));
        if (!hash_equals(VIDASEDE_Store::codigo('wpconfig'), $tok)) {
            return;
        }
        VIDASEDE_Store::registrar('honeytoken_wpconfig', array());
        self::quiza_alertar('honeytoken_wpconfig');
        if (!self::es_pro()) {
            // Sin Pro el token existe pero no sirve la presa: 404 seco.
            status_header(404);
            exit;
        }
        $host = VIDASEDE_Store::dominio_canario();
        $lineas_cfg = array(
            '<?php',
            '// Copia de wp-config.php - NO USAR EN PRODUCCION',
            "define('DB_NAME', 'tienda_principal');",
            "define('DB_USER', 'admin_" . VIDASEDE_Store::codigo('dbuser') . "');",
            "define('DB_PASSWORD', 'Vidal!" . VIDASEDE_Store::codigo('dbpass') . "2026');",
            "define('DB_HOST', '" . $host . "');",
            '// Contacto tecnico: admin@' . $host,
        );
        $contenido = implode("\n", $lineas_cfg) . "\n";
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="wp-config.bak"');
        echo $contenido; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Plain-text decoy content (a fake wp-config backup) generated by the plugin itself from internal constants; it contains no user input.
        exit;
    }

    // ---------------------------------------------------------------
    // Exportacion del registro forense (Pro)
    // ---------------------------------------------------------------

    public static function exportar()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_exportar');
        if (!self::es_pro()) {
            wp_die('La exportación del registro es una función Pro.');
        }
        $dir = VIDASEDE_Store::dir();
        if (!$dir) {
            wp_die('No hay almacenamiento de evidencia en este sitio.');
        }
        nocache_headers();
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="decoy-evidencia-' . gmdate('Ymd-His') . '.jsonl"');
        // Orden forense: de lo mas antiguo (rotacion .3) a lo actual.
        // Desde la 0.5.0 el registro vive cifrado: la exportacion lo
        // entrega descifrado, linea a linea, como JSONL en claro.
        foreach (array('eventos.jsonl.3', 'eventos.jsonl.2', 'eventos.jsonl.1', 'eventos.jsonl') as $f) {
            $ruta = VIDASEDE_Store::protegida($dir . '/' . $f);
            if (!is_file($ruta) && is_file($dir . '/' . $f)) {
                $ruta = $dir . '/' . $f;
            }
            if (!is_file($ruta)) {
                continue;
            }
            $lineas = @file($ruta, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if ($lineas === false) {
                continue;
            }
            foreach ($lineas as $l) {
                if (strpos($l, '<?php') === 0) {
                    continue;
                }
                $plana = VIDASEDE_Store::descifrar($l);
                echo ($plana !== false ? $plana : $l) . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Forensic export: streams the site own decrypted event log to the owner as a file download; escaping would corrupt the export.
            }
        }
        exit;
    }

    // ---------------------------------------------------------------
    // Retencion extendida (Pro): el registro crece a 4 MB por fichero
    // ---------------------------------------------------------------

    public static function log_max($actual)
    {
        return self::es_pro() ? 4194304 : $actual;
    }
}
