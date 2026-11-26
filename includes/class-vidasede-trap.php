<?php
/**
 * Vidal Security Decoy — la trampa.
 *
 * Mecanica:
 *  1. Cada login fallido se anota por IP (metadatos de la clave, jamas
 *     la clave). Al llegar al umbral en la ventana, la IP queda marcada.
 *  2. Una IP marcada que vuelve a probar suerte NO llega a la
 *     autenticacion real: si la clave es la correcta de una cuenta real,
 *     entra de verdad y la marca se limpia (la trampa nunca atrapa al
 *     dueño); si no, "entra" al espejismo con una cookie firmada.
 *  3. Dentro de /wp-admin, quien lleva la cookie del señuelo y NO tiene
 *     sesion real ve solo el espejismo. Un usuario real jamas lo ve.
 *  4. Tarpit progresivo con tope corto: insistir cuesta tiempo, pero
 *     en un hosting compartido un delay largo agotaria los procesos
 *     PHP del propio sitio (auto-DoS). Tope: 3000 ms.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Trap
{
    const COOKIE = 'vidasede_decoy';
    const VENTANA = 600;      // 10 minutos
    const MARCA_HORAS = 24;
    const TARPIT_TOPE_MS = 3000;

    private static function umbral()
    {
        $u = (int) get_option('vidasede_umbral', 5);
        return max(2, min(20, $u));
    }

    // ---------------------------------------------------------------
    // 1. Vigilancia de fallos
    // ---------------------------------------------------------------

    public static function login_fallido($username, $error = null)
    {
        $ip = VIDASEDE_Store::ip();
        $pw = isset($_POST['pwd']) ? (string) wp_unslash($_POST['pwd']) : '';
        VIDASEDE_Store::registrar('login_fallido', array_merge(
            array('usuario' => sanitize_user((string) $username)),
            VIDASEDE_Store::pw_meta($pw, (string) $username)
        ));
        if ($ip === '' || VIDASEDE_Store::en_blanca($ip)) {
            return;
        }
        $n = VIDASEDE_Store::anotar_fallo($ip, self::VENTANA);
        if ($n >= self::umbral() && !VIDASEDE_Store::esta_marcada($ip)) {
            VIDASEDE_Store::marcar($ip, self::MARCA_HORAS);
            VIDASEDE_Store::registrar('ip_marcada', array('fallos' => $n));
            if (class_exists('VIDASEDE_Pro')) {
                VIDASEDE_Pro::quiza_alertar('ip_marcada');
            }
        }
        self::tarpit($n);
    }

    private static function tarpit($fallos_en_ventana)
    {
        if (!get_option('vidasede_tarpit', 1)) {
            return;
        }
        $ms = min(self::TARPIT_TOPE_MS, 250 * max(0, (int) $fallos_en_ventana));
        if ($ms > 0) {
            usleep($ms * 1000);
        }
    }

    // ---------------------------------------------------------------
    // 2. Desvio en el login de las IPs marcadas
    // ---------------------------------------------------------------

    public static function interceptar_login($user, $username, $password)
    {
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

        // ¿Clave correcta de una cuenta real? Entra de verdad y se
        // limpia la marca: la trampa jamas atrapa al dueño ni a un
        // cliente legitimo que comparta la IP.
        $real = get_user_by('login', $username);
        if (!$real && strpos($username, '@') !== false) {
            $real = get_user_by('email', $username);
        }
        if ($real && wp_check_password($password, $real->user_pass, $real->ID)) {
            VIDASEDE_Store::bendecir_ip($ip);
            VIDASEDE_Store::registrar('login_valido_ip_marcada', array('usuario' => sanitize_user($username)));
            return $user; // WP sigue su autenticacion normal.
        }

        // Clave incorrecta desde IP marcada: al espejismo.
        VIDASEDE_Store::registrar('espejismo_login', array_merge(
            array('usuario' => sanitize_user($username)),
            VIDASEDE_Store::pw_meta($password, $username)
        ));
        self::tarpit(VIDASEDE_Store::fallos_en_ventana($ip, self::VENTANA));
        self::emitir_cookie();
        wp_safe_redirect(admin_url());
        exit;
    }

    /** Un login real completado bendice la IP y retira la cookie cebo. */
    public static function login_real_ok($user_login, $user_obj)
    {
        $ip = VIDASEDE_Store::ip();
        if ($ip !== '') {
            VIDASEDE_Store::bendecir_ip($ip);
        }
        if (isset($_COOKIE[self::COOKIE])) {
            self::borrar_cookie();
        }
    }

    // ---------------------------------------------------------------
    // 3. Cookie firmada del espejismo (HMAC con la semilla, 2 horas)
    // ---------------------------------------------------------------

    private static function firmar($exp)
    {
        // La firma ata la cookie al NAVEGADOR (UA), nunca a la IP: los
        // atacantes reales llegan tras NAT/proxies que rotan la IP entre
        // peticiones, y atarla a la IP rompia la sesion del espejismo
        // (fallo cazado en el piloto de Hanoi, 2026-11-03). La cookie
        // solo abre datos falsos; no protege nada real.
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        return hash_hmac('sha256', $ua . '|' . $exp, VIDASEDE_Store::semilla());
    }

    /** Emite la cookie del espejismo (la usa tambien la puerta secreta). */
    public static function emitir_cookie()
    {
        $exp = time() + 2 * HOUR_IN_SECONDS;
        $valor = $exp . '.' . self::firmar($exp);
        setcookie(self::COOKIE, $valor, array(
            'expires'  => $exp,
            'path'     => '/',
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax',
        ));
        $_COOKIE[self::COOKIE] = $valor;
    }

    private static function borrar_cookie()
    {
        setcookie(self::COOKIE, '', array(
            'expires'  => time() - HOUR_IN_SECONDS,
            'path'     => '/',
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax',
        ));
        unset($_COOKIE[self::COOKIE]);
    }

    private static function cookie_valida()
    {
        if (empty($_COOKIE[self::COOKIE]) || !is_string($_COOKIE[self::COOKIE])) {
            return false;
        }
        $partes = explode('.', $_COOKIE[self::COOKIE], 2);
        if (count($partes) !== 2 || !ctype_digit($partes[0])) {
            return false;
        }
        $exp = (int) $partes[0];
        if ($exp < time()) {
            return false;
        }
        return hash_equals(self::firmar($exp), $partes[1]);
    }

    /** ¿El visitante trae una sesion del espejismo vigente? */
    public static function cookie_senuelo_valida()
    {
        return self::cookie_valida();
    }

    // ---------------------------------------------------------------
    // 4. Dentro de /wp-admin: el espejismo para la cookie cebo
    // ---------------------------------------------------------------

    /**
     * Intercepcion TEMPRANA (init): el espejismo se sirve ANTES de que
     * WordPress cargue wp-admin y rebote al visitante sin sesion hacia
     * el login (auth_redirect). Esperar a admin_init perdia esa carrera
     * y el visitante acababa en el login real (fallo del piloto de
     * Hanoi, 2026-11-03: «wp-login me dejo en el administrador real»).
     * Solo actua dentro de /wp-admin/; el frontal jamas se toca.
     */
    public static function interceptar_admin_temprano()
    {
        $self = isset($_SERVER['PHP_SELF']) ? sanitize_text_field(wp_unslash($_SERVER['PHP_SELF'])) : '';
        if (strpos($self, '/wp-admin/') === false) {
            return;
        }
        self::interceptar_admin();
    }

    public static function interceptar_admin()
    {
        if (is_user_logged_in()) {
            return; // Un usuario real JAMAS ve el espejismo.
        }
        if (!self::cookie_valida()) {
            return;
        }
        $pagenow = $GLOBALS['pagenow'] ?? 'index.php';
        if ($pagenow === 'admin-ajax.php' || $pagenow === 'admin-post.php') {
            return; // No interferir con endpoints publicos legitimos.
        }
        $ruta = $pagenow;
        if (!empty($_GET['post_type'])) {
            $ruta .= '?post_type=' . sanitize_key((string) wp_unslash($_GET['post_type']));
        }
        VIDASEDE_Store::registrar('espejismo_pagina', array('ruta' => $ruta));
        $query = array();
        if (!empty($_GET['post_type'])) {
            $query['post_type'] = sanitize_key((string) wp_unslash($_GET['post_type']));
        }
        VIDASEDE_Mirage::servir($pagenow, $query);
    }

    // ---------------------------------------------------------------
    // 5. Honeytoken: la "copia de seguridad" que nadie deberia tocar
    // ---------------------------------------------------------------

    public static function honeytoken()
    {
        if (!isset($_GET['vidasede_backup'])) {
            return;
        }
        $tok = sanitize_text_field((string) wp_unslash($_GET['vidasede_backup']));
        if (!hash_equals(VIDASEDE_Store::codigo('backup'), $tok)) {
            return;
        }
        // El evento lleva el código del regalito de ESTA sesión (si el
        // modulo del botín esta presente), para que la central sepa
        // qué marca se fue con quién si el regalito llama a casa.
        // El botin bancario ya no vive en el nucleo (0.5.0): es un
        // modulo compañero del canal que se engancha a estos filtros.
        // Sin el modulo, la copia falsa lleva solo los canarios.
        $regalo = '';
        if (has_filter('vidasede_regalo_codigo')) {
            $regalo = (string) apply_filters('vidasede_regalo_codigo', '');
        }
        VIDASEDE_Store::registrar('honeytoken_backup', array('regalo' => $regalo));
        // Una descarga del cebo es evidencia local de interaccion con la trampa.
        // No se marca una IP en lista blanca ni una sesion legitima del administrador.
        // Registrar la marca por separado permite auditar el recorrido completo.
        $ip_cebo = VIDASEDE_Store::ip();
        if ($ip_cebo !== '' && !VIDASEDE_Store::en_blanca($ip_cebo) && !is_user_logged_in()) {
            VIDASEDE_Store::marcar($ip_cebo, 24);
            if (VIDASEDE_Store::esta_marcada($ip_cebo)) {
                VIDASEDE_Store::registrar('ip_marcada', array('detalle' => 'honeytoken_backup'));
            }
        }
        if (class_exists('VIDASEDE_Pro')) {
            VIDASEDE_Pro::quiza_alertar('honeytoken_backup');
        }
        $lineas = array(
            'VIDAL BACKUP — ' . home_url(),
            'Generado: ' . gmdate('Y-m-d H:i:s') . ' UTC',
            '',
            '[clientes canario]',
        );
        foreach (VIDASEDE_Mirage::correos_canario() as $c) {
            $lineas[] = $c;
        }
        $contenido = implode("\n", $lineas) . "\n";
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        if (class_exists('ZipArchive')) {
            $tmp = tempnam(sys_get_temp_dir(), 'vidasede');
            $zip = new ZipArchive();
            if ($tmp !== false && $zip->open($tmp, ZipArchive::OVERWRITE) === true) {
                $zip->addFromString('backup/clientes.txt', $contenido);
                $extras = apply_filters('vidasede_backup_extra', array(), $regalo);
                if (is_array($extras)) {
                    foreach ($extras as $nombre_extra => $contenido_extra) {
                        $zip->addFromString('backup/' . $nombre_extra, (string) $contenido_extra);
                    }
                }
                $zip->addFromString('backup/nota.txt', !empty($extras) ? "Copia completa del sitio.
Incluye la exportacion de clientes del banco (parte 1 de 40) y su informe.
" : "Copia completa del sitio.
");
                $zip->close();
                header('Content-Type: application/zip');
                header('Content-Disposition: attachment; filename="backup-' . VIDASEDE_Store::codigo('zip') . '.zip"');
                header('Content-Length: ' . filesize($tmp));
                readfile($tmp); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- Streams a ZIP the plugin has just generated in its private directory.
                @unlink($tmp); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Deletes the plugin own temporary ZIP right after serving it.
                exit;
            }
        }
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="backup-clientes.txt"');
        echo $contenido; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Plain-text decoy content generated by the plugin itself; it contains no user input.
        exit;
    }
}
