<?php
/**
 * Vidal Security Decoy — la trampa (0.7.0).
 *
 * Mecanica:
 *  1. Cada login fallido en el login REAL se anota por IP (metadatos
 *     de la clave, jamas la clave: en el login real si hay usuarios
 *     legitimos). Al llegar al umbral en la ventana, la IP queda
 *     marcada durante 24 horas y el evento viaja a la central.
 *  2. Una IP marcada que acierta la clave de una cuenta real entra
 *     de verdad y la marca se limpia: la trampa nunca atrapa al
 *     dueño ni a un cliente legitimo que comparta la IP. La
 *     contraseña incorrecta sigue su curso normal de WordPress
 *     (error generico, sin desvio a ningun panel falso: desde la
 *     0.7.0 el espejismo ya no existe).
 *  3. Con el Modo Escudo (Pro), la IP marcada queda ademas
 *     bloqueada de verdad en el login (lo aplica VIDASEDE_Pro).
 *  4. Tarpit progresivo con tope corto: insistir cuesta tiempo, pero
 *     en un hosting compartido un delay largo agotaria los procesos
 *     PHP del propio sitio (auto-DoS). Tope: 3000 ms.
 *  5. Honeytoken: la "copia de seguridad" falsa que nadie legitimo
 *     deberia tocar; quien la descarga queda marcado y registrado.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Trap
{
    const VENTANA = 600;      // 10 minutos
    const MARCA_HORAS = 24;
    const TARPIT_TOPE_MS = 3000;

    private static function umbral()
    {
        $u = (int) get_option('vidasede_umbral', 5);
        return max(2, min(20, $u));
    }

    // ---------------------------------------------------------------
    // 1. Vigilancia de fallos en el login real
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
    // 2. La bendicion: la clave correcta de una cuenta real siempre
    //    pasa y limpia la marca de su IP, venga de donde venga.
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
        // cliente legitimo que comparta la IP. Si la clave no es
        // correcta, no se desvia a nadie a ningun sitio: WordPress
        // responde su error generico de siempre y el fallo queda
        // anotado por login_fallido().
        $real = get_user_by('login', $username);
        if (!$real && strpos($username, '@') !== false) {
            $real = get_user_by('email', $username);
        }
        if ($real && wp_check_password($password, $real->user_pass, $real->ID)) {
            VIDASEDE_Store::bendecir_ip($ip);
            // La bendición también levanta el bloqueo instantáneo:
            // las reglas del servidor se regeneran sin esa IP
            // (0.7.14), para que la denegación por .htaccess no
            // siga cerrándole la puerta al dueño.
            if (class_exists('VIDASEDE_Servidor')) {
                VIDASEDE_Servidor::sincronizar();
            }
            VIDASEDE_Store::registrar('login_valido_ip_marcada', array('usuario' => sanitize_user($username)));
        }
        return $user; // WP sigue su autenticacion normal.
    }

    /** Un login real completado bendice la IP de origen. */
    public static function login_real_ok($user_login, $user_obj)
    {
        $ip = VIDASEDE_Store::ip();
        if ($ip !== '') {
            VIDASEDE_Store::bendecir_ip($ip);
            // Bendecir levanta también el bloqueo instantáneo:
            // fuera de las reglas del servidor (0.7.14).
            if (class_exists('VIDASEDE_Servidor')) {
                VIDASEDE_Servidor::sincronizar();
            }
        }
    }

    // ---------------------------------------------------------------
    // 3. Honeytoken: la "copia de seguridad" que nadie deberia tocar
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
        foreach (VIDASEDE_Store::correos_canario() as $c) {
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
