<?php
/**
 * Vidal Security Decoy — el login señuelo independiente (0.6.17).
 *
 * NO es el espejismo ni un espejo del admin real: es una pantalla de
 * login normal, estilo wp-login.php de WordPress (usuario y
 * contraseña), servida en una ruta propia que el dueño elige
 * (por defecto /login.php). Detrás no hay NADA: el formulario no
 * autentica contra ninguna cuenta real y nunca da acceso a nada;
 * no existe ruta de éxito.
 *
 * La regla de Juan: intentar abrir esa puerta sin permiso YA es un
 * ataque. Por eso:
 *  - Desde el PRIMER intento, la IP queda marcada como fuerza bruta
 *    en el almacén de marcas (la misma marca de la trampa, 24 h) y el
 *    intento viaja a la central por el mismo pipeline del espejismo
 *    (evento «login_senuelo» + evento «ip_marcada»), para que Bruno
 *    la meta en cuarentena y sea elegible para las denuncias
 *    automáticas igual que cualquier IP del espejismo.
 *  - El umbral de fallos (el mismo ajuste de la trampa) solo manda
 *    en la ESCALADA: al superarlo en la ventana de 10 minutos, la IP
 *    queda bloqueada en esta ruta y la ruta le devuelve un 404 real,
 *    como si el archivo no existiera. Aunque «entrara», lo único que
 *    hay es el 404.
 *
 * Todo envío del formulario cuenta como intento fallido con el error
 * genérico estilo WordPress, sin enumeración de usuarios: el mismo
 * mensaje diga lo que diga el atacante. Una sesión real jamás ve
 * esta pantalla (si estás dentro, la ruta ni se intercepta) y una IP
 * bendecida (lista blanca) no se marca ni se bloquea aquí, igual que
 * en la trampa. Apagado por defecto.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Senuelo
{
    const OPT_ACTIVO = 'vidasede_senuelo_activo';
    const OPT_RUTA   = 'vidasede_senuelo_ruta';
    const RUTA_DEF   = 'login.php';
    const VENTANA    = 600;      // 10 minutos, como la trampa
    const MARCA_HORAS = 24;      // la marca dura lo mismo que la de la trampa
    const TARPIT_TOPE_MS = 3000; // el mismo tope anti auto-DoS de la trampa

    // ---------------------------------------------------------------
    // La ruta: validación pura (sin WordPress, testeable)
    // ---------------------------------------------------------------

    private static function reservadas()
    {
        return array(
            'wp-login.php', 'wp-login', 'wp-admin', 'admin', 'login',
            'xmlrpc.php', 'xmlrpc', 'wp-cron.php', 'index.php', 'index',
            'wp-signup.php', 'wp-activate.php', 'wp-mail.php',
            'wp-comments-post.php', 'wp-trackback.php',
        );
    }

    public static function sanear_ruta($r)
    {
        return strtolower(trim((string) $r, " /\t\n\r"));
    }

    public static function ruta_valida($r)
    {
        if (!is_string($r)) {
            return false;
        }
        $r = self::sanear_ruta($r);
        if (strlen($r) < 3 || strlen($r) > 48) {
            return false;
        }
        if (!preg_match('/^[a-z0-9]+(?:-[a-z0-9]+)*(?:\.php)?$/', $r)) {
            return false;
        }
        if (in_array($r, self::reservadas(), true)) {
            return false;
        }
        // La ruta no puede pisar la puerta secreta si está configurada:
        // dos pantallas no pueden vivir en la misma dirección.
        if (class_exists('VIDASEDE_Door')) {
            $slug = VIDASEDE_Door::slug();
            if ($slug !== '' && ($r === $slug || $r === $slug . '.php')) {
                return false;
            }
        }
        return true;
    }

    // ---------------------------------------------------------------
    // Estado y URLs
    // ---------------------------------------------------------------

    public static function ruta()
    {
        $r = self::sanear_ruta((string) get_option(self::OPT_RUTA, self::RUTA_DEF));
        return $r !== '' ? $r : self::RUTA_DEF;
    }

    public static function activa()
    {
        if (function_exists('is_multisite') && is_multisite()) {
            return false;
        }
        if (!(int) get_option(self::OPT_ACTIVO, 0)) {
            return false;
        }
        return self::ruta_valida(self::ruta());
    }

    private static function bonitas()
    {
        return (string) get_option('permalink_structure', '') !== '';
    }

    public static function url()
    {
        return self::bonitas()
            ? home_url('/' . self::ruta())
            : home_url('/?vidasede_senuelo=' . self::ruta());
    }

    /** El mismo umbral de la trampa (ajuste único del dueño). */
    private static function umbral()
    {
        $u = (int) get_option('vidasede_umbral', 5);
        return max(2, min(20, $u));
    }

    // ---------------------------------------------------------------
    // Contador de intentos en esta ruta (transients, ventana 10 min)
    // ---------------------------------------------------------------

    private static function clave_contador($ip)
    {
        return 'vidasede_ls_' . md5($ip);
    }

    /** Intentos de esta IP en la ventana, sin contar el de ahora. */
    private static function intentos_en_ventana($ip)
    {
        if ($ip === '') {
            return 0;
        }
        $lista = get_transient(self::clave_contador($ip));
        if (!is_array($lista)) {
            return 0;
        }
        $lim = time() - self::VENTANA;
        return count(array_filter($lista, function ($t) use ($lim) {
            return (int) $t >= $lim;
        }));
    }

    /** Anota el intento de ahora y devuelve el total en la ventana. */
    private static function anotar_intento($ip)
    {
        $lista = get_transient(self::clave_contador($ip));
        $lista = is_array($lista) ? $lista : array();
        $lim = time() - self::VENTANA;
        $lista = array_values(array_filter($lista, function ($t) use ($lim) {
            return (int) $t >= $lim;
        }));
        $lista[] = time();
        set_transient(self::clave_contador($ip), $lista, self::VENTANA);
        return count($lista);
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
    // Gancho principal
    // ---------------------------------------------------------------

    public static function gancho_init()
    {
        if (!self::activa()) {
            return;
        }
        if (is_user_logged_in()) {
            return; // Una sesión real jamás ve el señuelo.
        }
        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $home_path = wp_parse_url(home_url(), PHP_URL_PATH);
        $ruta = VIDASEDE_Door::ruta_limpia($uri, is_string($home_path) ? $home_path : '');
        $es_ruta = self::bonitas()
            ? ($ruta === self::ruta())
            : (isset($_GET['vidasede_senuelo']) && self::sanear_ruta(sanitize_text_field(wp_unslash($_GET['vidasede_senuelo']))) === self::ruta());
        if (!$es_ruta) {
            return;
        }

        $ip = VIDASEDE_Store::ip();
        $en_blanca = $ip !== '' && VIDASEDE_Store::en_blanca($ip);

        // Escalada ya alcanzada: para esta IP la ruta «no existe».
        if (!$en_blanca && self::intentos_en_ventana($ip) >= self::umbral()) {
            self::servir_404();
        }

        $metodo = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET';
        $accion = isset($_GET['action']) ? sanitize_key((string) wp_unslash($_GET['action'])) : '';

        if ($accion === 'lostpassword' || $accion === 'retrievepassword') {
            if ($metodo === 'POST') {
                VIDASEDE_Store::registrar('login_senuelo_olvido', array());
                self::pagina_olvido_enviado();
            }
            self::pagina_olvido();
            exit;
        }

        if ($metodo === 'POST' && isset($_POST['log'])) {
            self::procesar_intento($ip, $en_blanca);
        }

        self::registrar_vista();
        self::pagina_login(false);
        exit;
    }

    /**
     * Un intento de login en la puerta señuelo. Desde el primero:
     * evento que viaja a la central + marca de fuerza bruta. Al
     * superar el umbral: 404. Nunca hay éxito posible.
     */
    private static function procesar_intento($ip, $en_blanca)
    {
        $u = isset($_POST['log']) ? sanitize_user((string) wp_unslash($_POST['log'])) : '';
        $pw = isset($_POST['pwd']) ? (string) wp_unslash($_POST['pwd']) : '';

        $n = $en_blanca ? self::intentos_en_ventana($ip) : self::anotar_intento($ip);
        $datos = array_merge(
            array('usuario' => $u, 'via' => 'login_independiente', 'intento' => $n),
            VIDASEDE_Store::pw_meta($pw, $u)
        );
        $escalada = !$en_blanca && $n >= self::umbral();
        if ($escalada) {
            $datos['escalada'] = '404';
        }
        VIDASEDE_Store::registrar('login_senuelo', $datos);

        // La marca nace con el PRIMER intento (regla de Juan: un solo
        // intento ya es un ataque). Si la IP ya estaba marcada — por
        // esta ruta, por la trampa o por la red — no se reemite el
        // evento: la marca ya consta en la central.
        if ($ip !== '' && !$en_blanca && !VIDASEDE_Store::esta_marcada($ip)) {
            VIDASEDE_Store::marcar($ip, self::MARCA_HORAS);
            VIDASEDE_Store::registrar('ip_marcada', array('fallos' => max(1, $n), 'detalle' => 'login_senuelo'));
            if (class_exists('VIDASEDE_Pro')) {
                VIDASEDE_Pro::quiza_alertar('ip_marcada');
            }
        }

        self::tarpit($n);

        if ($escalada) {
            self::servir_404();
        }
        self::pagina_login(true);
        exit;
    }

    /** La vista de la pantalla se anota como mucho una vez por IP y 10 min (local, no viaja). */
    private static function registrar_vista()
    {
        $k = 'vidasede_lsv_' . md5(VIDASEDE_Store::ip());
        if (get_transient($k)) {
            return;
        }
        set_transient($k, 1, 10 * MINUTE_IN_SECONDS);
        VIDASEDE_Store::registrar('login_senuelo_vista', array());
    }

    // ---------------------------------------------------------------
    // El 404 real: para la IP bloqueada, el archivo «no existe»
    // ---------------------------------------------------------------

    private static function servir_404()
    {
        global $wp_query;
        status_header(404);
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        if (isset($wp_query) && is_object($wp_query) && method_exists($wp_query, 'set_404')) {
            $wp_query->set_404();
        }
        $tpl = function_exists('get_404_template') ? get_404_template() : '';
        if (is_string($tpl) && $tpl !== '' && file_exists($tpl)) {
            include $tpl;
        } else {
            echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Page not found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>';
        }
        exit;
    }

    // ---------------------------------------------------------------
    // Las pantallas: un login normal, estilo wp-login.php
    // ---------------------------------------------------------------

    private static function cabeceras()
    {
        status_header(200);
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow, noarchive');
    }

    private static function pagina_login($con_error)
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $url = self::url();
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document served directly, outside any theme: there is no wp_head to enqueue into, so the fixed internal login stylesheet (a constant string with no user input) is printed inline by design.
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>';
        if ($con_error) {
            // El error genérico de WordPress, el mismo para todos:
            // sin enumeración de usuarios, diga lo que diga el intento.
            echo '<div id="login_error"><strong>Error:</strong> The password you entered is incorrect. '
                . '<a href="' . esc_url(add_query_arg('action', 'lostpassword', $url)) . '">Lost your password?</a></div>';
        }
        echo '<form name="loginform" id="loginform" action="' . esc_url($url) . '" method="post">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p><label for="user_pass">Password</label>'
            . '<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>'
            . '<p class="forgetmenot"><label for="rememberme"><input name="rememberme" type="checkbox" id="rememberme" value="forever"> Remember Me</label></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url(add_query_arg('action', 'lostpassword', $url)) . '">Lost your password?</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div></body></html>';
    }

    private static function pagina_olvido()
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $url = self::url();
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Reset password &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document served directly, outside any theme: there is no wp_head to enqueue into, so the fixed internal login stylesheet (a constant string with no user input) is printed inline by design.
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<p class="message">Please enter your username or email address. You will receive an email message with instructions on how to reset your password.</p>'
            . '<form name="lostpasswordform" method="post" action="' . esc_url(add_query_arg('action', 'lostpassword', $url)) . '">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="user_login" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p class="submit"><input type="submit" class="button button-primary button-large" value="Get New Password"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url($url) . '">Log in</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div></body></html>';
    }

    private static function pagina_olvido_enviado()
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $url = self::url();
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Reset password &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document served directly, outside any theme: there is no wp_head to enqueue into, so the fixed internal login stylesheet (a constant string with no user input) is printed inline by design.
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<p class="message">Check your email for the confirmation link, then visit the <a href="' . esc_url($url) . '">login page</a>.</p>'
            . '</div></body></html>';
    }

    private static function css_login()
    {
        return 'body{background:#f0f0f1;color:#3c434a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;margin:0}'
            . '#login{width:320px;padding:8% 0 0;margin:auto}'
            . '#login h1{text-align:center;margin-bottom:24px}'
            . '#login h1 a{color:#2271b1;text-decoration:none;font-size:20px;font-weight:600}'
            . '#loginform,#lostpasswordform{background:#fff;border:1px solid #c3c4c7;padding:26px 24px 34px;box-shadow:0 1px 3px rgba(0,0,0,.04);overflow:hidden}'
            . 'label{display:block;margin-bottom:6px;font-size:14px}'
            . '.input{width:100%;padding:6px 8px;font-size:16px;border:1px solid #8c8f94;border-radius:4px;box-sizing:border-box;margin-bottom:14px;background:#fff}'
            . '.forgetmenot{float:left;margin:4px 0}.forgetmenot label{display:inline;font-size:12px}'
            . '.submit{float:right;margin:0}'
            . '.button-primary{background:#2271b1;border:1px solid #2271b1;color:#fff;padding:6px 14px;font-size:13px;border-radius:3px;cursor:pointer}'
            . '#nav{clear:both;padding:18px 0 0;font-size:13px;text-align:center}'
            . '#backtoblog{text-align:center;font-size:13px;padding:6px 0}'
            . 'a{color:#2271b1;text-decoration:none}'
            . '.message{background:#fff;border-left:4px solid #72aee6;padding:10px 12px;margin-bottom:16px;box-shadow:0 1px 1px rgba(0,0,0,.04)}'
            . '#login_error{background:#fff;border-left:4px solid #d63638;padding:10px 12px;margin-bottom:16px;box-shadow:0 1px 1px rgba(0,0,0,.04)}';
    }
}
