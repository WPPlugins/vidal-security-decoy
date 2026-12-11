<?php
/**
 * Vidal Security Decoy — el Login 404 (0.6.17; captura completa en 0.7.0).
 *
 * Es una pantalla de login normal, estilo wp-login.php de WordPress
 * (usuario y contraseña), servida en una ruta propia que el dueño
 * elige (por defecto /login.php). Detrás no hay NADA: el formulario
 * no autentica contra ninguna cuenta real y nunca da acceso a nada;
 * no existe ruta de éxito ni usuario legítimo posible en esta ruta.
 *
 * La regla de Juan: intentar abrir esa puerta sin permiso YA es un
 * ataque. Por eso:
 *  - Desde el PRIMER intento, la IP queda marcada como fuerza bruta
 *    en el almacén de marcas (la misma marca de la trampa, 24 h) y el
 *    intento viaja a la central (evento «login_senuelo» + evento
 *    «ip_marcada»), para que Bruno la meta en cuarentena y sea
 *    elegible para las denuncias automáticas.
 *  - Desde la 0.7.12, además, ese primer intento BLOQUEA la IP al
 *    instante en todo el sitio durante 24 h y el reporte sale en el
 *    momento (evento «bloqueo_instantaneo»): lo aplica y lo hace
 *    cumplir VIDASEDE_Bloqueo.
 *  - La ESCALADA la dirige desde la 0.7.8 el teatro compartido
 *    (VIDASEDE_Teatro): la puerta responde con el repertorio de un
 *    sitio protegido de verdad — error genérico, bloqueo temporal
 *    por usuario+IP, código de verificación falso que nunca valida,
 *    clave «caducada» y 503 ocasional. (Las demoras crecientes de
 *    la 0.7.8 se eliminaron en la 0.7.11: respuesta inmediata.)
 *    El 404 real, como si el
 *    archivo no existiera, solo llega tras tres ciclos completos
 *    de bloqueo de la IP. Aunque «entrara», lo único que hay es
 *    el 404.
 *
 * CAPTURA COMPLETA (0.7.0, orden de Juan): como detrás de esta
 * puerta no hay ningún usuario real, todo lo capturado es dato puro
 * del atacante. Cada intento guarda TODO lo que su propia petición
 * trajo a este servidor: usuario y contraseña probados TAL CUAL
 * (evidencia de listas de credenciales y de si el ataque es
 * dirigido), el cuerpo del formulario (sin el campo de la
 * contraseña, que va aparte en «clave»), las cookies que
 * presentó, la query string, el método y la ruta exactos, TODAS las
 * cabeceras, la IP y el puerto de origen y su User-Agent. Y si la
 * pantalla carga en un navegador real, una baliza mínima recoge lo
 * que el propio navegador entrega al cargar (si ejecutó JavaScript,
 * su idioma y su zona horaria) en el evento «login_senuelo_senal».
 * Los intentos de una misma IP quedan enlazados en orden («seq» y
 * «delta_s»: la cadencia también es evidencia). Y la captura
 * completa es LOCAL: desde la 0.7.7, la copia que viaja a la
 * central lleva la clave sustituida por su huella sha256
 * irreversible (la sustitución la hace VIDASEDE_Reporter al
 * encolar) — la misma variante prudente de la puerta clásica,
 * para que la doctrina sea una sola: ninguna puerta falsa manda
 * claves en claro a la red. Los límites son los
 * de siempre: nada sale a buscar nada a la máquina del atacante —
 * solo se guarda lo que él mismo envió a esta puerta — y en el
 * login REAL del sitio las contraseñas jamás se guardan (solo sus
 * metadatos), porque allí sí hay usuarios legítimos.
 *
 * Todo envío del formulario cuenta como intento fallido, sin
 * enumeración de usuarios: el repertorio del teatro (0.7.8) varía
 * la respuesta según el estado del atacante, pero ninguna variante
 * revela si un usuario existe ni abre nada. Una sesión real jamás ve
 * esta pantalla (si estás dentro, la ruta ni se intercepta) y una IP
 * bendecida (lista blanca) no se marca ni se bloquea aquí, igual que
 * en la trampa. Siempre activo desde la 0.7.4: no hay ajuste que lo
 * apague (la única excepción sigue siendo multisite, donde la red
 * comparte rutas).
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
        // 0.7.4: el Login 404 va SIEMPRE activo (orden de Juan,
        // 2026-12-09: «deberia ir por defecto no para si o no»).
        // No hay opcion que lo apague: cualquier valor viejo
        // guardado de vidasede_senuelo_activo se ignora, incluido
        // un «off» de versiones anteriores. Lo unico que puede
        // dejar la ruta sin servir es una ruta invalida.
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

    /** Instante del intento anterior de esta IP en la ventana (0 si no hubo). */
    private static function ultimo_intento_ts($ip)
    {
        if ($ip === '') {
            return 0;
        }
        $lista = get_transient(self::clave_contador($ip));
        if (!is_array($lista) || !$lista) {
            return 0;
        }
        $lim = time() - self::VENTANA;
        $validos = array_filter($lista, function ($t) use ($lim) {
            return (int) $t >= $lim;
        });
        return $validos ? (int) max($validos) : 0;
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

        // La baliza del navegador (0.7.0): si la pantalla cargó en un
        // navegador real, su propio JavaScript llama a esta misma
        // ruta con la señal firmada y lo que el navegador entrega al
        // cargar (idioma y zona horaria). Un robot que no ejecuta JS
        // nunca la manda: su ausencia también es un dato.
        if (isset($_GET['vidasede_senal'])) {
            self::procesar_senal($ip);
        }

        $metodo = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET';
        $accion = isset($_GET['action']) ? sanitize_key((string) wp_unslash($_GET['action'])) : '';

        // Escalada del teatro ya alcanzada (0.7.8): para esta IP la
        // ruta «no existe». (Hasta la 0.7.10 un POST que insistía
        // pagaba además la demora de la obra antes del 404; desde
        // la 0.7.11 la respuesta es inmediata.)
        if (!$en_blanca && VIDASEDE_Teatro::ip_en_404($ip)) {
            if ($metodo === 'POST') {
                VIDASEDE_Teatro::dormir(VIDASEDE_Teatro::demora_para(max(1, self::intentos_en_ventana($ip))));
            }
            self::servir_404();
        }

        if ($accion === 'lostpassword' || $accion === 'retrievepassword') {
            if ($metodo === 'POST') {
                $demora = $en_blanca ? 0.0 : VIDASEDE_Teatro::demora_para(max(1, self::intentos_en_ventana($ip)));
                VIDASEDE_Store::registrar('login_senuelo_olvido', array_merge(
                    array('demora_s' => $demora),
                    VIDASEDE_Store::captura_peticion()
                ));
                VIDASEDE_Teatro::dormir($demora);
                self::pagina_olvido_enviado();
            }
            self::pagina_olvido();
            exit;
        }

        if ($metodo === 'POST' && isset($_POST['log'])) {
            self::procesar_intento($ip, $en_blanca);
        }

        self::registrar_vista();
        if (!$en_blanca) {
            VIDASEDE_Teatro::dormir(VIDASEDE_Teatro::demora_vista());
        }
        self::pagina_login(false);
        exit;
    }

    /**
     * Un intento de login en la puerta señuelo. Desde el primero:
     * evento que viaja a la central + marca de fuerza bruta. La
     * respuesta la decide el teatro (0.7.8) con el estado por
     * IP+usuario — error genérico, bloqueo, código falso, clave
     * «caducada», 503 ocasional — y el 404 solo tras tres ciclos
     * de bloqueo; el evento anota la respuesta («respuesta»), la
     * demora aplicada («demora_s») y la foto del estado
     * («estado»). Nunca hay éxito posible.
     */
    private static function procesar_intento($ip, $en_blanca)
    {
        $u = isset($_POST['log']) ? sanitize_user((string) wp_unslash($_POST['log'])) : '';
        $pw = isset($_POST['pwd']) ? (string) wp_unslash($_POST['pwd']) : '';
        $es_codigo = isset($_POST['vidasede_codigo']);

        $previo = self::ultimo_intento_ts($ip);
        $n = $en_blanca ? self::intentos_en_ventana($ip) : self::anotar_intento($ip);
        $decision = VIDASEDE_Teatro::procesar($ip, $u, $es_codigo, $en_blanca, max(1, $n));
        // Captura completa (0.7.0): detrás de esta puerta no hay
        // ningún usuario real, así que la contraseña probada se
        // guarda TAL CUAL en el registro local cifrado — es
        // evidencia de las listas de credenciales del atacante —
        // junto a la foto completa de su petición. A la central,
        // desde la 0.7.7, viaja solo su huella sha256 (variante
        // prudente unificada: la sustituye el reportero al
        // encolar). El cuerpo del formulario se guarda sin el
        // campo de la contraseña, igual que en la puerta clásica:
        // la clave ya va en «clave» y no se duplica. La
        // secuencia («seq») y la cadencia («delta_s», segundos desde
        // su intento anterior) enlazan los intentos de la IP en
        // orden: la cadencia también habla del atacante.
        $post = wp_unslash($_POST); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The decoy form body is captured as evidence minus the password field; every value is sanitized by mapa_captura() before storage.
        unset($post['pwd'], $post['vidasede_codigo']);
        $datos = array_merge(
            array(
                'usuario' => $u,
                'via' => 'login_independiente',
                'intento' => $n,
                'seq' => $n,
                'delta_s' => $previo ? max(0, time() - $previo) : null,
                'clave' => VIDASEDE_Store::texto_captura($pw, 200),
                'respuesta' => $decision['respuesta'],
                'demora_s' => $decision['demora_s'],
                'estado' => $decision['estado'],
            ),
            VIDASEDE_Store::pw_meta($pw, $u),
            VIDASEDE_Store::captura_peticion(),
            array('post' => VIDASEDE_Store::mapa_captura(is_array($post) ? $post : array(), 512, 30))
        );
        if ($es_codigo) {
            // El código probado en el paso falso: en claro solo en
            // el registro local; a la red viaja su huella (lo
            // sustituye el reportero, como la clave).
            $datos['codigo'] = VIDASEDE_Store::texto_captura(wp_unslash($_POST['vidasede_codigo']), 64);
        }
        if ($decision['escalada_404']) {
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

        // Bloqueo instantáneo (0.7.12): el primer toque de esta
        // puerta cierra el sitio entero a esta IP durante 24 horas
        // y su reporte a la red sale en el momento, sin esperar al
        // envío programado (ver VIDASEDE_Bloqueo). La respuesta a
        // ESTE intento sigue siendo la del teatro; el bloqueo manda
        // desde la siguiente petición.
        if ($ip !== '' && !$en_blanca) {
            VIDASEDE_Bloqueo::aplicar($ip, 'login_senuelo');
        }

        // Desde la 0.7.11 no hay demora: dormir() queda como
        // compatibilidad y con 0 no hace nada.
        VIDASEDE_Teatro::dormir($decision['demora_s']);

        switch ($decision['respuesta']) {
            case '404':
                self::servir_404();
                break;
            case 'bloqueo':
                self::pagina_bloqueo($decision['minutos_bloqueo']);
                break;
            case '2fa':
                self::pagina_2fa($decision['codigo_error'], $u);
                break;
            case 'caducada':
                self::pagina_caducada();
                break;
            case 'ocupado':
                self::pagina_ocupado();
                break;
            default:
                self::pagina_login(true);
        }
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

    /**
     * La señal del navegador (0.7.0): la pantalla del Login 404 trae
     * una baliza mínima que, solo si el visitante ejecuta JavaScript,
     * llama a esta misma ruta con una marca firmada con la semilla
     * (nadie puede falsificarla sin conocerla) y lo que el propio
     * navegador entrega al cargar: que hay JS, su idioma y su zona
     * horaria. Se anota como mucho una vez por IP y 10 minutos, con
     * la foto completa de esa petición. Respuesta vacía (204) y
     * salida inmediata: para el navegador no hay nada más aquí.
     */
    private static function procesar_senal($ip)
    {
        $tok = isset($_GET['vidasede_senal']) ? sanitize_text_field(wp_unslash($_GET['vidasede_senal'])) : '';
        if (!hash_equals(VIDASEDE_Store::codigo('senal'), $tok)) {
            return; // No es nuestra baliza: la petición sigue su curso normal.
        }
        $k = 'vidasede_lss_' . md5($ip);
        if (!get_transient($k)) {
            set_transient($k, 1, 10 * MINUTE_IN_SECONDS);
            VIDASEDE_Store::registrar('login_senuelo_senal', array_merge(
                array(
                    'js' => 1,
                    'tz' => isset($_GET['tz']) ? VIDASEDE_Store::texto_captura(wp_unslash($_GET['tz']), 64) : '',
                    'lang_nav' => isset($_GET['lang']) ? VIDASEDE_Store::texto_captura(wp_unslash($_GET['lang']), 64) : '',
                ),
                VIDASEDE_Store::captura_peticion()
            ));
        }
        status_header(204);
        exit;
    }

    /** La baliza en línea de la pantalla: sin ficheros, sin cookies, sin terceros. */
    private static function baliza_js()
    {
        $cfg = wp_json_encode(array(
            'u' => self::url(),
            't' => VIDASEDE_Store::codigo('senal'),
        ));
        return '<script>(function(c){try{var tz="";try{tz=Intl.DateTimeFormat().resolvedOptions().timeZone||"";}catch(e){}'
            . 'var q="?vidasede_senal="+encodeURIComponent(c.t)+"&tz="+encodeURIComponent(tz)'
            . '+"&lang="+encodeURIComponent(navigator.language||"");'
            . 'if(window.fetch){fetch(c.u+q,{method:"GET",credentials:"omit",cache:"no-store"}).catch(function(){});}'
            . 'else{var i=new Image();i.src=c.u+q;}}catch(e){}})(' . $cfg . ');</script>';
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
            . '</div>' . self::baliza_js() . '</body></html>';
    }

    /**
     * Las pantallas del teatro (0.7.8): el mismo documento y el
     * mismo CSS del login falso, con el aviso que toque según el
     * estado del atacante, y la baliza de siempre al final. El
     * formulario sigue presente en bloqueo y caducada (como en los
     * plugins de seguridad conocidos): enviarlo vuelve a la misma
     * respuesta mientras el estado dure.
     */
    private static function pagina_bloqueo($minutos)
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $url = self::url();
        $min = max(1, (int) $minutos);
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document; the inline stylesheet is a fixed internal constant with no user input (same pattern as pagina_login).
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<div id="login_error"><strong>Error:</strong> Too many failed login attempts. '
            . 'This account has been temporarily locked for security reasons. '
            . 'Please try again in ' . esc_html((string) $min) . ' minute' . ($min === 1 ? '' : 's') . '.</div>'
            . '<form name="loginform" id="loginform" action="' . esc_url($url) . '" method="post">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p><label for="user_pass">Password</label>'
            . '<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url(add_query_arg('action', 'lostpassword', $url)) . '">Lost your password?</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div>' . self::baliza_js() . '</body></html>';
    }

    private static function pagina_caducada()
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $url = self::url();
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document; the inline stylesheet is a fixed internal constant with no user input (same pattern as pagina_login).
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<div id="login_error"><strong>Error:</strong> Your password has expired. '
            . 'You must reset your password before you can log in. '
            . '<a href="' . esc_url(add_query_arg('action', 'lostpassword', $url)) . '">Reset your password</a></div>'
            . '<form name="loginform" id="loginform" action="' . esc_url($url) . '" method="post">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p><label for="user_pass">Password</label>'
            . '<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url(add_query_arg('action', 'lostpassword', $url)) . '">Lost your password?</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div>' . self::baliza_js() . '</body></html>';
    }

    /**
     * El paso 2FA falso: pide un código «enviado por correo» que
     * nunca existe. El formulario devuelve el usuario en un campo
     * oculto (para que el envío entre por el mismo cauce) y el
     * código en «vidasede_codigo»; ningún código valida jamás.
     */
    private static function pagina_2fa($con_error, $usuario)
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $url = self::url();
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document; the inline stylesheet is a fixed internal constant with no user input (same pattern as pagina_login).
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>';
        if ($con_error) {
            echo '<div id="login_error"><strong>Error:</strong> The verification code you entered is incorrect or has expired. A new code has been sent.</div>';
        }
        echo '<p class="message">Two-factor authentication: a verification code has been sent to the email address associated with this account. Enter the code below to continue.</p>'
            . '<form name="loginform" id="loginform" action="' . esc_url($url) . '" method="post">'
            . '<input type="hidden" name="log" value="' . esc_attr($usuario) . '">'
            . '<p><label for="vidasede_codigo">Verification Code</label>'
            . '<input type="text" name="vidasede_codigo" id="vidasede_codigo" class="input" value="" size="20" inputmode="numeric" autocomplete="one-time-code"></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Verify"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url($url) . '">Back to log in</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div>' . self::baliza_js() . '</body></html>';
    }

    /** El 503 ocasional: la página de mantenimiento del propio WordPress, palabra por palabra. */
    private static function pagina_ocupado()
    {
        status_header(503);
        nocache_headers();
        header('Retry-After: 120');
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<title>Maintenance</title></head>'
            . '<body><h1>Briefly unavailable for scheduled maintenance. Check back in a minute.</h1></body></html>';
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
