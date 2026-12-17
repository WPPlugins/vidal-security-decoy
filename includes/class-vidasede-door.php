<?php
/**
 * Vidal Security Decoy — la puerta secreta (0.2; comportamiento 0.7.0).
 *
 * En WordPress la carpeta wp-admin no se puede renombrar (el nucleo la
 * trae cosida por dentro), pero la puerta que usan los atacantes es el
 * LOGIN, y esa si se mueve:
 *
 *  - El dueño elige un slug secreto (p. ej. /puerta-de-juan): ahi vive
 *    el login autentico de WordPress, con su contraseña de siempre.
 *    Ese slug es el «enlace señuelo» del dueño: su ruta de acceso
 *    personalizada.
 *  - /wp-login.php pasa a ser territorio del señuelo: quien llegue sin
 *    sesion real ve una pantalla de login sin nada detrás, con la
 *    misma doctrina del Login 404 — ningún intento entra jamás, cada
 *    intento queda registrado (evento «login_senuelo», vía «puerta»)
 *    y la IP queda marcada desde el primero. Desde la 0.7.8 la
 *    respuesta la dirige el teatro (VIDASEDE_Teatro, compartido con
 *    el Login 404): bloqueos temporales por usuario+IP, códigos de
 *    verificación falsos, claves «caducadas» y 503 ocasionales;
 *    el 404 de antes solo llega tras tres
 *    ciclos completos de bloqueo de la IP. (Las demoras crecientes
 *    de la 0.7.8 se eliminaron en la 0.7.11: respuesta inmediata.)
 *    Desde la 0.7.0 ya no hay
 *    espejismo al que desviar a nadie: detrás de la pantalla falsa
 *    no hay ningún panel, falso o verdadero.
 *  - DIFERENCIA con el Login 404 (0.7.7, variante prudente): la
 *    puerta clásica también captura la clave probada desde la
 *    0.7.7 (hasta la 0.7.6 guardaba solo sus metadatos), pero
 *    con red: en claro vive ÚNICAMENTE en el registro local
 *    cifrado del sitio, y lo que viaja a la central en el campo
 *    «clave» es su huella sha256 irreversible con prefijo
 *    «sha256:» — suficiente para que el estudio de la red
 *    detecte qué claves se repiten entre IPs y ataques sin que
 *    ninguna clave en claro salga del sitio por esta vía. La
 *    prudencia es porque esta pantalla SÍ la conoce el dueño:
 *    si olvida su slug secreto y teclea aquí su contraseña
 *    real, esa clave jamás abandona su propio servidor. El
 *    Login 404, que ningún usuario legítimo conoce, mantiene
 *    su captura completa también hacia la central (0.7.0).
 *    El login REAL sigue como siempre: solo metadatos, jamás
 *    la clave.
 *  - /wp-admin sin sesion responde 404 (0.2.1): la redireccion por
 *    defecto de WordPress al login enseñaria el slug secreto a
 *    cualquiera; la puerta nunca se anuncia a un extraño.
 *  - Puerta invisible (0.7.16, OPCIÓN del dueño, apagada por
 *    defecto): con el modo activo, la propia puerta secreta
 *    responde 404 — como si no existiera: sin formulario, sin
 *    redirección, sin pistas — a toda IP que NO esté en la lista
 *    blanca (la manual de Ajustes, la misma que exime de marcas
 *    y bloqueos, más la bendición automática vigente). Las IPs
 *    de la lista ven la puerta como siempre. Las entradas por
 *    IDENTIDAD del dueño no dependen de la IP y siguen abiertas
 *    desde cualquier dirección: la llave de rescate (también si
 *    se añade a la propia URL de la puerta) y cualquier sesión
 *    válida en curso. El 404 se ciñe a la ruta del login real:
 *    admin-ajax, REST y el resto de rutas no se tocan. Con la
 *    lista blanca vacía, la puerta no se ve desde ninguna IP:
 *    es la elección del dueño y el aviso junto al interruptor
 *    lo dice antes de activarlo.
 *  - Desde la 0.7.17 la puerta real también se vigila
 *    (VIDASEDE_PuertaReal): los fallos servidos por esta puerta,
 *    los toques que la puerta invisible responde con su 404 y
 *    las entradas válidas del dueño son eventos propios que
 *    viajan a la red, clasificados por IDENTIDAD (credenciales,
 *    rescate, sesión), nunca por IP — el dueño tiene varias IP
 *    y entra desde cualquiera, y este carril jamás marca ni
 *    bloquea a nadie.
 *  - Excepción de clientes (0.7.18): el acceso social — el
 *    botón «Entrar con Google» y sus equivalentes — de los
 *    plugins de login social estilo miniOrange entra por la
 *    propia wp-login.php llevando el parámetro «loginSocial»:
 *    es la puerta que usan los CLIENTES de una tienda, no una
 *    ruta de atacantes. Si esa petición llegaba al señuelo, un
 *    cliente real acababa tecleando su propio correo en la
 *    pantalla falsa y ganaba la marca y el bloqueo instantáneo
 *    de 24 horas al primer fallo (visto en vivo el 2026-12-16
 *    en una tienda real: evento «login_senuelo» con el correo
 *    del cliente y el Referer del flujo social). Desde la
 *    0.7.18 ese flujo se detecta ANTES de decidir y la petición
 *    pasa intacta al wp-login.php de verdad: sin pantalla
 *    falsa, sin evento, sin marca y sin bloqueo. La detección
 *    es estrecha a propósito (es_flujo_social()): parámetro
 *    «loginSocial» con un valor de proveedor válido y NINGÚN
 *    envío de credenciales ni de recuperación en la misma
 *    petición — un POST con «log» o «user_login» cae en el
 *    señuelo lleve lo que lleve en la URL, así que pegar el
 *    parámetro a un intento de fuerza bruta no abre nada.
 *  - Una sesion real jamas ve el señuelo: si ya estas dentro, la
 *    puerta clasica sigue siendo la de verdad para ti.
 *  - Llave de rescate: /wp-login.php?vidasede_rescate=<clave> muestra el
 *    login real. La clave vive solo en el panel del dueño. Y si todo
 *    falla, desactivar el plugin (FTP o renombrar su carpeta) apaga
 *    la puerta y todo vuelve a la normalidad: el candado es nuestro,
 *    nunca del dueño.
 *
 * Limites honestos: la puerta cubre el login web. XML-RPC y la REST
 * API siguen existiendo (la trampa por IP sigue vigilando los fallos
 * de autenticacion ahi donde WordPress los reporta). En multisite la
 * puerta no se activa: la red comparte login y rutas.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Door
{
    const OPT_ACTIVA    = 'vidasede_puerta_activa';
    const OPT_SLUG      = 'vidasede_puerta_slug';
    const OPT_RESCATE   = 'vidasede_puerta_rescate';
    const OPT_INVISIBLE = 'vidasede_puerta_invisible';

    /**
     * ¿Está ESTA petición sirviendo el login auténtico en la ruta
     * secreta? Lo marca servir_login_real() antes de cargar
     * wp-login.php — que procesa el intento dentro del mismo
     * proceso — y lo lee el vigía de la puerta real (0.7.17) en
     * wp_login_failed / wp_login para saber que el intento pasó
     * por la puerta de verdad y no por otra ruta.
     */
    private static $sirviendo_real = false;

    public static function marcar_sirviendo_real()
    {
        self::$sirviendo_real = true;
    }

    public static function sirviendo_real()
    {
        return self::$sirviendo_real;
    }

    /** ¿Trae esta petición la llave de rescate válida? (La misma comprobación que contexto().) */
    public static function rescate_en_peticion()
    {
        $rescate = isset($_GET['vidasede_rescate']) ? sanitize_text_field(wp_unslash($_GET['vidasede_rescate'])) : '';
        return $rescate !== '' && hash_equals(self::rescate(), $rescate);
    }

    // ---------------------------------------------------------------
    // El slug: validacion pura (sin WordPress, testeable)
    // ---------------------------------------------------------------

    private static function reservados()
    {
        return array(
            'wp-admin', 'wp-login', 'wp-login.php', 'admin', 'login', 'logout',
            'register', 'signup', 'wp', 'wp-content', 'wp-includes', 'wp-json',
            'wp-signup', 'wp-activate', 'wp-cron', 'xmlrpc', 'xmlrpc.php',
            'feed', 'rss', 'rss2', 'atom', 'rdf', 'trackback', 'api', 'rest',
            'search', 'author', 'category', 'tag', 'page', 'sitemap', 'robots',
            'favicon.ico', 'index', 'index.php', 'wp-comments-post',
            'wp-trackback', 'dashboard', 'wp-mail', 'wp-settings', 'wp-load',
            'wp-blog-header',
        );
    }

    public static function sanear_slug($s)
    {
        return strtolower(trim((string) $s, " /\t\n\r"));
    }

    public static function slug_valido($s)
    {
        if (!is_string($s)) {
            return false;
        }
        $s = self::sanear_slug($s);
        if (strlen($s) < 3 || strlen($s) > 48) {
            return false;
        }
        if (!preg_match('/^[a-z0-9]+(?:-[a-z0-9]+)*$/', $s)) {
            return false;
        }
        return !in_array($s, self::reservados(), true);
    }

    // ---------------------------------------------------------------
    // Estado y URLs
    // ---------------------------------------------------------------

    public static function slug()
    {
        return self::sanear_slug((string) get_option(self::OPT_SLUG, ''));
    }

    public static function activa()
    {
        if (function_exists('is_multisite') && is_multisite()) {
            return false;
        }
        if (!(int) get_option(self::OPT_ACTIVA, 0)) {
            return false;
        }
        return self::slug_valido(self::slug());
    }

    /**
     * La puerta invisible (0.7.16): opción del dueño, APAGADA por
     * defecto — sin opción guardada vale 0, así que ni al instalar
     * ni al actualizar cambia nada hasta que el dueño la encienda
     * en Ajustes, con su aviso delante.
     */
    public static function invisible()
    {
        return (int) get_option(self::OPT_INVISIBLE, 0) === 1;
    }

    public static function rescate()
    {
        $k = (string) get_option(self::OPT_RESCATE, '');
        if (strlen($k) < 16) {
            $k = self::nueva_clave_rescate();
            update_option(self::OPT_RESCATE, $k, false);
        }
        return $k;
    }

    public static function nueva_clave_rescate()
    {
        return substr(hash_hmac('sha256', 'rescate|' . microtime(true) . '|' . wp_rand(), VIDASEDE_Store::semilla()), 0, 20);
    }

    private static function bonitas()
    {
        return (string) get_option('permalink_structure', '') !== '';
    }

    public static function url_puerta()
    {
        $slug = self::slug();
        if ($slug === '') {
            return site_url('wp-login.php');
        }
        return self::bonitas()
            ? home_url('/' . $slug)
            : home_url('/?vidasede_puerta=' . $slug);
    }

    public static function url_rescate()
    {
        return site_url('wp-login.php?vidasede_rescate=' . self::rescate());
    }

    // ---------------------------------------------------------------
    // La decision: funcion pura sobre el contexto de la peticion
    // ---------------------------------------------------------------

    /** Ruta de la peticion sin el prefijo del home (sitios en subcarpeta). */
    public static function ruta_limpia($request_uri, $home_path)
    {
        $p = wp_parse_url((string) $request_uri, PHP_URL_PATH);
        if (!is_string($p) || $p === '') {
            $p = '/';
        }
        $home_path = '/' . trim((string) $home_path, '/');
        if ($home_path !== '/' && strpos($p, $home_path . '/') === 0) {
            $p = substr($p, strlen($home_path));
        }
        return trim($p, '/');
    }

    /**
     * Devuelve 'real' (servir el login autentico en la puerta secreta),
     * 'senuelo' (servir el login falso en la puerta clasica), '404'
     * (fingir que la ruta no existe: /wp-admin sin sesion, o la propia
     * puerta secreta con la puerta invisible activa para una IP que
     * no esta en la lista blanca) o 'pasar' (no tocar nada).
     */
    public static function decidir(array $c)
    {
        if (empty($c['activa'])) {
            return 'pasar';
        }
        $slug = isset($c['slug']) ? (string) $c['slug'] : '';
        if ($slug === '') {
            return 'pasar';
        }
        $es_puerta_real = !empty($c['bonitas'])
            ? (($c['ruta'] ?? '') === $slug)
            : (($c['param_puerta'] ?? '') === $slug);
        if ($es_puerta_real) {
            // Puerta invisible (0.7.16): con el modo activo, la
            // puerta real «no existe» para quien no esté en la
            // lista blanca — el mismo 404 seco de /wp-admin, sin
            // formulario ni redirección. Las entradas por
            // identidad del dueño mandan sobre el modo: la llave
            // de rescate (vale también añadida a la propia URL de
            // la puerta) y una sesión válida en curso entran
            // desde cualquier IP, como manda la regla de que el
            // candado nunca puede dejar fuera al dueño.
            if (!empty($c['invisible'])
                && empty($c['en_blanca'])
                && empty($c['rescate_ok'])
                && empty($c['sesion_real'])) {
                return '404';
            }
            return 'real';
        }
        if (!empty($c['es_login'])) {
            // El flujo de acceso social (0.7.18) no es un toque
            // a la puerta falsa: es un cliente entrando por el
            // botón de su proveedor. Pasa intacto al wp-login.php
            // de verdad, que es quien lo procesa.
            if (!empty($c['login_social'])) {
                return 'pasar';
            }
            if (!empty($c['sesion_real'])) {
                return 'pasar';
            }
            if (!empty($c['rescate_ok'])) {
                return 'pasar';
            }
            return 'senuelo';
        }
        // La puerta secreta NO se anuncia: un extraño que toque
        // /wp-admin sin sesion recibe un 404, nunca una redireccion
        // que delate el slug (la redireccion por defecto de WordPress
        // a login_url enseñaria la puerta a cualquiera).
        if (!empty($c['es_admin']) && empty($c['sesion_real'])) {
            $p = isset($c['pagenow']) ? (string) $c['pagenow'] : '';
            if ($p === 'admin-ajax.php' || $p === 'admin-post.php') {
                return 'pasar'; // endpoints publicos legitimos de temas/plugins
            }
            return '404';
        }
        return 'pasar';
    }

    private static function contexto()
    {
        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $home_path = wp_parse_url(home_url(), PHP_URL_PATH);
        $rescate = isset($_GET['vidasede_rescate']) ? sanitize_text_field(wp_unslash($_GET['vidasede_rescate'])) : '';
        $ruta = self::ruta_limpia($uri, is_string($home_path) ? $home_path : '');
        $ip = VIDASEDE_Store::ip();
        // El flujo de acceso social (0.7.18): el parámetro
        // «loginSocial» puede venir en la URL (la entrada al
        // proveedor y su retorno) o en el cuerpo (el retorno
        // form_post de algunos proveedores); la acción, en la URL.
        $accion = isset($_GET['action']) && is_string($_GET['action'])
            ? sanitize_text_field(wp_unslash($_GET['action'])) : '';
        $login_social = self::es_flujo_social(
            self::param_social(),
            isset($_POST['log']) || isset($_POST['user_login']),
            $accion
        );
        return array(
            'activa'       => self::activa(),
            'slug'         => self::slug(),
            'bonitas'      => self::bonitas(),
            'ruta'         => $ruta,
            'param_puerta' => isset($_GET['vidasede_puerta']) ? self::sanear_slug(sanitize_text_field(wp_unslash($_GET['vidasede_puerta']))) : '',
            'es_login'     => (isset($GLOBALS['pagenow']) && $GLOBALS['pagenow'] === 'wp-login.php'),
            'es_admin'     => ($ruta === 'wp-admin' || strpos($ruta, 'wp-admin/') === 0),
            'pagenow'      => isset($GLOBALS['pagenow']) ? (string) $GLOBALS['pagenow'] : '',
            'sesion_real'  => is_user_logged_in(),
            'rescate_ok'   => $rescate !== '' && hash_equals(self::rescate(), $rescate),
            'login_social' => $login_social,
            // La puerta invisible (0.7.16): el modo y la lista
            // blanca se resuelven con el comprobador central del
            // almacén — el mismo que exime de marcas y bloqueos
            // (lista manual de Ajustes + bendición automática).
            // No hay un segundo matcher.
            'invisible'    => self::invisible(),
            'en_blanca'    => $ip !== '' && VIDASEDE_Store::en_blanca($ip),
        );
    }

    // ---------------------------------------------------------------
    // El flujo de acceso social (0.7.18): detección pura
    // ---------------------------------------------------------------

    /** El valor del parámetro «loginSocial» de la petición (la URL primero, el cuerpo después), ya saneado. */
    private static function param_social()
    {
        $v = '';
        if (isset($_GET['loginSocial']) && is_string($_GET['loginSocial'])) {
            $v = sanitize_text_field(wp_unslash($_GET['loginSocial']));
        } elseif (isset($_POST['loginSocial']) && is_string($_POST['loginSocial'])) {
            $v = sanitize_text_field(wp_unslash($_POST['loginSocial']));
        }
        return is_string($v) ? $v : '';
    }

    /**
     * ¿Es esta petición el flujo legítimo de acceso social
     * (0.7.18)? Función pura sobre las tres señales crudas de la
     * petición, para poder probarla sin WordPress:
     *
     *  - $login_social: el valor del parámetro «loginSocial» que
     *    los plugins de acceso social estilo miniOrange ponen en
     *    la URL de wp-login.php («google», «facebook», «apple»…).
     *    Debe ser un token de proveedor válido: no vacío, de
     *    hasta 64 caracteres y solo letras, números, guion y
     *    guion bajo.
     *  - $hay_envio: la petición trae un envío de credenciales
     *    (el campo «log») o de recuperación (el campo
     *    «user_login») en el POST. Un envío así NUNCA es el flujo
     *    social: es alguien tecleando en un formulario, y cae en
     *    el señuelo lleve lo que lleve en la URL.
     *  - $accion: el parámetro «action» de la URL. Las acciones
     *    del propio WordPress (lostpassword, retrievepassword,
     *    rp, resetpass, register, logout) no forman parte del
     *    flujo social y quedan fuera.
     *
     * Lo que pasa con esta firma es solo la petición que el
     * plugin social procesa — la redirección al proveedor y su
     * retorno —, que no teclea ninguna credencial en
     * wp-login.php. Todo lo demás del señuelo queda intacto.
     */
    public static function es_flujo_social($login_social, $hay_envio, $accion)
    {
        if (!is_string($login_social)) {
            return false;
        }
        $v = trim($login_social);
        if ($v === '' || strlen($v) > 64) {
            return false;
        }
        if (!preg_match('/^[A-Za-z0-9_-]+$/', $v)) {
            return false;
        }
        if (!empty($hay_envio)) {
            return false;
        }
        $a = is_string($accion) ? strtolower(trim($accion)) : '';
        if (in_array($a, array('lostpassword', 'retrievepassword', 'rp', 'resetpass', 'register', 'logout'), true)) {
            return false;
        }
        return true;
    }

    /**
     * ¿Deja pasar decidir() esta petición por ser el flujo
     * social? Función pura, espejo exacto de esa rama de
     * decidir(): la petición es wp-login.php y el contexto trae
     * el flujo social detectado.
     */
    public static function es_paso_social(array $c)
    {
        return !empty($c['es_login']) && !empty($c['login_social']);
    }

    // ---------------------------------------------------------------
    // Gancho principal
    // ---------------------------------------------------------------

    /**
     * ¿Es este 404 el de la puerta invisible negando su propia
     * ruta? Función pura, espejo exacto de la rama de decidir():
     * la petición es la ruta de la puerta real, el modo está
     * activo y quien toca no está en la lista blanca, no trae la
     * llave de rescate y no tiene sesión válida. El 404 de
     * /wp-admin sin sesión NO es un toque invisible (es el de
     * siempre, y no genera evento).
     */
    public static function es_toque_invisible(array $c)
    {
        if (empty($c['activa']) || empty($c['invisible'])) {
            return false;
        }
        $slug = isset($c['slug']) ? (string) $c['slug'] : '';
        if ($slug === '') {
            return false;
        }
        $es_puerta_real = !empty($c['bonitas'])
            ? (($c['ruta'] ?? '') === $slug)
            : (($c['param_puerta'] ?? '') === $slug);
        if (!$es_puerta_real) {
            return false;
        }
        return empty($c['en_blanca']) && empty($c['rescate_ok']) && empty($c['sesion_real']);
    }

    public static function gancho_init()
    {
        if (!self::activa()) {
            return;
        }
        $c = self::contexto();
        $d = self::decidir($c);
        if ($d === 'real') {
            self::servir_login_real();
        } elseif ($d === 'senuelo') {
            self::servir_senuelo();
        } elseif ($d === '404') {
            // El vigía de la puerta real (0.7.17): si este 404 es
            // la puerta invisible negando su propia ruta, el toque
            // se anota y viaja a la red antes de servir el 404 —
            // Bruno también vigila la puerta real.
            if (self::es_toque_invisible($c) && class_exists('VIDASEDE_PuertaReal')) {
                VIDASEDE_PuertaReal::toque_invisible();
            }
            self::servir_404();
        }
    }

    /**
     * 404 con la plantilla del propio tema: para un extraño, /wp-admin
     * simplemente «no existe». La puerta secreta no aparece en ninguna
     * redireccion, cabecera ni enlace de esta respuesta.
     */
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

    /**
     * El login autentico servido en la ruta secreta. WordPress ya esta
     * cargado cuando corre init: wp-login.php detecta su bootstrap como
     * ejecutado (wp-load usa require_once sobre wp-settings) y procesa
     * la peticion con normalidad: mismo formulario, mismas cookies,
     * mismo destino tras entrar.
     */
    private static function servir_login_real()
    {
        // El vigía de la puerta real (0.7.17) sabrá por esta marca
        // que el intento que wp-login.php procese a continuación
        // pasó por la puerta de verdad.
        self::marcar_sirviendo_real();
        $GLOBALS['pagenow'] = 'wp-login.php';
        if (self::bonitas()) {
            $_SERVER['PHP_SELF'] = '/' . self::slug();
        }
        require ABSPATH . 'wp-login.php';
        exit;
    }

    // ---------------------------------------------------------------
    // Filtros: todos los enlaces de login apuntan a la puerta secreta
    // ---------------------------------------------------------------

    /** Solo se publica la URL real dentro del propio acceso secreto o a usuarios autenticos. */
    private static function contexto_autorizado_para_url()
    {
        if (is_user_logged_in()) { return true; }
        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';
        $path = wp_parse_url(home_url(), PHP_URL_PATH);
        $ruta = self::ruta_limpia($uri, is_string($path) ? $path : '');
        if (self::bonitas()) { return $ruta === self::slug(); }
        $param = isset($_GET['vidasede_puerta']) ? self::sanear_slug(sanitize_text_field(wp_unslash($_GET['vidasede_puerta']))) : '';
        return $param !== '' && hash_equals(self::slug(), $param);
    }

    public static function filtrar_login_url($login_url, $redirect = '', $force_reauth = false)
    {
        // Siempre a la puerta: un enlace de login generado por el
        // sistema (correos incluidos) debe llegar al login de verdad.
        // La puerta no se delata por esta via: el agujero era la
        // redireccion de /wp-admin, ya cerrada con el 404.
        if (!self::activa()) {
            return $login_url;
        }
        $args = array();
        if ($redirect) {
            $args['redirect_to'] = $redirect;
        }
        if ($force_reauth) {
            $args['reauth'] = '1';
        }
        $url = self::url_puerta();
        return $args ? add_query_arg($args, $url) : $url;
    }

    /** Un enlace de recuperacion (con clave o accion rp/resetpass) es siempre del dueño: nunca va al cebo. */
    private static function es_enlace_recuperacion($query_string)
    {
        if (!is_string($query_string) || $query_string === '') {
            return false;
        }
        parse_str($query_string, $q);
        if (isset($q['key']) && (string) $q['key'] !== '') {
            return true;
        }
        $accion = isset($q['action']) ? (string) $q['action'] : '';
        return $accion === 'rp' || $accion === 'resetpass';
    }

    public static function filtrar_site_url($url, $path = '', $orig_scheme = null, $blog_id = null)
    {
        if (!self::activa() || !is_string($path)) {
            return $url;
        }
        if (strpos($path, 'wp-login.php') !== 0) {
            return $url;
        }
        // El enlace de rescate lleva su llave y jamas se reescribe:
        // su trabajo es abrir el login clasico a proposito.
        if (strpos($path, 'vidasede_rescate=') !== false) {
            return $url;
        }
        // Los enlaces generados conservan su accion y sus claves, pero
        // cuelgan de la puerta secreta. Excepcion deliberada: fuera de
        // un contexto autorizado, un enlace PELADO a wp-login.php se
        // deja como esta (la puerta clasica es la cara publica) —
        // salvo los de recuperacion, que son siempre del dueño y
        // jamas deben morir en el login falso. La llave de rescate
        // nunca viaja en un enlace generado.
        $partes = explode('?', $path, 2);
        $qs = isset($partes[1]) ? $partes[1] : '';
        if (!self::es_enlace_recuperacion($qs) && !self::contexto_autorizado_para_url()) {
            return $url;
        }
        $base = self::url_puerta();
        if ($qs !== '') {
            parse_str($qs, $q);
            unset($q['vidasede_rescate'], $q['vidasede_puerta']);
            if ($q) {
                $base = add_query_arg($q, $base);
            }
        }
        return $base;
    }

    // ---------------------------------------------------------------
    // El login falso de la puerta clasica
    // ---------------------------------------------------------------

    private static function servir_senuelo()
    {
        $metodo = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET';
        $accion = isset($_GET['action']) ? sanitize_key((string) wp_unslash($_GET['action'])) : '';

        if ($accion === 'lostpassword' || $accion === 'retrievepassword') {
            if ($metodo === 'POST') {
                // El restablecimiento falso también es un paso de la
                // obra (0.7.8); desde la 0.7.11 responde al instante,
                // como todo en esta puerta (la demora queda en 0).
                $demora = 0.0;
                $ip_o = VIDASEDE_Store::ip();
                if ($ip_o === '' || !VIDASEDE_Store::en_blanca($ip_o)) {
                    $demora = VIDASEDE_Teatro::demora_para(1);
                }
                VIDASEDE_Store::registrar('login_senuelo_olvido', array_merge(
                    array('via' => 'puerta', 'demora_s' => $demora),
                    VIDASEDE_Store::captura_peticion()
                ));
                VIDASEDE_Teatro::dormir($demora);
                self::pagina_olvido_enviado();
            }
            self::pagina_olvido();
            exit;
        }
        if ($accion === 'logout') {
            wp_safe_redirect(home_url('/wp-login.php'));
            exit;
        }

        if ($metodo === 'POST' && isset($_POST['log'])) {
            self::procesar_intento_puerta();
        }

        // La escalada del teatro (0.7.8): para una IP que ya quemó
        // tres ciclos de bloqueo, esta ruta «no existe» — también
        // en las vistas, igual que en el Login 404.
        $ip_v = VIDASEDE_Store::ip();
        $blanca_v = $ip_v !== '' && VIDASEDE_Store::en_blanca($ip_v);
        if ($ip_v !== '' && !$blanca_v && VIDASEDE_Teatro::ip_en_404($ip_v)) {
            self::servir_404();
        }

        self::registrar_vista();
        if (!$blanca_v) {
            VIDASEDE_Teatro::dormir(VIDASEDE_Teatro::demora_vista());
        }
        self::pagina_login(false);
        exit;
    }

    /**
     * Un intento contra el login falso de la puerta clásica (0.7.0;
     * captura de clave desde 0.7.7; teatro desde 0.7.8): la misma
     * doctrina del Login 404 — evento «login_senuelo» con vía
     * «puerta» y marca desde el primer intento — con la variante
     * prudente: la contraseña probada se guarda en claro en el
     * campo «clave» SOLO en el registro local cifrado; la copia
     * que viaja a la central lleva en su lugar la huella sha256
     * (la sustitución la hace VIDASEDE_Reporter al encolar). El
     * cuerpo del formulario viaja sin el campo de la contraseña:
     * la clave ya va en «clave» y no se duplica.
     *
     * Desde la 0.7.8 la respuesta la decide VIDASEDE_Teatro con el
     * estado por IP+usuario: error genérico, bloqueo temporal,
     * código de verificación falso (el envío trae el campo
     * «vidasede_codigo» y nunca valida), clave «caducada» o un 503
     * ocasional — y el 404 solo tras tres ciclos de bloqueo. El
     * evento anota la respuesta servida («respuesta»), la demora
     * aplicada («demora_s», siempre 0 desde la 0.7.11) y la foto
     * del estado («estado»). Nunca hay éxito posible.
     */
    private static function procesar_intento_puerta()
    {
        $ip = VIDASEDE_Store::ip();
        $en_blanca = $ip !== '' && VIDASEDE_Store::en_blanca($ip);
        $u = isset($_POST['log']) ? sanitize_user((string) wp_unslash($_POST['log'])) : '';
        $pw = isset($_POST['pwd']) ? (string) wp_unslash($_POST['pwd']) : '';
        $es_codigo = isset($_POST['vidasede_codigo']);

        $clave_contador = 'vidasede_dp_' . md5($ip);
        $lista = get_transient($clave_contador);
        $lista = is_array($lista) ? $lista : array();
        $lim = time() - 600;
        $lista = array_values(array_filter($lista, function ($t) use ($lim) {
            return (int) $t >= $lim;
        }));
        $previo = $lista ? (int) max($lista) : 0;
        if (!$en_blanca && $ip !== '') {
            $lista[] = time();
            set_transient($clave_contador, $lista, 600);
        }
        $n = count($lista);

        $decision = VIDASEDE_Teatro::procesar($ip, $u, $es_codigo, $en_blanca, $n);

        $post = wp_unslash($_POST); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The decoy form body is captured as evidence minus the password field; every value is sanitized by mapa_captura() before storage.
        unset($post['pwd'], $post['vidasede_codigo']);
        $datos = array_merge(
            array(
                'usuario' => $u,
                'via' => 'puerta',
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

        if ($ip !== '' && !$en_blanca && !VIDASEDE_Store::esta_marcada($ip)) {
            VIDASEDE_Store::marcar($ip, 24);
            VIDASEDE_Store::registrar('ip_marcada', array('fallos' => max(1, $n), 'detalle' => 'puerta'));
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
            VIDASEDE_Bloqueo::aplicar($ip, 'puerta');
        }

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

    /** La vista del login falso se anota como mucho una vez por IP y 10 min. */
    private static function registrar_vista()
    {
        $k = 'vidasede_lv_' . md5(VIDASEDE_Store::ip());
        if (get_transient($k)) {
            return;
        }
        set_transient($k, 1, 10 * MINUTE_IN_SECONDS);
        VIDASEDE_Store::registrar('login_senuelo_vista', array('via' => 'puerta'));
    }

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
        $login_url = home_url('/wp-login.php');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document served directly, outside any theme: there is no wp_head to enqueue into, so the fixed internal login stylesheet (a constant string with no user input) is printed inline by design.
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($login_url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>';
        if ($con_error) {
            // El error genérico de WordPress, el mismo para todos:
            // sin enumeración de usuarios, diga lo que diga el intento.
            echo '<div id="login_error"><strong>Error:</strong> The password you entered is incorrect. '
                . '<a href="' . esc_url($login_url . '?action=lostpassword') . '">Lost your password?</a></div>';
        }
        echo '<!-- wp-backup-key: vp_live_' . esc_html(VIDASEDE_Store::codigo('backupkey')) . ' -->'
            . '<form name="loginform" id="loginform" action="' . esc_url($login_url) . '" method="post">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p><label for="user_pass">Password</label>'
            . '<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>'
            . '<p class="forgetmenot"><label for="rememberme"><input name="rememberme" type="checkbox" id="rememberme" value="forever"> Remember Me</label></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url($login_url . '?action=lostpassword') . '">Lost your password?</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div></body></html>';
    }

    /**
     * Las pantallas del teatro (0.7.8): el mismo documento y el
     * mismo CSS del login falso, con el aviso que toque según el
     * estado del atacante. El formulario sigue presente en bloqueo
     * y caducada (como en los plugins de seguridad conocidos):
     * enviarlo vuelve a la misma respuesta mientras el estado dure.
     */
    private static function pagina_bloqueo($minutos)
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $login_url = home_url('/wp-login.php');
        $min = max(1, (int) $minutos);
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document; the inline stylesheet is a fixed internal constant with no user input (same pattern as pagina_login).
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($login_url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<div id="login_error"><strong>Error:</strong> Too many failed login attempts. '
            . 'This account has been temporarily locked for security reasons. '
            . 'Please try again in ' . esc_html((string) $min) . ' minute' . ($min === 1 ? '' : 's') . '.</div>'
            . '<form name="loginform" id="loginform" action="' . esc_url($login_url) . '" method="post">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p><label for="user_pass">Password</label>'
            . '<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url($login_url . '?action=lostpassword') . '">Lost your password?</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div></body></html>';
    }

    private static function pagina_caducada()
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        $login_url = home_url('/wp-login.php');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document; the inline stylesheet is a fixed internal constant with no user input (same pattern as pagina_login).
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($login_url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<div id="login_error"><strong>Error:</strong> Your password has expired. '
            . 'You must reset your password before you can log in. '
            . '<a href="' . esc_url($login_url . '?action=lostpassword') . '">Reset your password</a></div>'
            . '<form name="loginform" id="loginform" action="' . esc_url($login_url) . '" method="post">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="log" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p><label for="user_pass">Password</label>'
            . '<input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url($login_url . '?action=lostpassword') . '">Lost your password?</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div></body></html>';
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
        $login_url = home_url('/wp-login.php');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Log In &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document; the inline stylesheet is a fixed internal constant with no user input (same pattern as pagina_login).
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($login_url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>';
        if ($con_error) {
            echo '<div id="login_error"><strong>Error:</strong> The verification code you entered is incorrect or has expired. A new code has been sent.</div>';
        }
        echo '<p class="message">Two-factor authentication: a verification code has been sent to the email address associated with this account. Enter the code below to continue.</p>'
            . '<form name="loginform" id="loginform" action="' . esc_url($login_url) . '" method="post">'
            . '<input type="hidden" name="log" value="' . esc_attr($usuario) . '">'
            . '<p><label for="vidasede_codigo">Verification Code</label>'
            . '<input type="text" name="vidasede_codigo" id="vidasede_codigo" class="input" value="" size="20" inputmode="numeric" autocomplete="one-time-code"></p>'
            . '<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Verify"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url($login_url) . '">Back to log in</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div></body></html>';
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
        $login_url = home_url('/wp-login.php');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Reset password &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document served directly, outside any theme: there is no wp_head to enqueue into, so the fixed internal login stylesheet (a constant string with no user input) is printed inline by design.
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($login_url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<p class="message">Please enter your username or email address. You will receive an email message with instructions on how to reset your password.</p>'
            . '<form name="lostpasswordform" method="post" action="' . esc_url($login_url . '?action=lostpassword') . '">'
            . '<p><label for="user_login">Username or Email Address</label>'
            . '<input type="text" name="user_login" id="user_login" class="input" value="" size="20" autocapitalize="off" autocomplete="username"></p>'
            . '<p class="submit"><input type="submit" class="button button-primary button-large" value="Get New Password"></p>'
            . '</form>'
            . '<p id="nav"><a href="' . esc_url($login_url) . '">Log in</a></p>'
            . '<p id="backtoblog"><a href="' . esc_url(home_url('/')) . '">&larr; Go to ' . esc_html($nombre) . '</a></p>'
            . '</div></body></html>';
    }

    private static function pagina_olvido_enviado()
    {
        self::cabeceras();
        $nombre = get_bloginfo('name');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<title>Reset password &lsaquo; ' . esc_html($nombre) . ' &mdash; WordPress</title>'
            . '<style>' . self::css_login() . '</style></head>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document served directly, outside any theme: there is no wp_head to enqueue into, so the fixed internal login stylesheet (a constant string with no user input) is printed inline by design.
            . '<body class="login"><div id="login">'
            . '<h1><a href="' . esc_url($login_url) . '" tabindex="-1">' . esc_html($nombre) . '</a></h1>'
            . '<p class="message">Check your email for the confirmation link, then visit the <a href="' . esc_url(home_url('/wp-login.php')) . '">login page</a>.</p>'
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
