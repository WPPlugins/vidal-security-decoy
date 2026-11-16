<?php
/**
 * Vidal Security Decoy — «Tráfico real» (0.4.5; incrementos 0.4.7; bots de IA 0.6.0).
 *
 * El señuelo ya sabía quién ataca; ahora el panel responde también a
 * la pregunta que el dueño hace de verdad: «¿cuántas personas reales
 * están visitando mi web?». Para eso el plugin cuenta las cargas de
 * página del frontal y clasifica cada visita por señales locales:
 *
 *  - Persona probable: un navegador normal, sin marcas.
 *  - Bot bueno: un rastreador conocido, nombrado (Googlebot, Bingbot…).
 *  - Bot sospechoso: user-agent de herramienta (curl, Python…), vacío
 *    o imposible.
 *  - Bot malo probado: la IP está marcada por la propia trampa, o trae
 *    eventos de espejismo/regalito — el veredicto sale de la EVIDENCIA
 *    del plugin, no de una adivinanza.
 *
 * Todo es local y agregado: contadores diarios por clase y un resumen
 * por bot/IP. La escritura es un anexo casi instantaneo a un fichero
 * de incrementos (0.4.7: con 30 visitas simultaneas, esperar la
 * transaccion completa del agregado multiplicaba la espera ~30x);
 * los incrementos se pliegan en el agregado al leer el panel. De quien se clasifica como persona NO se guarda la IP ni
 * nada que lo identifique: solo un hash de un solo sentido (IP+UA con
 * la semilla de la instalación) que vive 48 horas y sirve para estimar
 * cuántos «vuelven». Ningún dato de este conteo sale del sitio: no
 * crea eventos del registro ni entra en la cola del reportero de red.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Trafico
{
    const FICHERO    = 'trafico.json';
    const DELTA      = 'trafico-delta.jsonl';
    const DELTA_MAX  = 524288; // 512 KB de incrementos: al pasar, la visita consolida
    const DIAS_MAX   = 35;   // historial de agregados (35 días)
    const BOTS_MAX   = 200;  // entradas en el resumen por bot/IP
    const PAGINAS_MAX = 50;  // páginas por día en el resumen
    const UNICOS_MAX = 2000; // hashes de visitante guardados por día

    // ---------------------------------------------------------------
    // Clasificación (función pura: la prueba el arnés y el banco)
    // ---------------------------------------------------------------

    /** Rastreadores conocidos: patrón en el UA => nombre visible. */
    private static function bots_buenos()
    {
        return array(
            'googlebot'           => 'Googlebot',
            'google-inspectiontool' => 'Google Inspection Tool',
            'adsbot-google'       => 'Google AdsBot',
            'bingbot'             => 'Bingbot',
            'duckduckbot'         => 'DuckDuckBot',
            'yandex'              => 'YandexBot',
            'baiduspider'         => 'Baiduspider',
            'applebot'            => 'Applebot',
            'facebookexternalhit' => 'Facebook',
            'facebookcatalog'     => 'Facebook Catalog',
            'twitterbot'          => 'Twitterbot',
            'linkedinbot'         => 'LinkedInBot',
            'whatsapp'            => 'WhatsApp',
            'telegrambot'         => 'TelegramBot',
            'slurp'               => 'Yahoo Slurp',
            'petalbot'            => 'PetalBot',
            'semrushbot'          => 'SemrushBot',
            'ahrefsbot'           => 'AhrefsBot',
            'mj12bot'             => 'MJ12bot',
            'dotbot'              => 'DotBot',
            'gptbot'              => 'GPTBot',
            'claudebot'           => 'ClaudeBot',
            'amazonbot'           => 'Amazonbot',
            'bytespider'          => 'Bytespider',
            'ia_archiver'         => 'Internet Archive',
            'archive.org_bot'     => 'Internet Archive',
        );
    }

    /** Herramientas y librerías: patrón en el UA => nombre visible. */
    private static function herramientas()
    {
        return array(
            'curl'              => 'curl',
            'wget'              => 'Wget',
            'python'            => 'Python',
            'go-http-client'    => 'Go (http)',
            'java/'             => 'Java',
            'libwww-perl'       => 'Perl (libwww)',
            'scrapy'            => 'Scrapy',
            'okhttp'            => 'OkHttp',
            'apache-httpclient' => 'Apache HttpClient',
            'httpclient'        => 'HttpClient',
            'node-fetch'        => 'Node (fetch)',
            'axios'             => 'Axios',
            'headlesschrome'    => 'Chrome sin cabeza',
            'phantomjs'         => 'PhantomJS',
            'masscan'           => 'Masscan',
            'zgrab'             => 'ZGrab',
            'nmap'              => 'Nmap',
            'sqlmap'            => 'sqlmap',
            'nikto'             => 'Nikto',
        );
    }

    private static function buscar_nombre(array $tabla, $ua_lower)
    {
        foreach ($tabla as $patron => $nombre) {
            if (strpos($ua_lower, $patron) !== false) {
                return $nombre;
            }
        }
        return '';
    }

    /**
     * Clasifica una visita. Devuelve array(clase, nombre):
     * clase ∈ persona|bueno|sospechoso|malo.
     * La evidencia manda: una IP marcada es «malo probado» diga lo que
     * diga su user-agent.
     */
    public static function clasificar($ua, $marcada)
    {
        $ua = is_string($ua) ? trim($ua) : '';
        $lower = strtolower($ua);
        $nombre_bueno = self::buscar_nombre(self::bots_buenos(), $lower);
        $nombre_tool  = self::buscar_nombre(self::herramientas(), $lower);
        if ($marcada) {
            $nombre = $nombre_bueno !== '' ? $nombre_bueno : ($nombre_tool !== '' ? $nombre_tool : 'IP marcada');
            return array('malo', $nombre);
        }
        if ($lower === '') {
            return array('sospechoso', 'Sin user-agent');
        }
        if ($nombre_bueno !== '') {
            return array('bueno', $nombre_bueno);
        }
        if ($nombre_tool !== '') {
            return array('sospechoso', $nombre_tool);
        }
        if (preg_match('/bot|spider|crawler|crawl/', $lower)) {
            return array('sospechoso', 'Bot no identificado');
        }
        $es_navegador = (strpos($lower, 'mozilla/') !== false || strpos($lower, 'applewebkit') !== false)
            && strlen($ua) >= 20;
        if ($es_navegador) {
            return array('persona', '');
        }
        return array('sospechoso', 'User-agent no reconocido');
    }

    // ---------------------------------------------------------------
    // Bots de IA (0.6.0): quién viene, a qué viene y si es de verdad
    // ---------------------------------------------------------------

    /**
     * Registro de bots de IA: patrón en el UA => datos.
     * proposito: busqueda (indexa para responder en su buscador de IA),
     * usuario (viene porque una persona le pidió esa página a la IA) o
     * entrenamiento (recoge contenido para entrenar modelos).
     * rdns: sufijo del DNS inverso oficial para verificar que la IP es
     * de verdad de esa casa; '' = sin verificación pública conocida.
     * El orden importa: los patrones específicos van primero.
     */
    private static function bots_ia()
    {
        return array(
            'oai-searchbot'       => array('nombre' => 'OAI-SearchBot', 'empresa' => 'OpenAI', 'proposito' => 'busqueda', 'rdns' => 'openai.com'),
            'chatgpt-user'        => array('nombre' => 'ChatGPT-User', 'empresa' => 'OpenAI', 'proposito' => 'usuario', 'rdns' => 'openai.com'),
            'gptbot'              => array('nombre' => 'GPTBot', 'empresa' => 'OpenAI', 'proposito' => 'entrenamiento', 'rdns' => 'openai.com'),
            'claude-user'         => array('nombre' => 'Claude-User', 'empresa' => 'Anthropic', 'proposito' => 'usuario', 'rdns' => 'anthropic.com'),
            'claudebot'           => array('nombre' => 'ClaudeBot', 'empresa' => 'Anthropic', 'proposito' => 'entrenamiento', 'rdns' => 'anthropic.com'),
            'anthropic-ai'        => array('nombre' => 'Claude (anthropic-ai)', 'empresa' => 'Anthropic', 'proposito' => 'entrenamiento', 'rdns' => 'anthropic.com'),
            'perplexity-user'     => array('nombre' => 'Perplexity-User', 'empresa' => 'Perplexity', 'proposito' => 'usuario', 'rdns' => 'perplexity.ai'),
            'perplexitybot'       => array('nombre' => 'PerplexityBot', 'empresa' => 'Perplexity', 'proposito' => 'busqueda', 'rdns' => 'perplexity.ai'),
            'meta-externalfetcher' => array('nombre' => 'Meta-ExternalFetcher', 'empresa' => 'Meta', 'proposito' => 'usuario', 'rdns' => 'facebook.com'),
            'meta-externalagent'  => array('nombre' => 'Meta-ExternalAgent', 'empresa' => 'Meta', 'proposito' => 'entrenamiento', 'rdns' => 'facebook.com'),
            'applebot'            => array('nombre' => 'Applebot', 'empresa' => 'Apple', 'proposito' => 'busqueda', 'rdns' => 'apple.com'),
            'amazonbot'           => array('nombre' => 'Amazonbot', 'empresa' => 'Amazon', 'proposito' => 'busqueda', 'rdns' => 'amazon.com'),
            'bytespider'          => array('nombre' => 'Bytespider', 'empresa' => 'ByteDance', 'proposito' => 'entrenamiento', 'rdns' => 'bytedance.com'),
            'ccbot'               => array('nombre' => 'CCBot', 'empresa' => 'Common Crawl', 'proposito' => 'entrenamiento', 'rdns' => 'commoncrawl.org'),
            'cohere-ai'           => array('nombre' => 'Cohere-AI', 'empresa' => 'Cohere', 'proposito' => 'entrenamiento', 'rdns' => ''),
            'mistralai-user'      => array('nombre' => 'MistralAI-User', 'empresa' => 'Mistral', 'proposito' => 'usuario', 'rdns' => ''),
            'youbot'              => array('nombre' => 'YouBot', 'empresa' => 'You.com', 'proposito' => 'busqueda', 'rdns' => ''),
            'ai2bot'              => array('nombre' => 'Ai2Bot', 'empresa' => 'Allen Institute', 'proposito' => 'entrenamiento', 'rdns' => ''),
            'diffbot'             => array('nombre' => 'Diffbot', 'empresa' => 'Diffbot', 'proposito' => 'busqueda', 'rdns' => ''),
        );
    }

    /** Detecta un bot de IA en el UA. Devuelve la fila del registro + 'clave', o null. */
    public static function detectar_ia($ua)
    {
        $lower = strtolower(is_string($ua) ? $ua : '');
        if ($lower === '') {
            return null;
        }
        foreach (self::bots_ia() as $patron => $info) {
            if (strpos($lower, $patron) !== false) {
                return array_merge($info, array('clave' => $patron));
            }
        }
        return null;
    }

    /** ¿El host pertenece al dominio dado? (función pura, testeable) */
    public static function coincide_dominio($host, $sufijo)
    {
        $host = strtolower(trim((string) $host, '.'));
        $sufijo = strtolower(trim((string) $sufijo, '.'));
        if ($host === '' || $sufijo === '') {
            return false;
        }
        return $host === $sufijo || substr($host, -strlen($sufijo) - 1) === '.' . $sufijo;
    }

    /**
     * Verificación de un bot de IA por su última IP: el nombre lo puede
     * decir cualquiera; el DNS inverso de la IP tiene que colgar del
     * dominio oficial de la casa. Resultado con caché de 7 días en una
     * opción (esto solo corre al leer el panel, nunca en la visita).
     * Devuelve 'si' | 'no' | 'na' (sin verificación pública conocida).
     */
    public static function estado_verificacion($ip, $sufijo)
    {
        if ((string) $sufijo === '' || (string) $ip === '') {
            return 'na';
        }
        $cache = (array) get_option('vidasede_ia_verif', array());
        $e = $cache[$ip] ?? null;
        if (is_array($e) && ($e['suf'] ?? '') === $sufijo && (time() - (int) ($e['ts'] ?? 0)) < 7 * DAY_IN_SECONDS) {
            return !empty($e['ok']) ? 'si' : 'no';
        }
        $host = @gethostbyaddr((string) $ip); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Fallo de DNS = no verificado, sin ruido.
        $ok = is_string($host) && $host !== $ip && self::coincide_dominio($host, (string) $sufijo);
        $cache[$ip] = array('ok' => $ok, 'ts' => time(), 'suf' => $sufijo);
        if (count($cache) > 100) {
            uasort($cache, function ($a, $b) { return (int) ($a['ts'] ?? 0) <=> (int) ($b['ts'] ?? 0); });
            $cache = array_slice($cache, -100, null, true);
        }
        update_option('vidasede_ia_verif', $cache, false);
        return $ok ? 'si' : 'no';
    }

    // ---------------------------------------------------------------
    // Conteo (template_redirect: solo frontal público)
    // ---------------------------------------------------------------

    public static function contar_visita()
    {
        if (is_admin() || is_user_logged_in()) {
            return;
        }
        if ((defined('DOING_AJAX') && DOING_AJAX) || (defined('REST_REQUEST') && REST_REQUEST)) {
            return;
        }
        if (function_exists('is_feed') && (is_feed() || is_robots() || is_trackback())) {
            return;
        }
        $pagenow = isset($GLOBALS['pagenow']) ? (string) $GLOBALS['pagenow'] : '';
        if (in_array($pagenow, array('wp-login.php', 'wp-cron.php', 'xmlrpc.php'), true)) {
            return; // Las páginas del propio señuelo y los endpoints no son visitas.
        }
        if (isset($GLOBALS['wp_query']) && !empty($GLOBALS['wp_query']->is_sitemap)) {
            return;
        }
        $uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '/';
        $ruta = (string) wp_parse_url($uri, PHP_URL_PATH);
        if ($ruta === '') {
            $ruta = '/';
        }
        if (strpos($ruta, '/wp-json/') !== false) {
            return;
        }
        if (preg_match('/\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|map|xml|txt|json|pdf|zip)$/i', $ruta)) {
            return; // Peticiones de assets o ficheros: no son visitas de página.
        }
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 300) : '';
        $ip = VIDASEDE_Store::ip();
        $marcada = $ip !== '' && VIDASEDE_Store::esta_marcada($ip);
        list($clase, $nombre) = self::clasificar($ua, $marcada);
        $ia = self::detectar_ia($ua);
        self::anotar($clase, $nombre, $ip, $ruta, $ua, $ia ? (string) $ia['clave'] : '');
    }

    /** Hash de visitante: de un solo sentido, nunca sale del sitio. */
    private static function hash_visitante($ip, $ua)
    {
        return substr(hash_hmac('sha256', $ip . '|' . $ua, VIDASEDE_Store::semilla() . '|trafico'), 0, 16);
    }

    private static function vacio()
    {
        return array('dias' => array(), 'bots' => array(), 'ia' => array());
    }

    private static function leer_crudo($dir)
    {
        $d = VIDASEDE_Store::leer_json($dir . '/' . self::FICHERO);
        if (!is_array($d) || !isset($d['dias'], $d['bots']) || !is_array($d['dias']) || !is_array($d['bots'])) {
            return self::vacio();
        }
        return $d;
    }

    /**
     * Anota una visita SIN tocar el agregado: anexa una linea al
     * fichero de incrementos, con el bloqueo minimo de un anexo.
     * La visita nunca espera la transaccion del agregado completo.
     * Los incrementos se pliegan en el agregado al leer el panel
     * (consolidar) o cuando el fichero crece demasiado.
     */
    public static function anotar($clase, $nombre, $ip, $ruta, $ua, $ia = '')
    {
        $dir = VIDASEDE_Store::dir();
        if (!$dir) {
            return;
        }
        $ev = array(
            'd'  => gmdate('Y-m-d'),
            't'  => time(),
            'c'  => $clase,
            'n'  => $nombre,
            'ip' => $ip,
            'r'  => ($clase === 'persona' || $ia !== '') ? substr((string) $ruta, 0, 200) : '',
            'h'  => ($clase === 'persona' && $ip !== '') ? self::hash_visitante($ip, $ua) : '',
            'ia' => (string) $ia,
        );
        $linea = wp_json_encode($ev);
        if ($linea === false) {
            return;
        }
        $f = VIDASEDE_Store::protegida($dir . '/' . self::DELTA);
        $h = @fopen($f, 'a'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Locked append/consolidation of the plugin's own protected data file; WP_Filesystem cannot do an atomic flock append.
        if (!$h) {
            return;
        }
        if (flock($h, LOCK_EX)) {
            $st = fstat($h);
            if (is_array($st) && (int) $st['size'] === 0) {
                fwrite($h, VIDASEDE_Store::GUARDA); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Locked append of the plugin's own protected data file (it is born protected, like the rest of the store); WP_Filesystem cannot do an atomic flock append. // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Locked append/consolidation of the plugin's own protected data file; WP_Filesystem cannot do an atomic flock append.
            }
            $cifrada = VIDASEDE_Store::cifrar($linea); if ($cifrada !== false) { fwrite($h, $cifrada . "\n"); }; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Locked append/consolidation of the plugin's own protected data file; WP_Filesystem cannot do an atomic flock append.
            flock($h, LOCK_UN);
        }
        fclose($h); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Locked append/consolidation of the plugin's own protected data file; WP_Filesystem cannot do an atomic flock append.
        clearstatcache(true, $f);
        if (file_exists($f) && filesize($f) > self::DELTA_MAX) {
            self::consolidar();
        }
    }

    private static $consolidando = false;

    /**
     * Pliega los incrementos en el agregado. Lee el fichero de
     * incrementos bajo SU bloqueo (el mismo que usan los anexos),
     * aplica cada incremento en orden con la logica de siempre,
     * guarda el agregado y vacia el fichero. Lo que se anexe durante
     * la consolidacion espera solo al bloqueo del anexo y queda
     * para la siguiente pasada: ninguna visita se pierde.
     */
    public static function consolidar()
    {
        if (self::$consolidando) {
            return;
        }
        self::$consolidando = true;
        try {
            VIDASEDE_Store::transaccion('trafico', function ($dir) {
                $f = VIDASEDE_Store::protegida($dir . '/' . self::DELTA);
                if (!is_file($f)) {
                    return;
                }
                $h = @fopen($f, 'c+'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Locked append/consolidation of the plugin's own protected data file; WP_Filesystem cannot do an atomic flock append.
                if (!$h) {
                    return;
                }
                try {
                    if (!flock($h, LOCK_EX)) {
                        return;
                    }
                    $raw = stream_get_contents($h);
                    $d = self::leer_crudo($dir);
                    $cambios = false;
                    foreach (explode("\n", (string) $raw) as $l) {
                        $plana = VIDASEDE_Store::descifrar($l);
                        $ev = json_decode($plana !== false ? $plana : $l, true);
                        if (is_array($ev) && isset($ev['c'])) {
                            self::aplicar($d, $ev);
                            $cambios = true;
                        }
                    }
                    if ($cambios) {
                        self::podar($d);
                        VIDASEDE_Store::escribir_json($dir . '/' . self::FICHERO, $d);
                    }
                    ftruncate($h, 0);
                    rewind($h);
                    fwrite($h, VIDASEDE_Store::GUARDA); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Locked append/consolidation of the plugin's own protected data file; WP_Filesystem cannot do an atomic flock append.
                    fflush($h);
                    flock($h, LOCK_UN);
                } finally {
                    fclose($h); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Locked append/consolidation of the plugin's own protected data file; WP_Filesystem cannot do an atomic flock append.
                }
            });
        } finally {
            self::$consolidando = false;
        }
    }

    /** Aplica un incremento al agregado: la misma logica que contaba en linea. */
    private static function aplicar(&$d, $ev)
    {
        $clase = (string) ($ev['c'] ?? '');
        if (!in_array($clase, array('persona', 'bueno', 'sospechoso', 'malo'), true)) {
            return;
        }
        $dia_ev = (string) ($ev['d'] ?? gmdate('Y-m-d'));
        if (!isset($d['dias'][$dia_ev]) || !is_array($d['dias'][$dia_ev])) {
            $d['dias'][$dia_ev] = array('persona' => 0, 'bueno' => 0, 'sospechoso' => 0, 'malo' => 0,
                'paginas' => array(), 'unicos' => array());
        }
        $dia = &$d['dias'][$dia_ev];
        $dia[$clase] = (int) ($dia[$clase] ?? 0) + 1;
        if ($clase === 'persona') {
            $ruta = (string) ($ev['r'] ?? '');
            if ($ruta !== '') {
                // Sin poda por conteo aqui: se poda al final de la
                // consolidacion, para no perder visitas tardias de
                // una pagina que salio del top a mitad de dia.
                $dia['paginas'][$ruta] = (int) ($dia['paginas'][$ruta] ?? 0) + 1;
            }
            $hash = (string) ($ev['h'] ?? '');
            if ($hash !== '' && count((array) ($dia['unicos'] ?? array())) < self::UNICOS_MAX) {
                $dia['unicos'][$hash] = 1;
            }
        }
        $ia_clave = (string) ($ev['ia'] ?? '');
        if ($ia_clave !== '') {
            $reg_ia = self::bots_ia();
            if (isset($reg_ia[$ia_clave])) {
                $info_ia = $reg_ia[$ia_clave];
                if (!isset($dia['ia']) || !is_array($dia['ia'])) { $dia['ia'] = array(); }
                if (!isset($dia['ia_det']) || !is_array($dia['ia_det'])) { $dia['ia_det'] = array(); }
                if (!isset($dia['ia_pag']) || !is_array($dia['ia_pag'])) { $dia['ia_pag'] = array(); }
                $prop_ia = (string) $info_ia['proposito'];
                $dia['ia'][$prop_ia] = (int) ($dia['ia'][$prop_ia] ?? 0) + 1;
                $dia['ia_det'][$ia_clave] = (int) ($dia['ia_det'][$ia_clave] ?? 0) + 1;
                $ruta_ia = (string) ($ev['r'] ?? '');
                if ($ruta_ia !== '') {
                    $k_ia = $ia_clave . '|' . $ruta_ia;
                    $dia['ia_pag'][$k_ia] = (int) ($dia['ia_pag'][$k_ia] ?? 0) + 1;
                }
                if (!isset($d['ia']) || !is_array($d['ia'])) { $d['ia'] = array(); }
                if (!isset($d['ia'][$ia_clave]) || !is_array($d['ia'][$ia_clave])) {
                    $d['ia'][$ia_clave] = array('visitas' => 0, 'ultima' => 0, 'ip' => '');
                }
                $d['ia'][$ia_clave]['visitas'] = (int) $d['ia'][$ia_clave]['visitas'] + 1;
                $d['ia'][$ia_clave]['ultima'] = max((int) $d['ia'][$ia_clave]['ultima'], (int) ($ev['t'] ?? 0));
                $ip_ia = (string) ($ev['ip'] ?? '');
                if ($ip_ia !== '') { $d['ia'][$ia_clave]['ip'] = $ip_ia; }
            }
        }
        unset($dia);
        $nombre = (string) ($ev['n'] ?? '');
        $ip = (string) ($ev['ip'] ?? '');
        if ($clase !== 'persona' && $nombre !== '') {
            if ($clase === 'bueno') {
                $clave = 'b:' . strtolower($nombre);
            } elseif ($clase === 'malo') {
                $clave = 'm:' . $ip;
            } else {
                $clave = 's:' . strtolower($nombre) . ':' . $ip;
            }
            if (!isset($d['bots'][$clave]) || !is_array($d['bots'][$clave])) {
                $d['bots'][$clave] = array('nombre' => $nombre, 'clase' => $clase,
                    'visitas' => 0, 'ultima' => 0, 'ip' => '');
            }
            $d['bots'][$clave]['visitas'] = (int) $d['bots'][$clave]['visitas'] + 1;
            $d['bots'][$clave]['ultima'] = max((int) $d['bots'][$clave]['ultima'], (int) ($ev['t'] ?? 0));
            $d['bots'][$clave]['clase'] = $clase;
            $d['bots'][$clave]['nombre'] = $nombre;
            if ($clase !== 'bueno') {
                $d['bots'][$clave]['ip'] = $ip;
            }
        }
    }

    /** Poda del agregado tras consolidar: dias, paginas por conteo y bots por ultima visita. */
    private static function podar(&$d)
    {
        $hoy = gmdate('Y-m-d');
        $ayer = gmdate('Y-m-d', time() - DAY_IN_SECONDS);
        $limite = gmdate('Y-m-d', time() - (self::DIAS_MAX - 1) * DAY_IN_SECONDS);
        foreach (array_keys($d['dias']) as $f) {
            if ($f < $limite) {
                unset($d['dias'][$f]);
                continue;
            }
            if ($f !== $hoy && $f !== $ayer) {
                $d['dias'][$f]['unicos'] = array(); // Los hashes solo viven 48 h.
            }
            if (count((array) ($d['dias'][$f]['paginas'] ?? array())) > self::PAGINAS_MAX) {
                arsort($d['dias'][$f]['paginas']);
                $d['dias'][$f]['paginas'] = array_slice($d['dias'][$f]['paginas'], 0, self::PAGINAS_MAX, true);
            }
            if (count((array) ($d['dias'][$f]['ia_pag'] ?? array())) > self::PAGINAS_MAX) {
                arsort($d['dias'][$f]['ia_pag']);
                $d['dias'][$f]['ia_pag'] = array_slice($d['dias'][$f]['ia_pag'], 0, self::PAGINAS_MAX, true);
            }
        }
        if (count($d['bots']) > self::BOTS_MAX) {
            uasort($d['bots'], function ($a, $b) { return (int) ($b['ultima'] ?? 0) <=> (int) ($a['ultima'] ?? 0); });
            $d['bots'] = array_slice($d['bots'], 0, self::BOTS_MAX, true);
        }
    }

    // ---------------------------------------------------------------
    // Lectura para el panel
    // ---------------------------------------------------------------

    public static function datos()
    {
        $dir = VIDASEDE_Store::dir();
        if (!$dir) {
            return self::vacio();
        }
        self::consolidar(); // El panel siempre lee el agregado al dia.
        return self::leer_crudo($dir);
    }

    /** Totales de las clases entre dos fechas (inclusive), en días. */
    public static function totales(array $d, $dias_atras)
    {
        $t = array('persona' => 0, 'bueno' => 0, 'sospechoso' => 0, 'malo' => 0);
        for ($i = 0; $i < $dias_atras; $i++) {
            $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
            if (!isset($d['dias'][$f])) {
                continue;
            }
            foreach (array_keys($t) as $c) {
                $t[$c] += (int) ($d['dias'][$f][$c] ?? 0);
            }
        }
        return $t;
    }

    /** Visitantes que vuelven hoy: hashes de hoy que también estaban ayer. */
    public static function vuelven_hoy(array $d)
    {
        $hoy = gmdate('Y-m-d');
        $ayer = gmdate('Y-m-d', time() - DAY_IN_SECONDS);
        $a = (array) ($d['dias'][$hoy]['unicos'] ?? array());
        $b = (array) ($d['dias'][$ayer]['unicos'] ?? array());
        if (!$a || !$b) {
            return 0;
        }
        return count(array_intersect_key($a, $b));
    }

    /** Páginas más vistas por personas en los últimos N días. */
    public static function top_paginas(array $d, $dias_atras, $tope = 10)
    {
        $p = array();
        for ($i = 0; $i < $dias_atras; $i++) {
            $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
            foreach ((array) ($d['dias'][$f]['paginas'] ?? array()) as $ruta => $n) {
                $p[$ruta] = (int) ($p[$ruta] ?? 0) + (int) $n;
            }
        }
        arsort($p);
        return array_slice($p, 0, $tope, true);
    }

    public static function es_pro()
    {
        // La convención Pro de esta línea vive en VIDASEDE_Pro (que ya trae
        // el guarda method_exists sobre el contador compartido).
        return class_exists('VIDASEDE_Pro') && VIDASEDE_Pro::es_pro();
    }

    // ---------------------------------------------------------------
    // El bloque del panel
    // ---------------------------------------------------------------

    private static function barra($etiqueta, $n, $total, $color)
    {
        $pct = $total > 0 ? round(100 * $n / $total) : 0;
        return '<div style="margin:4px 0;"><span style="display:inline-block;width:170px;">' . esc_html($etiqueta) . '</span>'
            . '<span style="display:inline-block;vertical-align:middle;width:220px;max-width:45%;background:#f0f0f1;height:12px;">'
            . '<span style="display:block;background:' . esc_attr($color) . ';height:12px;width:' . esc_attr((string) $pct) . '%;"></span></span> '
            . '<strong>' . esc_html((string) $n) . '</strong> <span style="color:#666;">(' . esc_html((string) $pct) . ' %)</span></div>';
    }

    public static function bloque_panel()
    {
        $d = self::datos();
        $hoy_f = gmdate('Y-m-d');
        $hoy = (array) ($d['dias'][$hoy_f] ?? array());
        $personas_hoy = (int) ($hoy['persona'] ?? 0);
        $t7 = self::totales($d, 7);
        $total7 = $t7['persona'] + $t7['bueno'] + $t7['sospechoso'] + $t7['malo'];
        $vista = isset($_GET['vidasede_vista']) ? sanitize_key(wp_unslash($_GET['vidasede_vista'])) : 'resumen';
        if (!in_array($vista, array('resumen', 'personas', 'bots'), true)) {
            $vista = 'resumen';
        }
        $base = admin_url('admin.php?page=vidal-security-decoy');
        $pro = self::es_pro();

        echo '<div class="card" id="trafico" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">👥 Tráfico real — ¿cuántas personas visitan tu web?</h2>';
        if ($total7 === 0 && $personas_hoy === 0) {
            echo '<p>Todavía no hay visitas contadas: el conteo empieza con las próximas cargas de página del sitio. '
                . 'Solo se cuentan visitas del frontal público (ni el panel, ni usuarios conectados, ni las páginas del propio señuelo).</p>';
        } else {
            echo '<p style="font-size:15px;margin:6px 0;">Personas probables hoy: <strong style="font-size:20px;">' . esc_html((string) $personas_hoy) . '</strong>'
                . ' · Últimos 7 días: <strong>' . esc_html((string) $t7['persona']) . '</strong>'
                . ' · Visitantes que vuelven hoy: <strong>' . esc_html((string) self::vuelven_hoy($d)) . '</strong></p>'
                . '<p style="color:#666;max-width:760px;">Clasificación <strong>probable</strong>, no un censo: se decide por las señales del navegador, '
                . 'por los rastreadores conocidos y por la evidencia de la propia trampa. Hay un margen de error de unos puntos arriba o abajo: '
                . 'un bot disfrazado de navegador cuenta como persona hasta que la trampa lo caza, y una persona tras una herramienta rara '
                . 'puede caer en «sospechoso». Los rastreadores conocidos (Googlebot y compañía) se cuentan aparte y <strong>no</strong> inflan la cifra de personas.</p>'
                . '<h3 style="margin-bottom:4px;">Reparto de los últimos 7 días (' . esc_html((string) $total7) . ' visitas)</h3>'
                . wp_kses_post(self::barra('🟢 Personas probables', $t7['persona'], $total7, '#008a20'))
                . wp_kses_post(self::barra('🔵 Bots buenos (rastreadores)', $t7['bueno'], $total7, '#2271b1'))
                . wp_kses_post(self::barra('🟡 Bots sospechosos', $t7['sospechoso'], $total7, '#dba617'))
                . wp_kses_post(self::barra('🔴 Bots malos probados', $t7['malo'], $total7, '#b32d2e'));
        }
        // Filtro «Clientes reales | Bots».
        echo '<p style="margin:14px 0 4px;">'
            . '<a class="button' . ($vista === 'resumen' ? ' button-primary' : '') . '" href="' . esc_url($base . '&vidasede_vista=resumen#trafico') . '">Resumen</a> '
            . '<a class="button' . ($vista === 'personas' ? ' button-primary' : '') . '" href="' . esc_url($base . '&vidasede_vista=personas#trafico') . '">Clientes reales</a> '
            . '<a class="button' . ($vista === 'bots' ? ' button-primary' : '') . '" href="' . esc_url($base . '&vidasede_vista=bots#trafico') . '">Bots</a></p>';

        if ($vista === 'personas') {
            $top = self::top_paginas($d, 7, 10);
            echo '<h3>Páginas más vistas por personas (7 días)</h3>';
            if (!$top) {
                echo '<p>Sin páginas contadas todavía.</p>';
            } else {
                echo '<table class="widefat striped" style="max-width:680px;"><thead><tr><th>Página</th><th>Visitas de personas</th></tr></thead><tbody>';
                foreach ($top as $ruta => $n) {
                    echo '<tr><td>' . esc_html($ruta) . '</td><td><strong>' . esc_html((string) $n) . '</strong></td></tr>';
                }
                echo '</tbody></table>';
            }
            $unicos_hoy = count((array) ($hoy['unicos'] ?? array()));
            echo '<p>Visitantes distintos hoy (estimación por hash anónimo): <strong>' . esc_html((string) $unicos_hoy) . '</strong>'
                . ' · Que vuelven de ayer: <strong>' . esc_html((string) self::vuelven_hoy($d)) . '</strong>. '
                . '<span style="color:#666;">El hash no identifica a nadie: es de un solo sentido y se borra a las 48 horas.</span></p>';
        }

        if ($vista === 'bots' || $vista === 'resumen') {
            $bots = (array) ($d['bots'] ?? array());
            uasort($bots, function ($a, $b) { return (int) ($b['visitas'] ?? 0) <=> (int) ($a['visitas'] ?? 0); });
            $bots = $vista === 'resumen' ? array_slice($bots, 0, 15, true) : $bots;
            echo '<h3>Bots que pasan por aquí' . ($vista === 'resumen' ? ' (los 15 más activos)' : '') . '</h3>';
            if (!$bots) {
                echo '<p>Ningún bot contado todavía.</p>';
            } else {
                $veredictos = array('bueno' => '🔵 Bueno', 'sospechoso' => '🟡 Sospechoso', 'malo' => '🔴 MALO PROBADO');
                echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>Bot</th><th>Veredicto</th><th>Visitas</th><th>Última vez</th><th>IP</th></tr></thead><tbody>';
                foreach ($bots as $b) {
                    $clase = (string) ($b['clase'] ?? 'sospechoso');
                    $fila = $clase === 'malo' ? ' style="background:#fdecec;"' : '';
                    $ip_celda = ($clase === 'malo' && !empty($b['ip']))
                        ? '<strong style="color:#b32d2e;">' . esc_html((string) $b['ip']) . '</strong>'
                        : esc_html((string) ($b['ip'] ?? ''));
                    echo '<tr' . wp_kses_post($fila) . '><td>' . esc_html((string) ($b['nombre'] ?? '?')) . '</td>'
                        . '<td>' . esc_html($veredictos[$clase] ?? $clase) . '</td>'
                        . '<td><strong>' . esc_html((string) ($b['visitas'] ?? 0)) . '</strong></td>'
                        . '<td>' . esc_html(!empty($b['ultima']) ? date_i18n('Y-m-d H:i', (int) $b['ultima']) : '') . '</td>'
                        . '<td>' . wp_kses_post($ip_celda) . '</td></tr>';
                }
                echo '</tbody></table>'
                    . '<p style="color:#666;">«Malo probado» no es una sospecha: esa IP está marcada por la trampa o cayó en el espejismo/regalito. '
                    . 'El veredicto sale de la evidencia de este sitio.</p>';
            }
        }

        // ---- Bots de IA (0.6.0) ----
        $reg_ia = self::bots_ia();
        $ia7 = array();
        $prop7 = array('busqueda' => 0, 'usuario' => 0, 'entrenamiento' => 0);
        for ($i = 0; $i < 7; $i++) {
            $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
            foreach ((array) ($d['dias'][$f]['ia_det'] ?? array()) as $k => $n) { $ia7[$k] = (int) ($ia7[$k] ?? 0) + (int) $n; }
            foreach ((array) ($d['dias'][$f]['ia'] ?? array()) as $p => $n) { if (isset($prop7[$p])) { $prop7[$p] += (int) $n; } }
        }
        echo '<h3>🤖 Bots de IA (últimos 7 días)</h3>';
        if (!$ia7) {
            echo '<p>Todavía no ha pasado ningún bot de IA por aquí. Cuando ChatGPT, Claude o Perplexity vengan a leerte, aparecerán en esta lista: quién vino, a qué vino y si era de verdad.</p>';
        } else {
            $prop_txt = array('busqueda' => '🔍 Búsqueda', 'usuario' => '👤 A petición de un usuario', 'entrenamiento' => '📚 Entrenamiento');
            $linea = array();
            foreach ($prop_txt as $p => $txt) { if ($prop7[$p] > 0) { $linea[] = $txt . ': <strong>' . $prop7[$p] . '</strong>'; } }
            echo '<p>' . wp_kses_post(implode(' · ', $linea)) . '</p>';
            arsort($ia7);
            echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>Bot</th><th>Empresa</th><th>Viene a</th><th>Visitas</th><th>Verificación</th><th>Última vez</th></tr></thead><tbody>';
            foreach ($ia7 as $clave_ia => $n_ia) {
                if (!isset($reg_ia[$clave_ia])) { continue; }
                $info_ia = $reg_ia[$clave_ia];
                $g_ia = (array) ($d['ia'][$clave_ia] ?? array());
                $ver_ia = self::estado_verificacion((string) ($g_ia['ip'] ?? ''), (string) $info_ia['rdns']);
                $ver_txt = $ver_ia === 'si' ? '✅ Verificado' : ($ver_ia === 'no' ? '🎭 No verificado: posible impostor' : '—');
                echo '<tr' . ($ver_ia === 'no' ? ' style="background:#fdf6e0;"' : '') . '><td>' . esc_html((string) $info_ia['nombre']) . '</td>'
                    . '<td>' . esc_html((string) $info_ia['empresa']) . '</td>'
                    . '<td>' . esc_html((string) ($prop_txt[$info_ia['proposito']] ?? $info_ia['proposito'])) . '</td>'
                    . '<td><strong>' . esc_html((string) $n_ia) . '</strong></td>'
                    . '<td>' . esc_html($ver_txt) . '</td>'
                    . '<td>' . esc_html(!empty($g_ia['ultima']) ? date_i18n('Y-m-d H:i', (int) $g_ia['ultima']) : '') . '</td></tr>';
            }
            echo '</tbody></table>'
                . '<p style="color:#666;">El nombre lo puede decir cualquiera: la verificación comprueba que la IP del bot cuelga del dominio oficial de su casa (DNS inverso). '
                . '«A petición de un usuario» es la visita más valiosa: alguien le pidió a esa IA una página tuya. '
                . 'Los de «búsqueda» alimentan las respuestas que esa IA da sobre ti; los de «entrenamiento», sus modelos.</p>';
        }

        // ---- Detalle completo: Pro ----
        echo '<h3>📊 Detalle completo ' . ($pro ? '' : '🔒 <span style="color:#666;">(Pro)</span>') . '</h3>';
        if (!$pro) {
            echo '<p style="color:#666;">Con el plan Pro este bloque abre el historial de <strong>30 días</strong> día a día, '
                . 'el detalle por IP de sospechosos y malos probados, la evolución de las páginas de tus clientes reales y qué páginas leen los bots de IA. '
                . 'El resumen de arriba — personas hoy y en 7 días, el reparto y los bots con veredicto — es y seguirá siendo gratis.</p>';
        } else {
            echo '<h4>Historial de 30 días</h4>'
                . '<table class="widefat striped" style="max-width:680px;"><thead><tr><th>Día</th><th>Personas</th><th>Buenos</th><th>Sospechosos</th><th>Malos probados</th></tr></thead><tbody>';
            for ($i = 0; $i < 30; $i++) {
                $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
                $dd = (array) ($d['dias'][$f] ?? array());
                echo '<tr><td>' . esc_html($f) . '</td><td>' . esc_html((string) (int) ($dd['persona'] ?? 0)) . '</td>'
                    . '<td>' . esc_html((string) (int) ($dd['bueno'] ?? 0)) . '</td><td>' . esc_html((string) (int) ($dd['sospechoso'] ?? 0)) . '</td>'
                    . '<td>' . esc_html((string) (int) ($dd['malo'] ?? 0)) . '</td></tr>';
            }
            echo '</tbody></table>';
            $ips = array_filter((array) ($d['bots'] ?? array()), function ($b) { return ($b['clase'] ?? '') !== 'bueno' && !empty($b['ip']); });
            uasort($ips, function ($a, $b) { return (int) ($b['visitas'] ?? 0) <=> (int) ($a['visitas'] ?? 0); });
            echo '<h4>Detalle por IP (sospechosos y malos probados)</h4>';
            if (!$ips) {
                echo '<p>Sin IPs sospechosas contadas.</p>';
            } else {
                echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>IP</th><th>Se presenta como</th><th>Veredicto</th><th>Visitas</th><th>Última vez</th></tr></thead><tbody>';
                foreach ($ips as $b) {
                    $clase = (string) ($b['clase'] ?? 'sospechoso');
                    echo '<tr' . ($clase === 'malo' ? ' style="background:#fdecec;"' : '') . '><td>' . esc_html((string) $b['ip']) . '</td>'
                        . '<td>' . esc_html((string) ($b['nombre'] ?? '?')) . '</td>'
                        . '<td>' . esc_html($clase === 'malo' ? '🔴 MALO PROBADO' : '🟡 Sospechoso') . '</td>'
                        . '<td><strong>' . esc_html((string) ($b['visitas'] ?? 0)) . '</strong></td>'
                        . '<td>' . esc_html(!empty($b['ultima']) ? date_i18n('Y-m-d H:i', (int) $b['ultima']) : '') . '</td></tr>';
                }
                echo '</tbody></table>';
            }
            $top = self::top_paginas($d, 7, 10);
            echo '<h4>Páginas de clientes reales: evolución (7 días)</h4>';
            if (!$top) {
                echo '<p>Sin páginas contadas todavía.</p>';
            } else {
                echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>Página</th><th>Total</th>';
                for ($i = 6; $i >= 0; $i--) {
                    echo '<th>' . esc_html(gmdate('m-d', time() - $i * DAY_IN_SECONDS)) . '</th>';
                }
                echo '</tr></thead><tbody>';
                foreach ($top as $ruta => $n) {
                    echo '<tr><td>' . esc_html($ruta) . '</td><td><strong>' . esc_html((string) $n) . '</strong></td>';
                    for ($i = 6; $i >= 0; $i--) {
                        $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
                        echo '<td>' . esc_html((string) (int) ($d['dias'][$f]['paginas'][$ruta] ?? 0)) . '</td>';
                    }
                    echo '</tr>';
                }
                echo '</tbody></table>';
            }
            $ia_pag = array();
            for ($i = 0; $i < 7; $i++) {
                $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
                foreach ((array) ($d['dias'][$f]['ia_pag'] ?? array()) as $k => $n) { $ia_pag[$k] = (int) ($ia_pag[$k] ?? 0) + (int) $n; }
            }
            arsort($ia_pag);
            $ia_pag = array_slice($ia_pag, 0, 10, true);
            echo '<h4>Qué leen las IA (7 días)</h4>';
            if (!$ia_pag) {
                echo '<p>Ningún bot de IA ha leído páginas todavía.</p>';
            } else {
                echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>Bot</th><th>Página</th><th>Lecturas</th></tr></thead><tbody>';
                foreach ($ia_pag as $k => $n) {
                    $partes = explode('|', (string) $k, 2);
                    $bn = $reg_ia[$partes[0]]['nombre'] ?? $partes[0];
                    echo '<tr><td>' . esc_html((string) $bn) . '</td><td>' . esc_html((string) ($partes[1] ?? '')) . '</td><td><strong>' . esc_html((string) $n) . '</strong></td></tr>';
                }
                echo '</tbody></table>';
            }
        }
        echo '</div>';
    }
}
