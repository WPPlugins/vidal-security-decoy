<?php
/**
 * Vidal Security Decoy — «Tráfico» (0.4.5; incrementos 0.4.7; bots de IA 0.6.0).
 *
 * El señuelo ya sabía quién ataca; ahora el panel responde también a
 * la pregunta que el dueño hace de verdad: «¿cuántas personas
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
 *
 * 0.6.7 — el titular cuenta PERSONAS, no páginas: «Personas
 * verificadas» son los visitantes distintos del día cuyo navegador
 * ejecutó la señal JavaScript del propio plugin (una baliza mínima,
 * sin servicios externos, con token de un solo uso atado a una
 * ventana de 10 minutos); los distintos sin señal quedan «Sin
 * confirmar» y las páginas vistas pasan a dato secundario. Los
 * hashes siguen viviendo 48 horas: al salir de esa ventana se
 * congela solo su CONTEO (unicos_n / verif_n), nunca el hash.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Trafico
{
    const FICHERO    = 'trafico.json';
    const DELTA      = 'trafico-delta.jsonl';
    const BALIZA_FICHERO = 'baliza.json'; // tokens de la señal JS ya gastados
    const BALIZA_VENTANA = 600;           // ventana del token de la baliza (s)
    const BALIZA_MAX = 4000;              // tokens gastados guardados como mucho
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

    /** ¿La IP cae dentro del rango CIDR dado? (función pura, IPv4 e IPv6) */
    public static function ip_en_rango($ip, $base, $bits)
    {
        $a = @inet_pton((string) $ip);
        $b = @inet_pton((string) $base);
        if ($a === false || $b === false || strlen($a) !== strlen($b)) {
            return false;
        }
        $bytes = intdiv((int) $bits, 8);
        $resto = (int) $bits % 8;
        if ($bytes > 0 && substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
            return false;
        }
        if ($resto === 0) {
            return true;
        }
        $mascara = (0xFF << (8 - $resto)) & 0xFF;
        return (ord($a[$bytes]) & $mascara) === (ord($b[$bytes]) & $mascara);
    }

    /**
     * Operador conocido por la IP de origen, diga lo que diga el
     * user-agent: los rangos de rastreo que Meta y Google publican
     * para sus robots. Una petición HTTP real no puede falsear su
     * IP de origen (la conexión TCP no se completaría), así que el
     * rango identifica la infraestructura. Sin DNS: es aritmética
     * pura y corre en la visita sin coste. Devuelve el nombre
     * visible o '' si la IP no es de un operador conocido.
     */
    public static function operador_por_ip($ip)
    {
        $ip = trim((string) $ip);
        if ($ip === '') {
            return '';
        }
        // Meta/Facebook: bloque IPv6 de sus rastreadores (2a03:2880::/32).
        if (self::ip_en_rango($ip, '2a03:2880::', 32)) {
            return 'Facebook (Meta)';
        }
        // Google: rangos publicados de sus rastreadores.
        $rangos_google = array(
            array('66.249.0.0', 16),
            array('64.233.160.0', 19),
            array('72.14.192.0', 18),
            array('74.125.0.0', 16),
            array('209.85.128.0', 17),
            array('216.239.32.0', 19),
            array('2001:4860::', 32),
        );
        foreach ($rangos_google as $r) {
            if (self::ip_en_rango($ip, $r[0], $r[1])) {
                return 'Googlebot';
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
    public static function clasificar($ua, $marcada, $ip = '')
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
        $operador = self::operador_por_ip($ip);
        if ($operador !== '') {
            return array('bueno', $operador);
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
    // Impostores y políticas por categoría (0.6.13)
    //
    // Decir «soy Googlebot» es gratis: cualquiera escribe el
    // user-agent que quiera. La verificación (DNS inverso contra el
    // dominio oficial, o los rangos de IP que Google y Meta publican)
    // separa al bot de verdad del disfrazado. Hasta la 0.6.12 el que
    // no pasaba solo recibía la etiqueta «🎭 posible impostor» en el
    // panel; desde la 0.6.13 la etiqueta TIENE CONSECUENCIA, según la
    // política que el dueño elija por categoría:
    //   permitir — se cuenta como el bot que dice ser (la etiqueta
    //              queda registrada igual, una vez por hora e IP).
    //   observar — se cuenta y se anota el evento, sin tocar nada.
    //   bloquear — la respuesta a su visita es un 403; y si es un
    //              impostor, además su IP queda MARCADA (24 h): de ahí
    //              en adelante la trampa lo trata como a cualquier IP
    //              condenada (espejismo al probar el login y, con el
    //              Modo Escudo activo, bloqueo real en el login).
    // Por defecto los impostores van a «bloquear» — la política más
    // restrictiva que el plugin puede aplicar — y las demás
    // categorías a «permitir», como se comportaba el plugin.
    // ---------------------------------------------------------------

    /**
     * Rastreadores clásicos verificables: patrón en el UA => nombre,
     * operador por rangos de IP ('' si no publica rangos) y sufijos
     * del DNS inverso oficial. Solo figuran los que publican una
     * forma de verificarlos; el resto no puede ser «impostor»
     * probado, solo bot no identificado.
     */
    private static function reclamados_clasicos()
    {
        return array(
            'googlebot'             => array('nombre' => 'Googlebot', 'operador' => 'Googlebot', 'sufijos' => array('googlebot.com', 'google.com')),
            'google-inspectiontool' => array('nombre' => 'Google Inspection Tool', 'operador' => 'Googlebot', 'sufijos' => array('googlebot.com', 'google.com')),
            'adsbot-google'         => array('nombre' => 'Google AdsBot', 'operador' => 'Googlebot', 'sufijos' => array('googlebot.com', 'google.com')),
            'bingbot'               => array('nombre' => 'Bingbot', 'operador' => '', 'sufijos' => array('search.msn.com')),
            'duckduckbot'           => array('nombre' => 'DuckDuckBot', 'operador' => '', 'sufijos' => array('duckduckgo.com')),
            'yandex'                => array('nombre' => 'YandexBot', 'operador' => '', 'sufijos' => array('yandex.ru', 'yandex.com', 'yandex.net')),
            'baiduspider'           => array('nombre' => 'Baiduspider', 'operador' => '', 'sufijos' => array('baidu.com')),
            'applebot'              => array('nombre' => 'Applebot', 'operador' => '', 'sufijos' => array('apple.com')),
            'facebookexternalhit'   => array('nombre' => 'Facebook', 'operador' => 'Facebook (Meta)', 'sufijos' => array('facebook.com')),
            'facebookcatalog'       => array('nombre' => 'Facebook Catalog', 'operador' => 'Facebook (Meta)', 'sufijos' => array('facebook.com')),
            'twitterbot'            => array('nombre' => 'Twitterbot', 'operador' => '', 'sufijos' => array('twitter.com')),
            'linkedinbot'           => array('nombre' => 'LinkedInBot', 'operador' => '', 'sufijos' => array('linkedin.com')),
            'slurp'                 => array('nombre' => 'Yahoo Slurp', 'operador' => '', 'sufijos' => array('yahoo.com')),
            'petalbot'              => array('nombre' => 'PetalBot', 'operador' => '', 'sufijos' => array('petalsearch.com')),
            'semrushbot'            => array('nombre' => 'SemrushBot', 'operador' => '', 'sufijos' => array('semrush.com')),
            'ahrefsbot'             => array('nombre' => 'AhrefsBot', 'operador' => '', 'sufijos' => array('ahrefs.com')),
        );
    }

    /**
     * ¿El UA reclama ser un bot conocido y verificable (de IA o
     * clásico)? Devuelve nombre/operador/sufijos, o null si no
     * reclama ninguno o el que reclama no publica verificación.
     */
    public static function detectar_reclamado($ua)
    {
        $ia = self::detectar_ia($ua);
        if ($ia && (string) $ia['rdns'] !== '') {
            return array(
                'nombre'   => (string) $ia['nombre'],
                'operador' => ((string) $ia['empresa'] === 'Meta') ? 'Facebook (Meta)' : '',
                'sufijos'  => array((string) $ia['rdns']),
            );
        }
        $lower = strtolower(is_string($ua) ? $ua : '');
        if ($lower === '') {
            return null;
        }
        foreach (self::reclamados_clasicos() as $patron => $info) {
            if (strpos($lower, $patron) !== false) {
                return $info;
            }
        }
        return null;
    }

    /**
     * Veredicto de verificación de un bot reclamado: 'si' (la IP es
     * de su casa: rango publicado o DNS inverso oficial), 'no' (dice
     * serlo y la IP no lo respalda) o 'na' (no reclama bot
     * verificable, o no hay IP que comprobar).
     */
    public static function verificacion_reclamado($ua, $ip)
    {
        $rec = self::detectar_reclamado($ua);
        if (!$rec || (string) $ip === '') {
            return 'na';
        }
        $operador = self::operador_por_ip($ip);
        if ($operador !== '' && $rec['operador'] !== '' && $operador === $rec['operador']) {
            return 'si';
        }
        foreach ($rec['sufijos'] as $suf) {
            if (self::estado_verificacion($ip, $suf) === 'si') {
                return 'si';
            }
        }
        return 'no';
    }

    /** Impostor probado: reclama un bot verificable y no lo es. */
    public static function es_impostor($ua, $ip)
    {
        return self::verificacion_reclamado($ua, $ip) === 'no';
    }

    /** Las cinco categorías con política propia en el panel. */
    public static function categorias()
    {
        return array('buscadores', 'ia', 'sociales', 'otros', 'impostores');
    }

    /** Políticas por categoría, con los valores por defecto de la casa. */
    public static function politicas()
    {
        $def = array(
            'buscadores' => 'permitir',
            'ia'         => 'permitir',
            'sociales'   => 'permitir',
            'otros'      => 'permitir',
            'impostores' => 'bloquear',
        );
        $g = get_option('vidasede_politicas_bots', array());
        if (!is_array($g)) {
            $g = array();
        }
        $out = array();
        foreach ($def as $k => $v) {
            $val = isset($g[$k]) ? (string) $g[$k] : $v;
            $out[$k] = in_array($val, array('permitir', 'observar', 'bloquear'), true) ? $val : $v;
        }
        return $out;
    }

    public static function politica($categoria)
    {
        $p = self::politicas();
        return $p[$categoria] ?? 'permitir';
    }

    /**
     * La categoría de un bot ya clasificado: impostores primero (la
     * mentira manda sobre la familia que reclama), después redes
     * sociales, bots de IA y buscadores; el resto de bots y
     * herramientas cae en «otros». Las personas no tienen categoría:
     * las políticas jamás se aplican a un visitante probable persona.
     */
    public static function categoria_bot($ua, $ip, $ia = null)
    {
        if (self::es_impostor($ua, $ip)) {
            return 'impostores';
        }
        $lower = strtolower(is_string($ua) ? $ua : '');
        foreach (array('facebookexternalhit', 'facebookcatalog', 'twitterbot', 'linkedinbot', 'whatsapp', 'telegrambot', 'meta-externalfetcher') as $p) {
            if (strpos($lower, $p) !== false) {
                return 'sociales';
            }
        }
        if ($ia) {
            return 'ia';
        }
        foreach (array('googlebot', 'google-inspectiontool', 'adsbot-google', 'bingbot', 'duckduckbot', 'yandex', 'baiduspider', 'applebot', 'slurp', 'petalbot', 'semrushbot', 'ahrefsbot', 'mj12bot', 'dotbot') as $p) {
            if (strpos($lower, $p) !== false) {
                return 'buscadores';
            }
        }
        return 'otros';
    }

    /** El evento «impostor», como mucho una vez por hora e IP. */
    private static function registrar_impostor($ip, $ua)
    {
        $k = 'vidasede_imp_' . md5($ip);
        if (get_transient($k)) {
            return;
        }
        set_transient($k, 1, HOUR_IN_SECONDS);
        $rec = self::detectar_reclamado($ua);
        VIDASEDE_Store::registrar('impostor', array('detalle' => $rec ? (string) $rec['nombre'] : ''));
    }

    /** El evento de «categoría observada», como mucho una vez por hora, categoría e IP. */
    private static function registrar_observado($categoria, $ip)
    {
        $k = 'vidasede_obs_' . md5($categoria . '|' . $ip);
        if (get_transient($k)) {
            return;
        }
        set_transient($k, 1, HOUR_IN_SECONDS);
        VIDASEDE_Store::registrar('bot_observado', array('detalle' => $categoria));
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
        list($clase, $nombre) = self::clasificar($ua, $marcada, $ip);
        $ia = self::detectar_ia($ua);
        // Políticas por categoría e impostores (0.6.13): solo bots,
        // nunca personas probables, nunca IPs de la lista blanca.
        $bloquear = false;
        if ($clase !== 'persona' && $ip !== '' && !VIDASEDE_Store::en_blanca($ip)) {
            $categoria = self::categoria_bot($ua, $ip, $ia);
            $pol = self::politica($categoria);
            if ($categoria === 'impostores') {
                self::registrar_impostor($ip, $ua);
                if ($pol === 'bloquear') {
                    if (!$marcada) {
                        VIDASEDE_Store::marcar($ip, 24);
                        VIDASEDE_Store::registrar('ip_marcada', array('detalle' => 'impostor'));
                        $marcada = true;
                    }
                    // Ya marcada, su clase pasa a ser la de la
                    // evidencia: malo probado, diga lo que diga el UA.
                    $clase = 'malo';
                    $bloquear = true;
                }
            } elseif ($pol === 'bloquear') {
                $bloquear = true;
            } elseif ($pol === 'observar') {
                self::registrar_observado($categoria, $ip);
            }
        }
        self::anotar($clase, $nombre, $ip, $ruta, $ua, $ia ? (string) $ia['clave'] : '');
        if ($bloquear) {
            // La visita ya quedó contada; la respuesta es un 403
            // seco, sin anunciar qué regla lo paró.
            status_header(403);
            header('X-Robots-Tag: noindex, nofollow, noarchive');
            echo '403 Forbidden';
            exit;
        }
    }

    // ---------------------------------------------------------------
    // Señal JavaScript (0.6.7): la baliza que separa al navegador
    // real del disfrazado. El script es del propio plugin, sin
    // servicios externos; llama a una dirección del propio sitio
    // con un token firmado de un solo uso (ventana de 10 minutos,
    // atado a la semilla de la instalación). El endpoint deriva el
    // hash del visitante de SU propia petición (misma IP y mismo
    // user-agent que la visita), así una página cacheada con un
    // token ajeno no marca a nadie equivocado: marca, como mucho,
    // a quien de verdad ejecuta el script.
    // ---------------------------------------------------------------

    /** Token de baliza para la ventana actual: w<ventana>.<azar>.<firma>. */
    private static function token_baliza()
    {
        $w = intdiv(time(), self::BALIZA_VENTANA);
        try {
            $r = bin2hex(random_bytes(8));
        } catch (Exception $e) {
            $r = substr(hash('sha256', uniqid('', true)), 0, 16);
        }
        $mac = substr(hash_hmac('sha256', 'baliza|' . $w . '|' . $r, VIDASEDE_Store::semilla()), 0, 16);
        return 'w' . $w . '.' . $r . '.' . $mac;
    }

    /** ¿Token bien firmado y dentro de su ventana (la actual o la anterior)? */
    private static function baliza_token_valido($token)
    {
        if (!is_string($token) || !preg_match('/^w(\d+)\.([0-9a-f]{16})\.([0-9a-f]{16})$/', $token, $m)) {
            return false;
        }
        $w = (int) $m[1];
        $actual = intdiv(time(), self::BALIZA_VENTANA);
        if ($w !== $actual && $w !== $actual - 1) {
            return false;
        }
        $mac = substr(hash_hmac('sha256', 'baliza|' . $w . '|' . $m[2], VIDASEDE_Store::semilla()), 0, 16);
        return hash_equals($mac, $m[3]);
    }

    /**
     * Gasta un token para un visitante: true solo la primera vez.
     * Los gastados viven en su propio fichero protegido, podados
     * por edad (nunca antes de que su ventana deje de valer).
     */
    private static function baliza_gastar($token, $hash)
    {
        $clave = hash('sha256', $token . '|' . $hash);
        $gastado = false;
        VIDASEDE_Store::transaccion('baliza', function ($dir) use ($clave, &$gastado) {
            $f = $dir . '/' . self::BALIZA_FICHERO;
            $d = VIDASEDE_Store::leer_json($f);
            if (!is_array($d) || !isset($d['g']) || !is_array($d['g'])) {
                $d = array('g' => array());
            }
            $limite = time() - 2 * self::BALIZA_VENTANA - 60;
            foreach ($d['g'] as $k => $ts) {
                if ((int) $ts < $limite) {
                    unset($d['g'][$k]);
                }
            }
            if (isset($d['g'][$clave])) {
                VIDASEDE_Store::escribir_json($f, $d);
                return;
            }
            $d['g'][$clave] = time();
            if (count($d['g']) > self::BALIZA_MAX) {
                asort($d['g']);
                $d['g'] = array_slice($d['g'], -self::BALIZA_MAX, null, true);
            }
            VIDASEDE_Store::escribir_json($f, $d);
            $gastado = true;
        });
        return $gastado;
    }

    /**
     * Sirve la baliza en el frontal público, solo a quien la visita
     * clasifica como persona probable (las mismas exclusiones que
     * contar_visita: ni panel, ni conectados, ni feeds ni assets).
     */
    public static function gancho_baliza_script()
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
            return;
        }
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 300) : '';
        $ip = VIDASEDE_Store::ip();
        $marcada = $ip !== '' && VIDASEDE_Store::esta_marcada($ip);
        list($clase) = self::clasificar($ua, $marcada, $ip);
        if ($clase !== 'persona') {
            return;
        }
        $url = plugins_url('assets/baliza.js', dirname(__DIR__) . '/vidal-security-decoy.php');
        wp_enqueue_script('vidasede-baliza', $url, array(), VIDASEDE_VERSION, true);
        $destino = add_query_arg('vidasede_baliza', self::token_baliza(), home_url('/'));
        wp_add_inline_script('vidasede-baliza', 'window.vidasedeBaliza={u:' . wp_json_encode($destino) . '};', 'before');
    }

    /**
     * El endpoint de la baliza (init): si la petición trae el
     * parámetro, se atiende y se sale — 204 si marcó, 403 si el
     * token no vale o ya se gastó. Sin parámetro, no es para él.
     */
    public static function atender_baliza()
    {
        if (!isset($_GET['vidasede_baliza'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public beacon endpoint: authenticity comes from the signed one-time token, verified below; there is no session or state-changing admin action.
            return;
        }
        $token = isset($_GET['vidasede_baliza']) ? sanitize_text_field(wp_unslash($_GET['vidasede_baliza'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Same signed-token endpoint as above.
        $ok = false;
        if (self::baliza_token_valido($token)) {
            $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 300) : '';
            $ip = VIDASEDE_Store::ip();
            $marcada = $ip !== '' && VIDASEDE_Store::esta_marcada($ip);
            list($clase) = self::clasificar($ua, $marcada, $ip);
            if ($clase === 'persona' && $ip !== '') {
                $hash = self::hash_visitante($ip, $ua);
                if (self::baliza_gastar($token, $hash)) {
                    self::marcar_js($hash);
                    $ok = true;
                }
            }
        }
        status_header($ok ? 204 : 403);
        exit;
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
        self::anexar($ev);
    }

    /**
     * Marca «con señal JS» el hash de un visitante (0.6.7): la baliza
     * de su navegador llegó con un token válido. Es otro incremento
     * del mismo fichero; al consolidar solo marca si ese hash ya
     * contó como persona ese día (verificadas ⊆ distintos, siempre).
     */
    public static function marcar_js($hash)
    {
        if (!is_string($hash) || $hash === '') {
            return;
        }
        self::anexar(array(
            'd' => gmdate('Y-m-d'),
            't' => time(),
            'c' => 'js',
            'h' => $hash,
        ));
    }

    /** Anexa un incremento al fichero delta, cifrado y con su bloqueo. */
    private static function anexar(array $ev)
    {
        $dir = VIDASEDE_Store::dir();
        if (!$dir) {
            return;
        }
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
        // Señal JS (0.6.7): no suma visitas; marca el hash como
        // verificado SOLO si ya contó como persona ese día.
        if ((string) ($ev['c'] ?? '') === 'js') {
            $dia_ev = (string) ($ev['d'] ?? gmdate('Y-m-d'));
            if (!isset($d['dias'][$dia_ev]) || !is_array($d['dias'][$dia_ev])) {
                $d['dias'][$dia_ev] = array('persona' => 0, 'bueno' => 0, 'sospechoso' => 0, 'malo' => 0,
                    'paginas' => array(), 'unicos' => array(), 'unicos_js' => array());
            }
            $hash = (string) ($ev['h'] ?? '');
            if ($hash !== '' && isset($d['dias'][$dia_ev]['unicos'][$hash])) {
                if (!isset($d['dias'][$dia_ev]['unicos_js']) || !is_array($d['dias'][$dia_ev]['unicos_js'])) {
                    $d['dias'][$dia_ev]['unicos_js'] = array();
                }
                $d['dias'][$dia_ev]['unicos_js'][$hash] = 1;
            }
            return;
        }
        $clase = (string) ($ev['c'] ?? '');
        if (!in_array($clase, array('persona', 'bueno', 'sospechoso', 'malo'), true)) {
            return;
        }
        $dia_ev = (string) ($ev['d'] ?? gmdate('Y-m-d'));
        if (!isset($d['dias'][$dia_ev]) || !is_array($d['dias'][$dia_ev])) {
            $d['dias'][$dia_ev] = array('persona' => 0, 'bueno' => 0, 'sospechoso' => 0, 'malo' => 0,
                'paginas' => array(), 'unicos' => array(), 'unicos_js' => array());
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
                // Los hashes solo viven 48 h. Antes de vaciarlos se
                // congela su CONTEO (0.6.7): un número por día, sin
                // ningún hash, para que el titular de 7 días siga
                // contando personas distintas y no páginas.
                if (!isset($d['dias'][$f]['unicos_n'])) {
                    $d['dias'][$f]['unicos_n'] = count((array) ($d['dias'][$f]['unicos'] ?? array()));
                }
                if (!isset($d['dias'][$f]['verif_n'])) {
                    $d['dias'][$f]['verif_n'] = count((array) ($d['dias'][$f]['unicos_js'] ?? array()));
                }
                $d['dias'][$f]['unicos'] = array(); // Los hashes solo viven 48 h.
                $d['dias'][$f]['unicos_js'] = array();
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
        if (!get_option('vidasede_reclasif_0611')) {
            // Una sola vez: lo guardado antes del clasificador por
            // rangos (0.6.10) se pone al dia en la primera lectura.
            self::reclasificar_guardados();
            update_option('vidasede_reclasif_0611', 1, false);
        }
        return self::leer_crudo($dir);
    }

    /**
     * Reclasificación de lo ya guardado (0.6.11): cada entrada
     * sospechosa cuya IP cae en los rangos publicados de Meta o de
     * Google pasa al agregado «bueno» de su operador, con sus
     * visitas y su última vez. Con las mismas reglas del clasificador
     * en vivo: las herramientas (sqlmap y compañía) y los «sin
     * user-agent» se quedan sospechosos aunque vengan de esas IPs, y
     * las entradas marcadas (malo probado) no se tocan jamás — la
     * evidencia manda. Los totales por día son historia ya contada
     * y no se reescriben: envejecen solos con la poda de 35 días.
     * Devuelve cuántas entradas se movieron.
     */
    public static function reclasificar_guardados()
    {
        $dir = VIDASEDE_Store::dir();
        if (!$dir) {
            return 0;
        }
        $movidas = 0;
        VIDASEDE_Store::transaccion('trafico', function ($dir) use (&$movidas) {
            $d = self::leer_crudo($dir);
            $herramientas = self::herramientas();
            $cambios = false;
            foreach (array_keys((array) ($d['bots'] ?? array())) as $clave) {
                if (strpos((string) $clave, 's:') !== 0) {
                    continue;
                }
                $b = (array) $d['bots'][$clave];
                $nombre = (string) ($b['nombre'] ?? '');
                if ($nombre === 'Sin user-agent' || in_array($nombre, $herramientas, true)) {
                    continue;
                }
                $operador = self::operador_por_ip((string) ($b['ip'] ?? ''));
                if ($operador === '') {
                    continue;
                }
                $destino = 'b:' . strtolower($operador);
                if (!isset($d['bots'][$destino]) || !is_array($d['bots'][$destino])) {
                    $d['bots'][$destino] = array('nombre' => $operador, 'clase' => 'bueno',
                        'visitas' => 0, 'ultima' => 0, 'ip' => '');
                }
                $d['bots'][$destino]['visitas'] = (int) $d['bots'][$destino]['visitas'] + (int) ($b['visitas'] ?? 0);
                $d['bots'][$destino]['ultima'] = max((int) $d['bots'][$destino]['ultima'], (int) ($b['ultima'] ?? 0));
                unset($d['bots'][$clave]);
                $movidas++;
                $cambios = true;
            }
            if ($cambios) {
                VIDASEDE_Store::escribir_json($dir . '/' . self::FICHERO, $d);
            }
        });
        return $movidas;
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

    /**
     * Visitantes DISTINTOS de un día (0.6.7): el conjunto de hashes
     * mientras vive (hoy y ayer) o su conteo congelado al podar.
     * Los días anteriores a la 0.6.7 sin conjunto ni conteo dan 0:
     * no se inventa lo que no se midió.
     */
    public static function unicos_dia(array $d, $fecha)
    {
        $dia = (array) ($d['dias'][$fecha] ?? array());
        if (isset($dia['unicos_n'])) {
            return (int) $dia['unicos_n'];
        }
        return count((array) ($dia['unicos'] ?? array()));
    }

    /** Distintos de un día cuyo navegador ejecutó la señal JS (0.6.7). */
    public static function verif_dia(array $d, $fecha)
    {
        $dia = (array) ($d['dias'][$fecha] ?? array());
        if (isset($dia['verif_n'])) {
            return (int) $dia['verif_n'];
        }
        return count((array) ($dia['unicos_js'] ?? array()));
    }

    /** Suma de distintos por día en los últimos N días (como «vuelven», por día). */
    public static function unicos_rango(array $d, $dias_atras)
    {
        $n = 0;
        for ($i = 0; $i < $dias_atras; $i++) {
            $n += self::unicos_dia($d, gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS));
        }
        return $n;
    }

    /** Suma de verificados por día en los últimos N días. */
    public static function verif_rango(array $d, $dias_atras)
    {
        $n = 0;
        for ($i = 0; $i < $dias_atras; $i++) {
            $n += self::verif_dia($d, gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS));
        }
        return $n;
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

    /**
     * Datos comunes de las vistas de tráfico (0.6.5): el mismo
     * agregado de siempre, calculado una vez por método público.
     */
    private static function datos_vistas()
    {
        $d = self::datos();
        $hoy_f = gmdate('Y-m-d');
        $hoy = (array) ($d['dias'][$hoy_f] ?? array());
        $t7 = self::totales($d, 7);
        return array(
            'd'            => $d,
            'hoy'          => $hoy,
            'personas_hoy' => (int) ($hoy['persona'] ?? 0),
            'unicos_hoy'   => self::unicos_dia($d, $hoy_f),
            'verif_hoy'    => self::verif_dia($d, $hoy_f),
            'unicos_7'     => self::unicos_rango($d, 7),
            'verif_7'      => self::verif_rango($d, 7),
            't7'           => $t7,
            'total7'       => $t7['persona'] + $t7['bueno'] + $t7['sospechoso'] + $t7['malo'],
            'pro'          => self::es_pro(),
        );
    }

    /**
     * El titular del tráfico (0.6.7), compartido por la vista Panel
     * y la vista Tráfico: personas verificadas como número grande,
     * sin confirmar como línea secundaria y páginas vistas aparte.
     */
    private static function titular_html(array $v)
    {
        $sin_hoy = max(0, $v['unicos_hoy'] - $v['verif_hoy']);
        $sin_7 = max(0, $v['unicos_7'] - $v['verif_7']);
        return '<div class="vsd-metrics" aria-label="Resumen de tráfico de hoy">'
            . '<div class="vsd-metric"><span>Navegadores con señal JS hoy</span><strong>' . esc_html((string) $v['verif_hoy']) . '</strong></div>'
            . '<div class="vsd-metric"><span>Visitantes sin confirmar hoy</span><strong>' . esc_html((string) $sin_hoy) . '</strong></div>'
            . '<div class="vsd-metric"><span>Páginas vistas probables hoy</span><strong>' . esc_html((string) $v['personas_hoy']) . '</strong></div>'
            . '<div class="vsd-metric"><span>Visitantes que vuelven hoy</span><strong>' . esc_html((string) self::vuelven_hoy($v['d'])) . '</strong></div>'
            . '</div>'
            . '<p><strong>Últimos 7 días:</strong> navegadores con señal JS: <strong>' . esc_html((string) $v['verif_7']) . '</strong>'
            . ' · sin confirmar: <strong>' . esc_html((string) $sin_7) . '</strong>'
            . ' · páginas vistas probables: <strong>' . esc_html((string) $v['t7']['persona']) . '</strong></p>'
            . '<p class="vsd-note">La señal JavaScript confirma una respuesta del navegador, <strong>no la identidad humana</strong> del visitante. '
            . 'Los visitantes distintos son estimaciones anónimas; las páginas vistas y las solicitudes de bots se muestran por separado. '
            . 'La categoría «sospechoso» no prueba que exista un ataque. Un rastreador legítimo todavía no reconocido puede aparecer en esa categoría.</p>';
    }

    /**
     * Titular de tráfico para la vista Panel (0.6.5): los números
     * grandes y el reparto, sin las tablas de detalle.
     */
    public static function bloque_titulares()
    {
        $v = self::datos_vistas();
        $d = $v['d'];
        $personas_hoy = $v['personas_hoy'];
        $t7 = $v['t7'];
        $total7 = $v['total7'];
        echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">Tráfico — personas probables y bots</h2>';
        if ($total7 === 0 && $personas_hoy === 0) {
            echo '<p>Todavía no hay visitas contadas: el conteo empieza con las próximas cargas de página del sitio. '
                . 'Solo se cuentan visitas del frontal público (ni el panel, ni usuarios conectados, ni las páginas del propio señuelo).</p>';
        } else {
            echo self::titular_html($v) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built only from escaped counts and fixed strings.
                . '<div class="vsd-bars"><h3 style="margin-bottom:4px;">Reparto de solicitudes de los últimos 7 días (' . esc_html((string) $total7) . ' visitas)</h3>'
                . wp_kses_post(self::barra('🟢 Visitas de personas probables', $t7['persona'], $total7, '#008a20'))
                . wp_kses_post(self::barra('🔵 Bots buenos (rastreadores)', $t7['bueno'], $total7, '#2271b1'))
                . wp_kses_post(self::barra('🟡 Bots sospechosos', $t7['sospechoso'], $total7, '#dba617'))
                . wp_kses_post(self::barra('🔴 Bots malos probados', $t7['malo'], $total7, '#b32d2e')) . '</div>';
        }
        echo '<p style="margin:12px 0 0;"><a class="button" href="' . esc_url(admin_url('admin.php?page=vidal-security-decoy&vista=trafico')) . '">Ver el tráfico completo</a></p>';
        echo '</div>';
    }

    /**
     * Vista Tráfico (0.6.5): la sección completa de «Tráfico»
     * con sus tablas y el detalle Pro (sin la sección de bots de
     * IA, que vive en su propia vista).
     */
    public static function bloque_trafico()
    {
        $v = self::datos_vistas();
        $d = $v['d'];
        $hoy = $v['hoy'];
        $personas_hoy = $v['personas_hoy'];
        $t7 = $v['t7'];
        $total7 = $v['total7'];
        $pro = $v['pro'];
        $vista = isset($_GET['vidasede_vista']) ? sanitize_key(wp_unslash($_GET['vidasede_vista'])) : 'resumen';
        if (!in_array($vista, array('resumen', 'personas', 'bots'), true)) {
            $vista = 'resumen';
        }
        $base = admin_url('admin.php?page=vidal-security-decoy&vista=trafico');
        echo '<div class="card" id="trafico" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">Tráfico — personas probables y bots</h2>';
        if ($total7 === 0 && $personas_hoy === 0) {
            echo '<p>Todavía no hay visitas contadas: el conteo empieza con las próximas cargas de página del sitio. '
                . 'Solo se cuentan visitas del frontal público (ni el panel, ni usuarios conectados, ni las páginas del propio señuelo).</p>';
        } else {
            echo self::titular_html($v) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built only from escaped counts and fixed strings.
                . '<div class="vsd-bars"><h3 style="margin-bottom:4px;">Reparto de solicitudes de los últimos 7 días (' . esc_html((string) $total7) . ' visitas)</h3>'
                . wp_kses_post(self::barra('🟢 Visitas de personas probables', $t7['persona'], $total7, '#008a20'))
                . wp_kses_post(self::barra('🔵 Bots buenos (rastreadores)', $t7['bueno'], $total7, '#2271b1'))
                . wp_kses_post(self::barra('🟡 Bots sospechosos', $t7['sospechoso'], $total7, '#dba617'))
                . wp_kses_post(self::barra('🔴 Bots malos probados', $t7['malo'], $total7, '#b32d2e')) . '</div>';
        }
        // Filtro «Personas | Bots».
        echo '<p style="margin:14px 0 4px;">'
            . '<a class="button' . ($vista === 'resumen' ? ' button-primary' : '') . '" href="' . esc_url($base . '&vidasede_vista=resumen#trafico') . '">Resumen</a> '
            . '<a class="button' . ($vista === 'personas' ? ' button-primary' : '') . '" href="' . esc_url($base . '&vidasede_vista=personas#trafico') . '">Personas</a> '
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
            $unicos_hoy = self::unicos_dia($d, gmdate('Y-m-d'));
            $verif_hoy = self::verif_dia($d, gmdate('Y-m-d'));
            echo '<p>Visitantes distintos hoy (estimación por hash anónimo): <strong>' . esc_html((string) $unicos_hoy) . '</strong>'
                . ' — con señal JavaScript: <strong>' . esc_html((string) $verif_hoy) . '</strong>'
                . ' · sin confirmar: <strong>' . esc_html((string) max(0, $unicos_hoy - $verif_hoy)) . '</strong>'
                . ' · Que vuelven de ayer: <strong>' . esc_html((string) self::vuelven_hoy($d)) . '</strong>. '
                . '<span style="color:#666;">El hash no identifica a nadie: es de un solo sentido y se borra a las 48 horas; la señal JavaScript no es una prueba de que el visitante sea humano.</span></p>';
        }

        if ($vista === 'bots' || $vista === 'resumen') {
            // Agrupado por nombre y veredicto (0.6.11): un mismo bot
            // con cien IPs rotando es UNA fila con su total y su
            // número de IPs, no cien filas sueltas.
            $grupos = array();
            foreach ((array) ($d['bots'] ?? array()) as $b) {
                $clase = (string) ($b['clase'] ?? 'sospechoso');
                $nombre = (string) ($b['nombre'] ?? '?');
                $gk = $clase . '|' . strtolower($nombre);
                if (!isset($grupos[$gk])) {
                    $grupos[$gk] = array('nombre' => $nombre, 'clase' => $clase,
                        'visitas' => 0, 'ultima' => 0, 'ips' => array());
                }
                $grupos[$gk]['visitas'] += (int) ($b['visitas'] ?? 0);
                $grupos[$gk]['ultima'] = max($grupos[$gk]['ultima'], (int) ($b['ultima'] ?? 0));
                if (!empty($b['ip'])) {
                    $grupos[$gk]['ips'][(string) $b['ip']] = 1;
                }
            }
            uasort($grupos, function ($a, $b) { return $b['visitas'] <=> $a['visitas']; });
            $grupos = $vista === 'resumen' ? array_slice($grupos, 0, 15, true) : $grupos;
            echo '<h3>Bots que pasan por aquí' . ($vista === 'resumen' ? ' (los 15 más activos)' : '') . '</h3>';
            if (!$grupos) {
                echo '<p>Ningún bot contado todavía.</p>';
            } else {
                $veredictos = array('bueno' => '🔵 Bueno', 'sospechoso' => '🟡 Sospechoso', 'malo' => '🔴 MALO PROBADO');
                echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>Bot</th><th>Veredicto</th><th>Visitas</th><th>Última vez</th><th>IP</th></tr></thead><tbody>';
                foreach ($grupos as $g) {
                    $clase = $g['clase'];
                    $fila = $clase === 'malo' ? ' style="background:#fdecec;"' : '';
                    $n_ips = count($g['ips']);
                    if ($n_ips === 0) {
                        $ip_celda = '';
                    } elseif ($n_ips === 1) {
                        $ip_unica = (string) array_key_first($g['ips']);
                        $ip_celda = $clase === 'malo'
                            ? '<strong style="color:#b32d2e;">' . esc_html($ip_unica) . '</strong>'
                            : esc_html($ip_unica);
                    } else {
                        $ip_celda = esc_html((string) $n_ips) . ' IPs distintas';
                    }
                    echo '<tr' . wp_kses_post($fila) . '><td>' . esc_html($g['nombre']) . '</td>'
                        . '<td>' . esc_html($veredictos[$clase] ?? $clase) . '</td>'
                        . '<td><strong>' . esc_html((string) $g['visitas']) . '</strong></td>'
                        . '<td>' . esc_html($g['ultima'] ? date_i18n('Y-m-d H:i', $g['ultima']) : '') . '</td>'
                        . '<td>' . wp_kses_post($ip_celda) . '</td></tr>';
                }
                echo '</tbody></table>'
                    . '<p style="color:#666;">«Malo probado» no es una sospecha: esa IP está marcada por la trampa o cayó en el espejismo/regalito. '
                    . 'La clase sospechosa no prueba intención maliciosa; las marcas de trampa sí representan evidencia local.</p>';
            }
        }

        // ---- Detalle completo: Pro ----
        echo '<h3>📊 Detalle completo ' . ($pro ? '' : '🔒 <span style="color:#666;">(Pro)</span>') . '</h3>';
        if (!$pro) {
            echo '<p style="color:#666;">Con el plan Pro este bloque abre el historial de <strong>30 días</strong> día a día, '
                . 'el detalle por IP de sospechosos y malos probados, la evolución de las páginas visitadas por personas probables y qué páginas leen los bots de IA. '
                . 'El resumen de arriba — personas hoy y en 7 días, el reparto y los bots con veredicto — es y seguirá siendo gratis.</p>';
        } else {
            // Primer día con registro: antes de él no hubo cero tráfico,
            // hubo ausencia de datos, y la tabla lo dice tal cual.
            $fechas_reg = array_keys((array) ($d['dias'] ?? array()));
            $primera = $fechas_reg ? (string) min($fechas_reg) : '';
            echo '<h4>Historial de 30 días</h4>'
                . '<table class="widefat striped" style="max-width:680px;"><thead><tr><th>Día</th><th>Pág. de personas</th><th>Buenos</th><th>Sospechosos</th><th>Malos probados</th></tr></thead><tbody>';
            for ($i = 0; $i < 30; $i++) {
                $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
                if ($primera === '' || $f < $primera) {
                    echo '<tr><td>' . esc_html($f) . '</td><td colspan="4" style="color:#666;">sin datos — el conteo aún no registraba</td></tr>';
                    continue;
                }
                $dd = (array) ($d['dias'][$f] ?? array());
                echo '<tr><td>' . esc_html($f) . '</td><td>' . esc_html((string) (int) ($dd['persona'] ?? 0)) . '</td>'
                    . '<td>' . esc_html((string) (int) ($dd['bueno'] ?? 0)) . '</td><td>' . esc_html((string) (int) ($dd['sospechoso'] ?? 0)) . '</td>'
                    . '<td>' . esc_html((string) (int) ($dd['malo'] ?? 0)) . '</td></tr>';
            }
            echo '</tbody></table>';
            $ips = array_filter((array) ($d['bots'] ?? array()), function ($b) { return ($b['clase'] ?? '') !== 'bueno' && !empty($b['ip']); });
            echo '<h4>Detalle por IP (sospechosos y malos probados)</h4>';
            if (!$ips) {
                echo '<p>Sin IPs sospechosas contadas.</p>';
            } else {
                // Agrupado por cómo se presenta (0.6.11): la lista abre
                // como un resumen por grupo —una línea por nombre— y
                // las IPs una a una solo aparecen al desplegar el
                // grupo, con tope de 30 por grupo.
                $grupos_ip = array();
                foreach ($ips as $b) {
                    $nombre = (string) ($b['nombre'] ?? '?');
                    if (!isset($grupos_ip[$nombre])) {
                        $grupos_ip[$nombre] = array('total' => 0, 'ultima' => 0, 'hay_malo' => false, 'filas' => array());
                    }
                    $grupos_ip[$nombre]['total'] += (int) ($b['visitas'] ?? 0);
                    $grupos_ip[$nombre]['ultima'] = max($grupos_ip[$nombre]['ultima'], (int) ($b['ultima'] ?? 0));
                    if (($b['clase'] ?? '') === 'malo') {
                        $grupos_ip[$nombre]['hay_malo'] = true;
                    }
                    $grupos_ip[$nombre]['filas'][] = $b;
                }
                uasort($grupos_ip, function ($a, $b) { return $b['total'] <=> $a['total']; });
                foreach ($grupos_ip as $nombre => $g) {
                    uasort($g['filas'], function ($a, $b) { return (int) ($b['visitas'] ?? 0) <=> (int) ($a['visitas'] ?? 0); });
                    $n_ips = count($g['filas']);
                    echo '<details style="margin:8px 0;max-width:860px;">'
                        . '<summary style="cursor:pointer;padding:6px 2px;"><strong>' . esc_html($nombre) . '</strong>'
                        . ($g['hay_malo'] ? ' 🔴' : ' 🟡')
                        . ' — ' . esc_html((string) $n_ips) . ($n_ips === 1 ? ' IP' : ' IPs')
                        . ' · ' . esc_html((string) $g['total']) . ' visitas'
                        . ' · última vez ' . esc_html($g['ultima'] ? date_i18n('Y-m-d H:i', $g['ultima']) : '')
                        . '</summary>'
                        . '<table class="widefat striped" style="margin-top:6px;"><thead><tr><th>IP</th><th>Veredicto</th><th>Visitas</th><th>Última vez</th></tr></thead><tbody>';
                    foreach (array_slice($g['filas'], 0, 30) as $b) {
                        $clase = (string) ($b['clase'] ?? 'sospechoso');
                        echo '<tr' . ($clase === 'malo' ? ' style="background:#fdecec;"' : '') . '><td>' . esc_html((string) $b['ip']) . '</td>'
                            . '<td>' . esc_html($clase === 'malo' ? '🔴 MALO PROBADO' : '🟡 Sospechoso') . '</td>'
                            . '<td><strong>' . esc_html((string) ($b['visitas'] ?? 0)) . '</strong></td>'
                            . '<td>' . esc_html(!empty($b['ultima']) ? date_i18n('Y-m-d H:i', (int) $b['ultima']) : '') . '</td></tr>';
                    }
                    echo '</tbody></table>';
                    if ($n_ips > 30) {
                        echo '<p style="color:#666;margin:4px 0;">… y ' . esc_html((string) ($n_ips - 30)) . ' IPs más de este grupo, con menos visitas.</p>';
                    }
                    echo '</details>';
                }
            }
            $top = self::top_paginas($d, 7, 10);
            echo '<h4>Páginas de personas: evolución (7 días)</h4>';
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
                        if ($primera === '' || $f < $primera) {
                            echo '<td style="color:#666;">—</td>';
                            continue;
                        }
                        echo '<td>' . esc_html((string) (int) ($d['dias'][$f]['paginas'][$ruta] ?? 0)) . '</td>';
                    }
                    echo '</tr>';
                }
                echo '</tbody></table>';
            }
        }
        echo '</div>';
    }

    /**
     * Vista Bots de IA (0.6.5): el registro de bots de IA con sus
     * propósitos y su verificación, y en Pro la tabla de qué leen.
     */
    public static function bloque_ia()
    {
        $v = self::datos_vistas();
        $d = $v['d'];
        $pro = $v['pro'];
        echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">🤖 Bots de IA — quién viene, a qué viene y si es de verdad</h2>';
        // ---- Bots de IA (0.6.0) ----
        $reg_ia = self::bots_ia();
        $ia7 = array();
        $prop7 = array('busqueda' => 0, 'usuario' => 0, 'entrenamiento' => 0);
        for ($i = 0; $i < 7; $i++) {
            $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
            foreach ((array) ($d['dias'][$f]['ia_det'] ?? array()) as $k => $n) { $ia7[$k] = (int) ($ia7[$k] ?? 0) + (int) $n; }
            foreach ((array) ($d['dias'][$f]['ia'] ?? array()) as $p => $n) { if (isset($prop7[$p])) { $prop7[$p] += (int) $n; } }
        }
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

        if ($pro) {
            $ia_pag = array();
            for ($i = 0; $i < 7; $i++) {
                $f = gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS);
                foreach ((array) ($d['dias'][$f]['ia_pag'] ?? array()) as $k => $n) { $ia_pag[$k] = (int) ($ia_pag[$k] ?? 0) + (int) $n; }
            }
            arsort($ia_pag);
            $ia_pag = array_slice($ia_pag, 0, 10, true);
            echo '<h3>Qué leen las IA (7 días)</h3>';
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
