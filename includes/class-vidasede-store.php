<?php
/**
 * Vidal Security Decoy — almacen de datos propio, CIFRADO (0.5.0).
 *
 * La evidencia vive, por este orden de preferencia:
 *   1. En el directorio que ya use la instalacion (el privado de la
 *      linea del canal, fuera de la raiz publica; el de subidas de
 *      la linea de wp.org; o el protegido de wp-content).
 *   2. Si hay que crearlo: primero fuera de la raiz publica
 *      (vsd-private, 0700); si el servidor no lo permite, en subidas
 *      (vidasede-private, 0700); y en ultimo caso en wp-content/
 *      vsd-data (0750, denegado por .htaccess).
 *
 * Desde la 0.7.10 cada directorio candidato lleva un sufijo PROPIO
 * del sitio (hash corto de su ruta de instalacion): en las cuentas
 * de hosting con varios WordPress en dominios añadidos, el primer
 * candidato sin sufijo (el «vsd-private» del directorio padre) era
 * EL MISMO para todos los hermanos, y como cada sitio cifra con su
 * propia clave, los almacenes se apartaban unos a otros sin parar.
 * Con sufijo, cada sitio tiene su carpeta y solo la suya; lo que
 * quedara en el directorio compartido heredado se adopta una sola
 * vez, copiando solo lo que este sitio puede abrir con su clave y
 * sin borrar nada de lo compartido (ver migrar_compartido()).
 *
 * Desde la 0.5.0 TODO el contenido va cifrado con AES-256-GCM: la
 * clave vive en una opcion de WordPress (nunca en el directorio de
 * datos) y cada fichero/linea guarda base64(iv|tag|cifrado) tras la
 * linea de guarda .php. Sin clave valida no hay modo en claro: si
 * existen datos cifrados y la clave falta o no coincide, el almacen
 * se niega a escribir (fallo visible en el panel) antes que guardar
 * texto plano. Lo escrito por versiones anteriores en claro (con o
 * sin guarda) se lee igual y se reescribe cifrado en la primera
 * pasada: la migracion solo retira el original tras verificar que
 * la copia cifrada quedo escrita.
 *
 * Ningun dato real del sitio pasa por aqui: solo lo que ocurre dentro
 * de la trampa. Las contraseñas NUNCA se guardan: solo metadatos
 * (longitud y composicion), la misma regla del core 6.6.34.
 */
// phpcs:disable WordPress.WP.AlternativeFunctions -- El almacen cifrado local necesita flock, rename y permisos de fichero; WP_Filesystem no ofrece anexos atomicos con bloqueo.

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Store
{
    const LOG_MAX = 1048576; // 1 MB por fichero de registro

    /** Primera linea de todo fichero de datos: si el servidor lo ejecuta como PHP, no entrega nada. */
    const GUARDA = "<?php exit; // Vidal Security Decoy: fichero de datos protegido.\n";

    private static $dir = null;
    private static $ubicacion = null; // 'privada' | 'protegida' | ''
    private static $io_error = false;

    /** Donde vive la evidencia: 'privada', 'protegida' o '' (sin almacen). */
    public static function ubicacion()
    {
        self::dir();
        return self::$ubicacion ?? '';
    }

    /** Registra un fallo de almacenamiento (visible en el panel) y marca el error. */
    public static function fallo($mensaje)
    {
        self::$io_error = true;
        set_transient('vidasede_storage_error', (string) $mensaje, DAY_IN_SECONDS);
    }

    // ---------------------------------------------------------------
    // Cifrado AES-256-GCM
    // ---------------------------------------------------------------

    /**
     * La clave del almacen: 32 bytes en hexadecimal guardados en una
     * opcion (fuera del directorio de datos). Nace una sola vez. Si
     * ya hay datos cifrados y la clave no es valida, devuelve false:
     * jamas se genera otra encima (eso destruiria la evidencia).
     */
    private static $rescate_hecho = false;

    /**
     * Rescate de almacen huerfano (arreglo del diagnostico 2026-12-10).
     *
     * Si los ficheros de datos existen cifrados pero la clave vigente
     * no abre NI UNO, esas evidencias son ilegibles para siempre y,
     * dejadas en su sitio, condenan al sensor a no registrar ni
     * encolar nunca mas: la desinstalacion borra la clave pero
     * conserva los ficheros por defecto, asi que borrar y reinstalar
     * bastaba para enmudecer el plugin conservando intacta la puerta.
     * Aqui se apartan con sufijo .huerfano-<ts> -- no se borra nada --
     * y el almacen renace con la clave vigente para seguir cazando.
     */
    private static function rescatar_huerfanos($dir)
    {
        if (self::$rescate_hecho || !$dir) {
            return;
        }
        self::$rescate_hecho = true;
        $ts = gmdate('YmdHis');
        $nombres = array('marcas.json', 'cola.json', 'trafico.json',
            'eventos.jsonl', 'eventos.jsonl.1', 'eventos.jsonl.2', 'eventos.jsonl.3',
            'trafico-delta.jsonl');
        $apartados = 0;
        foreach ($nombres as $name) {
            foreach (array($name, $name . '.php') as $variante) {
                $src = $dir . '/' . $variante;
                if (!is_file($src)) {
                    continue;
                }
                $dest = (substr($variante, -4) === '.php')
                    ? substr($variante, 0, -4) . '.huerfano-' . $ts . '.php'
                    : $variante . '.huerfano-' . $ts;
                if (@rename($src, $dir . '/' . $dest)) {
                    $apartados++;
                }
            }
        }
        if ($apartados) {
            // La causa del error de E/S ya no existe: escribir de
            // nuevo es seguro (las evidencias ilegibles quedaron
            // apartadas, no sobrescritas).
            self::$io_error = false;
            set_transient('vidasede_storage_error',
                'Se apartaron ' . $apartados . ' ficheros de evidencia ilegibles (la clave del almacenamiento no coincidia; quedaron como .huerfano-* en el almacen, sin borrar nada) y el registro se reanudo con la clave actual.',
                DAY_IN_SECONDS);
        }
    }

    /** Abre esta clave al menos un fichero de datos cifrado del directorio? */
    private static function clave_abre_algo($dir, $keybin)
    {
        foreach (array('marcas.json', 'cola.json', 'trafico.json') as $name) {
            $p = self::protegida($dir . '/' . $name);
            if (!is_file($p)) {
                continue;
            }
            $raw = trim(self::sin_guarda((string) @file_get_contents($p)));
            if ($raw === '' || json_decode($raw, true) !== null) {
                continue; // Vacio o en claro: no prueba nada contra la clave.
            }
            $bin = base64_decode($raw, true);
            if ($bin === false || strlen($bin) < 28) {
                continue;
            }
            $plain = openssl_decrypt(substr($bin, 28), 'aes-256-gcm', $keybin, OPENSSL_RAW_DATA,
                substr($bin, 0, 12), substr($bin, 12, 16), 'vidasede-v1');
            if ($plain !== false) {
                return true;
            }
        }
        // 0.7.10: la clave tambien se prueba contra el REGISTRO de
        // eventos. Hasta la 0.7.9 solo se probaban los ficheros
        // pequenos (marcas, cola, trafico): un log cifrado con otra
        // clave pasaba inadvertido si aquellos estaban en claro o
        // ausentes, y la tabla del panel se quedaba vacia en silencio
        // (las lineas ilegibles se descartan al leer). Ahora el log
        // tambien vota: si ninguna de sus lineas cifradas abre con
        // esta clave, el conjunto no abre y manda el rescate.
        foreach (array('eventos.jsonl', 'eventos.jsonl.1') as $name) {
            $p = self::protegida($dir . '/' . $name);
            if (!is_file($p)) {
                $p = $dir . '/' . $name;
            }
            if (!is_file($p)) {
                continue;
            }
            $h = @fopen($p, 'r');
            if (!$h) {
                continue;
            }
            $vistas = 0;
            while (($l = fgets($h)) !== false && $vistas < 50) {
                $l = trim($l);
                if ($l === '' || strpos($l, '<?php') === 0) {
                    continue; // La guarda no es una linea de datos.
                }
                $vistas++;
                if (json_decode($l, true) !== null) {
                    continue; // En claro: no prueba nada contra la clave.
                }
                $bin = base64_decode($l, true);
                if ($bin === false || strlen($bin) < 28) {
                    continue;
                }
                $plain = openssl_decrypt(substr($bin, 28), 'aes-256-gcm', $keybin, OPENSSL_RAW_DATA,
                    substr($bin, 0, 12), substr($bin, 12, 16), 'vidasede-v1');
                if ($plain !== false) {
                    fclose($h);
                    return true;
                }
            }
            fclose($h);
        }
        return false;
    }

    private static function clave()
    {
        $key = get_option('vidasede_storage_key', '');
        if (is_string($key) && strlen($key) === 64 && ctype_xdigit($key)) {
            $bin = hex2bin($key);
            $dir = self::$dir;
            // Arreglo 2026-12-10: una clave con formato valido pero
            // desincronizada del almacen (no abre ningun fichero)
            // dejaba la cola ilegible para siempre: cada encolar
            // moria al leerla y el error de E/S vetaba la escritura.
            // Si hay datos cifrados y ninguno abre, se rescata.
            if ($dir && self::hay_cifrado($dir) && !self::clave_abre_algo($dir, $bin)) {
                self::rescatar_huerfanos($dir);
            }
            return $bin;
        }
        if ($key !== '' && $key !== false) {
            return false; // Hay una clave corrupta: no tocarla.
        }
        $dir = self::$dir;
        if ($dir && self::hay_cifrado($dir)) {
            // Arreglo 2026-12-10: antes esto era un fallo cerrado
            // perpetuo (borrar + reinstalar = sensor mudo). Ahora se
            // apartan las evidencias huerfanas y nace una clave nueva.
            self::rescatar_huerfanos($dir);
        }
        $candidate = bin2hex(random_bytes(32));
        add_option('vidasede_storage_key', $candidate, '', false);
        $key = get_option('vidasede_storage_key', '');
        return (is_string($key) && strlen($key) === 64 && ctype_xdigit($key)) ? hex2bin($key) : false;
    }

    /** ¿Hay en el directorio algun fichero con carga cifrada? */
    private static function hay_cifrado($dir)
    {
        foreach (array('marcas.json', 'cola.json', 'trafico.json') as $name) {
            $p = self::protegida($dir . '/' . $name);
            if (!is_file($p)) {
                continue;
            }
            $raw = self::sin_guarda((string) @file_get_contents($p));
            $raw = trim($raw);
            if ($raw !== '' && json_decode($raw, true) === null && base64_decode($raw, true) !== false) {
                return true;
            }
        }
        // 0.7.10: el registro de eventos tambien cuenta como carga
        // cifrada presente (es el fichero que el punto ciego de la
        // 0.7.9 dejaba fuera de toda comprobacion).
        $log = self::protegida($dir . '/eventos.jsonl');
        if (!is_file($log)) {
            $log = $dir . '/eventos.jsonl';
        }
        if (is_file($log)) {
            $h = @fopen($log, 'r');
            if ($h) {
                $vistas = 0;
                while (($l = fgets($h)) !== false && $vistas < 20) {
                    $l = trim($l);
                    if ($l === '' || strpos($l, '<?php') === 0) {
                        continue;
                    }
                    $vistas++;
                    if (json_decode($l, true) === null) {
                        $bin = base64_decode($l, true);
                        if ($bin !== false && strlen($bin) >= 28) {
                            fclose($h);
                            return true;
                        }
                    }
                }
                fclose($h);
            }
        }
        return false;
    }

    /** Cifra un texto: devuelve base64(iv|tag|cifrado) o false si no hay clave. */
    public static function cifrar($plain)
    {
        $key = self::clave();
        if ($key === false || !function_exists('openssl_encrypt')) {
            return false;
        }
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt((string) $plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, 'vidasede-v1');
        if ($cipher === false) {
            return false;
        }
        return base64_encode($iv . $tag . $cipher);
    }

    /** Descifra una carga de cifrar(); false si no autentica. */
    public static function descifrar($encoded)
    {
        $key = self::clave();
        if ($key === false || !function_exists('openssl_decrypt')) {
            return false;
        }
        $raw = base64_decode(trim((string) $encoded), true);
        if ($raw === false || strlen($raw) < 28) {
            return false;
        }
        $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', $key, OPENSSL_RAW_DATA,
            substr($raw, 0, 12), substr($raw, 12, 16), 'vidasede-v1');
        return $plain === false ? false : $plain;
    }

    // ---------------------------------------------------------------
    // Directorio del almacen
    // ---------------------------------------------------------------

    /** Sella un directorio del almacen: permisos y denegacion web si aplica. */
    private static function sellar($dir, $permisos)
    {
        @chmod($dir, $permisos);
        $ht = $dir . '/.htaccess';
        if (!file_exists($ht)) {
            @file_put_contents($ht, "Require all denied\nDeny from all\n");
        }
        $ix = $dir . '/index.php';
        if (!file_exists($ix)) {
            @file_put_contents($ix, "<?php // Silence is golden.\n");
        }
        $wc = $dir . '/web.config';
        if (!file_exists($wc)) {
            @file_put_contents($wc, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <authorization>\n      <deny users=\"*\" />\n    </authorization>\n  </system.webServer>\n</configuration>\n");
        }
    }

    /**
     * Sufijo PROPIO de este sitio (0.7.10): hash corto de la ruta
     * normalizada de la instalacion (ABSPATH). Se deriva de la RUTA,
     * no de la URL: cambiar de dominio no lo mueve, y dos WordPress
     * hermanos en la misma cuenta de hosting — que comparten el
     * directorio padre y por tanto el primer candidato sin sufijo —
     * derivan sufijos distintos y dejan de pisarse el almacen.
     */
    private static function sufijo_sitio()
    {
        $ruta = realpath(ABSPATH);
        if (!$ruta) {
            $ruta = ABSPATH;
        }
        $ruta = rtrim(str_replace('\\', '/', (string) $ruta), '/') . '/';
        return substr(hash('sha256', $ruta), 0, 10);
    }

    /**
     * El almacen: manda el directorio que la instalacion YA usa (para
     * no mover la evidencia de sitio al actualizar desde cualquiera
     * de las dos lineas); si ninguno existe, se crea por el orden de
     * preferencia. Desde la 0.7.10 los candidatos llevan el sufijo
     * propio del sitio (ver sufijo_sitio()): el directorio compartido
     * heredado sin sufijo ya NO es candidato — lo que este sitio
     * tenga alli lo adopta migrar_compartido(), sin tocar lo ajeno.
     * Solo devuelve false si nada es escribible o si el cifrado no
     * esta disponible (sin OpenSSL no hay almacen: nunca se guarda
     * evidencia en claro por la puerta de atras).
     */
    public static function dir()
    {
        if (self::$dir !== null) {
            return self::$dir;
        }
        if (!function_exists('openssl_encrypt') || !in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) {
            self::fallo('El registro necesita OpenSSL con AES-256-GCM. No se guardan datos sin cifrar.');
            self::$ubicacion = '';
            self::$dir = false;
            return self::$dir;
        }
        $root = realpath(ABSPATH);
        $base = realpath(defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH);
        $docroot_raw = isset($_SERVER['DOCUMENT_ROOT']) ? sanitize_text_field(wp_unslash($_SERVER['DOCUMENT_ROOT'])) : '';
        $docroot = $docroot_raw !== '' ? realpath($docroot_raw) : $root;

        // Candidatos, en orden: [ruta, permisos, ubicacion]. Todos
        // con el sufijo propio del sitio (0.7.10).
        $sufijo = self::sufijo_sitio();
        $candidatos = array();
        $privada = $base ? dirname(dirname($base)) . '/vsd-private-' . $sufijo : '';
        if ($privada !== '') {
            $candidatos[] = array($privada, 0700, 'privada');
        }
        $uploads = function_exists('wp_upload_dir') ? wp_upload_dir() : array();
        $basedir = is_array($uploads) && !empty($uploads['basedir']) ? (string) $uploads['basedir'] : '';
        if ($basedir !== '') {
            $candidatos[] = array(rtrim($basedir, '/') . '/vidasede-private-' . $sufijo, 0700, 'privada');
        }
        $legacy = (defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH . 'wp-content') . '/vsd-data-' . $sufijo;
        $candidatos[] = array($legacy, 0750, 'protegida');

        // 1) El directorio que ya exista (actualizacion sin mudanza).
        foreach ($candidatos as $c) {
            if (is_dir($c[0]) && is_writable($c[0])) {
                self::sellar($c[0], $c[1]);
                self::$ubicacion = $c[2];
                self::$dir = $c[0];
                return self::$dir;
            }
        }
        // 2) Crear: el privado solo vale si queda FUERA de la raiz publica.
        foreach ($candidatos as $c) {
            if ($c[2] === 'privada' && $c[0] === $privada) {
                $parent = realpath(dirname($c[0]));
                $outside = $parent && (!$docroot || strpos(rtrim($parent, '/') . '/', rtrim($docroot, '/') . '/') !== 0);
                if (!$outside) {
                    continue;
                }
            }
            if (@mkdir($c[0], $c[1], true) && is_writable($c[0])) {
                self::sellar($c[0], $c[1]);
                self::$ubicacion = $c[2];
                self::$dir = $c[0];
                return self::$dir;
            }
        }
        self::$ubicacion = '';
        self::$dir = false;
        return self::$dir;
    }

    /**
     * Migracion conservadora de directorios: trae al almacen elegido
     * los ficheros conocidos que vivan en las otras ubicaciones
     * PROPIAS del sitio (wp-content/vsd-data de las 0.1-0.4,
     * uploads/vidasede-private de la linea wp.org), sin
     * sobreescribir jamas lo que ya haya, y despues cifra en sitio
     * todo lo que aun este en claro. El directorio privado sin
     * sufijo (dirname(dirname(wp-content))/vsd-private) ya no es una
     * fuente de esta migracion: desde la 0.7.10 puede ser el
     * COMPARTIDO de varias instalaciones hermanas, y copiar de el
     * con borrado del original robaria evidencia a los demas; de el
     * se ocupa migrar_compartido(), que solo copia lo que este
     * sitio puede abrir con su clave y no borra nada.
     */
    public static function migrar_legacy()
    {
        $dir = self::dir();
        if (!$dir) {
            return;
        }
        $fuentes = array();
        $legacy = (defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH . 'wp-content') . '/vsd-data';
        $fuentes[] = $legacy;
        $uploads = function_exists('wp_upload_dir') ? wp_upload_dir() : array();
        if (is_array($uploads) && !empty($uploads['basedir'])) {
            $fuentes[] = rtrim((string) $uploads['basedir'], '/') . '/vidasede-private';
        }
        $nombres = array('eventos.jsonl', 'eventos.jsonl.1', 'eventos.jsonl.2', 'eventos.jsonl.3',
            'marcas.json', 'cola.json', 'trafico.json', 'trafico-delta.jsonl');
        foreach (array_unique($fuentes) as $fuente) {
            if (!is_dir($fuente) || realpath($fuente) === realpath($dir)) {
                continue;
            }
            foreach ($nombres as $name) {
                foreach (array($name, $name . '.php') as $variante) {
                    $src = $fuente . '/' . $variante;
                    $dest = $dir . '/' . $variante;
                    if (!is_file($src) || is_file($dest)) {
                        continue; // Nunca sobreescribir registros existentes.
                    }
                    if (@copy($src, $dest)) {
                        @chmod($dest, 0600);
                        @unlink($src);
                    }
                }
            }
        }
        self::migrar_compartido();
        self::migrar_formato();
    }

    // ---------------------------------------------------------------
    // Migracion 0.7.10: adopcion desde el directorio compartido
    // ---------------------------------------------------------------

    private static $compartido_migrado = false;

    /**
     * La clave en binario SIN disparar rescates ni generar otra:
     * para atribuir ficheros en la migracion. false si no hay una
     * clave valida guardada (sin clave no se puede atribuir nada y
     * la migracion no toca el directorio compartido).
     */
    private static function clave_binaria()
    {
        $key = get_option('vidasede_storage_key', '');
        if (is_string($key) && strlen($key) === 64 && ctype_xdigit($key)) {
            return hex2bin($key);
        }
        return false;
    }

    /** Descifra una carga con una clave dada (sin pasar por clave()). */
    private static function descifrar_con($keybin, $encoded)
    {
        $raw = base64_decode(trim((string) $encoded), true);
        if ($raw === false || strlen($raw) < 28) {
            return false;
        }
        $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', $keybin, OPENSSL_RAW_DATA,
            substr($raw, 0, 12), substr($raw, 12, 16), 'vidasede-v1');
        return $plain === false ? false : $plain;
    }

    /**
     * Ficheros candidatos de un nombre dentro de un directorio: el
     * vivo (con y sin extension .php) y todos los apartados como
     * .huerfano-<ts> por los rescates de la 0.7.9, en cualquier
     * orden. Devuelve rutas completas.
     */
    private static function candidatos_de($directorio, $name)
    {
        $out = array();
        foreach (array($name, $name . '.php') as $variante) {
            $p = $directorio . '/' . $variante;
            if (is_file($p)) {
                $out[] = $p;
            }
        }
        $entradas = @scandir($directorio);
        if (is_array($entradas)) {
            foreach ($entradas as $e) {
                if (strpos($e, $name . '.huerfano-') === 0) {
                    $p = $directorio . '/' . $e;
                    if (is_file($p)) {
                        $out[] = $p;
                    }
                }
            }
        }
        return $out;
    }

    /**
     * Adopta un fichero de una pieza (marcas, cola, trafico, baliza)
     * desde el directorio compartido: solo si en la carpeta propia no
     * hay equivalente vivo y solo la copia que ESTE sitio puede
     * abrir con su clave (si hay varias — vivo y huérfanos —, la mas
     * reciente por fecha de modificacion). Se COPIA: el original se
     * queda donde esta, porque el compartido es de todos.
     */
    private static function adoptar_fichero($compartido, $dir, $name, $keybin)
    {
        if (is_file(self::protegida($dir . '/' . $name)) || is_file($dir . '/' . $name)) {
            return false; // Ya hay equivalente vivo en la carpeta propia.
        }
        $mejor = null;
        $mejor_ts = -1;
        foreach (self::candidatos_de($compartido, $name) as $p) {
            $raw = trim(self::sin_guarda((string) @file_get_contents($p)));
            if ($raw === '' || json_decode($raw, true) !== null) {
                continue; // Vacio o en claro: no se puede atribuir por clave.
            }
            if (self::descifrar_con($keybin, $raw) === false) {
                continue; // De un hermano: no se toca.
            }
            $ts = (int) @filemtime($p);
            if ($ts >= $mejor_ts) {
                $mejor = $raw;
                $mejor_ts = $ts;
            }
        }
        if ($mejor === null) {
            return false;
        }
        return self::atomic(self::protegida($dir . '/' . $name), self::GUARDA . $mejor);
    }

    /**
     * Adopta un fichero de lineas (el registro de eventos, sus
     * rotaciones y el delta de trafico) desde el compartido: de cada
     * candidato se quedan SOLO las lineas que este sitio puede abrir
     * con su clave (en el registro compartido las lineas de los
     * hermanos van entrelazadas con las propias). Si en la carpeta
     * propia no hay fichero vivo, se adopta la fuente mas completa
     * (la que mas lineas propias tenga). Si ya hay fichero vivo, las
     * lineas recuperadas — mas viejas — se anteponen sin repetir
     * ninguna que ya este. Devuelve cuantas lineas se incorporaron.
     */
    private static function adoptar_lineas($compartido, $dir, $name, $keybin)
    {
        $fuentes = array(); // lista de [lineas propias, en orden]
        foreach (self::candidatos_de($compartido, $name) as $p) {
            $lineas = @file($p, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if ($lineas === false) {
                continue;
            }
            $mias = array();
            foreach ($lineas as $l) {
                $l = trim($l);
                if ($l === '' || strpos($l, '<?php') === 0) {
                    continue;
                }
                if (self::descifrar_con($keybin, $l) !== false) {
                    $mias[] = $l;
                }
            }
            if ($mias) {
                $fuentes[] = $mias;
            }
        }
        if (!$fuentes) {
            return 0;
        }
        $dest = self::protegida($dir . '/' . $name);
        $plano = $dir . '/' . $name;
        $existente = is_file($dest) ? $dest : (is_file($plano) ? $plano : null);
        if ($existente === null) {
            // Sin fichero vivo: manda la fuente mas completa.
            usort($fuentes, function ($a, $b) { return count($b) - count($a); });
            $elegidas = $fuentes[0];
            if (!self::atomic($dest, self::GUARDA . implode("\n", $elegidas) . "\n")) {
                return 0;
            }
            return count($elegidas);
        }
        // Con fichero vivo: anteponer lo recuperado que no este ya.
        $actuales = @file($existente, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($actuales === false) {
            return 0;
        }
        $actuales = array_values(array_filter(array_map('trim', $actuales), function ($l) {
            return $l !== '' && strpos($l, '<?php') !== 0;
        }));
        $vistas = array();
        foreach ($actuales as $l) {
            $vistas[$l] = true;
        }
        $nuevas = array();
        foreach ($fuentes as $mias) {
            foreach ($mias as $l) {
                if (!isset($vistas[$l])) {
                    $vistas[$l] = true;
                    $nuevas[] = $l;
                }
            }
        }
        if (!$nuevas) {
            return 0; // Todo lo recuperable ya estaba en el fichero vivo.
        }
        $payload = self::GUARDA . implode("\n", array_merge($nuevas, $actuales)) . "\n";
        if (!self::atomic($dest, $payload)) {
            return 0;
        }
        if ($existente !== $dest) {
            @unlink($existente); // La variante en claro de MI carpeta queda retirada.
        }
        return count($nuevas);
    }

    /**
     * Migracion 0.7.10 (una sola vez): adopcion conservadora desde
     * el directorio compartido heredado sin sufijo. Ese directorio
     * era el primer candidato para TODAS las instalaciones de la
     * cuenta cuyos wp-content cuelgan del mismo padre (dominios
     * anadidos): cada sitio cifra con su propia clave, asi que el
     * compartido mezcla ficheros y lineas de todos los hermanos. El
     * sitio adopta SOLO lo que puede abrir con su clave — ficheros
     * vivos legibles y ficheros .huerfano-* que los rescates de la
     * 0.7.9 apartaron — y todo lo demas se deja intacto, porque es
     * de los demas. Nada se borra del compartido. Lo recuperado se
     * cuenta en el mismo aviso del panel que usa el rescate.
     */
    public static function migrar_compartido()
    {
        if (self::$compartido_migrado) {
            return;
        }
        self::$compartido_migrado = true;
        if (get_option('vidasede_migracion_0710')) {
            return;
        }
        $dir = self::dir();
        if (!$dir) {
            return;
        }
        $base = realpath(defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : ABSPATH);
        $compartido = $base ? dirname(dirname($base)) . '/vsd-private' : '';
        if ($compartido === '' || !is_dir($compartido) || realpath($compartido) === realpath($dir)) {
            update_option('vidasede_migracion_0710', 1, false);
            return;
        }
        $keybin = self::clave_binaria();
        if ($keybin === false) {
            // Sin clave guardada no hay atribucion posible: no se
            // toca nada y el flujo normal de clave manda.
            update_option('vidasede_migracion_0710', 1, false);
            return;
        }
        $recuperados = array();
        foreach (array('marcas.json', 'cola.json', 'trafico.json', 'baliza.json') as $name) {
            if (self::adoptar_fichero($compartido, $dir, $name, $keybin)) {
                $recuperados[] = $name;
            }
        }
        foreach (array('eventos.jsonl', 'eventos.jsonl.1', 'eventos.jsonl.2', 'eventos.jsonl.3', 'trafico-delta.jsonl') as $name) {
            $n = self::adoptar_lineas($compartido, $dir, $name, $keybin);
            if ($n > 0) {
                $recuperados[] = $name . ' (' . $n . ' líneas)';
            }
        }
        update_option('vidasede_migracion_0710', 1, false);
        if ($recuperados) {
            set_transient('vidasede_storage_error',
                'Migración a la carpeta propia (0.7.10): este sitio ya no comparte el almacén con las demás instalaciones de la cuenta; cada una guarda su evidencia en su propia carpeta. Del directorio compartido se recuperó lo que este sitio puede abrir con su clave: ' . implode(', ', $recuperados) . '. Nada se borró del directorio compartido: lo de los demás sitios quedó intacto.',
                DAY_IN_SECONDS);
        }
    }

    /** Transaccion bajo bloqueo exclusivo del archivo de control. */
    public static function transaccion($name, callable $callback)
    {
        $dir = self::dir();
        if (!$dir) {
            return null;
        }
        self::migrar_formato();
        $lock = @fopen($dir . '/.' . $name . '.lock', 'c');
        if (!$lock) {
            return null;
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                return null;
            }
            try {
                return $callback($dir);
            } finally {
                flock($lock, LOCK_UN);
            }
        } finally {
            fclose($lock);
        }
    }

    /** Ruta protegida de un fichero de datos: la misma, con extension .php anadida. */
    public static function protegida($file)
    {
        return substr($file, -4) === '.php' ? $file : $file . '.php';
    }

    private static function sin_guarda($raw)
    {
        if (is_string($raw) && strpos($raw, '<?php') === 0) {
            $pos = strpos($raw, "\n");
            return $pos === false ? '' : substr($raw, $pos + 1);
        }
        return is_string($raw) ? $raw : '';
    }

    public static function leer_json($file)
    {
        foreach (array(self::protegida($file), $file) as $ruta) {
            if (!is_file($ruta)) {
                continue;
            }
            $raw = self::sin_guarda((string) @file_get_contents($ruta));
            $plain = self::descifrar(trim($raw));
            if ($plain === false) {
                $plain = $raw; // Formato anterior en claro.
            }
            $d = json_decode($plain, true);
            if (is_array($d)) {
                return $d;
            }
            if (trim($raw) !== '') {
                self::fallo('No se pudo leer una evidencia. No se sobrescribirá; conserva la clave del almacenamiento.');
            }
            return null;
        }
        return null;
    }

    /** Escritura atomica de una carga ya preparada en la ruta protegida. */
    private static function atomic($file, $data)
    {
        if (self::$io_error || is_link($file)) {
            return false;
        }
        $tmp = $file . '.' . bin2hex(random_bytes(8)) . '.tmp';
        if (@file_put_contents($tmp, $data, LOCK_EX) !== strlen($data)) {
            @unlink($tmp);
            self::fallo('No se pudo escribir la evidencia completa.');
            return false;
        }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            self::fallo('No se pudo confirmar la escritura de evidencia.');
            return false;
        }
        return true;
    }

    /** Escribe un texto en claro como fichero cifrado protegido y retira el original en claro. */
    private static function escribir_cifrado($file, $raw_plain)
    {
        $cifrado = self::cifrar($raw_plain);
        if ($cifrado === false) {
            self::fallo('No se pudo cifrar la evidencia. No se guarda texto sin cifrar.');
            return false;
        }
        $dest = self::protegida($file);
        if (!self::atomic($dest, self::GUARDA . $cifrado)) {
            return false;
        }
        if ($dest !== $file && is_file($file)) {
            @unlink($file); // El original en claro desaparece al migrar.
        }
        return true;
    }

    private static $formato_migrado = false;

    /**
     * Migracion de formato (0.5.0): todo fichero de datos en claro de
     * versiones anteriores se reescribe cifrado. Idempotente; con
     * bloqueo propio no bloqueante (si otro proceso lo esta haciendo,
     * se salta y ya lo encontrara hecho). El original en claro solo
     * se retira tras verificar la copia cifrada.
     */
    public static function migrar_formato()
    {
        if (self::$formato_migrado) {
            return;
        }
        self::$formato_migrado = true;
        $dir = self::dir();
        if (!$dir) {
            return;
        }
        $lock = @fopen($dir . '/.formato.lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if ($lock) {
                fclose($lock);
            }
            return;
        }
        try {
            // JSON de una pieza.
            foreach (array('marcas.json', 'cola.json', 'trafico.json') as $name) {
                foreach (array($dir . '/' . $name, self::protegida($dir . '/' . $name)) as $ruta) {
                    if (!is_file($ruta)) {
                        continue;
                    }
                    $raw = self::sin_guarda((string) @file_get_contents($ruta));
                    if (trim($raw) === '' || self::descifrar(trim($raw)) !== false) {
                        continue; // Ya cifrado.
                    }
                    if (json_decode($raw, true) === null) {
                        continue; // Ni claro legible ni cifrado: no tocar.
                    }
                    self::escribir_cifrado($dir . '/' . $name, $raw);
                }
            }
            // Ficheros de lineas (eventos y delta de trafico).
            foreach (array('eventos.jsonl', 'eventos.jsonl.1', 'eventos.jsonl.2', 'eventos.jsonl.3', 'trafico-delta.jsonl') as $name) {
                foreach (array($dir . '/' . $name, self::protegida($dir . '/' . $name)) as $ruta) {
                    if (!is_file($ruta)) {
                        continue;
                    }
                    $lineas = @file($ruta, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
                    if ($lineas === false) {
                        continue;
                    }
                    $salida = array();
                    $cambios = false;
                    foreach ($lineas as $l) {
                        if (strpos($l, '<?php') === 0) {
                            continue; // La guarda se repone al escribir.
                        }
                        if (self::descifrar($l) !== false) {
                            $salida[] = $l;
                            continue;
                        }
                        if (json_decode($l, true) === null) {
                            continue; // Linea ilegible: no se inventa.
                        }
                        $c = self::cifrar($l);
                        if ($c === false) {
                            $cambios = false;
                            $salida = array();
                            break;
                        }
                        $salida[] = $c;
                        $cambios = true;
                    }
                    if ($cambios) {
                        $dest = self::protegida($dir . '/' . $name);
                        $payload = self::GUARDA . implode("\n", $salida) . "\n";
                        if (self::atomic($dest, $payload) && $dest !== $ruta) {
                            @unlink($ruta);
                        }
                    }
                }
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public static function escribir_json($file, array $value)
    {
        $data = wp_json_encode($value);
        if (!is_string($data)) {
            return false;
        }
        return self::escribir_cifrado($file, $data);
    }

    /** Semilla unica de la instalacion: nace una vez y no cambia. */
    public static function semilla()
    {
        $s = get_option('vidasede_semilla', '');
        // Migracion 0.5.0: si la semilla vieja (vsd_) aun existe y la
        // migracion de opciones no ha corrido, manda la vieja aunque
        // ya se hubiera creado una nueva en un arranque temprano:
        // la continuidad de los codigos canario exige LA MISMA.
        if (!get_option('vidasede_migracion_050')) {
            $vieja0 = get_option('vsd_semilla', '');
            if (is_string($vieja0) && strlen($vieja0) >= 32 && $vieja0 !== $s) {
                update_option('vidasede_semilla', $vieja0, false);
                return $vieja0;
            }
        }
        if (!is_string($s) || strlen($s) < 32) {
            // Continuidad: la semilla de las builds vsd_ manda si existe.
            $vieja = get_option('vsd_semilla', '');
            if (is_string($vieja) && strlen($vieja) >= 32) {
                $s = $vieja;
                update_option('vidasede_semilla', $s, false);
            } else {
                try {
                    $s = bin2hex(random_bytes(16));
                } catch (Exception $e) {
                    $s = hash('sha256', uniqid((string) wp_rand(), true) . __DIR__);
                }
                update_option('vidasede_semilla', $s, false);
            }
        }
        return $s;
    }

    /** Dominio canario: subdominio del propio sitio (nunca dominios de terceros). */
    public static function dominio_canario()
    {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            $host = 'localhost';
        }
        return 'clientes.' . $host;
    }

    /** Codigo corto derivado de la semilla (marcas canario rastreables). */
    public static function codigo($sal = '')
    {
        return substr(hash_hmac('sha256', $sal, self::semilla()), 0, 8);
    }

    /** Correos canario de esta instalacion (unicos, rastreables). */
    public static function correos_canario()
    {
        $dom = self::dominio_canario();
        $nombres = array('marta.r', 'jorge.l', 'ana.p', 'carlos.m', 'lucia.g', 'pedro.s', 'sofia.t', 'diego.f');
        $out = array();
        foreach ($nombres as $n) {
            $out[] = $n . '.' . self::codigo('mail' . $n) . '@' . $dom;
        }
        return $out;
    }

    // ---------------------------------------------------------------
    // Captura de la peticion (0.7.0): la foto completa de lo que el
    // propio visitante ENVIO a este servidor — cabeceras, cookies,
    // query string, metodo, ruta y puerto de origen. Nada de esto
    // sale a buscar nada a la maquina de nadie: es el sobre en el
    // que llego su propia peticion a nuestras puertas falsas, donde
    // no existe ningun usuario legitimo.
    // ---------------------------------------------------------------

    /** Recorta un texto de captura: sin saltos de linea y con tope. */
    public static function texto_captura($v, $tope)
    {
        $v = trim(str_replace(array("\r", "\n"), ' ', (string) $v));
        return strlen($v) > $tope ? substr($v, 0, $tope) : $v;
    }

    /** Mapa nombre => valor saneado (cabeceras, cookies o campos de un formulario). */
    public static function mapa_captura(array $src, $tope_valor, $max)
    {
        $out = array();
        foreach ($src as $k => $v) {
            if (count($out) >= $max) {
                break;
            }
            if (is_array($v) || is_object($v)) {
                $v = wp_json_encode($v);
            }
            $out[self::texto_captura($k, 64)] = self::texto_captura($v, $tope_valor);
        }
        return $out;
    }

    /** La peticion HTTP tal como llego, en campos listos para un evento. */
    public static function captura_peticion()
    {
        $cab = array();
        foreach ($_SERVER as $k => $v) {
            // 0.7.15: la cabecera Cookie jamás entra en la captura:
            // una cookie de sesión no es evidencia que haga falta y
            // sí es material sensible de quien pase por la puerta.
            if ($k === 'HTTP_COOKIE') {
                continue;
            }
            if (strpos($k, 'HTTP_') === 0 && is_scalar($v)) {
                $cab[str_replace('_', '-', substr($k, 5))] = $v;
            }
        }
        foreach (array('CONTENT_TYPE' => 'CONTENT-TYPE', 'CONTENT_LENGTH' => 'CONTENT-LENGTH') as $k => $n) {
            if (isset($_SERVER[$k]) && is_scalar($_SERVER[$k])) {
                $cab[$n] = $_SERVER[$k];
            }
        }
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) wp_unslash($_SERVER['REQUEST_URI']) : '';
        $partes = explode('?', $uri, 2);
        $srv = function ($k) {
            return isset($_SERVER[$k]) ? self::texto_captura(wp_unslash($_SERVER[$k]), 512) : '';
        };
        return array(
            'ua'        => $srv('HTTP_USER_AGENT'),
            'referer'   => self::texto_captura($srv('HTTP_REFERER'), 300),
            'idioma'    => self::texto_captura($srv('HTTP_ACCEPT_LANGUAGE'), 160),
            'xff'       => self::texto_captura($srv('HTTP_X_FORWARDED_FOR'), 200),
            'metodo'    => self::texto_captura($srv('REQUEST_METHOD'), 10),
            'ruta_http' => self::texto_captura($partes[0], 300),
            'qs'        => isset($partes[1]) ? self::texto_captura($partes[1], 512) : '',
            'puerto'    => isset($_SERVER['REMOTE_PORT']) ? (int) $_SERVER['REMOTE_PORT'] : 0,
            'cabeceras' => self::mapa_captura($cab, 512, 40),
            // 0.7.15: ya no se capturan cookies — ni sus valores ni
            // la cabecera Cookie (excluida arriba). Hasta la 0.7.14
            // el evento guardaba todas las cookies del visitante y
            // viajaban a la central con el resto de la captura; una
            // cookie de sesión de un navegador despistado no debe
            // quedar registrada ni salir del sitio.
        );
    }

    // ---------------------------------------------------------------
    // Registro de eventos (JSONL cifrado por linea, con rotacion)
    // ---------------------------------------------------------------

    public static function registrar($tipo, array $datos = array())
    {
        $ev = array_merge(array(
            'id'   => wp_generate_uuid4(),
            'ts'   => time(),
            'tipo' => $tipo,
            'ip'   => self::ip(),
        ), $datos);
        $linea = wp_json_encode($ev);
        if ($linea === false) {
            return;
        }
        self::transaccion('eventos', function ($dir) use ($linea) {
            $cifrada = self::cifrar($linea);
            if ($cifrada === false) {
                self::fallo('No se pudo cifrar el evento. No se guarda texto sin cifrar.');
                return;
            }
            $f = self::protegida($dir . '/eventos.jsonl');
            clearstatcache(true, $f);
            if (file_exists($f) && filesize($f) >= self::LOG_MAX) {
                self::rotar($f);
            }
            $payload = (!is_file($f) ? self::GUARDA : '') . $cifrada . "\n";
            if (@file_put_contents($f, $payload, FILE_APPEND | LOCK_EX) !== strlen($payload)) {
                self::fallo('No se pudo guardar el evento completo.');
            }
            @chmod($f, 0600);
        });
        // El primer ataque cazado (0.7.1): se anota una sola vez,
        // para que el panel ofrezca la activación FREE justo cuando
        // la protección ya demostró su valor en este sitio.
        if (in_array($tipo, array('login_senuelo', 'login_senuelo_vista', 'login_senuelo_olvido', 'ip_marcada', 'login_fallido', 'honeytoken_wpconfig', 'honeytoken_backup', 'impostor', 'escudo_bloqueo', 'login_real_fallido', 'puerta_real_tocada'), true)
            && !get_option('vidasede_primer_ataque')) {
            update_option('vidasede_primer_ataque', array(
                'ts'   => $ev['ts'],
                'ip'   => $ev['ip'],
                'tipo' => $tipo,
            ), false);
        }
        VIDASEDE_Reporter::encolar($ev);
    }

    /** $f es la ruta protegida (eventos.jsonl.php); las rotaciones son eventos.jsonl.N.php. */
    private static function rotar($f)
    {
        $r = function ($n) use ($f) {
            return str_replace('.jsonl.php', '.jsonl.' . $n . '.php', $f);
        };
        if (file_exists($r(3))) {
            @unlink($r(3));
        }
        if (file_exists($r(2))) {
            @rename($r(2), $r(3));
        }
        if (file_exists($r(1))) {
            @rename($r(1), $r(2));
        }
        @rename($f, $r(1));
    }

    /** Ultimos N eventos del registro (para el panel del dueño). */
    public static function ultimos_eventos($n = 20)
    {
        $dir = self::dir();
        if (!$dir) { return array(); }
        $f = self::protegida($dir . '/eventos.jsonl');
        if (!file_exists($f) && file_exists($dir . '/eventos.jsonl')) {
            $f = $dir . '/eventos.jsonl'; // Formato anterior aun sin migrar.
        }
        if (!file_exists($f)) {
            return array();
        }
        $lineas = @file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lineas === false) {
            return array();
        }
        $out = array();
        foreach (array_slice($lineas, -$n) as $l) {
            $plain = self::descifrar($l);
            if ($plain === false) {
                $plain = $l; // Linea anterior en claro.
            }
            $d = json_decode($plain, true);
            if (is_array($d)) {
                $out[] = $d;
            }
        }
        return array_reverse($out);
    }

    public static function contar_eventos()
    {
        $dir = self::dir();
        if (!$dir) { return 0; }
        $f = self::protegida($dir . '/eventos.jsonl');
        if (!file_exists($f) && file_exists($dir . '/eventos.jsonl')) {
            $f = $dir . '/eventos.jsonl';
        }
        if (!file_exists($f)) {
            return 0;
        }
        $c = 0;
        $h = @fopen($f, 'r');
        if ($h) {
            while (($l = fgets($h)) !== false) {
                if (strpos($l, '<?php') === 0) {
                    continue; // La linea de guarda no es un evento.
                }
                if (trim($l) !== '') {
                    $c++;
                }
            }
            fclose($h);
        }
        return $c;
    }

    public static function ip()
    {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
        // Solo una IP valida puede marcarse, guardarse o viajar a la red:
        // cualquier otra cosa que llegue en REMOTE_ADDR se descarta.
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
    }

    /** Una IP valida (v4 o v6), recortada; cadena vacia si no lo es. */
    public static function ip_valida($ip)
    {
        if (!is_string($ip)) { return ''; }
        $ip = trim($ip);
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
    }

    /** Metadatos de una contraseña intentada: NUNCA la contraseña. */
    public static function pw_meta($pw, $id = '')
    {
        $pw = (string) $pw;
        return array(
            'pw_len'       => strlen($pw),
            'pw_equals_id' => ($id !== '' && $pw === $id) ? 1 : 0,
            'pw_has_digit' => preg_match('/\d/', $pw) ? 1 : 0,
            'pw_has_alpha' => preg_match('/[A-Za-z]/', $pw) ? 1 : 0,
        );
    }

    // ---------------------------------------------------------------
    // Marcas (IPs) y lista blanca — marcas.json cifrado, con bloqueo
    // ---------------------------------------------------------------

    private static function leer_marcas()
    {
        $dir = self::dir();
        if (!$dir) { return array('ips' => array(), 'blanca' => array(), 'red' => array(), 'bloqueos' => array()); }
        $d = self::leer_json($dir . '/marcas.json');
        if (!is_array($d) || !isset($d['ips'], $d['blanca'])) {
            return array('ips' => array(), 'blanca' => array(), 'red' => array(), 'bloqueos' => array());
        }
        if (!isset($d['red']) || !is_array($d['red'])) {
            $d['red'] = array(); // instalaciones anteriores a la 0.3.0
        }
        if (!isset($d['bloqueos']) || !is_array($d['bloqueos'])) {
            $d['bloqueos'] = array(); // instalaciones anteriores a la 0.7.12
        }
        return $d;
    }

    /**
     * Sustituye la cuarentena de red por la del paquete vigente
     * (la central manda; lo caducado se descarta aqui mismo).
     */
    public static function sincronizar_red(array $ips, $tope = 500)
    {
        $tope = max(1, (int) $tope);
        $limpias = array();
        foreach ($ips as $e) {
            if (!is_array($e) || empty($e['ip']) || empty($e['hasta'])) { continue; }
            $ip = (string) $e['ip'];
            if (!filter_var($ip, FILTER_VALIDATE_IP)) { continue; }
            $hasta = (int) $e['hasta'];
            if ($hasta > time()) {
                $limpias[$ip] = $hasta;
            }
            if (count($limpias) >= $tope) { break; }
        }
        self::cambiar_marcas(function (&$m) use ($limpias) {
            $m['red'] = $limpias;
        });
        return count($limpias);
    }

    public static function total_red()
    {
        $m = self::leer_marcas();
        $n = 0;
        foreach ((array) $m['red'] as $hasta) {
            if ((int) $hasta > time()) { $n++; }
        }
        return $n;
    }

    private static function cambiar_marcas(callable $fn)
    {
        return self::transaccion('marcas', function ($dir) use ($fn) {
            $m = self::leer_marcas();
            $result = $fn($m);
            self::escribir_json($dir . '/marcas.json', $m);
            return $result;
        });
    }

    public static function en_blanca($ip)
    {
        // La lista blanca manual del dueño (0.6.18) es permanente y
        // manda sobre todo: se comprueba primero, antes que la
        // bendición automática de 24 horas.
        if (self::en_blanca_manual($ip)) {
            return true;
        }
        $m = self::leer_marcas();
        $fecha = isset($m['blanca'][$ip]) ? (int) $m['blanca'][$ip] : 0;
        return $fecha > time() - 24 * HOUR_IN_SECONDS;
    }

    public static function bendecir_ip($ip)
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) { return; }
        self::cambiar_marcas(function (&$m) use ($ip) {
            $m['blanca'][$ip] = time();
            unset($m['ips'][$ip]);
            unset($m['bloqueos'][$ip]); // Bendecir también levanta el bloqueo instantáneo (0.7.12).
        });
    }

    // ---------------------------------------------------------------
    // Lista blanca manual (0.6.18) — IPs exactas y rangos CIDR que
    // el dueño escribe en Ajustes. Es PERMANENTE (no caduca, a
    // diferencia de la bendición automática de 24 h, que sigue en
    // paralelo) y manda sobre todo lo demás: marcas, cuarentena de
    // red y cada módulo que consulta en_blanca() — trampa, escudo,
    // tráfico, honeytoken y el Login 404 la respetan sin tocarlos,
    // porque todos pasan por esa única comprobación central.
    // Vive en una opción de WordPress (no en el almacén cifrado)
    // porque es un ajuste del dueño, no evidencia.
    // ---------------------------------------------------------------

    const OPT_LISTA_BLANCA = 'vidasede_lista_blanca';

    private static $lista_manual = null;

    /** Las entradas guardadas: IPs exactas y rangos CIDR, ya validadas y normalizadas. */
    public static function lista_blanca_manual()
    {
        if (self::$lista_manual === null) {
            $v = get_option(self::OPT_LISTA_BLANCA, array());
            self::$lista_manual = is_array($v)
                ? array_values(array_filter(array_map('strval', $v), function ($e) { return $e !== ''; }))
                : array();
        }
        return self::$lista_manual;
    }

    /**
     * Valida UNA línea de la lista manual: devuelve la entrada tal
     * cual se guardará (la IP validada, o «red/prefijo») o '' si la
     * línea no es ni una IP ni un CIDR válido. Lo usa el guardado de
     * Ajustes: lo que aquí no pasa, no se guarda. La comparación al
     * consultar es siempre sobre los bytes de la dirección
     * (inet_pton), así que la forma de escribirla — mayúsculas en un
     * IPv6, o una red con bits de host — no cambia el resultado.
     */
    public static function sanear_entrada_blanca($linea)
    {
        $linea = trim((string) $linea);
        if ($linea === '') {
            return '';
        }
        if (strpos($linea, '/') === false) {
            return self::ip_valida($linea);
        }
        $partes = explode('/', $linea, 2);
        $ip = self::ip_valida(trim($partes[0]));
        $prefijo_txt = trim($partes[1]);
        if ($ip === '' || !preg_match('/^\d{1,3}$/', $prefijo_txt)) {
            return '';
        }
        $bin = @inet_pton($ip);
        if ($bin === false || (int) $prefijo_txt > strlen($bin) * 8) {
            return '';
        }
        return $ip . '/' . (int) $prefijo_txt;
    }

    /** ¿Cae la IP dentro del rango CIDR? Solo dentro de la misma familia (v4 con v4, v6 con v6). */
    private static function ip_en_cidr($ip, $cidr)
    {
        $partes = explode('/', (string) $cidr, 2);
        if (count($partes) !== 2) {
            return false;
        }
        $a = @inet_pton($ip);
        $b = @inet_pton($partes[0]);
        if ($a === false || $b === false || strlen($a) !== strlen($b)) {
            return false;
        }
        $prefijo = (int) $partes[1];
        $bytes = $prefijo >> 3;
        $bits = $prefijo & 7;
        if ($bytes > 0 && substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
            return false;
        }
        if ($bits) {
            $mascara = 0xFF << (8 - $bits);
            return (ord($a[$bytes]) & $mascara) === (ord($b[$bytes]) & $mascara);
        }
        return true;
    }

    /** ¿Está la IP en la lista blanca manual del dueño? (exacta o dentro de un CIDR) */
    public static function en_blanca_manual($ip)
    {
        $ip = self::ip_valida($ip);
        $bin = $ip === '' ? false : @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        foreach (self::lista_blanca_manual() as $entrada) {
            if (strpos($entrada, '/') === false) {
                // Comparación por bytes: la misma IPv6 escrita de
                // otra forma (mayúsculas, sin comprimir) también casa.
                if (@inet_pton($entrada) === $bin) {
                    return true;
                }
            } elseif (self::ip_en_cidr($ip, $entrada)) {
                return true;
            }
        }
        return false;
    }

    public static function anotar_fallo($ip, $ventana_seg)
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) { return 0; }
        $res = self::cambiar_marcas(function (&$m) use ($ip, $ventana_seg) {
            $now = time();
            if (!isset($m['ips'][$ip])) {
                $m['ips'][$ip] = array('fallos' => array(), 'hasta' => 0, 'toques' => 0);
            }
            $d = &$m['ips'][$ip];
            $d['fallos'][] = $now;
            $d['toques'] = (int) $d['toques'] + 1;
            $d['fallos'] = array_slice(array_values(array_filter($d['fallos'], function ($t) use ($now, $ventana_seg) {
                return (int) $t >= $now - $ventana_seg;
            })), -100);
            // Limite de memoria por IP; limpiar entradas antiguas.
            foreach ($m['ips'] as $key => $item) {
                if (($item['hasta'] ?? 0) < $now && empty(array_filter((array) ($item['fallos'] ?? array()), function ($t) use ($now) { return $t > $now - 86400; }))) {
                    unset($m['ips'][$key]);
                }
            }
            return count($d['fallos']);
        });
        return (int) $res;
    }

    public static function marcar($ip, $horas)
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) { return; }
        self::cambiar_marcas(function (&$m) use ($ip, $horas) {
            if (!isset($m['ips'][$ip])) {
                $m['ips'][$ip] = array('fallos' => array(), 'hasta' => 0, 'toques' => 0);
            }
            $m['ips'][$ip]['hasta'] = time() + min(720, max(1, (int) $horas)) * HOUR_IN_SECONDS;
        });
    }

    public static function esta_marcada($ip)
    {
        if (!$ip || self::en_blanca($ip)) { return false; }
        $m = self::leer_marcas();
        if (isset($m['ips'][$ip]) && (int) $m['ips'][$ip]['hasta'] > time()) {
            return true;
        }
        // Cuarentena de red (0.3.0): la lista blanca del dueño manda
        // tambien sobre la red — ya se comprobo arriba.
        return isset($m['red'][$ip]) && (int) $m['red'][$ip] > time();
    }

    // ---------------------------------------------------------------
    // Bloqueo instantaneo (0.7.12) — el cajon «bloqueos» de
    // marcas.json: ip => {desde, hasta, via, toques}. Lo escribe
    // VIDASEDE_Bloqueo al primer toque de una puerta falsa y lo
    // hace cumplir su vigilante en cada peticion. Vive separado de
    // las marcas a proposito: una marca ANOTA a la IP (y con el
    // Modo Escudo la frena en el login); un bloqueo instantaneo
    // CIERRA el sitio entero a esa IP desde el primer intento
    // contra una puerta donde no existe ningun usuario legitimo.
    // ---------------------------------------------------------------

    public static function bloquear($ip, $horas, $via = '')
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) { return; }
        self::cambiar_marcas(function (&$m) use ($ip, $horas, $via) {
            $ahora = time();
            if (!isset($m['bloqueos'][$ip]) || (int) ($m['bloqueos'][$ip]['hasta'] ?? 0) <= $ahora) {
                $m['bloqueos'][$ip] = array('desde' => $ahora, 'hasta' => 0, 'via' => (string) $via, 'toques' => 0);
            }
            $m['bloqueos'][$ip]['hasta'] = $ahora + min(720, max(1, (int) $horas)) * HOUR_IN_SECONDS;
            $m['bloqueos'][$ip]['toques'] = (int) ($m['bloqueos'][$ip]['toques'] ?? 0) + 1;
            if ((string) $via !== '') {
                $m['bloqueos'][$ip]['via'] = (string) $via;
            }
            // Limpieza de paso: fuera los bloqueos caducados ajenos.
            foreach ($m['bloqueos'] as $k => $b) {
                if ($k !== $ip && (int) ($b['hasta'] ?? 0) <= $ahora) {
                    unset($m['bloqueos'][$k]);
                }
            }
        });
    }

    public static function esta_bloqueada($ip)
    {
        if (!$ip || self::en_blanca($ip)) { return false; }
        $m = self::leer_marcas();
        return isset($m['bloqueos'][$ip]) && (int) ($m['bloqueos'][$ip]['hasta'] ?? 0) > time();
    }

    public static function bloqueos_activos()
    {
        $m = self::leer_marcas();
        $out = array();
        foreach ((array) $m['bloqueos'] as $ip => $d) {
            if (is_array($d) && (int) ($d['hasta'] ?? 0) > time()) {
                $out[$ip] = $d;
            }
        }
        return $out;
    }

    public static function total_bloqueos()
    {
        return count(self::bloqueos_activos());
    }

    public static function fallos_en_ventana($ip, $ventana_seg)
    {
        $m = self::leer_marcas();
        if (empty($m['ips'][$ip]['fallos'])) { return 0; }
        $lim = time() - $ventana_seg;
        return count(array_filter($m['ips'][$ip]['fallos'], function ($t) use ($lim) { return $t >= $lim; }));
    }

    public static function ips_marcadas()
    {
        $m = self::leer_marcas();
        $out = array();
        foreach ((array) $m['ips'] as $ip => $d) {
            if ((int) $d['hasta'] > time()) {
                $out[$ip] = $d;
            }
        }
        return $out;
    }

    public static function total_blanca()
    {
        $m = self::leer_marcas();
        return count(array_filter((array) $m['blanca'], function ($t) { return (int) $t > time() - DAY_IN_SECONDS; }));
    }

    public static function vaciar_marcas()
    {
        self::cambiar_marcas(function (&$m) { $m['ips'] = array(); $m['bloqueos'] = array(); });
    }

    /**
     * Levanta el bloqueo instantáneo de UNA IP (0.7.13): fuera su
     * entrada del cajón «bloqueos» y fuera su marca local de «ips»
     * — la intención del dueño al pulsar el botón de la vista Red
     * es «esta IP está perdonada aquí» (el caso típico: el propio
     * dueño probando su trampa, o un visitante legítimo atrapado).
     * Hasta la 0.7.12 la tabla de bloqueos era de solo lectura y
     * la única salida era el borrado nuclear de vaciar_marcas().
     *
     * NO toca el cajón «red»: la cuarentena de la red la gestiona
     * la central y se reaplica con el paquete diario. Si la IP
     * también está condenada por la red, esta_marcada() la seguirá
     * viendo marcada por esa vía aunque su bloqueo instantáneo
     * local ya no exista; el panel lo dice en el aviso al levantar.
     *
     * Devuelve true si había algo que levantar (bloqueo o marca).
     */
    public static function levantar_bloqueo($ip)
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) { return false; }
        $res = self::cambiar_marcas(function (&$m) use ($ip) {
            $habia = isset($m['bloqueos'][$ip]) || isset($m['ips'][$ip]);
            unset($m['bloqueos'][$ip]);
            unset($m['ips'][$ip]);
            return $habia;
        });
        return (bool) $res;
    }

    /**
     * Pasar una IP a la lista blanca manual (0.7.14): el botón por
     * fila de las tablas del panel. La IP entra en la lista del
     * dueño (la opción vidasede_lista_blanca, permanente, la misma
     * que se edita a mano en Ajustes) si no estaba ya — ni exacta
     * ni cubierta por un rango CIDR de la lista — y, como manda la
     * semántica de la blanca, su bloqueo instantáneo y su marca
     * local desaparecen en el mismo gesto: desde esa dirección no
     * se marca ni se bloquea, tampoco por la cuarentena de la red
     * (en_blanca() la comprueba antes que todo lo demás).
     *
     * Devuelve true si la IP es válida y quedó en la lista.
     */
    public static function pasar_a_blanca($ip)
    {
        $ip = self::ip_valida($ip);
        if ($ip === '') { return false; }
        if (!self::en_blanca_manual($ip)) {
            $lista = self::lista_blanca_manual();
            $lista[] = $ip;
            update_option(self::OPT_LISTA_BLANCA, $lista, false);
            self::$lista_manual = null; // Que la próxima lectura vea la lista nueva.
        }
        self::cambiar_marcas(function (&$m) use ($ip) {
            unset($m['bloqueos'][$ip]);
            unset($m['ips'][$ip]);
        });
        return true;
    }
}
