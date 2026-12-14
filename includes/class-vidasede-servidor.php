<?php
/**
 * Vidal Security Decoy — la denegación por servidor (0.7.14).
 *
 * El hueco que tapa: el vigilante PHP (VIDASEDE_Bloqueo) ordena el
 * 403 en init, pero los sitios con LiteSpeed Cache sirven el
 * frontal desde la caché ANTES de que PHP corra — el bloqueo
 * muerde en el login (nunca cacheado) y no en la web. La
 * denegación tiene que vivir en las reglas del servidor, que se
 * aplican antes que la caché.
 *
 * Esta clase mantiene en el .htaccess de la raíz del sitio UNA
 * sección propia, entre los marcadores «# BEGIN Vidal Security
 * Decoy» y «# END Vidal Security Decoy», con una denegación
 * mod_rewrite por cada IP con bloqueo instantáneo vigente (la
 * sintaxis vale igual en Apache y en LiteSpeed). Solo entran los
 * bloqueos instantáneos: el conjunto es pequeño y rota a las 24 h;
 * las marcas normales NO van al .htaccess (las sigue tratando el
 * vigilante PHP, que queda como segunda capa, sin cambios).
 *
 * La sección se regenera en cada cambio del cajón de bloqueos
 * (aplicar, levantar, bendecir, vaciar todas) y en el latido
 * horario, que poda los caducados. Sin bloqueos activos, la
 * sección desaparece entera del fichero.
 *
 * Seguridad del fichero (innegociable):
 *  - Solo se toca el tramo entre marcadores; el resto del
 *    .htaccess (el bloque de WordPress, las reglas de LiteSpeed
 *    Cache) queda byte a byte intacto.
 *  - Antes de escribir se guarda el contenido previo en el
 *    almacén protegido del plugin (htaccess-respaldo).
 *  - La escritura es atómica: fichero temporal en el mismo
 *    directorio y rename encima, conservando los permisos.
 *  - Si los marcadores están incompletos, el fichero no se puede
 *    leer/escribir o el respaldo falla, NO se toca nada: el
 *    plugin sigue con el vigilante PHP y el estado queda anotado
 *    en la opción vidasede_servidor_estado para que el panel lo
 *    diga («activa» / «no disponible» y por qué). Sin reintentos
 *    en bucle: se vuelve a intentar en el siguiente cambio de
 *    bloqueos o en el siguiente latido.
 *
 * La coincidencia es por REMOTE_ADDR (la IP de la conexión, lo
 * único que mod_rewrite puede ver): en sitios tras un proxy que
 * reescribe la conexión, la capa del servidor cubre lo que el
 * proxy le presenta y el vigilante PHP sigue resolviendo la IP
 * real por cabeceras como hasta ahora.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Servidor
{
    const MARCA_INICIO = '# BEGIN Vidal Security Decoy';
    const MARCA_FIN = '# END Vidal Security Decoy';
    const OPT_ESTADO = 'vidasede_servidor_estado';

    /** La ruta del .htaccess de la raíz del sitio. */
    public static function ruta()
    {
        $base = function_exists('get_home_path') ? (string) get_home_path() : (string) ABSPATH;
        return rtrim($base, '/\\') . '/.htaccess';
    }

    /** El estado anotado de la última sincronización (para el panel). */
    public static function estado()
    {
        $e = function_exists('get_option') ? get_option(self::OPT_ESTADO, array()) : array();
        $e = is_array($e) ? $e : array();
        return array(
            'ok'     => !empty($e['ok']),
            'ips'    => (int) ($e['ips'] ?? 0),
            'motivo' => (string) ($e['motivo'] ?? ''),
            'ts'     => (int) ($e['ts'] ?? 0),
        );
    }

    private static function anotar_estado($ok, $ips, $motivo)
    {
        if (function_exists('update_option')) {
            update_option(self::OPT_ESTADO, array(
                'ok'     => (bool) $ok,
                'ips'    => (int) $ips,
                'motivo' => (string) $motivo,
                'ts'     => time(),
            ), false);
        }
    }

    /** La sección completa para un conjunto de IPs ('' si no hay ninguna). */
    private static function seccion(array $ips)
    {
        if (!$ips) {
            return '';
        }
        $s = self::MARCA_INICIO . "\n"
            . '# Denegación por servidor (0.7.14): IPs con bloqueo instantáneo vigente.' . "\n"
            . '# La genera y la mantiene Vidal Security Decoy; no la edites a mano.' . "\n"
            . '<IfModule mod_rewrite.c>' . "\n"
            . 'RewriteEngine On' . "\n";
        foreach ($ips as $ip) {
            // preg_quote escapa los puntos de la IPv4 y los dos
            // puntos de la IPv6: la forma escapada casa igual y
            // ningún carácter de la IP puede romper la expresión.
            $s .= 'RewriteCond %{REMOTE_ADDR} ^' . preg_quote($ip, '/') . '$' . "\n"
                . 'RewriteRule .* - [F,L]' . "\n";
        }
        $s .= '</IfModule>' . "\n"
            . self::MARCA_FIN . "\n";
        return $s;
    }

    /**
     * Regenera la sección del .htaccess desde el cajón de
     * bloqueos vigentes. Idempotente: si el contenido resultante
     * es el que ya hay, no escribe. Devuelve true si el fichero
     * quedó como debe (o no había nada que cambiar); false si la
     * denegación por servidor no está disponible, con el motivo
     * anotado en el estado. Nunca lanza ni rompe la petición.
     */
    public static function sincronizar()
    {
        try {
            return self::sincronizar_int();
        } catch (\Throwable $e) {
            self::anotar_estado(false, 0, 'error inesperado: ' . $e->getMessage());
            return false;
        }
    }

    private static function sincronizar_int()
    {
        $ips = array_keys(VIDASEDE_Store::bloqueos_activos());
        sort($ips, SORT_STRING);

        $ruta = self::ruta();
        $existe = is_file($ruta);
        $actual = '';
        if ($existe) {
            $actual = @file_get_contents($ruta);
            if ($actual === false) {
                self::anotar_estado(false, count($ips), 'no se pudo leer el .htaccess');
                return false;
            }
        }

        // Localizar el tramo propio SIN tocar lo demás: desde el
        // principio de la línea del marcador inicial hasta el
        // final de la línea del marcador final.
        $posIni = strpos($actual, self::MARCA_INICIO);
        $posFin = strpos($actual, self::MARCA_FIN);
        if (($posIni === false) !== ($posFin === false) || ($posIni !== false && $posFin < $posIni)) {
            self::anotar_estado(false, count($ips), 'los marcadores de la sección propia están incompletos en el .htaccess; no se toca');
            return false;
        }
        if ($posIni !== false) {
            $nl = strrpos(substr($actual, 0, $posIni), "\n");
            $desde = ($nl === false) ? 0 : $nl + 1;
            $nl = strpos($actual, "\n", $posFin);
            $hasta = ($nl === false) ? strlen($actual) : $nl + 1;
            $antes = substr($actual, 0, $desde);
            $despues = substr($actual, $hasta);
        } else {
            $antes = $actual;
            $despues = '';
        }

        $seccion = self::seccion($ips);
        $nuevo = $antes;
        if ($seccion !== '') {
            if ($nuevo !== '' && substr($nuevo, -1) !== "\n") {
                $nuevo .= "\n";
            }
            $nuevo .= $seccion;
        }
        $nuevo .= $despues;

        if ($nuevo === $actual) {
            self::anotar_estado(true, count($ips), '');
            return true;
        }

        if ($existe && !is_writable($ruta)) {
            self::anotar_estado(false, count($ips), 'el .htaccess no es escribible');
            return false;
        }
        if (!$existe && !is_writable(dirname($ruta))) {
            self::anotar_estado(false, count($ips), 'la raíz del sitio no es escribible para crear el .htaccess');
            return false;
        }

        // Respaldo previo, en el almacén protegido del plugin:
        // sin respaldo guardado no se escribe.
        if ($existe) {
            $dir = VIDASEDE_Store::dir();
            if (!$dir || !@file_put_contents($dir . '/htaccess-respaldo.txt', $actual)) {
                self::anotar_estado(false, count($ips), 'no se pudo guardar el respaldo previo del .htaccess');
                return false;
            }
        }

        // Escritura atómica: temporal en el mismo directorio y
        // rename encima, conservando los permisos del original.
        $tmp = @tempnam(dirname($ruta), 'vsdht');
        if ($tmp === false || dirname($tmp) !== dirname($ruta)) {
            if ($tmp !== false) {
                @unlink($tmp);
            }
            self::anotar_estado(false, count($ips), 'no se pudo crear el fichero temporal junto al .htaccess');
            return false;
        }
        if (@file_put_contents($tmp, $nuevo) === false) {
            @unlink($tmp);
            self::anotar_estado(false, count($ips), 'no se pudo escribir el fichero temporal');
            return false;
        }
        @chmod($tmp, $existe ? (fileperms($ruta) & 0777) : 0644);
        if (!@rename($tmp, $ruta)) {
            @unlink($tmp);
            self::anotar_estado(false, count($ips), 'no se pudo reemplazar el .htaccess');
            return false;
        }

        self::anotar_estado(true, count($ips), '');
        return true;
    }
}
