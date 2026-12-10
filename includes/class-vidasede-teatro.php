<?php
/**
 * Vidal Security Decoy — el teatro de las puertas falsas (0.7.8).
 *
 * Hasta la 0.7.7 las dos puertas falsas (la clásica de wp-login.php
 * y el Login 404) respondían a TODO intento con el mismo error
 * genérico y, al superar el umbral de la ventana, con un 404. Un
 * sitio real con un plugin de seguridad no se comporta así: bloquea
 * cuentas, pide códigos de verificación, caduca contraseñas, a
 * veces está «ocupado»… y sobre todo no responde en un parpadeo.
 * Desde la 0.7.8 las puertas falsas representan esa obra, y esta
 * clase es el director: las dos vías comparten el mismo estado y
 * las mismas reglas, para que el sitio falso sea UNO solo se mire
 * por la puerta que se mire.
 *
 * EL REPERTORIO (ante un intento de login en una puerta falsa):
 *  - «incorrecta»: el error genérico de siempre (la base).
 *  - «bloqueo»: tras N fallos del mismo usuario+IP, la «cuenta»
 *    queda bloqueada X minutos y durante la ventana toda respuesta
 *    es el bloqueo, con los minutos que quedan.
 *  - «2fa»: en algunas «personalidades», tras unos fallos la puerta
 *    pasa a pedir un código de verificación «enviado por correo».
 *    Ningún código valida jamás: cada código mal suma a su propio
 *    contador y el tercer código mal impone el bloqueo.
 *  - «caducada»: en otras personalidades, la puerta anuncia que la
 *    contraseña «ha caducado» y manda al flujo de restablecimiento
 *    falso; una clave caducada sigue caducada en cada intento.
 *  - «ocupado»: de cuando en cuando (poca frecuencia), un 503
 *    creíble de servidor ocupado; no consume fallo: el servidor
 *    «ni procesó» el intento.
 *  - «404»: la escalada de siempre, pero ahora llega tras TRES
 *    ciclos completos de bloqueo de algún usuario de la IP: quien
 *    insiste a ese nivel ya vio todo el teatro y la ruta pasa a
 *    «no existir» para su IP durante la ventana de la marca.
 *
 * COHERENCIA (el corazón del diseño): la variedad es ENTRE
 * atacantes; dentro de cada combinación IP+usuario manda un estado
 * guardado (transient con TTL deslizante de 1 hora): contador de
 * fallos, bloqueo activo y su expiración, paso 2FA pendiente y su
 * expiración, marca de «caducada» y ciclos de bloqueo cumplidos.
 * Las respuestas DERIVAN de ese estado, nunca de un dado por
 * petición: nada de alternar bloqueado/incorrecta en la misma
 * ventana. La «personalidad» del sitio falso para cada IP+usuario
 * (umbral de bloqueo entre 3 y 5, bloqueo de 10 a 30 minutos, si
 * aparece el 2FA y a qué fallo, si aparece la caducada y a qué
 * fallo) se deriva de una semilla estable: HMAC de la semilla de
 * la instalación con la IP y el usuario. Distinta entre atacantes,
 * idéntica para el mismo atacante en cada visita.
 *
 * EL TARPIT (hacerles gastar): cada respuesta de una puerta falsa
 * —intentos, códigos del 2FA, restablecimientos y hasta las vistas
 * de la pantalla, estas con un jitter corto— duerme una demora
 * irregular: base al azar de 3 a 12 segundos que crece 1,5 s por
 * intento previo de la misma IP en la ventana, con techo de 20 s.
 * El total por petición queda siempre por debajo de 25 s, con
 * margen sobre el max_execution_time típico del hosting. Solo las
 * rutas falsas duermen: el login real y el resto del sitio no se
 * tocan (la trampa del login real conserva su propio tarpit corto
 * de siempre). La demora aplicada viaja en el evento («demora_s»)
 * y la respuesta servida también («respuesta»), para que el
 * estudio de la red aprenda qué obra funciona con cada atacante.
 *
 * Sin ajustes nuevos: el teatro va siempre activo mientras la
 * puerta falsa lo esté (doctrina de la casa: lo que debe ir
 * siempre no se presenta como opción). Las IPs de la lista blanca
 * quedan fuera de la obra, como de todo lo demás: para ellas la
 * puerta responde el error genérico, sin estado, sin bloqueo y
 * sin demora.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Teatro
{
    const TTL_ESTADO    = 3600;  // s: TTL deslizante del estado por IP+usuario
    const PASO_2FA_TTL  = 600;   // s: cuánto dura el paso «código pendiente»
    const CICLOS_404    = 3;     // ciclos de bloqueo tras los que la ruta «desaparece»
    const FLAG404_TTL   = 600;   // s: cuánto dura la desaparición (se renueva si insiste)
    const DEMORA_BASE_MIN_MS = 3000;
    const DEMORA_BASE_MAX_MS = 12000;
    const DEMORA_POR_INTENTO_MS = 1500;
    const DEMORA_TOPE_MS = 20000; // techo duro: total por petición < 25 s
    const VISTA_MIN_MS = 200;
    const VISTA_MAX_MS = 900;

    // ---------------------------------------------------------------
    // La personalidad: función determinista de (semilla, IP, usuario)
    // ---------------------------------------------------------------

    /**
     * La personalidad del sitio falso para este atacante: estable
     * entre visitas (misma IP+usuario → la misma) y distinta entre
     * atacantes. Pura salvo por la semilla de la instalación.
     *
     * @return array{umbral:int, bloqueo_min:int, dosfa_en:?int, caducada_en:?int}
     */
    public static function personalidad($ip, $usuario)
    {
        $h = hash_hmac('sha256', 'teatro|' . (string) $ip . '|' . strtolower((string) $usuario), VIDASEDE_Store::semilla());
        $b = function ($i) use ($h) {
            return (int) hexdec(substr($h, $i * 2, 2));
        };
        $umbral = 3 + ($b(0) % 3);              // 3..5 fallos para bloquear
        $bloqueo_min = 10 + ($b(1) % 21);       // 10..30 minutos de bloqueo
        $dosfa_en = null;
        if (($b(2) % 100) < 30) {               // ~30 % de las personalidades piden código
            $dosfa_en = 2 + ($b(3) % 2);        // al 2.º o 3.er fallo…
            if ($dosfa_en >= $umbral) {
                $dosfa_en = $umbral - 1;        // …siempre antes del bloqueo
            }
        }
        $caducada_en = null;
        if (($b(4) % 100) < 20) {               // ~20 % anuncian la clave caducada
            $caducada_en = 1 + ($b(5) % 2);     // al 1.er o 2.º fallo
        }
        return array(
            'umbral'      => $umbral,
            'bloqueo_min' => $bloqueo_min,
            'dosfa_en'    => $dosfa_en,
            'caducada_en' => $caducada_en,
        );
    }

    /** ¿Toca el 503 ocasional en este intento? Determinista por (IP, usuario, nº de intento de la IP). */
    private static function toca_ocupado($ip, $usuario, $n_ip)
    {
        $h = hash_hmac('sha256', 'ocupado|' . (string) $ip . '|' . strtolower((string) $usuario) . '|' . (int) $n_ip, VIDASEDE_Store::semilla());
        return ((int) hexdec(substr($h, 0, 2)) % 100) < 5; // ~5 % de los intentos
    }

    // ---------------------------------------------------------------
    // El estado por IP+usuario (transient con TTL deslizante)
    // ---------------------------------------------------------------

    private static function clave_estado($ip, $usuario)
    {
        return 'vidasede_te_' . md5((string) $ip . '|' . strtolower((string) $usuario));
    }

    private static function clave_flag404($ip)
    {
        return 'vidasede_te404_' . md5((string) $ip);
    }

    /** ¿La ruta ya «no existe» para esta IP (escalada tras los ciclos de bloqueo)? */
    public static function ip_en_404($ip)
    {
        if ((string) $ip === '') {
            return false;
        }
        return (bool) get_transient(self::clave_flag404((string) $ip));
    }

    private static function estado_nuevo()
    {
        return array(
            'fallos'         => 0,
            'bloqueado_hasta' => 0,
            'paso'           => 'login',
            'paso_hasta'     => 0,
            'intentos_2fa'   => 0,
            'caducada'       => 0,
            'ciclos'         => 0,
            'visto'          => 0,
        );
    }

    private static function cargar($ip, $usuario)
    {
        $k = self::clave_estado($ip, $usuario);
        $e = get_transient($k);
        if (!is_array($e)) {
            $e = self::estado_nuevo();
        }
        return array($k, array_merge(self::estado_nuevo(), $e));
    }

    private static function guardar($k, array $e)
    {
        $e['visto'] = time();
        set_transient($k, $e, self::TTL_ESTADO);
    }

    /** La foto del estado que viaja en el evento (compacta y estable). */
    private static function foto(array $e, array $per)
    {
        return array(
            'fallos'         => (int) $e['fallos'],
            'umbral'         => (int) $per['umbral'],
            'bloqueo_hasta'  => (int) $e['bloqueado_hasta'],
            'paso'           => (string) $e['paso'],
            'ciclos'         => (int) $e['ciclos'],
        );
    }

    private static function minutos_restantes($hasta, $ahora)
    {
        return max(1, (int) ceil(((int) $hasta - (int) $ahora) / 60));
    }

    /** Impone el bloqueo sobre el estado (por referencia) y lo guarda. */
    private static function imponer_bloqueo($ip, $k, array &$e, array $per, $ahora)
    {
        $e['bloqueado_hasta'] = $ahora + $per['bloqueo_min'] * 60;
        $e['paso'] = 'login';
        $e['paso_hasta'] = 0;
        $e['intentos_2fa'] = 0;
        $e['ciclos'] = (int) $e['ciclos'] + 1;
        self::guardar($k, $e);
        if ($e['ciclos'] >= self::CICLOS_404) {
            // La escalada de la casa: tras tres ciclos completos la
            // ruta deja de existir para esta IP. La marca se renueva
            // en cada procesar() mientras la IP siga golpeando.
            set_transient(self::clave_flag404((string) $ip), 1, self::FLAG404_TTL);
        }
    }

    // ---------------------------------------------------------------
    // El tarpit: cuánto duerme esta respuesta (sin dormir todavía)
    // ---------------------------------------------------------------

    /**
     * Demora de un intento contra una puerta falsa, en segundos:
     * base irregular de 3–12 s que crece con los intentos previos
     * de la IP en la ventana, con techo de 20 s. Nunca, sumada al
     * proceso normal de la petición, acerca al límite de 25 s.
     */
    public static function demora_para($n_ip)
    {
        $base = wp_rand(self::DEMORA_BASE_MIN_MS, self::DEMORA_BASE_MAX_MS);
        $extra = max(0, (int) $n_ip - 1) * self::DEMORA_POR_INTENTO_MS;
        $ms = min(self::DEMORA_TOPE_MS, $base + $extra);
        return round($ms / 1000, 1);
    }

    /** Demora corta de una vista de la pantalla falsa (0,2–0,9 s): la página «tarda en cargar». */
    public static function demora_vista()
    {
        return round(wp_rand(self::VISTA_MIN_MS, self::VISTA_MAX_MS) / 1000, 1);
    }

    /** Duerme los segundos indicados (0 = nada). El único sleep del teatro. */
    public static function dormir($segundos)
    {
        $ms = (int) round(((float) $segundos) * 1000);
        if ($ms > 0) {
            usleep($ms * 1000);
        }
    }

    // ---------------------------------------------------------------
    // El director: procesa un envío contra una puerta falsa
    // ---------------------------------------------------------------

    /**
     * Decide la respuesta de la obra para este envío y actualiza el
     * estado. NO duerme ni pinta nada: devuelve la decisión y la
     * demora que la puerta debe aplicar (con dormir()) antes de
     * servir la pantalla, para que el evento pueda registrarla.
     *
     * @param string $ip        IP del visitante ('' si no hay).
     * @param string $usuario   Usuario probado en el envío.
     * @param bool   $es_codigo true si el envío es del paso 2FA (trae el campo del código).
     * @param bool   $en_blanca true si la IP está en la lista blanca (fuera de la obra).
     * @param int    $n_ip      Intentos de esta IP en la ventana, incluido el de ahora.
     * @return array{respuesta:string, demora_s:float, minutos_bloqueo:int, codigo_error:bool, escalada_404:bool, estado:array}
     */
    public static function procesar($ip, $usuario, $es_codigo, $en_blanca, $n_ip)
    {
        $ip = (string) $ip;
        $usuario = (string) $usuario;
        $per = self::personalidad($ip, $usuario);
        $salida = array(
            'respuesta'       => 'incorrecta',
            'demora_s'        => ($ip === '' || $en_blanca) ? 0.0 : self::demora_para($n_ip),
            'minutos_bloqueo' => 0,
            'codigo_error'    => false,
            'escalada_404'    => false,
            'estado'          => self::foto(self::estado_nuevo(), $per),
        );
        if ($ip === '' || $en_blanca) {
            // Fuera de la obra: el error genérico de siempre, sin
            // estado, sin bloqueo y sin demora (como hasta la 0.7.7).
            return $salida;
        }

        list($k, $e) = self::cargar($ip, $usuario);
        $ahora = time();

        // La ruta ya «desapareció» para esta IP: se renueva la
        // marca mientras siga golpeando y la respuesta es el 404.
        if (self::ip_en_404($ip)) {
            set_transient(self::clave_flag404($ip), 1, self::FLAG404_TTL);
            $salida['respuesta'] = '404';
            $salida['escalada_404'] = true;
            $salida['estado'] = self::foto($e, $per);
            return $salida;
        }

        // Bloqueo vigente: dentro de la ventana TODA respuesta es
        // el bloqueo, con los minutos que quedan. No se extiende.
        if ((int) $e['bloqueado_hasta'] > $ahora) {
            self::guardar($k, $e);
            $salida['respuesta'] = 'bloqueo';
            $salida['minutos_bloqueo'] = self::minutos_restantes($e['bloqueado_hasta'], $ahora);
            $salida['estado'] = self::foto($e, $per);
            return $salida;
        }

        // Paso 2FA pendiente y vigente: la puerta solo habla del
        // código. Un envío de credenciales vuelve a la pantalla del
        // código; un código mal suma, y el tercero impone bloqueo.
        if ($e['paso'] === '2fa' && (int) $e['paso_hasta'] > $ahora) {
            if ($es_codigo) {
                $e['intentos_2fa'] = (int) $e['intentos_2fa'] + 1;
                if ($e['intentos_2fa'] >= 3) {
                    self::imponer_bloqueo($ip, $k, $e, $per, $ahora);
                    $salida['respuesta'] = 'bloqueo';
                    $salida['minutos_bloqueo'] = $per['bloqueo_min'];
                    $salida['escalada_404'] = self::ip_en_404($ip);
                    $salida['estado'] = self::foto($e, $per);
                    return $salida;
                }
                self::guardar($k, $e);
                $salida['respuesta'] = '2fa';
                $salida['codigo_error'] = true;
                $salida['estado'] = self::foto($e, $per);
                return $salida;
            }
            $salida['respuesta'] = '2fa';
            $salida['estado'] = self::foto($e, $per);
            return $salida;
        }
        if ($e['paso'] === '2fa') {
            // El paso caducó en silencio: se vuelve al login normal
            // conservando los fallos acumulados.
            $e['paso'] = 'login';
            $e['paso_hasta'] = 0;
            $e['intentos_2fa'] = 0;
        }

        // Servidor «ocupado»: ocasional y sin coste para el
        // contador — el intento «ni se procesó».
        if (self::toca_ocupado($ip, $usuario, $n_ip)) {
            self::guardar($k, $e);
            $salida['respuesta'] = 'ocupado';
            $salida['estado'] = self::foto($e, $per);
            return $salida;
        }

        // Un intento de credenciales de verdad (para la obra, todo
        // intento lo es): suma un fallo y el estado manda.
        $e['fallos'] = (int) $e['fallos'] + 1;
        if ($per['caducada_en'] !== null && !$e['caducada'] && $e['fallos'] >= $per['caducada_en']) {
            $e['caducada'] = 1;
        }
        if ($e['fallos'] >= $per['umbral']) {
            self::imponer_bloqueo($ip, $k, $e, $per, $ahora);
            $salida['respuesta'] = 'bloqueo';
            $salida['minutos_bloqueo'] = $per['bloqueo_min'];
            $salida['escalada_404'] = self::ip_en_404($ip);
            $salida['estado'] = self::foto($e, $per);
            return $salida;
        }
        if ($e['caducada']) {
            // Una clave caducada sigue caducada: la obra no se
            // contradice dentro de la misma ventana.
            self::guardar($k, $e);
            $salida['respuesta'] = 'caducada';
            $salida['estado'] = self::foto($e, $per);
            return $salida;
        }
        if ($per['dosfa_en'] !== null && $e['fallos'] >= $per['dosfa_en']) {
            $e['paso'] = '2fa';
            $e['paso_hasta'] = $ahora + self::PASO_2FA_TTL;
            $e['intentos_2fa'] = 0;
            self::guardar($k, $e);
            $salida['respuesta'] = '2fa';
            $salida['estado'] = self::foto($e, $per);
            return $salida;
        }

        self::guardar($k, $e);
        $salida['estado'] = self::foto($e, $per);
        return $salida;
    }
}
