<?php
/**
 * Vidal Security Decoy — el bloqueo instantáneo (0.7.12).
 *
 * Orden de Juan (2026-12-11): «bloquear al instante las IP cuando
 * pase». Hasta la 0.7.11, el primer intento contra una puerta falsa
 * marcaba la IP (24 h) y el evento esperaba en la cola al envío
 * programado; el sitio, mientras tanto, seguía sirviendo a esa IP
 * con normalidad — la puerta falsa le representaba el teatro y el
 * resto del sitio ni se enteraba. Desde la 0.7.12 el primer toque
 * de una puerta falsa (el Login 404 o el login falso de la puerta
 * clásica) tiene tres efectos inmediatos:
 *
 *  1. BLOQUEO TOTAL: la IP entra en el cajón «bloqueos» del
 *     almacén de marcas (Store::bloquear) durante 24 horas — la
 *     misma duración que la marca — y el vigilante de esta clase
 *     (init, prioridad 0: antes que las puertas y que todo lo
 *     demás) responde 403 a CADA petición suya posterior: la
 *     puerta real, el frontal, wp-admin, la REST, todo el sitio.
 *     No es un mecanismo paralelo: es la extensión a todo el sitio
 *     de la infraestructura de marcas que ya existía, con su
 *     propio cajón para no mezclarlo con las marcas de la trampa
 *     del login real (esas siguen su curso: anotan, y con el Modo
 *     Escudo frenan en el login; no cierran el sitio).
 *  2. REPORTE EN EL MOMENTO: el evento «bloqueo_instantaneo»
 *     (con la marca «instantaneo» y la vía que lo ganó) se encola
 *     y la cola se ofrece a la central AL TERMINAR la respuesta
 *     (función de apagado), sin esperar al drenado programado:
 *     Bruno lo recibe como cuarentena inmediata. Si la central no
 *     responde, la cola espera al siguiente envío de siempre: el
 *     bloqueo local no depende de la red para existir.
 *  3. SIN FALSOS POSITIVOS: nadie legítimo toca una puerta falsa
 *     jamás, y aun así quedan fuera, como en todo el plugin, las
 *     IPs de la lista blanca del dueño y las bendecidas (la
 *     bendición de un login real correcto también LEVANTA el
 *     bloqueo: la trampa nunca atrapa al dueño), cualquier sesión
 *     válida en curso (is_user_logged_in) y la llave de rescate de
 *     la puerta secreta, que sigue abriendo el login real aunque
 *     la IP de su dueño esté bloqueada — es su salida de
 *     emergencia. wp-cron tampoco es un visitante: la maquinaria
 *     del propio sitio nunca se bloquea a sí misma.
 *
 * La respuesta al intento que gana el bloqueo sigue siendo la del
 * teatro (el error de siempre): el bloqueo manda desde la
 * SIGUIENTE petición. Y si todo fallara, el candado sigue siendo
 * nuestro y nunca del dueño: desactivar el plugin lo apaga todo.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Bloqueo
{
    const HORAS = 24; // La misma duración que la marca de las puertas falsas.

    /**
     * Aplica el bloqueo instantáneo a una IP que acaba de tocar
     * una puerta falsa. Idempotente: si la IP ya estaba bloqueada
     * no se reemite ni el evento ni el envío. Devuelve true si ESTA
     * llamada impuso el bloqueo.
     *
     * @param string $ip  La IP del visitante.
     * @param string $via 'login_senuelo' (Login 404) o 'puerta' (clásica).
     */
    public static function aplicar($ip, $via)
    {
        $ip = VIDASEDE_Store::ip_valida((string) $ip);
        if ($ip === '' || VIDASEDE_Store::en_blanca($ip)) {
            return false;
        }
        if (VIDASEDE_Store::esta_bloqueada($ip)) {
            return false; // Ya estaba: el bloqueo y el aviso ya salieron.
        }
        VIDASEDE_Store::bloquear($ip, self::HORAS, (string) $via);
        // La denegación por servidor (0.7.14): la IP entra también
        // en las reglas del .htaccess, que mandan antes que la
        // caché del frontal. Si el fichero no se puede mantener,
        // el vigilante PHP de abajo sigue siendo la denegación.
        if (class_exists('VIDASEDE_Servidor')) {
            VIDASEDE_Servidor::sincronizar();
        }
        VIDASEDE_Store::registrar('bloqueo_instantaneo', array(
            'via'         => (string) $via,
            'instantaneo' => 1,
            'horas'       => self::HORAS,
        ));
        // Prioridad inmediata: la cola se ofrece a la central en
        // cuanto esta respuesta termine, sin esperar al cron de
        // envío. enviar() respeta el ajuste «Reportar a la red» y
        // la licencia, y si la central no acepta, la cola queda
        // intacta para el siguiente intento programado.
        register_shutdown_function(function () {
            VIDASEDE_Reporter::enviar();
        });
        return true;
    }

    /**
     * El vigilante: en cada petición, una IP con bloqueo
     * instantáneo vigente recibe un 403 y nada más — venga a la
     * ruta que venga. Corre en init con prioridad 0, antes que las
     * puertas (prioridad 1), para que ni siquiera la puerta falsa
     * le siga representando la obra.
     */
    public static function gancho_init()
    {
        if (isset($GLOBALS['pagenow']) && $GLOBALS['pagenow'] === 'wp-cron.php') {
            return; // La maquinaria del propio sitio no es un visitante.
        }
        $ip = VIDASEDE_Store::ip();
        if ($ip === '') {
            return;
        }
        if (is_user_logged_in()) {
            return; // Sesión válida en curso: jamás se bloquea.
        }
        if (VIDASEDE_Store::en_blanca($ip)) {
            return; // Lista blanca manual o bendición: manda sobre todo.
        }
        // La llave de rescate del dueño sigue abriendo el login
        // real aunque su IP esté bloqueada: es su salida.
        if (class_exists('VIDASEDE_Door') && isset($_GET['vidasede_rescate'])) {
            $rescate = sanitize_text_field(wp_unslash($_GET['vidasede_rescate']));
            if ($rescate !== '' && hash_equals(VIDASEDE_Door::rescate(), $rescate)) {
                return;
            }
        }
        if (!VIDASEDE_Store::esta_bloqueada($ip)) {
            return;
        }
        self::servir_bloqueo();
    }

    /** El 403 seco: para una IP bloqueada, el sitio entero «no pasa». */
    private static function servir_bloqueo()
    {
        status_header(403);
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>403 Forbidden</title></head><body><h1>Forbidden</h1><p>You don\'t have permission to access this resource.</p></body></html>';
        exit;
    }
}
