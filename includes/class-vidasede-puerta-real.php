<?php
/**
 * Vidal Security Decoy — el vigía de la puerta real (0.7.17).
 *
 * Hasta la 0.7.16 Bruno solo se enteraba de los toques a las
 * puertas FALSAS: si alguien llegaba a la puerta real — el login
 * auténtico que VIDASEDE_Door mueve al slug secreto — y probaba
 * claves ahí, el sitio lo anotaba en su registro local (el
 * «login_fallido» de la trampa clásica) pero la red no veía un
 * carril distinguible para correlacionar la campaña. La orden de
 * Juan del 2026-12-15: «eso es importante que Decoy Bruno salga
 * si la tocan» — y su corrección inmediata: hoy, si tocan la
 * puerta real, NO nos enteramos. Este carril lo cierra.
 *
 * Los tres eventos nuevos, firmados y encolados por el mismo
 * reportero de siempre (con su consentimiento opt-in intacto):
 *
 *  - «login_real_fallido»: un login fallido servido por la
 *    puerta real (el slug secreto, o la puerta clásica abierta
 *    con la llave de rescate). Lleva el usuario probado y los
 *    METADATOS de la clave (pw_meta), jamás la clave: en la
 *    puerta real hay usuarios de verdad y la doctrina de la
 *    trampa clásica manda — la clave ni en claro ni reversible.
 *  - «puerta_real_tocada»: la puerta invisible (0.7.16)
 *    respondió su 404 a un toque contra la ruta de la puerta
 *    real. Se anota como mucho una vez por IP y 10 minutos,
 *    como la vista del señuelo: el escaneo no inunda el registro.
 *  - «entrada_dueno»: una entrada VÁLIDA por la puerta real
 *    (credenciales reales servidas por el slug secreto o por la
 *    llave de rescate). Es un evento propio, separado de los
 *    intentos, y nunca cuenta como ataque: no alerta, no marca,
 *    no bloquea. Queda en el registro y viaja a la red para que
 *    el dueño (y Bruno) distingan «entré yo» de «intentaron
 *    entrar».
 *
 * LA REGLA DE IDENTIDAD (los dos refinamientos de Juan del
 * mismo día): la clasificación dueño/intruso se hace por
 * IDENTIDAD, nunca por IP.
 *
 *  (a) También se detecta cuando entra el dueño (entrada_dueno).
 *  (b) El dueño tiene varias IP y entra desde cualquiera: la
 *      función de clasificación de este carril ni siquiera
 *      recibe la IP — un fallo es un intento venga de la IP que
 *      venga (aunque sea una IP que el dueño usó ayer o que
 *      esté en su lista blanca: sin identidad válida no hay
 *      dueño), y un éxito con credenciales válidas es la
 *      entrada del dueño venga de la IP que venga. La lista
 *      blanca NO reclasifica un fallo en la puerta real.
 *
 * Y la garantía que lo hace seguro: ESTE CARRIL NUNCA MARCA NI
 * BLOQUEA A NADIE. No llama a marcar(), no llama al bloqueo
 * instantáneo, no pone cuarentenas: solo registra, reporta y
 * (con Pro) avisa. Marcar sigue siendo trabajo de los carriles
 * de siempre — las puertas falsas, que ningún legítimo conoce,
 * y la trampa clásica del login real con su umbral y su
 * bendición — que no se tocan. Así, el dueño que teclea mal su
 * clave en su propia puerta genera un aviso, jamás un bloqueo;
 * y Bruno, en la central, correlaciona por IP los dos carriles
 * (falso y real) para ver la campaña entera.
 *
 * Alcance quirúrgico, como el de la puerta invisible: el carril
 * solo existe cuando la puerta secreta está activa (es la
 * puerta que mueve Decoy). Sin puerta secreta, wp-login.php es
 * el login normal de WordPress y ya lo vigila la trampa clásica
 * («login_fallido»); los fallos por XML-RPC o la REST API
 * tampoco son «la puerta real» y no generan estos eventos.
 *
 * Alertas: los dos eventos de intento avisan por la ruta Pro de
 * siempre (VIDASEDE_Pro::quiza_alertar, con su puerta Pro y su
 * freno de 1 por tipo y hora intactos): en WordPress las alertas
 * siguen siendo Pro, como manda la regla de licencias vigente.
 * La entrada del dueño no avisa: es el dueño entrando.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_PuertaReal
{
    // ---------------------------------------------------------------
    // La clasificación: función pura. Recibe SOLO identidad y
    // resultado — la IP no entra ni como parámetro, para que
    // ninguna versión futura pueda clasificar por dirección sin
    // que se note en la firma.
    // ---------------------------------------------------------------

    /**
     * @param array $c puerta_activa (bool), via_real (bool),
     *                 resultado ('fallo'|'exito')
     * @return string|null 'login_real_fallido', 'entrada_dueno' o
     *                     null (esto no es la puerta real de Decoy)
     */
    public static function clasificar(array $c)
    {
        if (empty($c['puerta_activa']) || empty($c['via_real'])) {
            return null;
        }
        $r = isset($c['resultado']) ? (string) $c['resultado'] : '';
        if ($r === 'fallo') {
            return 'login_real_fallido';
        }
        if ($r === 'exito') {
            return 'entrada_dueno';
        }
        return null;
    }

    /**
     * Por qué vía viene esta petición a la puerta real:
     * 'puerta_secreta' si el login lo está sirviendo el slug
     * secreto (VIDASEDE_Door lo marca al servirlo), 'rescate' si
     * la puerta clásica trae la llave de rescate válida, o '' si
     * no es la puerta real (login clásico sin puerta, XML-RPC…).
     */
    public static function via()
    {
        if (class_exists('VIDASEDE_Door')) {
            if (VIDASEDE_Door::sirviendo_real()) {
                return 'puerta_secreta';
            }
            if (VIDASEDE_Door::rescate_en_peticion()) {
                return 'rescate';
            }
        }
        return '';
    }

    private static function tipo_para($resultado)
    {
        $via = self::via();
        return self::clasificar(array(
            'puerta_activa' => class_exists('VIDASEDE_Door') && VIDASEDE_Door::activa(),
            'via_real'      => $via !== '',
            'resultado'     => $resultado,
        ));
    }

    // ---------------------------------------------------------------
    // Los ganchos de WordPress (wp_login_failed / wp_login)
    // ---------------------------------------------------------------

    /**
     * Un login fallido en la puerta real: se registra el evento
     * nuevo (usuario probado + metadatos de la clave, jamás la
     * clave), viaja a la red por el reportero y, con Pro, avisa
     * al dueño. Nada más: este carril no marca ni bloquea.
     */
    public static function login_fallido($username, $error = null)
    {
        if (self::tipo_para('fallo') !== 'login_real_fallido') {
            return;
        }
        $pw = isset($_POST['pwd']) ? (string) wp_unslash($_POST['pwd']) : '';
        $usuario = sanitize_user((string) $username);
        VIDASEDE_Store::registrar('login_real_fallido', array_merge(
            array('usuario' => $usuario, 'via' => self::via()),
            VIDASEDE_Store::pw_meta($pw, (string) $username)
        ));
        if (class_exists('VIDASEDE_Pro')) {
            VIDASEDE_Pro::quiza_alertar('login_real_fallido', array('usuario' => $usuario));
        }
    }

    /**
     * Una entrada válida por la puerta real: el evento propio
     * del dueño. Ni alerta, ni marca, ni bloqueo — solo el
     * registro y el viaje a la red, venga de la IP que venga:
     * la identidad válida ES el dueño, la IP no decide nada.
     */
    public static function login_ok($user_login, $user_obj = null)
    {
        if (self::tipo_para('exito') !== 'entrada_dueno') {
            return;
        }
        VIDASEDE_Store::registrar('entrada_dueno', array(
            'usuario' => sanitize_user((string) $user_login),
            'via'     => self::via(),
        ));
    }

    // ---------------------------------------------------------------
    // El toque contra la puerta invisible
    // ---------------------------------------------------------------

    /**
     * La puerta invisible acaba de responder 404 a un toque
     * contra la ruta de la puerta real (lo decide VIDASEDE_Door
     * en su gancho, con su función pura es_toque_invisible: por
     * construcción el toque no trae identidad válida ni está en
     * la lista blanca). Se anota como mucho una vez por IP y
     * 10 minutos — la misma cortesía que la vista del señuelo —
     * y la alerta sigue su propio freno Pro de 1 por tipo y hora.
     */
    public static function toque_invisible()
    {
        if (class_exists('VIDASEDE_Pro')) {
            VIDASEDE_Pro::quiza_alertar('puerta_real_tocada', array());
        }
        $ip = VIDASEDE_Store::ip();
        $k = 'vidasede_pr_' . md5($ip);
        if (get_transient($k)) {
            return;
        }
        set_transient($k, 1, 10 * MINUTE_IN_SECONDS);
        VIDASEDE_Store::registrar('puerta_real_tocada', array('via' => 'puerta_invisible'));
    }
}
