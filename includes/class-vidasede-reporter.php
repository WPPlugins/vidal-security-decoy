<?php
/**
 * Vidal Security Decoy — reportero de red.
 *
 * Los eventos de la trampa se encolan en local (cola.json, tope 500) y un
 * cron los ofrece a la central de la red de Vidal identificados con la
 * licencia FREE del contador: sin licencia valida, la central no escucha
 * a nadie (esa es la defensa contra sensores falsos).
 *
 * Reglas de la casa:
 *  - Si la central no responde (o aun no recoge reportes del señuelo),
 *    no pasa nada: la cola espera y el plugin sigue cazando en local.
 *  - Solo viajan eventos de la trampa: IPs atacantes, intentos a
 *    las puertas falsas (Login 404 y puerta clásica) con la
 *    evidencia que el atacante envió, y toques de canario.
 *    Nunca datos del sitio ni de sus usuarios reales: en las
 *    puertas falsas no existe ningún usuario real, y del login
 *    real solo viajan los metadatos del intento, jamás la clave.
 *    Desde la 0.7.17 viaja también el carril de la puerta real
 *    (VIDASEDE_PuertaReal): «login_real_fallido» (fallo en la
 *    puerta auténtica, solo metadatos de la clave),
 *    «puerta_real_tocada» (la puerta invisible respondió 404) y
 *    «entrada_dueno» (la entrada válida del dueño, para que la
 *    red la distinga de los intentos). Esos tres tipos nacen sin
 *    campo «clave» y para_la_red() se lo quita igual si viniera:
 *    de la puerta real no sale una clave por ninguna vía.
 *    Matiz de las puertas falsas (variante prudente, 0.7.7):
 *    su clave probada viaja SOLO como huella sha256 irreversible
 *    (campo «clave» con prefijo «sha256:»); la clave en claro
 *    queda únicamente en el registro local cifrado del sitio.
 *    En la puerta clásica es obvio por qué: en wp-login.php un
 *    dueño despistado podría teclear su contraseña real. Y el
 *    Login 404 adopta la misma regla desde la 0.7.7 — hasta la
 *    0.7.6 su clave viajaba tal cual, como desde la 0.7.0 — para
 *    que la doctrina sea una sola: ninguna puerta falsa manda
 *    claves en claro a la red. La sustitución se hace aquí, en
 *    encolar(): es el único punto de salida y el registro local
 *    ya quedó escrito, completo, antes de encolar.
 *  - El envio NUNCA ocurre con el bloqueo de la cola puesto (0.4.7):
 *    se prepara el lote bajo bloqueo, se libera, se transmite (hasta
 *    6 s) y se confirma en una transaccion breve. Cada lote lleva un
 *    identificador determinista derivado de su contenido y de la
 *    semilla de la instalacion: si un proceso muere entre el envio y
 *    la confirmacion, el siguiente intento reenvia el MISMO lote con
 *    el MISMO identificador, y la central puede descartar el duplicado
 *    por (sitio, lote) en vez de contarlo dos veces. Sin perdida: un
 *    evento solo sale de la cola cuando su lote consta aceptado.
 *  - Desde 0.6.15 cada envio lleva al frente un evento «latido» con
 *    el estado del sensor (cola, ultimo envio aceptado, programador,
 *    errores, version de cuarentena), y un cron horario lo dispara
 *    aunque la cola este vacia: el silencio de un sitio sano tiene
 *    que poder distinguirse del silencio de un sitio muerto.
 *  - Curación del paquete (0.7.15): lo que viaja es solo lo que
 *    la red consume — IP, usuario probado, la huella sha256 de la
 *    clave, el agente de usuario como campo propio, sitio, marcas
 *    de tiempo y tipo de evento. La foto completa de la petición
 *    (cabeceras) se queda en el registro local, y las cookies ya
 *    ni se capturan. Y el consentimiento manda de verdad: en una
 *    instalación nueva el ajuste «Reportar a la red» nace apagado
 *    y nada sale hasta que el dueño lo encienda (las que ya
 *    existían conservan su comportamiento; ver reportar_activo()).
 *  - Prioridad inmediata (0.7.12): cuando una IP gana el bloqueo
 *    instantaneo (VIDASEDE_Bloqueo), su evento «bloqueo_instantaneo»
 *    no espera al drenado programado: VIDASEDE_Bloqueo registra una
 *    funcion de apagado que llama a enviar() al terminar la
 *    respuesta del intento, y la cola entera — latido fresco,
 *    intento, marca y bloqueo — viaja en ese lote. Bruno lo trata
 *    como cuarentena inmediata por la marca «instantaneo» del
 *    evento. Si ese envio no puede salir, la cola espera al
 *    siguiente intento de siempre: nada se pierde.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Reporter
{
    const ENDPOINT = 'https://v8.vidalbooking.com/flow/senuelo/reportar';
    const TOPE_COLA = 500;
    const LOTE = 50;
    const VUELO_MAX = 600; // s: un lote «en vuelo» mas viejo se considera huerfano (proceso muerto)

    private static function fichero($dir)
    {
        return $dir . '/cola.json';
    }

    /**
     * ¿Reporta este sitio a la red? (0.7.15: el consentimiento
     * manda de verdad.) Si el dueño guardó el ajuste en Ajustes,
     * su valor guardado es la única verdad. Si nunca se guardó,
     * manda la antigüedad de la instalación: una que ya existía
     * antes de la 0.7.15 sigue reportando como hasta la 0.7.14
     * (cuyo defecto era activo), y una instalación nueva de la
     * 0.7.15 no reporta hasta que el dueño encienda el ajuste.
     * La migración de versión del archivo principal escribe el
     * valor explícito al actualizar; esta lectura cubre el hueco
     * entre la actualización de los ficheros y esa migración.
     */
    public static function reportar_activo()
    {
        $v = get_option('vidasede_reportar', false);
        if ($v !== false) {
            return (int) $v === 1;
        }
        return self::instalacion_existente();
    }

    /**
     * Señales de que la instalación ya existía antes de la
     * versión que corre: su esquema quedó migrado por una
     * versión anterior, o su licencia se registró llevando otra
     * versión. Una instalación recién nacida no tiene ninguna
     * de las dos (su licencia, si ya se registró sola, lleva la
     * versión vigente).
     */
    public static function instalacion_existente()
    {
        $esquema = get_option('vidasede_schema_version');
        if (is_string($esquema) && $esquema !== '' && $esquema !== VIDASEDE_VERSION) {
            return true;
        }
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        if (is_array($cont) && !empty($cont['licencia'])
            && isset($cont['version']) && (string) $cont['version'] !== ''
            && (string) $cont['version'] !== VIDASEDE_VERSION) {
            return true;
        }
        return false;
    }

    /**
     * La variante prudente de las puertas falsas (0.7.7): el
     * evento que entra aquí es la MISMA copia que
     * VIDASEDE_Store::registrar() ya escribió, completa y con la
     * clave en claro, en el registro local cifrado. La cola es
     * otra copia, y es la única que sale del sitio: para los
     * intentos de cualquiera de las dos vías falsas («puerta» y
     * «login_independiente», las únicas que emiten «login_senuelo»
     * con clave) la clave se sustituye por su huella sha256 con
     * prefijo «sha256:» (71 caracteres: cabe en el tope de 200 que
     * la central ya conserva para el campo «clave»). La huella
     * basta para que el estudio de la red agrupe las claves que se
     * repiten entre IPs y ataques; la clave en claro no sale del
     * sitio por ninguna vía. Cualquier otro evento pasa intacto.
     */
    private static function para_la_red(array $ev)
    {
        // 0.7.15: la foto completa de la petición (cabeceras) se
        // queda en el registro local del sitio; a la central viaja
        // solo lo curado que la red consume (IP, usuario probado,
        // huella de la clave, agente de usuario como campo propio,
        // sitio, marcas de tiempo y tipo de evento). Las cookies
        // ya ni se capturan (Store::captura_peticion), y si un
        // evento viejo encolado aún trajera alguna de las dos
        // claves, aquí se le quitan igual.
        unset($ev['cabeceras'], $ev['cookies']);
        // 0.7.17: los eventos de la puerta real nacen sin clave
        // (su carril solo registra metadatos, como la trampa
        // clásica); si algún evento de ese carril la trajera por
        // error, aquí se le quita igual: de la puerta real no
        // sale una clave por ninguna vía, ni siquiera su huella.
        if (in_array(($ev['tipo'] ?? ''), array('login_real_fallido', 'puerta_real_tocada', 'entrada_dueno'), true)) {
            unset($ev['clave'], $ev['codigo']);
        }
        if (($ev['tipo'] ?? '') === 'login_senuelo'
            && in_array(($ev['via'] ?? ''), array('puerta', 'login_independiente'), true)) {
            if (isset($ev['clave']) && is_string($ev['clave']) && $ev['clave'] !== '') {
                $ev['clave'] = 'sha256:' . hash('sha256', $ev['clave']);
            }
            // El código del 2FA falso (0.7.8) recibe el mismo trato
            // que la clave: es un secreto que el atacante tecleó en
            // una puerta falsa y a la red solo viaja su huella.
            if (isset($ev['codigo']) && is_string($ev['codigo']) && $ev['codigo'] !== '') {
                $ev['codigo'] = 'sha256:' . hash('sha256', $ev['codigo']);
            }
        }
        return $ev;
    }

    public static function encolar(array $ev)
    {
        static $utiles = array(
            'login_fallido' => 1, 'ip_marcada' => 1,
            'honeytoken_backup' => 1, 'canario_usado' => 1,
            'honeytoken_wpconfig' => 1, 'escudo_bloqueo' => 1,
            'regalo_visto' => 1, 'login_senuelo' => 1,
            'login_senuelo_senal' => 1, 'bloqueo_instantaneo' => 1,
            // 0.7.17: el carril de la puerta real (VIDASEDE_PuertaReal).
            'login_real_fallido' => 1, 'puerta_real_tocada' => 1,
            'entrada_dueno' => 1,
        );
        if (empty($utiles[$ev['tipo'] ?? ''])) { return; }
        $ev = self::para_la_red($ev);
        VIDASEDE_Store::transaccion('cola', function ($dir) use ($ev) {
            $f = self::fichero($dir);
            $cola = VIDASEDE_Store::leer_json($f);
            $cola = is_array($cola) ? $cola : array();
            $cola[] = $ev;
            VIDASEDE_Store::escribir_json($f, array_slice($cola, -self::TOPE_COLA));
        });
    }

    public static function pendientes()
    {
        $dir = VIDASEDE_Store::dir();
        if (!$dir) { return 0; }
        $cola = VIDASEDE_Store::leer_json(self::fichero($dir));
        return is_array($cola) ? count($cola) : 0;
    }

    /**
     * El latido (0.6.15): un evento «latido» que describe el estado
     * del propio sensor — cola real, ultimo envio aceptado, estado
     * del programador segun su propio reloj, errores seguidos de
     * envio, version del paquete de cuarentena aplicado y version
     * del plugin. No lleva datos de visitantes: es el sensor hablando
     * de si mismo para que la central pueda medir su silencio.
     *
     * Solo se construye dentro de enviar(), es decir, SOLO si
     * «Reportar a la red» esta activo y hay licencia: sin
     * consentimiento no hay latido, igual que no hay eventos.
     * last_delivery solo conoce envios aceptados desde la 0.6.15
     * (antes no se registraba: hasta el primer envio bueno viaja
     * null, que es la verdad, no un cero disfrazado).
     */
    private static function construir_latido($pendientes_trampa, array $cont)
    {
        $ultimo_ok = (int) get_option('vidasede_ultimo_envio_ok', 0);
        $prox = wp_next_scheduled('vidasede_reportar_eventos');
        if ($prox === false) {
            $programador = 'sin_programar';
        } elseif ((int) $prox < time()) {
            $programador = 'vencido';
        } else {
            $programador = 'al_dia';
        }
        $generado = get_option('vidasede_red_generado', '');
        return array(
            'id'                 => wp_generate_uuid4(),
            'ts'                 => time(),
            'tipo'               => 'latido',
            'site_id'            => (string) ($cont['id'] ?? ''),
            'platform'           => 'wordpress',
            'version'            => VIDASEDE_VERSION,
            'timestamp_utc'      => gmdate('Y-m-d\TH:i:s\Z'),
            'queue_pending'      => (int) $pendientes_trampa,
            'last_delivery'      => $ultimo_ok ? gmdate('Y-m-d\TH:i:s\Z', $ultimo_ok) : null,
            'scheduler_status'   => $programador,
            'proximo_envio_utc'  => $prox ? gmdate('Y-m-d\TH:i:s\Z', (int) $prox) : null,
            'report_errors'      => (int) get_option('vidasede_errores_envio', 0),
            'quarantine_version' => (is_string($generado) && $generado !== '') ? $generado : null,
            'reporting_enabled'  => true,
        );
    }

    /**
     * Sustituye el latido anterior aun no enviado por uno fresco y lo
     * pone al frente de la cola: viaja con el proximo lote sea cual
     * sea su contenido, y si la cola esta vacia viaja solo. Solo se
     * toca la cola de latidos: los eventos de la trampa jamas se
     * pierden aqui (se cuentan, no se mueven).
     */
    private static function refrescar_latido(array $cont)
    {
        VIDASEDE_Store::transaccion('cola', function ($dir) use ($cont) {
            $f = self::fichero($dir);
            $cola = VIDASEDE_Store::leer_json($f);
            $cola = is_array($cola) ? $cola : array();
            $trampa = array();
            foreach ($cola as $ev) {
                if (!is_array($ev) || ($ev['tipo'] ?? '') !== 'latido') {
                    $trampa[] = $ev;
                }
            }
            $latido = self::construir_latido(count($trampa), $cont);
            // El tope de la cola manda, pero el latido no puede ser
            // la victima del corte: se recorta la trampa a 499 y el
            // latido entra al frente (total <= TOPE_COLA).
            $trampa = array_slice($trampa, -(self::TOPE_COLA - 1));
            array_unshift($trampa, $latido);
            VIDASEDE_Store::escribir_json($f, $trampa);
        });
    }

    /** Identificador determinista del lote: mismo contenido, mismo id (reenvios incluidos). */
    private static function lote_id(array $lote)
    {
        return substr(hash_hmac('sha256', (string) wp_json_encode($lote), VIDASEDE_Store::semilla() . '|lote'), 0, 16);
    }

    /**
     * Cron: drena la cola SIN retener el bloqueo durante la red.
     * Fase 1 (bajo bloqueo): toma el lote mas antiguo y lo marca
     * «en vuelo». Fase 2 (sin bloqueo): transmite. Fase 3 (bajo
     * bloqueo, breve): si la central acepto, retira exactamente los
     * eventos enviados y limpia la marca. Si algo falla, la marca
     * se limpia y la cola queda intacta para el siguiente intento.
     */
    public static function enviar()
    {
        if (!self::reportar_activo()) { return; }
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        if (!is_array($cont) || empty($cont['id']) || empty($cont['licencia'])) { return; }

        // Latido fresco al frente de la cola (0.6.15): cada envio —
        // el de dos veces al dia o el horario del cron «vidasede_latido» —
        // lleva el estado actual del sensor, y con la cola vacia el
        // latido viaja solo. Sin consentimiento no se llega hasta aqui.
        self::refrescar_latido($cont);

        // Fase 1 — preparar bajo bloqueo.
        $lote = null;
        $lote_id = '';
        VIDASEDE_Store::transaccion('cola', function ($dir) use (&$lote, &$lote_id) {
            $vuelo = get_option('vidasede_lote_en_vuelo', null);
            if (is_array($vuelo) && !empty($vuelo['id']) && (time() - (int) ($vuelo['ts'] ?? 0)) < self::VUELO_MAX) {
                return; // Otro proceso esta enviando (o acaba de morir: se espera a que caduque).
            }
            $cola = VIDASEDE_Store::leer_json(self::fichero($dir));
            if (!is_array($cola) || !$cola) { return; }
            $lote = array_slice($cola, 0, self::LOTE);
            $lote_id = self::lote_id($lote);
            update_option('vidasede_lote_en_vuelo', array('id' => $lote_id, 'n' => count($lote), 'ts' => time()), false);
        });
        if (!$lote) { return; }

        // Fase 2 — transmitir SIN bloqueo: la cola sigue aceptando eventos.
        // La copia que SALE pasa otra vez por para_la_red() (0.7.15):
        // un evento encolado por una versión anterior podría traer
        // aún «cabeceras» o «cookies», y eso no sale del sitio ni
        // así. La fase 3 sigue trabajando con el lote original para
        // retirar de la cola exactamente lo que había.
        $lote_envio = array_map(array(__CLASS__, 'para_la_red'), $lote);
        $resp = wp_remote_post(self::ENDPOINT, array(
            'timeout' => 6,
            'blocking' => true,
            'redirection' => 0,
            'headers' => array('Content-Type' => 'application/json'),
            'body' => wp_json_encode(array(
                'plugin' => 'vidal-security-decoy',
                'id' => $cont['id'],
                'licencia' => $cont['licencia'],
                'sitio' => home_url(),
                'lote' => $lote_id,
                'eventos' => $lote_envio,
            )),
        ));
        $aceptado = false;
        if (!is_wp_error($resp)) {
            $code = (int) wp_remote_retrieve_response_code($resp);
            $aceptado = $code >= 200 && $code < 300;
        }

        // Fase 3 — confirmar (o soltar la marca) en una transaccion breve.
        VIDASEDE_Store::transaccion('cola', function ($dir) use ($lote, $lote_id, $aceptado) {
            $vuelo = get_option('vidasede_lote_en_vuelo', null);
            if (!is_array($vuelo) || ($vuelo['id'] ?? '') !== $lote_id) {
                return; // La marca ya no es de este lote: no tocar nada.
            }
            // El resultado del envio queda registrado (0.6.15): el
            // latido siguiente cuenta la verdad — cuando fue el ultimo
            // envio aceptado y cuantos fallos seguidos lleva la racha.
            if ($aceptado) {
                update_option('vidasede_ultimo_envio_ok', time(), false);
                update_option('vidasede_errores_envio', 0, false);
            } else {
                update_option('vidasede_errores_envio', (int) get_option('vidasede_errores_envio', 0) + 1, false);
            }
            if ($aceptado) {
                $f = self::fichero($dir);
                $cola = VIDASEDE_Store::leer_json($f);
                if (is_array($cola) && $cola) {
                    // Retira exactamente los eventos enviados: la cola
                    // pudo crecer mientras se transmitia (altas al final).
                    foreach ($lote as $ev) {
                        $buscado = wp_json_encode($ev);
                        foreach ($cola as $i => $actual) {
                            if (wp_json_encode($actual) === $buscado) {
                                unset($cola[$i]);
                                break;
                            }
                        }
                    }
                    VIDASEDE_Store::escribir_json($f, array_values($cola));
                }
            }
            delete_option('vidasede_lote_en_vuelo');
        });
    }
}
