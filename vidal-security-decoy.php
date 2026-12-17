<?php
/**
 * Plugin Name:       Vidal Security Decoy
 * Plugin URI:        https://vidalforensics.com
 * Description:       El Login 404: una pantalla de login en una ruta tuya detrás de la que no hay nada. Cada intento queda registrado desde el primero con toda la evidencia que el atacante envía (usuario y contraseña probados, navegador, cabeceras y el cuerpo del formulario; las cookies no se capturan), la IP queda marcada, bloqueada al instante en todo el sitio y reportada a la red de Vidal en el momento si el dueño activó el reporte, y al insistir la ruta le devuelve un 404. Con puerta secreta para tu login real, lista blanca manual y cuarentena de red. Gratis con licencia FREE opcional.
 * Version:           0.7.18
 * Author:            Vidal Digital Miami
 * Author URI:        https://vidaldigitalmiami.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       vidal-security-decoy
 * Requires at least: 5.8
 * Requires PHP:      7.4
 */

if (!defined('ABSPATH')) {
    exit;
}

define('VIDASEDE_VERSION', '0.7.18');

require_once __DIR__ . '/includes/vidal-contador.php';
// El actualizador del canal propio es la UNICA pieza que el paquete de
// WordPress.org no trae: alli el archivo no existe y este bloque no
// carga nada (patron VSAI). La fuente es la misma para los dos.
if (file_exists(__DIR__ . '/includes/class-vidasede-updater.php')) {
    require_once __DIR__ . '/includes/class-vidasede-updater.php';
}
require_once __DIR__ . '/includes/class-vidasede-store.php';
require_once __DIR__ . '/includes/class-vidasede-teatro.php';
require_once __DIR__ . '/includes/class-vidasede-reporter.php';
require_once __DIR__ . '/includes/class-vidasede-bloqueo.php';
require_once __DIR__ . '/includes/class-vidasede-servidor.php';
require_once __DIR__ . '/includes/class-vidasede-red.php';
require_once __DIR__ . '/includes/class-vidasede-parte.php';
require_once __DIR__ . '/includes/class-vidasede-pro.php';
require_once __DIR__ . '/includes/class-vidasede-trafico.php';
require_once __DIR__ . '/includes/class-vidasede-trap.php';
require_once __DIR__ . '/includes/class-vidasede-door.php';
require_once __DIR__ . '/includes/class-vidasede-puerta-real.php';
require_once __DIR__ . '/includes/class-vidasede-senuelo.php';
require_once __DIR__ . '/includes/class-vidasede-admin.php';

/**
 * Migracion de opciones de las builds anteriores (0.4.x del canal y
 * 0.3.x de wp.org guardaban con el prefijo vsd_). Se copian una sola
 * vez a los nombres vidasede_ sin perder ajustes, semilla ni llave
 * Pro; el original se borra para que no queden dos verdades.
 */
function vidasede_migrar_opciones()
{
    if (get_option('vidasede_migracion_050')) {
        return;
    }
    $mapa = array(
        'vsd_semilla'         => 'vidasede_semilla',
        'vsd_umbral'          => 'vidasede_umbral',
        'vsd_horas'           => 'vidasede_horas',
        'vsd_tarpit'          => 'vidasede_tarpit',
        'vsd_escudo'          => 'vidasede_escudo',
        'vsd_alertas'         => 'vidasede_alertas',
        'vsd_reportar'        => 'vidasede_reportar',
        'vsd_red_opt_in'      => 'vidasede_red_opt_in',
        'vsd_red_total'       => 'vidasede_red_total',
        'vsd_red_ultima'      => 'vidasede_red_ultima',
        'vsd_lote_en_vuelo'   => 'vidasede_lote_en_vuelo',
        'vsd_clave_pro'       => 'vidasede_clave_pro',
        'vsd_puerta'          => 'vidasede_puerta',
        'vsd_puerta_activa'   => 'vidasede_puerta_activa',
        'vsd_puerta_slug'     => 'vidasede_puerta_slug',
        'vsd_puerta_rescate'  => 'vidasede_puerta_rescate',
        'vsd_delete_all_data' => 'vidasede_delete_all_data',
    );
    foreach ($mapa as $vieja => $nueva) {
        if (get_option($nueva) === false) {
            $valor = get_option($vieja);
            if ($valor !== false) {
                update_option($nueva, $valor, false);
                delete_option($vieja);
            }
        }
    }
    // Los cron con el nombre viejo se apagan; los nuevos los programa
    // el bloque de admin_init de abajo y el hook de activacion.
    foreach (array('vsd_reportar_eventos', 'vsd_red_paquete') as $cron_viejo) {
        $ts = wp_next_scheduled($cron_viejo);
        if ($ts) {
            wp_unschedule_event($ts, $cron_viejo);
        }
    }
    update_option('vidasede_migracion_050', 1, false);
}
add_action('plugins_loaded', 'vidasede_migrar_opciones', 1);

// Migracion idempotente tras actualizar sin reactivacion.
add_action('admin_init', function () {
    if (!current_user_can('manage_options')) { return; }
    $version_previa = get_option('vidasede_schema_version');
    if ($version_previa !== VIDASEDE_VERSION) {
        VIDASEDE_Store::migrar_legacy();
        // Migración 0.7.15: «Reportar a la red» pasa a ser opt-in
        // de verdad para las instalaciones NUEVAS — nace apagado y
        // nada sale del sitio hasta que el dueño lo encienda en
        // Ajustes, como el readme promete desde siempre. Las
        // instalaciones que ya existían NO cambian de
        // comportamiento: si nunca guardaron el ajuste (su defecto
        // efectivo era reportar), se les escribe el 1 explícito
        // para que la flota siga reportando igual que hasta la
        // 0.7.14; si el dueño lo tenía guardado — encendido o
        // apagado por su mano — su valor se respeta tal cual.
        // (Esto SUSTITUYE al saneamiento del 2026-12-10, que
        // restablecía el envío a 1 en cada cambio de versión: era
        // el arreglo de entonces para un 0 heredado que nadie
        // había elegido; con el opt-in nuevo, forzar el 1 en una
        // instalación nueva sería exactamente el problema que la
        // 0.7.15 corrige. La guarda por versión hace que esta
        // migración corra una sola vez, al llegar a la 0.7.15.)
        if ((is_string($version_previa) && version_compare($version_previa, '0.7.15', '<'))
            || $version_previa === false || $version_previa === '' || $version_previa === null) {
            if (get_option('vidasede_reportar', false) === false) {
                update_option('vidasede_reportar', VIDASEDE_Reporter::instalacion_existente() ? 1 : 0, false);
            }
        }
        if (VIDASEDE_Store::dir()) {
            update_option('vidasede_schema_version', VIDASEDE_VERSION, false);
        }
        // La denegación por servidor (0.7.14) nace con la versión:
        // al migrar, la sección del .htaccess se genera ya con los
        // bloqueos que hubiera vigentes, sin esperar a un cambio.
        if (class_exists('VIDASEDE_Servidor')) {
            VIDASEDE_Servidor::sincronizar();
        }
    }
    if (!wp_next_scheduled('vidasede_red_paquete')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'vidasede_red_paquete');
    }
    // El envio de eventos se programa igual: la migracion 0.5.0 apagaba
    // el cron viejo (vsd_reportar_eventos) y ningun bloque volvia a
    // crear el nuevo fuera de la activacion, asi que un sitio que
    // actualizaba sin reactivar se quedaba sin envio PARA SIEMPRE y
    // su cola crecia sin salir nunca (arreglado en 0.6.1). Este guarda
    // lo repone solo si falta, igual que el del paquete de red.
    if (!wp_next_scheduled('vidasede_reportar_eventos')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'twicedaily', 'vidasede_reportar_eventos');
    }
    // El latido (0.6.15) se repone con la misma guarda: un sitio que
    // actualiza sin reactivar no debe quedarse sin latido, igual que
    // no debe quedarse sin envio (la leccion de la 0.6.1).
    if (!wp_next_scheduled('vidasede_latido')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'vidasede_latido');
    }
    // Cuarentena prioritaria (Pro): el paquete llega cada hora; el
    // free sigue a diario. Si el plan cambia, el horario se ajusta.
    $quiere = VIDASEDE_Pro::es_pro() ? 'hourly' : 'daily';
    if (wp_next_scheduled('vidasede_red_paquete') && wp_get_schedule('vidasede_red_paquete') !== $quiere) {
        $ts = wp_next_scheduled('vidasede_red_paquete');
        wp_unschedule_event($ts, 'vidasede_red_paquete');
        wp_schedule_event(time() + HOUR_IN_SECONDS, $quiere, 'vidasede_red_paquete');
    }
    // El regalo de la activación (0.6.9): con licencia activa, el
    // correo del admin se registra en la central para el parte
    // semanal (solo llama si hay algo que sincronizar), y la primera
    // lista de la red no espera al cron diario: se pide enseguida.
    VIDASEDE_Parte::sincronizar();
    $cont069 = get_option('vidal_contador_vidal-security-decoy', array());
    $prox_red = wp_next_scheduled('vidasede_red_paquete');
    if (is_array($cont069) && !empty($cont069['licencia'])
        && !get_option('vidasede_red_ultima')
        && (!$prox_red || $prox_red > time() + 10 * MINUTE_IN_SECONDS)) {
        wp_schedule_single_event(time() + MINUTE_IN_SECONDS, 'vidasede_red_paquete');
    }
}, 20);

// El parte semanal se re-sincroniza con el latido del contador: si el
// correo del administrador cambia, la central lo aprende esa semana.
add_action('vidal_contador_latido_vidal-security-decoy', array('VIDASEDE_Parte', 'sincronizar'));

// Contador de instalaciones + licencia FREE (nunca bloquea).
Vidal_Contador::registrar('vidal-security-decoy', VIDASEDE_VERSION, __FILE__, 'Vidal Security Decoy');

// 0.7.2: registro AUTOMATICO de la licencia FREE, conducido desde
// este archivo principal por la misma razon que el rescate: la
// copia del modulo contador que gana la carrera de carga puede ser
// la de otro plugin (una vieja, sin registro automatico), y el
// registro del Decoy no puede depender de esa loteria. Idempotente:
// si ya hay licencia guardada no hace nada, y la central reutiliza
// el registro del sitio si ya existia. El parte semanal (correo del
// administrador) sigue viajando con el latido, como hasta ahora.
function vidasede_registro_automatico()
{
    $d = get_option('vidal_contador_vidal-security-decoy', array());
    if (is_array($d) && !empty($d['licencia'])) {
        return;
    }
    $central = (class_exists('Vidal_Contador') && defined('Vidal_Contador::CENTRAL'))
        ? Vidal_Contador::CENTRAL
        : 'https://v8.vidalbooking.com/flow/contador';
    $resp = wp_remote_post($central . '/activar', array(
        'timeout'  => 4,
        'blocking' => true,
        'headers'  => array('Content-Type' => 'application/json'),
        'body'     => wp_json_encode(array(
            'plugin'  => 'vidal-security-decoy',
            'sitio'   => home_url(),
            'version' => VIDASEDE_VERSION,
        )),
    ));
    if (is_wp_error($resp)) {
        return;
    }
    $res = json_decode(wp_remote_retrieve_body($resp), true);
    if (!is_array($res) || empty($res['ok'])) {
        return;
    }
    $guardar = array(
        'id'       => isset($res['id']) ? $res['id'] : '',
        'activada' => time(),
        'plan'     => (isset($res['plan']) && $res['plan'] === 'pro') ? 'pro' : 'free',
        // 0.7.5: la version registrada queda en la opcion tambien
        // cuando registra ESTE conductor (no solo cuando lo hace el
        // modulo): el gestor admin_init del modulo la compara con la
        // del plugin para detectar actualizaciones y refrescar la
        // version de la central sin esperar al latido semanal.
        'version'  => VIDASEDE_VERSION,
    );
    if (!empty($res['licencia'])) {
        $guardar['licencia'] = $res['licencia'];
    } elseif (is_array($d) && !empty($d['licencia'])) {
        $guardar['licencia'] = $d['licencia'];
        $guardar['id'] = isset($d['id']) ? $d['id'] : $guardar['id'];
    }
    update_option('vidal_contador_vidal-security-decoy', $guardar, false);
    delete_transient('vidal_contador_aviso_vidal-security-decoy');
    delete_option('vidal_contador_aviso_ts_vidal-security-decoy');
}
register_activation_hook(__FILE__, 'vidasede_registro_automatico');

// 0.7.6: re-registro tras una ACTUALIZACION, conducido tambien
// desde este archivo por la misma razon que el registro: la copia
// del modulo que gane la carrera puede ser vieja y no saber nada de
// esto. Si la opcion guarda licencia pero su version difiere de la
// que corre — o es de la era 0.6.x y ni siquiera guarda version —
// se llama a /activar: la central reutiliza el registro del sitio,
// rota la licencia y la devuelve, y la opcion queda con la version
// al dia. Sin este paso, Hanoi figuro en la central como 0.6.16
// durante dias llevando la 0.7.5 (y la 0.7.6) instalada. Si la
// central no responde, no se toca nada y se reintenta en el
// siguiente admin_init.
function vidasede_re_registrar()
{
    $central = (class_exists('Vidal_Contador') && defined('Vidal_Contador::CENTRAL'))
        ? Vidal_Contador::CENTRAL
        : 'https://v8.vidalbooking.com/flow/contador';
    $resp = wp_remote_post($central . '/activar', array(
        'timeout'  => 4,
        'blocking' => true,
        'headers'  => array('Content-Type' => 'application/json'),
        'body'     => wp_json_encode(array(
            'plugin'  => 'vidal-security-decoy',
            'sitio'   => home_url(),
            'version' => VIDASEDE_VERSION,
        )),
    ));
    if (is_wp_error($resp)) {
        return;
    }
    $res = json_decode(wp_remote_retrieve_body($resp), true);
    if (!is_array($res) || empty($res['ok'])) {
        return;
    }
    $guardar = array(
        'id'       => isset($res['id']) ? $res['id'] : '',
        'activada' => time(),
        'plan'     => (isset($res['plan']) && $res['plan'] === 'pro') ? 'pro' : 'free',
        'version'  => VIDASEDE_VERSION,
    );
    if (!empty($res['licencia'])) {
        $guardar['licencia'] = $res['licencia'];
    } else {
        // La central no reenvia licencia: se conserva la guardada.
        $prev = get_option('vidal_contador_vidal-security-decoy', array());
        if (is_array($prev) && !empty($prev['licencia'])) {
            $guardar['licencia'] = $prev['licencia'];
            $guardar['id'] = isset($prev['id']) ? $prev['id'] : $guardar['id'];
        }
    }
    update_option('vidal_contador_vidal-security-decoy', $guardar, false);
    delete_transient('vidal_contador_aviso_vidal-security-decoy');
    delete_option('vidal_contador_aviso_ts_vidal-security-decoy');
}
add_action('admin_init', function () {
    if (!current_user_can('activate_plugins')) {
        return;
    }
    $d = get_option('vidal_contador_vidal-security-decoy', array());
    if (is_array($d) && !empty($d['licencia'])) {
        // 0.7.6: hay licencia pero la version guardada no es la que
        // corre (o no hay version guardada): re-registro (ver arriba).
        $guardada = isset($d['version']) ? (string) $d['version'] : '';
        if ($guardada !== VIDASEDE_VERSION) {
            vidasede_re_registrar();
        }
        return;
    }
    $ultimo = (int) get_option('vidal_contador_auto_ts_vidal-security-decoy', 0);
    if (time() - $ultimo > DAY_IN_SECONDS) {
        update_option('vidal_contador_auto_ts_vidal-security-decoy', time(), false);
        vidasede_registro_automatico();
    }
});
add_action('vidal_contador_latido_vidal-security-decoy', function () {
    $d = get_option('vidal_contador_vidal-security-decoy', array());
    if (!is_array($d) || empty($d['licencia'])) {
        vidasede_registro_automatico();
    }
}, 5);

// Rescate de la activacion FREE (patron Geo 0.12.2): el hook
// admin_post_vidal_contador_activar es COMPARTIDO por todos los
// plugins Vidal del sitio, y el gestor del modulo compartido que se
// registro primero puede matar el envio con su check_admin_referer
// antes de que corra el gestor bueno. Este gestor va con prioridad 1
// en el archivo principal (que carga siempre): si el nonce es el del
// Decoy, activa el mismo y sale; si no lo es, se retira en silencio
// sin tocar nada y el envio sigue su curso. Es el destino del boton
// PROPIO «Activar licencia FREE» del panel del Decoy.
add_action('admin_post_vidal_contador_activar', 'vidasede_contador_activar_rescate', 1);

function vidasede_contador_activar_rescate()
{
    $nonce = isset($_POST['_wpnonce']) ? sanitize_text_field(wp_unslash($_POST['_wpnonce'])) : '';
    if (!wp_verify_nonce($nonce, 'vidal_contador_activar_vidal-security-decoy')) {
        return;
    }
    if (!current_user_can('activate_plugins')) {
        wp_die('Sin permisos.');
    }
    $central = (class_exists('Vidal_Contador') && defined('Vidal_Contador::CENTRAL'))
        ? Vidal_Contador::CENTRAL
        : 'https://v8.vidalbooking.com/flow/contador';
    $resp = wp_remote_post($central . '/activar', array(
        'timeout'  => 4,
        'blocking' => true,
        'headers'  => array('Content-Type' => 'application/json'),
        'body'     => wp_json_encode(array(
            'plugin'  => 'vidal-security-decoy',
            'sitio'   => home_url(),
            'version' => VIDASEDE_VERSION,
        )),
    ));
    $res = null;
    if (!is_wp_error($resp)) {
        $data = json_decode(wp_remote_retrieve_body($resp), true);
        $res = is_array($data) ? $data : null;
    }
    if ($res && !empty($res['ok'])) {
        $guardar = array(
            'id'       => isset($res['id']) ? $res['id'] : '',
            'activada' => time(),
            'plan'     => (isset($res['plan']) && $res['plan'] === 'pro') ? 'pro' : 'free',
        );
        if (!empty($res['licencia'])) {
            $guardar['licencia'] = $res['licencia'];
        } else {
            // Re-activacion: la central reutiliza el registro y no
            // reenvia la licencia; se conserva la ya guardada.
            $prev = get_option('vidal_contador_vidal-security-decoy', array());
            if (is_array($prev) && !empty($prev['licencia'])) {
                $guardar['licencia'] = $prev['licencia'];
                $guardar['id'] = $prev['id'];
            }
        }
        update_option('vidal_contador_vidal-security-decoy', $guardar, false);
        delete_transient('vidal_contador_aviso_vidal-security-decoy');
        delete_option('vidal_contador_aviso_ts_vidal-security-decoy');
        $ok = 1;
    } else {
        $ok = 0;
    }
    $volver = wp_get_referer() ? wp_get_referer() : admin_url();
    wp_safe_redirect(add_query_arg('vidal_contador_vidal-security-decoy', $ok ? 'ok' : 'error', $volver));
    exit;
}

// Canal de actualizaciones propio (V8): la actualizacion aparece en el
// panel normal de WordPress y se aplica con un clic. Sin el archivo
// (paquete de WordPress.org) no hay canal: el plugin es el mismo.
if (class_exists('VIDASEDE_Updater')) {
    VIDASEDE_Updater::registrar();
}

// La trampa: vigilancia de fallos en el login real, bendición de la
// clave correcta y el honeytoken de la copia falsa. (0.7.0: el
// espejismo desapareció; ya no se intercepta /wp-admin para nadie.)
add_action('wp_login_failed', array('VIDASEDE_Trap', 'login_fallido'));
add_filter('authenticate', array('VIDASEDE_Trap', 'interceptar_login'), 1, 3);
add_action('wp_login', array('VIDASEDE_Trap', 'login_real_ok'), 10, 2);
add_action('init', array('VIDASEDE_Trap', 'honeytoken'));

// Tráfico (0.4.5): conteo local y agregado de visitas del frontal.
add_action('template_redirect', array('VIDASEDE_Trafico', 'contar_visita'), 20);

// Señal JavaScript del tráfico (0.6.7): la baliza que distingue al
// navegador real del disfrazado, y su endpoint de un solo uso.
add_action('wp_enqueue_scripts', array('VIDASEDE_Trafico', 'gancho_baliza_script'));
add_action('init', array('VIDASEDE_Trafico', 'atender_baliza'), 1);

// El vigía de la puerta real (0.7.17): los fallos y las entradas
// válidas que sirve la puerta secreta (o la llave de rescate) se
// registran como eventos propios — «login_real_fallido» y
// «entrada_dueno» — y viajan a la red para que Bruno correlacione
// los dos carriles por IP. La clasificación es por IDENTIDAD,
// nunca por IP, y este carril jamás marca ni bloquea: corre tras
// la trampa clásica (prioridad 20), que conserva intacto su
// comportamiento de siempre. Los toques contra la puerta
// invisible los anota el propio gancho de la puerta.
add_action('wp_login_failed', array('VIDASEDE_PuertaReal', 'login_fallido'), 20, 2);
add_action('wp_login', array('VIDASEDE_PuertaReal', 'login_ok'), 20, 2);

// La puerta secreta (0.2): el login real en un slug del dueño y el
// login falso en la puerta clasica. Apagada por defecto.
add_action('init', array('VIDASEDE_Door', 'gancho_init'), 1);
add_filter('login_url', array('VIDASEDE_Door', 'filtrar_login_url'), 10, 3);
add_filter('site_url', array('VIDASEDE_Door', 'filtrar_site_url'), 10, 4);
add_filter('network_site_url', array('VIDASEDE_Door', 'filtrar_site_url'), 10, 3);

// El Login 404 (0.6.17; captura completa en 0.7.0): una pantalla de
// login normal en una ruta propia (por defecto /login.php), sin nada
// detrás. Apagado por defecto; desde el primer intento la IP queda
// marcada y reportada — con todo lo que el atacante envió: usuario y
// contraseña probados, cuerpo del formulario, cabeceras y
// las señales de su navegador (las cookies no se capturan, 0.7.15). Desde la 0.7.8 las dos puertas falsas
// representan el teatro de VIDASEDE_Teatro (bloqueos, códigos 2FA
// falsos, claves «caducadas») y la ruta solo «desaparece»
// (404) tras tres ciclos completos de bloqueo de la IP.
add_action('init', array('VIDASEDE_Senuelo', 'gancho_init'), 1);

// El bloqueo instantáneo (0.7.12): al primer toque de una puerta
// falsa, la IP queda bloqueada en todo el sitio durante 24 horas y
// su reporte a la red sale en el momento (lo impone
// VIDASEDE_Bloqueo::aplicar desde las dos puertas). Este vigilante
// corre en init con prioridad 0 — antes que las puertas (1) y que
// la trampa (10) — para que una IP bloqueada reciba un 403 en
// cualquier ruta, la real incluida, sin excepciones que no sean la
// lista blanca, la sesión válida en curso, la llave de rescate del
// dueño y el propio wp-cron.
add_action('init', array('VIDASEDE_Bloqueo', 'gancho_init'), 0);

// Reportero de red.
add_action('vidasede_reportar_eventos', array('VIDASEDE_Reporter', 'enviar'));

// Latido del sensor (0.6.15): cada hora dispara el mismo envio del
// reportero, que siempre lleva el evento «latido» al frente del lote;
// con la cola vacia el latido viaja solo. Si «Reportar a la red»
// esta apagado, enviar() no hace nada: sin consentimiento no hay
// latido, igual que no hay eventos.
add_action('vidasede_latido', array('VIDASEDE_Reporter', 'enviar'));

// La denegación por servidor (0.7.14): el mismo latido horario
// regenera la sección del .htaccess desde el cajón de bloqueos —
// poda los caducados y deja las reglas como espejo exacto de los
// bloqueos instantáneos vigentes. Los cambios inmediatos del
// cajón (aplicar, levantar, bendecir, vaciar) sincronizan en el
// acto desde sus propios puntos; esto es la red de seguridad.
add_action('vidasede_latido', array('VIDASEDE_Servidor', 'sincronizar'));

// Cliente de la red: la cuarentena que la central devuelve (0.3.0).
add_action('vidasede_red_paquete', array('VIDASEDE_Red', 'traer'));

// El nivel Pro (0.4.0): escudo, trampa extra, alertas y exportacion.
add_filter('authenticate', array('VIDASEDE_Pro', 'escudo'), 0, 3);
add_action('init', array('VIDASEDE_Pro', 'honeytoken_wpconfig'));
add_filter('vidasede_log_max', array('VIDASEDE_Pro', 'log_max'));
add_action('admin_post_vidasede_exportar', array('VIDASEDE_Pro', 'exportar'));

// Panel del dueño.
add_action('admin_menu', array('VIDASEDE_Admin', 'registrar_menu'));
add_action('admin_post_vidasede_guardar_ajustes', array('VIDASEDE_Admin', 'guardar_ajustes'));
add_action('admin_post_vidasede_guardar_politicas', array('VIDASEDE_Admin', 'guardar_politicas'));
add_action('admin_post_vidasede_marcar_ip', array('VIDASEDE_Admin', 'marcar_ip'));
add_action('admin_post_vidasede_levantar_bloqueo', array('VIDASEDE_Admin', 'levantar_bloqueo'));
add_action('admin_post_vidasede_a_blanca', array('VIDASEDE_Admin', 'pasar_a_blanca'));
add_action('admin_post_vidasede_activar_pro', array('VIDASEDE_Admin', 'activar_pro'));
add_action('admin_post_vidasede_exportar_resumen', array('VIDASEDE_Admin', 'exportar_resumen'));

register_activation_hook(__FILE__, function () {
    VIDASEDE_Store::dir();     // crea el almacen privado protegido
    VIDASEDE_Store::migrar_legacy(); // conserva registros antiguos de 0.2.1
    VIDASEDE_Store::semilla(); // nace la semilla canario de la instalacion
    // 0.7.4: el Login 404 va siempre activo y ya no hay opcion que
    // lo gobierne (ver Senuelo::activa()). Se borra el resto de la
    // opcion vieja para que ningun «off» guardado quede por ahi:
    // aunque quedara, el runtime lo ignora.
    delete_option(VIDASEDE_Senuelo::OPT_ACTIVO);
    if (!wp_next_scheduled('vidasede_reportar_eventos')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS * 6, 'twicedaily', 'vidasede_reportar_eventos');
    }
    if (!wp_next_scheduled('vidasede_latido')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'vidasede_latido');
    }
    if (!wp_next_scheduled('vidasede_red_paquete')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'vidasede_red_paquete');
    }
});

register_deactivation_hook(__FILE__, function () {
    $ts = wp_next_scheduled('vidasede_reportar_eventos');
    if ($ts) {
        wp_unschedule_event($ts, 'vidasede_reportar_eventos');
    }
    $ts = wp_next_scheduled('vidasede_latido');
    if ($ts) {
        wp_unschedule_event($ts, 'vidasede_latido');
    }
    $ts = wp_next_scheduled('vidasede_red_paquete');
    if ($ts) {
        wp_unschedule_event($ts, 'vidasede_red_paquete');
    }
});
