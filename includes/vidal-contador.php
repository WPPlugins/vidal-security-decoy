<?php
/**
 * Vidal Contador — modulo compartido de licencia FREE y conteo de instalaciones.
 *
 * Diseno (Juan, 2026-11-02): cuando alguien usa un plugin free, activa su
 * licencia FREE y la central suma 1. Si desinstala, el plugin avisa y resta 1.
 * Un latido semanal mantiene el dato vivo; 45 dias sin latido = fuera del conteo.
 *
 * Reglas del modulo:
 *  - El plugin funciona COMPLETO sin licencia: esto solo cuenta, nunca bloquea.
 *  - Si la central no responde, no pasa nada: se reintenta luego, en silencio.
 *  - Solo viajan tres datos: slug del plugin, URL del sitio y version.
 *  - La activacion de la licencia es un clic del administrador (consentimiento).
 *
 * Version del modulo: 2026-11-16 — fusiona el nonce NO letal de la
 * activacion (arreglo Geo 0.12.1) con el plan aprendido en activacion
 * y latido y el metodo plan() (Decoy 0.5.0). Esta copia es la canonica:
 * todos los plugins Vidal deben llevar ESTE mismo archivo.
 *
 * Cambios 2026-12-09 (publicados primero en Decoy 0.7.5; el resto
 * de plugins Vidal los recibe con su siguiente version):
 *  - latido(): si la central RECHAZA el latido (licencia que ya no
 *    casa con el registro), el modulo ya no lo ignora en silencio:
 *    borra las credenciales locales y se re-registra solo. La central
 *    (arreglo del mismo dia) responde a la re-activacion con una
 *    licencia nueva para el mismo registro, y la instalacion se cura.
 *  - La version del plugin se guarda en la opcion local y, si el
 *    plugin se ACTUALIZO, un latido diario (como mucho) pone la
 *    version de la central al dia sin esperar al latido semanal:
 *    el registro ya no sale congelado tras una actualizacion.
 *
 * Cambio 2026-12-09 (Decoy 0.7.6): el refresco de version tras
 * actualizar quedaba corto en un caso real (Hanoi): las opciones
 * guardadas por las versiones 0.6.x NO tienen campo «version», y
 * el gestor de admin_init exigia isset($d['version']) para actuar:
 * sin ese campo no habia latido de version ni nada, y el registro
 * de la central se quedaba en la version vieja para siempre. Ahora,
 * si la version guardada difiere de la que corre — incluida la
 * opcion sin campo «version» — el plugin se RE-REGISTRA con
 * /activar en el primer admin_init tras la actualizacion:
 * la central reutiliza el mismo registro, rota la licencia y
 * devuelve la nueva, y la opcion queda con la version al dia.
 * Si la central no responde, no se toca nada y se reintenta en el
 * siguiente admin_init.
 *
 * Uso en el plugin anfitrion (archivo principal):
 *   require_once __DIR__ . '/includes/vidal-contador.php';
 *   Vidal_Contador::registrar('mi-plugin', MI_VERSION, __FILE__, 'Mi Plugin');
 *
 * Y en uninstall.php:
 *   require_once __DIR__ . '/includes/vidal-contador.php';
 *   Vidal_Contador::desinstalar('mi-plugin');
 */

if (!defined('ABSPATH')) {
    exit;
}

if (!class_exists('Vidal_Contador')) :

class Vidal_Contador
{
    const CENTRAL = 'https://v8.vidalbooking.com/flow/contador';

    /** @var array<string,array{version:string,nombre:string}> */
    private static $plugins = array();

    public static function registrar($slug, $version, $plugin_file, $nombre = '')
    {
        $slug = sanitize_key($slug);
        self::$plugins[$slug] = array(
            'version' => (string) $version,
            'nombre'  => $nombre !== '' ? $nombre : $slug,
        );

        register_activation_hook($plugin_file, function () use ($slug) {
            // Latido semanal: se agenda siempre; mantiene viva la
            // instalacion y, si el registro automatico no llego, lo
            // reintenta el solo.
            if (!wp_next_scheduled('vidal_contador_latido_' . $slug)) {
                wp_schedule_event(time() + DAY_IN_SECONDS, 'weekly', 'vidal_contador_latido_' . $slug);
            }
            // 0.7.2: registro AUTOMATICO al activar el plugin
            // (decision de Juan, 2026-12-08: «que se active por
            // defecto; ya no tiene caso activarlo o no»). Sin clic,
            // sin invitacion.
            self::autoactivar($slug);
        });

        register_deactivation_hook($plugin_file, function () use ($slug) {
            $ts = wp_next_scheduled('vidal_contador_latido_' . $slug);
            if ($ts) {
                wp_unschedule_event($ts, 'vidal_contador_latido_' . $slug);
            }
        });

        add_action('vidal_contador_latido_' . $slug, function () use ($slug) {
            self::latido($slug);
        });

        // 0.7.2: la invitacion desaparece. En su lugar,
        // auto-reparacion: las instalaciones que llegan por
        // ACTUALIZACION o cuyo registro inicial fallo se registran
        // solas, como mucho un intento al dia, en silencio.
        add_action('admin_init', function () use ($slug) {
            if (!current_user_can('activate_plugins')) {
                return;
            }
            $d = self::datos($slug);
            $ultimo = (int) get_option('vidal_contador_auto_ts_' . $slug, 0);
            $toca = time() - $ultimo > DAY_IN_SECONDS;
            if (!empty($d['licencia'])) {
                // 0.7.6: con licencia guardada pero VERSION distinta
                // de la que corre, el plugin se RE-REGISTRA con
                // /activar (ver re_registrar()). Ojo al caso que
                // destapo Hanoi: las opciones de la era 0.6.x no
                // guardan campo «version», y el arreglo de la 0.7.5
                // exigia isset($d['version']) para actuar — sin ese
                // campo no pasaba nada y la central se quedaba en la
                // version vieja para siempre. Sin campo = version
                // vacia = distinta = re-registro. Y si la version ya
                // es la que corre, no se llama: nada de bucles.
                $cfg = isset(self::$plugins[$slug]) ? self::$plugins[$slug] : array('version' => '');
                $guardada = isset($d['version']) ? (string) $d['version'] : '';
                if ($guardada !== (string) $cfg['version']) {
                    self::re_registrar($slug);
                }
                return;
            }
            if ($toca) {
                update_option('vidal_contador_auto_ts_' . $slug, time(), false);
                self::autoactivar($slug);
            }
        });

        // El gestor del envio se conserva por compatibilidad (un
        // formulario viejo en cache todavia puede postear), aunque
        // el panel ya no dibuja ningun boton.
        add_action('admin_post_vidal_contador_activar', function () use ($slug) {
            self::manejar_activacion($slug);
        });
    }

    private static function opcion($slug)
    {
        return 'vidal_contador_' . $slug;
    }

    private static function datos($slug)
    {
        $d = get_option(self::opcion($slug), array());
        return is_array($d) ? $d : array();
    }

    private static function llamar($ruta, $payload, $bloqueante = true)
    {
        $args = array(
            'timeout'  => 4,
            'blocking' => $bloqueante,
            'headers'  => array('Content-Type' => 'application/json'),
            'body'     => wp_json_encode($payload),
        );
        $resp = wp_remote_post(self::CENTRAL . $ruta, $args);
        if (!$bloqueante) {
            return null;
        }
        if (is_wp_error($resp)) {
            return null;
        }
        $data = json_decode(wp_remote_retrieve_body($resp), true);
        return is_array($data) ? $data : null;
    }

    /**
     * 0.7.2: registra la instalacion en la central SIN clic.
     * Si la central no responde, devuelve false y se reintentara
     * solo (auto-reparacion diaria y latido semanal).
     */
    private static function autoactivar($slug)
    {
        $d = self::datos($slug);
        if (!empty($d['licencia'])) {
            return true;
        }
        $cfg = isset(self::$plugins[$slug]) ? self::$plugins[$slug] : array('version' => '', 'nombre' => $slug);
        $res = self::llamar('/activar', array(
            'plugin'  => $slug,
            'sitio'   => home_url(),
            'version' => $cfg['version'],
        ));
        if ($res && !empty($res['ok'])) {
            self::guardar_respuesta($slug, $res);
            return true;
        }
        return false;
    }

    /** Guarda la respuesta de /activar en la opcion del contador. */
    private static function guardar_respuesta($slug, $res)
    {
        $guardar = array(
            'id'       => isset($res['id']) ? $res['id'] : '',
            'activada' => time(),
            'plan'     => (isset($res['plan']) && $res['plan'] === 'pro') ? 'pro' : 'free',
            // 2026-12-09: la version con la que se hablo con la central
            // queda guardada para detectar actualizaciones (ver el
            // gestor de admin_init y latido()).
            'version'  => isset(self::$plugins[$slug]) ? self::$plugins[$slug]['version'] : '',
        );
        if (!empty($res['licencia'])) {
            $guardar['licencia'] = $res['licencia'];
        } else {
            $prev = self::datos($slug);
            if (!empty($prev['licencia'])) {
                $guardar['licencia'] = $prev['licencia'];
                $guardar['id'] = $prev['id'];
            }
        }
        update_option(self::opcion($slug), $guardar, false);
        delete_transient('vidal_contador_aviso_' . $slug);
        delete_option('vidal_contador_aviso_ts_' . $slug);
    }

    /**
     * 0.7.6: re-registro tras una ACTUALIZACION del plugin. Se llama
     * a /activar con la version que corre: la central reutiliza el
     * registro del sitio (no se duplica), rota su licencia y la
     * devuelve, y guardar_respuesta() deja la opcion con la licencia
     * nueva y la version al dia. Si la central no responde o no
     * confirma, devuelve false SIN tocar las credenciales locales:
     * el gestor de admin_init lo reintentara en la siguiente carga.
     */
    private static function re_registrar($slug)
    {
        $cfg = isset(self::$plugins[$slug]) ? self::$plugins[$slug] : array('version' => '', 'nombre' => $slug);
        $res = self::llamar('/activar', array(
            'plugin'  => $slug,
            'sitio'   => home_url(),
            'version' => $cfg['version'],
        ));
        if ($res && !empty($res['ok'])) {
            self::guardar_respuesta($slug, $res);
            return true;
        }
        return false;
    }

    /** Via heredada: un formulario de activacion (ya no se dibuja). */
    private static function manejar_activacion($slug)
    {
        if (!current_user_can('activate_plugins')) {
            wp_die('Sin permisos.');
        }
        // El hook admin_post_vidal_contador_activar es COMPARTIDO: cada
        // plugin Vidal que registra el contador añade su propio gestor, y
        // el envio trae el nonce de UN solo plugin. Si el nonce no es de
        // ESTE plugin, este gestor se retira en silencio y deja que el
        // gestor del plugin correcto reciba el envio. Morir aqui con
        // check_admin_referer rompia la activacion FREE de todos los
        // demas plugins del sitio: el primer gestor registrado mataba
        // los envios de los otros con «El enlace que has seguido ha
        // caducado» antes de que su gestor corriera (arreglo 0.12.1).
        $nonce = isset($_REQUEST['_wpnonce']) ? sanitize_text_field(wp_unslash($_REQUEST['_wpnonce'])) : '';
        if (!wp_verify_nonce($nonce, 'vidal_contador_activar_' . $slug)) {
            return;
        }

        $cfg = isset(self::$plugins[$slug]) ? self::$plugins[$slug] : array('version' => '', 'nombre' => $slug);
        $res = self::llamar('/activar', array(
            'plugin'  => $slug,
            'sitio'   => home_url(),
            'version' => $cfg['version'],
        ));

        if ($res && !empty($res['ok'])) {
            self::guardar_respuesta($slug, $res);
            $ok = 1;
        } else {
            $ok = 0;
        }

        $volver = wp_get_referer() ? wp_get_referer() : admin_url();
        wp_safe_redirect(add_query_arg('vidal_contador_' . $slug, $ok ? 'ok' : 'error', $volver));
        exit;
    }

    /** Latido semanal: mantiene viva la instalacion en el conteo. */
    public static function latido($slug)
    {
        $slug = sanitize_key($slug);
        $d = self::datos($slug);
        if (empty($d['id']) || empty($d['licencia'])) {
            // 0.7.2: sin licencia, lo que toca es registrar la
            // instalacion, automaticamente.
            self::autoactivar($slug);
            return;
        }
        $cfg = isset(self::$plugins[$slug]) ? self::$plugins[$slug] : array('version' => '');
        $res = self::llamar('/latido', array(
            'plugin'   => $slug,
            'id'       => $d['id'],
            'licencia' => $d['licencia'],
            'version'  => $cfg['version'],
        ), true);
        if (is_array($res) && empty($res['ok'])) {
            // 2026-12-09: la central RESPONDIO y rechazo el latido (la
            // licencia ya no casa con su registro: reinstalacion,
            // registro recreado en la central...). Antes el modulo lo
            // ignoraba en silencio y la instalacion quedaba congelada
            // para siempre. Ahora se borran las credenciales locales y
            // se re-registra: la central responde a la re-activacion
            // con una licencia nueva para el mismo registro (arreglo de
            // la central del 2026-12-09) y la instalacion se cura sola.
            // Ojo: si la central no responde (red caida, $res null),
            // no se toca nada: se reintenta en el siguiente latido.
            unset($d['id'], $d['licencia']);
            update_option(self::opcion($slug), $d, false);
            self::autoactivar($slug);
            return;
        }
        if (!is_array($res)) {
            return;
        }
        // La central manda el plan vigente (free|pro): si cambio (una
        // compra, el paquete con VSAI), el sitio lo aprende en el latido.
        $cambio = false;
        if (isset($res['plan']) && in_array($res['plan'], array('free', 'pro'), true)
            && ($d['plan'] ?? 'free') !== $res['plan']) {
            $d['plan'] = $res['plan'];
            $cambio = true;
        }
        // 2026-12-09: la version confirmada por la central queda
        // guardada; si difiere de la del plugin, hay actualizacion
        // que refrescar (ver el gestor de admin_init).
        if (($d['version'] ?? '') !== $cfg['version']) {
            $d['version'] = $cfg['version'];
            $cambio = true;
        }
        if ($cambio) {
            update_option(self::opcion($slug), $d, false);
        }
    }

    /** El plan vigente de la licencia (free|pro); sin licencia, free. */
    public static function plan($slug)
    {
        $d = self::datos(sanitize_key($slug));
        return (isset($d['plan']) && $d['plan'] === 'pro') ? 'pro' : 'free';
    }

    /** Llamar desde uninstall.php del plugin anfitrion. */
    public static function desinstalar($slug)
    {
        $slug = sanitize_key($slug);
        $d = self::datos($slug);
        if (!empty($d['id']) && !empty($d['licencia'])) {
            self::llamar('/desinstalar', array(
                'plugin'   => $slug,
                'id'       => $d['id'],
                'licencia' => $d['licencia'],
            ), true);
        }
        delete_option(self::opcion($slug));
        delete_option('vidal_contador_aviso_ts_' . $slug);
        delete_option('vidal_contador_auto_ts_' . $slug);
    }
}

endif;
