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
            // Latido semanal: se agenda siempre; solo llama si hay licencia activa.
            if (!wp_next_scheduled('vidal_contador_latido_' . $slug)) {
                wp_schedule_event(time() + DAY_IN_SECONDS, 'weekly', 'vidal_contador_latido_' . $slug);
            }
            set_transient('vidal_contador_aviso_' . $slug, 1, DAY_IN_SECONDS);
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

        // Invitacion tambien para quien ACTUALIZA (el hook de activacion no
        // se dispara en una actualizacion): como maximo una vez por semana
        // hasta que active su licencia FREE.
        add_action('admin_init', function () use ($slug) {
            if (!current_user_can('activate_plugins')) {
                return;
            }
            $d = self::datos($slug);
            if (!empty($d['licencia'])) {
                return;
            }
            $ultimo = (int) get_option('vidal_contador_aviso_ts_' . $slug, 0);
            if (time() - $ultimo > 7 * DAY_IN_SECONDS) {
                set_transient('vidal_contador_aviso_' . $slug, 1, DAY_IN_SECONDS);
                update_option('vidal_contador_aviso_ts_' . $slug, time(), false);
            }
        });

        add_action('admin_post_vidal_contador_activar', function () use ($slug) {
            self::manejar_activacion($slug);
        });

        add_action('admin_notices', function () use ($slug) {
            self::aviso($slug);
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

    /** El administrador pulsa "Activar licencia FREE". */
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
            $guardar = array(
                'id'       => isset($res['id']) ? $res['id'] : '',
                'activada' => time(),
                'plan'     => (isset($res['plan']) && $res['plan'] === 'pro') ? 'pro' : 'free',
            );
            if (!empty($res['licencia'])) {
                $guardar['licencia'] = $res['licencia'];
            } else {
                // Re-activacion: la central reutiliza el registro; conservamos
                // la licencia ya guardada si existia.
                $prev = self::datos($slug);
                if (!empty($prev['licencia'])) {
                    $guardar['licencia'] = $prev['licencia'];
                    $guardar['id'] = $prev['id'];
                }
            }
            update_option(self::opcion($slug), $guardar, false);
            delete_transient('vidal_contador_aviso_' . $slug);
            delete_option('vidal_contador_aviso_ts_' . $slug);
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
            return;
        }
        $cfg = isset(self::$plugins[$slug]) ? self::$plugins[$slug] : array('version' => '');
        $res = self::llamar('/latido', array(
            'plugin'   => $slug,
            'id'       => $d['id'],
            'licencia' => $d['licencia'],
            'version'  => $cfg['version'],
        ), true);
        // La central manda el plan vigente (free|pro): si cambio (una
        // compra, el paquete con VSAI), el sitio lo aprende en el latido.
        if (is_array($res) && isset($res['plan']) && in_array($res['plan'], array('free', 'pro'), true)) {
            if (($d['plan'] ?? 'free') !== $res['plan']) {
                $d['plan'] = $res['plan'];
                update_option(self::opcion($slug), $d, false);
            }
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
    }

    private static function aviso($slug)
    {
        if (!current_user_can('activate_plugins')) {
            return;
        }
        $nombre = isset(self::$plugins[$slug]) ? self::$plugins[$slug]['nombre'] : $slug;
        $d = self::datos($slug);
        $resultado = isset($_GET['vidal_contador_' . $slug]) ? sanitize_key($_GET['vidal_contador_' . $slug]) : '';

        if (!empty($d['licencia'])) {
            if ($resultado === 'ok') {
                echo '<div class="notice notice-success is-dismissible"><p><strong>' .
                    esc_html($nombre) . ':</strong> licencia FREE activa. Tu instalación ya cuenta. ¡Gracias!</p></div>';
            }
            return;
        }

        if ($resultado === 'error') {
            echo '<div class="notice notice-warning is-dismissible"><p><strong>' .
                esc_html($nombre) . ':</strong> no se pudo contactar con la central de licencias. El plugin sigue funcionando; inténtalo de nuevo cuando quieras.</p></div>';
        }

        if (!get_transient('vidal_contador_aviso_' . $slug) && $resultado === '') {
            return;
        }

        $url = admin_url('admin-post.php');
        echo '<div class="notice notice-info is-dismissible"><p><strong>' . esc_html($nombre) . '</strong> — ' .
            'Activa tu licencia FREE: gratis, sin tarjeta y opcional. Al activarla, tu sitio envía a la central de Vidal solo tres datos — la URL de tu sitio, el nombre del plugin y su versión — nada más: ni correos, ni usuarios, ni contenido. Sirve para contar las instalaciones activas; un latido semanal mantiene el conteo al día y, si desinstalas el plugin, la central recibe el aviso y deja de contar. El plugin funciona completo actives o no, y si la central no responde, tu sitio ni se entera.</p>' .
            '<form method="post" action="' . esc_url($url) . '" style="margin:0 0 10px;">' .
            '<input type="hidden" name="action" value="vidal_contador_activar">' .
            wp_nonce_field('vidal_contador_activar_' . $slug, '_wpnonce', true, false) . // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
            '<button type="submit" class="button button-primary">Activar licencia FREE</button>' .
            '</form></div>';
    }
}

endif;
