<?php
/**
 * Vidal Security Decoy — panel del dueño.
 *
 * Una pantalla honesta: que hace la trampa, que ha cazado, que IPs estan
 * marcadas, y los ajustes. La licencia FREE se activa con el aviso del
 * modulo contador: aqui solo se muestra su estado.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Admin
{
    /** Canje de llaves Pro en la central (la misma base que el contador). */
    const URL_CLAVE = 'https://v8.vidalbooking.com/flow/contador/clave';

    public static function registrar_menu()
    {
        add_menu_page(
            'Vidal Security Decoy',
            'Vidal Decoy',
            'manage_options',
            'vidal-security-decoy',
            array(__CLASS__, 'pagina'),
            'dashicons-hidden',
            81
        );
    }

    public static function guardar_ajustes()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_ajustes');
        if (isset($_POST['vidasede_limpiar_marcas'])) {
            VIDASEDE_Store::vaciar_marcas();
            // Sin bloqueos, la sección propia del .htaccess
            // desaparece entera (0.7.14).
            if (class_exists('VIDASEDE_Servidor')) {
                VIDASEDE_Servidor::sincronizar();
            }
            $msg = 'limpiadas';
        } elseif (isset($_POST['vidasede_puerta_regenerar'])) {
            update_option(VIDASEDE_Door::OPT_RESCATE, VIDASEDE_Door::nueva_clave_rescate(), false);
            $msg = 'rescate';
        } else {
            $umbral = isset($_POST['vidasede_umbral']) ? (int) $_POST['vidasede_umbral'] : 5;
            update_option('vidasede_umbral', max(2, min(20, $umbral)), false);
            update_option('vidasede_tarpit', !empty($_POST['vidasede_tarpit']) ? 1 : 0, false);
            update_option('vidasede_reportar', !empty($_POST['vidasede_reportar']) ? 1 : 0, false);
            update_option('vidasede_alertas', !empty($_POST['vidasede_alertas']) ? 1 : 0, false);
            update_option('vidasede_escudo', !empty($_POST['vidasede_escudo']) ? 1 : 0, false);
            $msg = 'ok';
            // La puerta secreta: el slug se valida antes de guardar nada.
            if (isset($_POST['vidasede_puerta_present'])) {
                $slug = VIDASEDE_Door::sanear_slug(isset($_POST['vidasede_puerta_slug']) ? (string) wp_unslash($_POST['vidasede_puerta_slug']) : '');
                $quiere = !empty($_POST['vidasede_puerta_activa']);
                if ($quiere && !VIDASEDE_Door::slug_valido($slug)) {
                    $msg = 'puerta_error';
                } else {
                    update_option(VIDASEDE_Door::OPT_SLUG, $slug, false);
                    update_option(VIDASEDE_Door::OPT_ACTIVA, $quiere ? 1 : 0, false);
                    // La puerta invisible (0.7.16) viaja en el mismo
                    // formulario que la puerta: se guarda con ella,
                    // apagada si el dueño no marca la casilla.
                    update_option(VIDASEDE_Door::OPT_INVISIBLE, !empty($_POST['vidasede_puerta_invisible']) ? 1 : 0, false);
                    if ($quiere) {
                        VIDASEDE_Door::rescate(); // asegura que la llave de rescate existe
                        $msg = 'puerta_ok';
                    }
                }
            }
            // El login señuelo independiente (0.6.17): la ruta se
            // valida antes de guardar nada, igual que el slug de la
            // puerta. Un error suyo manda sobre el «ok» genérico,
            // pero no tapa el mensaje de la puerta si esta ya habló.
            // 0.7.4: ya no hay interruptor — el Login 404 va siempre
            // activo; aquí solo se guarda su ruta.
            if (isset($_POST['vidasede_senuelo_present'])) {
                $ruta = VIDASEDE_Senuelo::sanear_ruta(isset($_POST['vidasede_senuelo_ruta']) ? (string) wp_unslash($_POST['vidasede_senuelo_ruta']) : '');
                if (!VIDASEDE_Senuelo::ruta_valida($ruta)) {
                    $msg = 'senuelo_error';
                } else {
                    update_option(VIDASEDE_Senuelo::OPT_RUTA, $ruta, false);
                    if ($msg === 'ok') {
                        $msg = 'senuelo_ok';
                    }
                }
            }
            // La lista blanca manual (0.6.18): una entrada por línea,
            // IP exacta o rango CIDR. Las líneas válidas SÍ se
            // guardan (ya normalizadas); las inválidas se rechazan,
            // no se guardan, y se nombran en el aviso mediante un
            // transient que la vista consume al pintar.
            if (isset($_POST['vidasede_lista_blanca'])) {
                $crudo = (string) wp_unslash($_POST['vidasede_lista_blanca']); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Cada línea se valida con VIDASEDE_Store::sanear_entrada_blanca() antes de guardarse; lo que no es IP ni CIDR no se guarda.
                $buenas = array();
                $malas = array();
                foreach ((array) preg_split('/\r\n|\r|\n/', $crudo) as $linea) {
                    $linea = trim($linea);
                    if ($linea === '') {
                        continue;
                    }
                    $ok = VIDASEDE_Store::sanear_entrada_blanca($linea);
                    if ($ok === '') {
                        $malas[] = $linea;
                    } elseif (!in_array($ok, $buenas, true)) {
                        $buenas[] = $ok;
                    }
                }
                update_option(VIDASEDE_Store::OPT_LISTA_BLANCA, $buenas, false);
                if ($malas) {
                    set_transient('vidasede_blanca_malas', array_slice($malas, 0, 10), 5 * MINUTE_IN_SECONDS);
                    if (in_array($msg, array('ok', 'puerta_ok', 'senuelo_ok'), true)) {
                        $msg = 'blanca_error';
                    }
                }
            }
        }
        // (0.6.5) Cada mensaje aterriza en su vista: ajustes en
        // ajustes; las marcas (limpiar) en red.
        $vista_destino = ($msg === 'limpiadas') ? 'red' : 'ajustes';
        wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=' . $vista_destino . '&vidasede=' . $msg));
        exit;
    }

    /** Lista negra manual: el dueño marca una IP desde el panel. */
    public static function marcar_ip()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_marcar_ip');
        $ip = VIDASEDE_Store::ip_valida(isset($_POST['vidasede_ip']) ? sanitize_text_field(wp_unslash($_POST['vidasede_ip'])) : '');
        $horas = isset($_POST['vidasede_horas']) ? (int) $_POST['vidasede_horas'] : 720;
        if (!in_array($horas, array(24, 168, 720), true)) {
            $horas = 720;
        }
        if ($ip === '') {
            wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=red&vidasede=ip_invalida'));
            exit;
        }
        VIDASEDE_Store::marcar($ip, $horas);
        VIDASEDE_Store::registrar('ip_marcada', array('detalle' => 'manual'));
        wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=red&vidasede=marcada'));
        exit;
    }

    /**
     * Levantar el bloqueo instantáneo de una IP (0.7.13): el dueño
     * perdona a una IP concreta desde la tabla de la vista Red —
     * fuera su bloqueo y fuera su marca local. La cuarentena de la
     * red no se toca (la gestiona la central). El gesto queda en el
     * registro local como «bloqueo_levantado»; ese tipo NO está en
     * la lista de eventos que viajan a la red: es un apunte del
     * dueño en su propio sitio, no evidencia de un ataque.
     */
    public static function levantar_bloqueo()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_levantar_bloqueo');
        $ip = VIDASEDE_Store::ip_valida(isset($_POST['vidasede_ip']) ? sanitize_text_field(wp_unslash($_POST['vidasede_ip'])) : '');
        if ($ip === '') {
            wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=red&vidasede=ip_invalida'));
            exit;
        }
        VIDASEDE_Store::levantar_bloqueo($ip);
        // Fuera también de las reglas del servidor (0.7.14).
        if (class_exists('VIDASEDE_Servidor')) {
            VIDASEDE_Servidor::sincronizar();
        }
        VIDASEDE_Store::registrar('bloqueo_levantado', array('ip' => $ip, 'detalle' => 'manual'));
        wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=red&vidasede=bloqueo_levantado'));
        exit;
    }

    /**
     * Pasar una IP a la lista blanca manual (0.7.14): el botón por
     * fila de las tablas de la vista Red. La IP entra en la lista
     * permanente del dueño (la misma que se edita en Ajustes) y su
     * bloqueo instantáneo y su marca local desaparecen en el mismo
     * gesto; la sección del .htaccess se regenera sin ella. El
     * gesto queda en el registro local como «ip_a_blanca»; ese
     * tipo NO viaja a la red: es una decisión del dueño en su
     * sitio, no evidencia de un ataque.
     */
    public static function pasar_a_blanca()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_a_blanca');
        $ip = VIDASEDE_Store::ip_valida(isset($_POST['vidasede_ip']) ? sanitize_text_field(wp_unslash($_POST['vidasede_ip'])) : '');
        if ($ip === '' || !VIDASEDE_Store::pasar_a_blanca($ip)) {
            wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=red&vidasede=ip_invalida'));
            exit;
        }
        if (class_exists('VIDASEDE_Servidor')) {
            VIDASEDE_Servidor::sincronizar();
        }
        VIDASEDE_Store::registrar('ip_a_blanca', array('ip' => $ip, 'detalle' => 'manual'));
        wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=red&vidasede=a_blanca'));
        exit;
    }

    /**
     * Los botones de acción por IP de las tablas de la vista Red
     * (0.7.14): un formulario admin-post por acción, con su nonce
     * propio, como los que ya existían («Levantar bloqueo» desde
     * la 0.7.13). $acciones: lista de [accion, nonce, etiqueta].
     */
    private static function botones_ip($ip, array $acciones)
    {
        $h = '';
        foreach ($acciones as $a) {
            $h .= '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline-block;margin:0 6px 6px 0;">'
                . '<input type="hidden" name="action" value="' . esc_attr($a[0]) . '">'
                . wp_nonce_field($a[1], '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
                . '<input type="hidden" name="vidasede_ip" value="' . esc_attr($ip) . '">'
                . '<button type="submit" class="button">' . esc_html($a[2]) . '</button></form>';
        }
        return $h;
    }

    /**
     * Políticas por categoría de bot (0.6.13): un selector por
     * categoría — Permitir / Observar / Bloquear — guardado en una
     * sola opción. La aplicación vive en VIDASEDE_Trafico.
     */
    public static function guardar_politicas()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_politicas');
        $vals = array('permitir', 'observar', 'bloquear');
        $pol = array();
        foreach (VIDASEDE_Trafico::categorias() as $cat) {
            $v = isset($_POST['vidasede_pol_' . $cat]) ? sanitize_key(wp_unslash($_POST['vidasede_pol_' . $cat])) : '';
            $pol[$cat] = in_array($v, $vals, true) ? $v : VIDASEDE_Trafico::politica($cat);
        }
        update_option('vidasede_politicas_bots', $pol, false);
        wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy&vista=ia&vidasede=politicas'));
        exit;
    }

    /** La tarjeta de Soporte con el botón «Exportar resumen» (0.6.14). */
    private static function tarjeta_soporte()
    {
        echo '<h2>Soporte</h2>'
            . '<p style="max-width:860px;">Descarga un resumen de diagnóstico de este señuelo (versiones, licencia, cola de red y últimos eventos) y envíaselo a tu técnico: con ese archivo se ve qué pasa sin entrar a tu sitio. La licencia nunca viaja en el archivo, solo si existe.</p>'
            . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
            . '<input type="hidden" name="action" value="vidasede_exportar_resumen">'
            . wp_nonce_field('vidasede_exportar_resumen', '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
            . '<p><button type="submit" class="button">Exportar resumen</button></p></form>';
    }

    /**
     * Exportar resumen de diagnóstico (0.6.14): un .txt con la foto
     * del señuelo para soporte — versiones, plan, licencia del
     * contador (solo si existe; su valor NUNCA viaja en el archivo),
     * cola de red, lote en vuelo, próximo envío programado, marcas,
     * escudo, puerta secreta y los últimos 30 eventos. Vale para
     * cualquier plan: es el archivo que el dueño le manda a su
     * técnico para diagnosticar sin entrar al sitio.
     */
    public static function exportar_resumen()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_exportar_resumen');

        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        $cont = is_array($cont) ? $cont : array();
        $hay_licencia = !empty($cont['id']) && !empty($cont['licencia']);
        $pro = class_exists('VIDASEDE_Pro') && VIDASEDE_Pro::es_pro();
        // El mismo cálculo de plan que pinta la pastilla del panel.
        $plan = $pro ? 'PRO' : (!empty($cont['licencia']) ? 'FREE' : 'SIN ACTIVAR');

        $vuelo = get_option('vidasede_lote_en_vuelo', null);
        if (is_array($vuelo) && !empty($vuelo['id'])) {
            $edad = max(0, time() - (int) ($vuelo['ts'] ?? time()));
            $vuelo_txt = 'id ' . $vuelo['id'] . ' · hace ' . $edad . ' s · ' . (int) ($vuelo['n'] ?? 0) . ' eventos';
        } else {
            $vuelo_txt = 'ninguno';
        }

        $puerta = 'desactivada';
        if ((int) get_option(VIDASEDE_Door::OPT_ACTIVA, 0)) {
            $slug = VIDASEDE_Door::slug();
            $puerta = $slug !== '' ? $slug : 'activada (sin slug válido)';
        }

        $prox = wp_next_scheduled('vidasede_reportar_eventos');
        // Los datos de los eventos pueden traer texto del atacante:
        // sin saltos de línea ni barras, una línea por evento siempre.
        $limpia = function ($v) {
            return trim(str_replace(array("\r", "\n", '|'), ' ', (string) $v));
        };

        $l = array();
        $l[] = 'RESUMEN DE DIAGNÓSTICO — VIDAL SECURITY DECOY';
        $l[] = 'sitio: ' . home_url();
        $l[] = 'version_plugin: ' . VIDASEDE_VERSION;
        $l[] = 'version_wordpress: ' . get_bloginfo('version');
        $l[] = 'version_php: ' . PHP_VERSION;
        $l[] = 'plan: ' . $plan;
        $l[] = 'licencia_contador: ' . ($hay_licencia ? 'presente' : 'ausente');
        $l[] = 'instalacion_id: ' . (!empty($cont['id']) ? $cont['id'] : '—');
        $l[] = 'reportar_red: ' . (VIDASEDE_Reporter::reportar_activo() ? 'activado' : 'desactivado');
        $l[] = 'eventos_en_cola: ' . VIDASEDE_Reporter::pendientes();
        $l[] = 'lote_en_vuelo: ' . $vuelo_txt;
        $l[] = 'proximo_envio_red: ' . ($prox ? gmdate('Y-m-d H:i:s', (int) $prox) . ' UTC' : 'NO PROGRAMADO');
        $l[] = 'ips_marcadas: ' . count(VIDASEDE_Store::ips_marcadas());
        $l[] = 'bloqueos_instantaneos: ' . VIDASEDE_Store::total_bloqueos();
        $l[] = 'modo_escudo: ' . ((int) get_option('vidasede_escudo', 0) ? 'activado' : 'desactivado');
        $l[] = 'puerta_secreta: ' . $puerta;
        $l[] = 'puerta_invisible: ' . (VIDASEDE_Door::invisible() ? 'activada' : 'desactivada');
        $l[] = 'vigia_puerta_real: ' . (VIDASEDE_Door::activa() ? 'activa (fallos, toques invisibles y entradas del dueño viajan a la red)' : 'inactiva (sin puerta secreta activa)');
        $l[] = 'login_senuelo: ' . (VIDASEDE_Senuelo::activa() ? VIDASEDE_Senuelo::ruta() . ' (siempre activo)' : 'sin servir (ruta invalida o multisite)');
        $l[] = 'lista_blanca_manual: ' . count(VIDASEDE_Store::lista_blanca_manual()) . ' entrada(s)';
        $l[] = 'eventos_registrados: ' . VIDASEDE_Store::contar_eventos();
        $l[] = '';
        $l[] = 'EVENTOS RECIENTES (últimos 30):';
        $eventos = VIDASEDE_Store::ultimos_eventos(30);
        if (!$eventos) {
            $l[] = '(sin eventos registrados)';
        }
        foreach ($eventos as $e) {
            $detalle = '';
            foreach (array('usuario', 'ruta', 'detalle', 'regalo') as $k) {
                if (!empty($e[$k])) {
                    $detalle = $e[$k];
                    break;
                }
            }
            $l[] = gmdate('Y-m-d H:i:s', (int) ($e['ts'] ?? 0))
                . ' | ' . $limpia($e['tipo'] ?? '?')
                . ' | ' . $limpia($e['ip'] ?? '')
                . ' | ' . $limpia($detalle);
        }
        $l[] = '';
        $l[] = 'generado: ' . gmdate('Y-m-d H:i:s') . ' UTC';

        $host = wp_parse_url(home_url(), PHP_URL_HOST);
        nocache_headers();
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="resumen-decoy-' . $host . '-' . gmdate('Ymd-His') . '.txt"');
        echo implode("\n", $l) . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Plain-text diagnostic download generated from the plugin's own state for the site owner; escaping would corrupt the file.
        exit;
    }

    /**
     * La tarjeta de políticas (0.6.13), en la vista Bots de IA: qué
     * hace Decoy con cada familia de bots, sin tocar código. Las
     * políticas nunca se aplican a visitantes que parecen personas.
     */
    private static function tarjeta_politicas()
    {
        $pol = VIDASEDE_Trafico::politicas();
        $filas = array(
            'buscadores' => array('Buscadores', 'Google, Bing, DuckDuckGo y los demás rastreadores de búsqueda conocidos.'),
            'ia'         => array('Bots de IA', 'ChatGPT, Claude, Perplexity y el resto de bots de IA que se identifican.'),
            'sociales'   => array('Redes sociales', 'Facebook, X, LinkedIn, WhatsApp y Telegram cuando vienen a leer una página para mostrarla en su red.'),
            'otros'      => array('Otros bots y herramientas', 'Bots sin nombre conocido, escáneres y herramientas como curl o Python.'),
            'impostores' => array('Impostores', 'Dicen ser un bot conocido (p. ej. «soy Googlebot») pero su dirección no lo respalda: la verificación dice que mienten.'),
        );
        $opciones = array('permitir' => 'Permitir', 'observar' => 'Observar', 'bloquear' => 'Bloquear');
        echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">Qué hacer con cada tipo de bot</h2>'
            . '<p><strong>Permitir</strong>: pasan y se cuentan como siempre. <strong>Observar</strong>: pasan, se cuentan y queda una nota en el registro. '
            . '<strong>Bloquear</strong>: reciben un «403» y no leen la página; si es un <strong>impostor</strong>, además su dirección queda marcada durante 24 horas '
            . 'y la trampa lo trata como a cualquier dirección condenada (queda marcada si prueba el login y, con el Modo Escudo activo, bloqueada de verdad en el login). '
            . 'Los impostores vienen en <strong>Bloquear</strong> de fábrica. Estas reglas nunca se aplican a un visitante que parece una persona.</p>'
            . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
            . '<input type="hidden" name="action" value="vidasede_guardar_politicas">'
            . wp_nonce_field('vidasede_politicas', '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
            . '<table class="form-table">';
        foreach ($filas as $cat => $f) {
            echo '<tr><th>' . esc_html($f[0]) . '</th><td><select name="vidasede_pol_' . esc_attr($cat) . '">';
            foreach ($opciones as $val => $txt) {
                echo '<option value="' . esc_attr($val) . '"' . selected($pol[$cat], $val, false) . '>' . esc_html($txt) . '</option>';
            }
            echo '</select> <span class="description">' . esc_html($f[1]) . '</span></td></tr>';
        }
        echo '</table><p><button type="submit" class="button button-primary">Guardar políticas</button></p></form></div>';
    }

    // ---------------------------------------------------------------
    // Licencia Pro con llave (0.4.2)
    // ---------------------------------------------------------------

    /**
     * Limpia lo que pega el dueño: mayúsculas y fuera espacios/saltos
     * (las llaves llegan por correo y se pegan con de todo). Pura.
     */
    public static function sanear_clave_pro($cruda)
    {
        $c = strtoupper((string) $cruda);
        return (string) preg_replace('/\s+/', '', $c);
    }

    /**
     * Formato de llave Pro: VSDP-XXXXXX-XXXXXX-XXXXXX, alfabeto sin
     * caracteres confusos (0/O/1/I). Función pura, sin efectos.
     */
    public static function clave_pro_valida($clave)
    {
        return is_string($clave)
            && preg_match('/^VSDP-[A-HJ-NP-Z2-9]{6}-[A-HJ-NP-Z2-9]{6}-[A-HJ-NP-Z2-9]{6}$/', $clave) === 1;
    }

    /**
     * El dueño pega su llave: se valida contra la central presentando la
     * licencia del sensor; si la central liga la llave a este sitio y
     * devuelve plan pro, el plan se escribe en los datos del contador
     * (el mismo sitio donde lo escribe el latido) y es_pro() lo ve al
     * instante, sin esperar al latido semanal.
     */
    public static function activar_pro()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Sin permisos.');
        }
        check_admin_referer('vidasede_activar_pro');
        $base = admin_url('admin.php?page=vidal-security-decoy&vista=ajustes&vidasede=');
        $clave = self::sanear_clave_pro(isset($_POST['vidasede_clave_pro']) ? sanitize_text_field(wp_unslash($_POST['vidasede_clave_pro'])) : '');
        if (!self::clave_pro_valida($clave)) {
            wp_safe_redirect($base . 'pro_formato');
            exit;
        }
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        if (!is_array($cont) || empty($cont['licencia']) || empty($cont['id'])) {
            wp_safe_redirect($base . 'pro_sin_licencia');
            exit;
        }
        $resp = wp_remote_post(self::URL_CLAVE, array(
            'timeout' => 10,
            'headers' => array('Content-Type' => 'application/json'),
            'body'    => wp_json_encode(array(
                'plugin'   => 'vidal-security-decoy',
                'sitio'    => home_url(),
                'id'       => $cont['id'],
                'licencia' => $cont['licencia'],
                'clave'    => $clave,
            )),
        ));
        if (is_wp_error($resp)) {
            wp_safe_redirect($base . 'pro_error');
            exit;
        }
        $res = json_decode(wp_remote_retrieve_body($resp), true);
        if (is_array($res) && isset($res['plan']) && $res['plan'] === 'pro') {
            $cont['plan'] = 'pro';
            $cont['clave_pro'] = $clave;
            update_option('vidal_contador_vidal-security-decoy', $cont, false);
            wp_safe_redirect($base . 'pro_ok');
            exit;
        }
        $err = (is_array($res) && isset($res['error'])) ? (string) $res['error'] : '';
        if ($err === 'invalida') {
            $msg = 'pro_invalida';
        } elseif ($err === 'en_uso') {
            $msg = 'pro_en_uso';
        } elseif ($err === 'licencia_invalida') {
            $msg = 'pro_sin_licencia';
        } else {
            $msg = 'pro_error';
        }
        wp_safe_redirect($base . $msg);
        exit;
    }

    /**
     * Tarjeta de la Rifa Decoy Pro (0.6.12): anuncio temporal dentro
     * del panel. Solo se pinta en la ventana de la rifa (hora local
     * del sitio, 23 nov–26 dic 2026), solo en sitios que no son Pro y
     * solo si el dueño no la ocultó. El sorteo y el tablero viven
     * fuera del plugin (v8.vidalbooking.com/rifa-decoy).
     */
    private static function tarjeta_rifa()
    {
        $hoy = current_time('Y-m-d');
        if ($hoy < '2026-11-23' || $hoy > '2026-12-26') {
            return;
        }
        if (get_option('vidasede_rifa_oculta')) {
            return;
        }
        echo '<div class="card" style="max-width:860px;padding:16px 20px;border-color:#e3b341;background:#fffdf4;">'
            . '<h2 style="margin-top:0;">🎯 Rifa Decoy Pro: 6 meses de Pro por $1</h2>'
            . '<p>Del 23 de noviembre al 25 de diciembre rifamos <strong>3 licencias Pro de 6 meses</strong> entre los usuarios de Decoy. '
            . 'Cada número cuesta <strong>$1</strong>: escoges tu número en el tablero, dejas tu sitio y quedas dentro. '
            . 'Los números ganadores los genera la IA y se publican el <strong>26 de diciembre</strong>, solo entre los números vendidos: '
            . 'si se venden pocos, tus probabilidades suben.</p>'
            . '<p><a class="button button-primary" href="https://vidalforensics.com/rifa.html" target="_blank" rel="noopener">Ver el tablero y escoger mi número</a> '
            . '<a href="' . esc_url(wp_nonce_url(admin_url('admin.php?page=vidal-security-decoy&vidasede_rifa=ocultar'), 'vidasede_rifa')) . '">No mostrar más</a></p>'
            . '</div>';
    }

    /**
     * La tarjeta de activación en el momento del valor (0.7.1).
     *
     * El regalo de la activación (la lista de la red y el parte
     * semanal) existía desde 0.6.9, pero solo se anunciaba en la
     * vista Ajustes, donde casi nadie entra. Esta tarjeta vive en la
     * vista Panel y aparece SOLO cuando la trampa ya cazó su primer
     * ataque y el sitio sigue sin licencia: el señuelo acaba de
     * demostrar su valor con datos de ESTE sitio, y la oferta es la
     * mejora directa de eso mismo — que el Login 404 conozca también
     * a los que atacaron a los demás. Con la activación a un clic en
     * la propia tarjeta (el mismo formulario de Ajustes) y opción de
     * no mostrarla más, como la tarjeta de la rifa.
     */
    private static function tarjeta_activacion()
    {
        $primer = get_option('vidasede_primer_ataque');
        if (!is_array($primer) || empty($primer['ts'])) {
            return;
        }
        if (get_option('vidasede_act_oculta')) {
            return;
        }
        $fecha = date_i18n(get_option('date_format') . ' ' . get_option('time_format'), (int) $primer['ts']);
        $ip = isset($primer['ip']) ? (string) $primer['ip'] : '';
        echo '<div class="card" style="max-width:860px;padding:16px 20px;border-color:#35b6ff;background:#f4faff;">'
            . '<h2 style="margin-top:0;">🛡️ Tu Login 404 ya frenó su primer ataque</h2>'
            . '<p>El ' . esc_html($fecha) . ($ip !== '' ? ', la IP <strong>' . esc_html($ip) . '</strong>' : '')
            . ' probó tu puerta falsa y quedó registrada. Y tu señuelo no trabaja solo: tu licencia FREE se activó '
            . 'sola al instalar el plugin, así que también conoce a los que atacaron a los demás sitios de la red — '
            . 'su lista de IPs marcadas se aplica sola en tu sitio cada día, y cada lunes recibes por correo tu '
            . 'parte semanal con lo que la red vio en tu sitio.</p>'
            . '<p style="margin-bottom:0;"><a href="' . esc_url(wp_nonce_url(admin_url('admin.php?page=vidal-security-decoy&vidasede_act=ocultar'), 'vidasede_act')) . '">No mostrar más</a></p>'
            . '</div>';
    }

    public static function pagina()
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        // Ocultar la tarjeta de la rifa (0.6.12): enlace con nonce
        // dentro de la propia tarjeta; guarda la opción y vuelve al
        // panel limpio.
        if (isset($_GET['vidasede_rifa']) && $_GET['vidasede_rifa'] === 'ocultar') {
            check_admin_referer('vidasede_rifa');
            update_option('vidasede_rifa_oculta', 1, false);
            wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy'));
            exit;
        }
        // Ocultar la tarjeta de activación (0.7.1): mismo patrón que
        // la de la rifa — enlace con nonce dentro de la tarjeta.
        if (isset($_GET['vidasede_act']) && $_GET['vidasede_act'] === 'ocultar') {
            check_admin_referer('vidasede_act');
            update_option('vidasede_act_oculta', 1, false);
            wp_safe_redirect(admin_url('admin.php?page=vidal-security-decoy'));
            exit;
        }
        // Vistas del panel (0.6.5): la página única se reparte en
        // panel / trafico / ia / red / ajustes con botones de
        // navegación arriba, como en Bruno. Sin parámetro = panel.
        $vista = isset($_GET['vista']) ? sanitize_key(wp_unslash($_GET['vista'])) : 'panel';
        if (!in_array($vista, array('panel', 'trafico', 'ia', 'red', 'ajustes'), true)) {
            $vista = 'panel';
        }
        $recientes = VIDASEDE_Store::ultimos_eventos(400); // mas nuevos primero
        $total = VIDASEDE_Store::contar_eventos();
        $conteo = array();
        foreach ($recientes as $e) {
            $t = $e['tipo'] ?? '?';
            $conteo[$t] = ($conteo[$t] ?? 0) + 1;
        }
        $marcadas = VIDASEDE_Store::ips_marcadas();
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        $lic = is_array($cont) && !empty($cont['licencia']);
        $pro = class_exists('VIDASEDE_Pro') && VIDASEDE_Pro::es_pro();
        $umbral = (int) get_option('vidasede_umbral', 5);

        // Distintivo de plan (0.4.8): pastilla calculada del mismo
        // estado real que la línea «Licencia:» de abajo — plan pro
        // activo → «Plan: PRO»; licencia free activa → «Plan: FREE»;
        // sin licencia → «Plan: SIN ACTIVAR». Formato «Plan: …» como
        // en los demás plugins de la casa (0.6.3): con «FREE» a secas
        // la pastilla se confundía con el botón «★ Buy Pro» de al
        // lado y no se sabía si el sitio estaba Free o Pro.
        // (0.6.4) Regla de Juan: «si es free es free solo, si es pro
        // es pro solo» — en esta zona de cabecera va SOLO la pastilla
        // del plan actual, sin nada al lado ni debajo que parezca
        // otro estado; el botón de compra vive abajo, en la sección
        // de licencia.
        if ($pro) {
            $plan_label = 'Plan: PRO';
            $plan_style = 'background:#ffb02e;color:#0c1c33;border:1px solid #d98f06;';
        } elseif ($lic) {
            $plan_label = 'Plan: FREE';
            $plan_style = 'background:rgba(53,182,255,.14);color:#0b6ea8;border:1px solid rgba(53,182,255,.55);';
        } else {
            $plan_label = 'Plan: SIN ACTIVAR';
            $plan_style = 'background:#eef1f5;color:#66738a;border:1px solid #d4dbe4;';
        }
        $plan_badge = '<p style="margin:0 0 10px;"><span style="display:inline-block;border-radius:999px;'
            . 'padding:7px 20px;font-size:15px;font-weight:800;letter-spacing:.03em;white-space:nowrap;'
            . $plan_style . '">' . $plan_label . '</span></p>';

        // Botón «★ Buy Pro» (0.6.2; texto fijado en 0.6.3; mudado en
        // 0.6.4): ya NO va en la cabecera junto a la pastilla de plan
        // — ahí parecía otro estado y confundía. Se pinta abajo, en
        // la sección de licencia, bajo la línea «Licencia: …», como
        // la acción de compra que es. Visible siempre que el sitio
        // no sea Pro (licencia FREE o sin activar); enlaza directo a
        // la página de compra en pestaña nueva. Texto fijo «Buy Pro»
        // en los dos idiomas del panel, por decisión de Juan: es la
        // etiqueta de acción que él eligió, sin variante por idioma.
        $buy_btn = '';
        if (!$pro) {
            $buy_btn = '<p style="margin:10px 0 2px;"><a class="button button-primary" href="https://vidalforensics.com/decoy.html" target="_blank" rel="noopener">★ Buy Pro</a></p>';
        }

        // Línea de estado de la red (0.6.5): el mismo texto sirve de
        // titular en la vista Panel y de detalle en la vista Red.
        $red_txt = ((int) get_option('vidasede_red_ultima', 0)
            ? 'este sitio aplica la cuarentena de la red: <strong>' . esc_html((string) VIDASEDE_Store::total_red()) . ' IP(s)</strong> condenadas por la red entera (último paquete: ' . esc_html(gmdate('Y-m-d H:i', (int) get_option('vidasede_red_ultima', 0))) . ' UTC).'
            : 'aún sin recibir el primer paquete de cuarentena (llega solo, una vez al día, mientras el reporte a la red esté activo).');

        // 0.6.10: estilos SOLO del administrador; no se cargan en el frontal,
        // ni el login. Mantener el aspecto nativo y claro de WP.
        echo '<style id="vidasede-admin-light">
        .vidasede-admin {--vsd-blue:#1565a8;--vsd-ink:#19354d;--vsd-muted:#5e7183;--vsd-border:#d9e5ed;color:var(--vsd-ink);max-width:1220px}
        .vidasede-admin h1,.vidasede-admin h2,.vidasede-admin h3,.vidasede-admin h4{color:#17344c}
        .vidasede-admin>h1{background:#fff;border:1px solid var(--vsd-border);border-radius:14px;padding:16px 18px;margin:16px 0;box-shadow:0 3px 16px rgba(16,51,81,.035)}
        .vidasede-admin .card{max-width:1160px!important;width:auto;box-sizing:border-box;background:#fff;border:1px solid var(--vsd-border);border-radius:14px;box-shadow:0 3px 14px rgba(16,51,81,.045);padding:22px 24px!important;margin:0 0 18px}
        .vidasede-admin .vsd-nav{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 20px}
        .vidasede-admin .vsd-nav .button{border:1px solid #d5e3ed;border-radius:9px;color:#235477;background:#fff;padding:5px 17px;line-height:27px;height:auto;font-weight:600;box-shadow:none}
        .vidasede-admin .vsd-nav .button:hover,.vidasede-admin .vsd-nav .button:focus{border-color:#1984c5;background:#ecf8ff;color:#125381}
        .vidasede-admin .vsd-nav .button-primary{background:#e3f4ff!important;border-color:#62b6e4!important;color:#075686!important;box-shadow:inset 0 -2px 0 #4aa9da!important}
        .vidasede-admin table.widefat{border:1px solid #dce6ed;border-radius:10px;overflow:hidden;box-shadow:none;background:#fff}
        .vidasede-admin table.widefat thead th{background:#edf5fb;color:#28475e;font-weight:700}
        .vidasede-admin table.widefat td,.vidasede-admin table.widefat th{padding:10px 12px;vertical-align:middle;overflow-wrap:anywhere}
        .vidasede-admin table.widefat.striped>tbody>:nth-child(odd){background:#f8fbfd}
        .vidasede-admin .vsd-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:16px 0}
        .vidasede-admin .vsd-metric{padding:16px;border:1px solid #dce8f1;border-radius:12px;background:#f5faff}
        .vidasede-admin .vsd-metric strong{display:block;color:#153d60;font-size:29px;line-height:1.35}
        .vidasede-admin .vsd-metric span{display:block;color:#526b7e;font-size:13px;font-weight:600}
        .vidasede-admin .vsd-note{background:#f2f8fc;border-left:4px solid #54a9d9;padding:11px 15px;border-radius:0 9px 9px 0;color:#445e71}
        .vidasede-admin .vsd-bars>div{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:10px 0!important}
        .vidasede-admin .vsd-bars>div>span:first-child{width:235px!important}
        .vidasede-admin .button-primary{background:#1675b5;border-color:#1675b5}
        @media(max-width:900px){.vidasede-admin .vsd-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
        @media(max-width:550px){.vidasede-admin .vsd-metrics{grid-template-columns:1fr}.vidasede-admin .card{padding:15px!important}.vidasede-admin .vsd-bars>div>span:first-child{width:100%!important}}
        </style>';

        // Cabecera con la marca del plugin (0.6.6): el icono oficial
        // a la izquierda del título, en las cinco vistas.
        echo '<div class="wrap vidasede-admin"><h1 style="display:flex;align-items:center;gap:12px;">'
            . '<img src="' . esc_url(plugins_url('assets/icon-256.png', dirname(__DIR__) . '/vidal-security-decoy.php')) . '" alt="" width="48" height="48" style="width:48px;height:48px;border-radius:10px;flex:none;" />'
            . 'Vidal Security Decoy</h1>';
        if (!VIDASEDE_Store::dir()) {
            echo '<div class="notice notice-error"><p>No hay almacenamiento escribible para la evidencia (ni fuera de la raíz pública ni en la carpeta protegida). El registro y las marcas están deshabilitados; la puerta secreta y el login falso siguen funcionando.</p></div>';
        } elseif (VIDASEDE_Store::ubicacion() === 'protegida') {
            echo '<div class="notice notice-info"><p>La evidencia se guarda en la carpeta protegida <code>wp-content/vsd-data</code> (denegada por .htaccess), porque este servidor no permite escribir fuera de la raíz pública. La trampa funciona con normalidad.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'ok') {
            echo '<div class="notice notice-success is-dismissible"><p>Ajustes guardados.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'limpiadas') {
            echo '<div class="notice notice-success is-dismissible"><p>Marcas borradas: ninguna IP queda marcada por esta lista.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'puerta_ok') {
            echo '<div class="notice notice-success is-dismissible"><p><strong>Puerta secreta guardada.</strong> A partir de ahora tu login real vive en la dirección secreta de abajo; la de siempre (wp-login.php) muestra el login del señuelo. Guárdate la dirección secreta y la de rescate.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'puerta_error') {
            echo '<div class="notice notice-error is-dismissible"><p><strong>Slug no válido:</strong> usa de 3 a 48 caracteres, solo minúsculas, números y guiones (sin empezar ni terminar en guion), y que no sea una ruta reservada de WordPress (wp-admin, login, admin…). La puerta no se ha activado.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'senuelo_ok') {
            echo '<div class="notice notice-success is-dismissible"><p><strong>Login 404 guardado y activo.</strong> La pantalla vive en la dirección de su tarjeta, aquí abajo. Recuerda: no autentica a nadie — desde el primer intento, la IP queda marcada y reportada a la red.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'senuelo_error') {
            echo '<div class="notice notice-error is-dismissible"><p><strong>Ruta no válida:</strong> usa de 3 a 48 caracteres, solo minúsculas, números y guiones, con o sin «.php» al final, y que no sea una ruta real de WordPress (wp-login.php, xmlrpc.php, wp-admin…) ni tu slug de la puerta secreta. El Login 404 no se ha activado.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'blanca_error') {
            $malas = get_transient('vidasede_blanca_malas');
            delete_transient('vidasede_blanca_malas');
            $detalle = is_array($malas) && $malas
                ? ' No se guardaron estas líneas, porque no son una IP ni un rango CIDR válido: <code>' . esc_html(implode('</code>, <code>', array_map('strval', $malas))) . '</code>.'
                : ' Alguna línea no era una IP ni un rango CIDR válido y no se guardó.';
            echo '<div class="notice notice-warning is-dismissible"><p><strong>Lista blanca guardada a medias:</strong> el resto de ajustes y las líneas válidas de la lista sí se guardaron.' . $detalle . ' Escribe una IP exacta (203.0.113.7) o un rango (203.0.113.0/24) por línea.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'rescate') {
            echo '<div class="notice notice-success is-dismissible"><p>Nueva llave de rescate generada: la anterior ya no funciona. La dirección de rescate nueva está abajo.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'marcada') {
            echo '<div class="notice notice-success is-dismissible"><p><strong>IP marcada:</strong> a partir de ahora esa dirección queda marcada (y si tienes el Modo Escudo activo, queda bloqueada de verdad en el login).</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'bloqueo_levantado') {
            echo '<div class="notice notice-success is-dismissible"><p><strong>Bloqueo levantado:</strong> esa IP ya no está bloqueada ni marcada por este sitio. Si la red la tiene en cuarentena, esa condena es de la central y se sigue aplicando aparte.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'a_blanca') {
            echo '<div class="notice notice-success is-dismissible"><p><strong>IP en la lista blanca:</strong> esa dirección queda en tu lista blanca manual (permanente, la misma de Ajustes) y su bloqueo y su marca local han desaparecido. Desde ella los intentos se anotan, pero la IP no se marca ni se bloquea — tampoco por la cuarentena de la red.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'ip_invalida') {
            echo '<div class="notice notice-error is-dismissible"><p><strong>Eso no parece una IP válida.</strong> Escribe la dirección tal cual, por ejemplo 203.0.113.7.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'politicas') {
            echo '<div class="notice notice-success is-dismissible"><p><strong>Políticas guardadas:</strong> desde ahora Decoy trata a cada tipo de bot como elegiste en la tarjeta de abajo.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'pro_ok') {
            echo '<div class="notice notice-success is-dismissible"><p><strong>¡Pro activo!</strong> Tu llave quedó ligada a este sitio: alertas en vivo, cuarentena cada hora, Modo Escudo, trampa extra y exportación forense ya están disponibles en esta pantalla.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'pro_formato') {
            echo '<div class="notice notice-error is-dismissible"><p><strong>Esa llave no tiene el formato correcto.</strong> Tiene que ser como VSDP-XXXXXX-XXXXXX-XXXXXX, tal y como te llegó. Revisa que no falte ningún trozo al pegarla.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'pro_invalida') {
            echo '<div class="notice notice-error is-dismissible"><p><strong>Llave no válida:</strong> la central no reconoce esa llave. Comprueba que la copiaste entera y sin cambiar ningún carácter; si sigue fallando, escríbenos por el ticket de soporte de aquí abajo.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'pro_en_uso') {
            echo '<div class="notice notice-error is-dismissible"><p><strong>Esa llave ya está en uso en otro sitio.</strong> Cada llave Pro vale para un solo sitio. Si la instalaste en otra web tuya y quieres moverla, escríbenos por el ticket de soporte y la liberamos.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'pro_sin_licencia') {
            echo '<div class="notice notice-warning is-dismissible"><p><strong>Primero activa tu licencia FREE</strong> (botón en la tarjeta de arriba): la llave Pro se amarra a la identidad de tu sensor, y sin licencia FREE la central no puede validarla.</p></div>';
        }
        if (isset($_GET['vidasede']) && $_GET['vidasede'] === 'pro_error') {
            echo '<div class="notice notice-warning is-dismissible"><p><strong>No se pudo contactar con la central de licencias.</strong> Tu llave no se ha gastado: inténtalo de nuevo en un rato.</p></div>';
        }

        // ---- Cabecera común (0.6.5): SOLO la pastilla del plan
        // actual y, debajo, la fila de botones de vistas. Nada más
        // en esta zona, en las cinco vistas (regla de Juan: «si es
        // free es free solo, si es pro es pro solo»).
        echo $plan_badge; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Plan badge HTML built by the plugin itself from fixed internal labels; it contains no user input.
        $vistas_nav = array(
            'panel'   => 'Panel',
            'trafico' => 'Tráfico',
            'ia'      => 'Bots de IA',
            'red'     => 'Red',
            'ajustes' => 'Ajustes',
        );
        echo '<nav class="vsd-nav" aria-label="Secciones de Vidal Security Decoy">';
        foreach ($vistas_nav as $clave_vista => $etiqueta_vista) {
            echo '<a class="button' . ($vista === $clave_vista ? ' button-primary' : '') . '" href="'
                . esc_url(admin_url('admin.php?page=vidal-security-decoy&vista=' . $clave_vista)) . '">'
                . esc_html($etiqueta_vista) . '</a> ';
        }
        echo '</nav>';

        // Tarjeta de la rifa (0.6.12): solo en la vista Panel y solo
        // para sitios que no son Pro (el método aplica además la
        // ventana de fechas y el ocultado del dueño).
        if ($vista === 'panel' && !$pro) {
            self::tarjeta_rifa();
        }

        // Tarjeta de activación (0.7.1): solo en la vista Panel y
        // solo sin licencia — con FREE o PRO activos no hay nada que
        // ofrecer. El método decide además por el primer ataque y
        // por el ocultado del dueño.
        if ($vista === 'panel' && !$lic) {
            self::tarjeta_activacion();
        }

        if ($vista === 'panel') {
            // ---- Vista Panel: estado de la trampa, eventos en cola
            // y titulares de red (los números grandes; el detalle de
            // tráfico va en su vista y el de red en la suya).
            echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
                . '<h2 style="margin-top:0;">La trampa está activa</h2>'
                . '<p>Cuando una IP acumula <strong>' . esc_html((string) $umbral) . ' contraseñas fallidas</strong> en 10 minutos '
                . 'en tu login real, queda <strong>marcada durante 24 horas</strong>: sus intentos quedan registrados y, con el '
                . 'Modo Escudo (Pro), el login la bloquea de verdad. Una contraseña <strong>correcta siempre entra</strong> y '
                . 'limpia la marca: la trampa nunca atrapa al dueño.</p>'
                . '<p>En las puertas falsas (el <strong>Login 404</strong> y, si activas la puerta secreta, el login de '
                . '<code>/wp-login.php</code>) no hay ningún usuario real: cada intento se registra <strong>desde el primero</strong> '
                . 'con la evidencia completa que el atacante envía — usuario y contraseña probados, cuerpo entero del formulario, '
                . 'cabeceras, cookies y las señales de su navegador. Desde la 0.7.8 esas puertas además <strong>actúan</strong> como '
                . 'un sitio protegido de verdad: tardan varios segundos en responder (más con cada intento), bloquean la «cuenta» '
                . 'tras unos fallos, a veces piden un código de verificación que nunca valida o anuncian la contraseña caducada, '
                . 'y solo tras tres ciclos completos de bloqueo la ruta le devuelve un <strong>404</strong>. '
                . 'En el login real, en cambio, las contraseñas que se prueban se registran solo como datos (longitud y '
                . 'composición), nunca en claro. Los correos cebo de esta instalación viven bajo '
                . '<code>' . esc_html(VIDASEDE_Store::dominio_canario()) . '</code>. IPs de confianza (con un login '
                . 'real completado): <strong>' . esc_html((string) VIDASEDE_Store::total_blanca()) . '</strong>.</p>'
                . '<p><strong>Eventos en cola para la red:</strong> ' . esc_html((string) VIDASEDE_Reporter::pendientes())
                . ' <span style="color:#666;">(viajan solos a la central dos veces al día; si la central cae, esperan aquí y la trampa no depende de nadie)</span>'
                . '<br><strong>Bloqueos instantáneos activos:</strong> ' . esc_html((string) VIDASEDE_Store::total_bloqueos())
                . ' <span style="color:#666;">(IPs que tocaron una puerta falsa: bloqueadas en todo el sitio desde el primer intento, durante 24 horas, y reportadas a la red en el momento)</span>'
                . '<br><strong>Red de señuelos:</strong> ' . $red_txt // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Network status line built by the plugin itself from escaped counts and fixed text; it contains no user input.
                . '</p>'
                . '</div>';

            // Soporte (0.6.14): el botón «Exportar resumen» también
            // vive en la vista principal, no solo en Ajustes.
            self::tarjeta_soporte();
        }

        if ($vista === 'ajustes') {
            // ---- Vista Ajustes: la licencia (estado, botón de
            // compra bajo la línea de licencia y activación FREE).
            // El regalo de la activación (0.6.9): antes de activar se
            // anuncia lo que se obtiene; con la licencia activa se
            // muestra el estado real del regalo (lista de red aplicada
            // y parte semanal), leído de las opciones que escriben
            // VIDASEDE_Red y VIDASEDE_Parte.
            $regalo_html = '';
            if ($lic) {
                $red_total = (int) get_option('vidasede_red_total', 0);
                $red_ultima = (int) get_option('vidasede_red_ultima', 0);
                if ($red_ultima && $red_total > 0) {
                    $red_linea = 'Red: <strong>' . esc_html((string) $red_total) . ' IPs marcadas</strong> aplicadas en tu sitio · lista actualizada hace ' . esc_html(human_time_diff($red_ultima)) . '.';
                } elseif ($red_ultima) {
                    // Honestidad con la red en fase inicial: la lista
                    // está activa pero aún no tiene IPs en cuarentena;
                    // no dar a entender que ya hay una lista grande
                    // protegiendo el sitio.
                    $red_linea = 'Red: lista activa, <strong>aún sin IPs en cuarentena</strong> — la red está en fase inicial reuniendo sensores; tu sitio ya aporta y recibirá las primeras en cuanto la red las marque.';
                } else {
                    $red_linea = 'Red: tu primera lista de IPs marcadas llega sola en unos minutos (y después se renueva cada día).';
                }
                if (VIDASEDE_Parte::registrado()) {
                    $parte_linea = 'Parte semanal: <strong>activado</strong> — cada lunes, a ' . esc_html(VIDASEDE_Parte::correo_admin()) . ', con lo que la red vio en tu sitio.';
                } else {
                    $parte_linea = 'Parte semanal: activándose — la central confirma tu correo (' . esc_html(VIDASEDE_Parte::correo_admin()) . ') en cuanto responda.';
                }
                $regalo_html = '<p style="margin:6px 0 2px;">🎁 <strong>Tu regalo de activación:</strong><br>' . $red_linea . '<br>' . $parte_linea . '</p>';
            }
            echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
                . '<h2 style="margin-top:0;">Licencia</h2>'
                . '<p><strong>Licencia:</strong> ' . ($pro
                    ? '<span style="color:#008a20;"><strong>PRO activa</strong></span> — alertas en vivo, cuarentena cada hora y paquete extendido, Modo Escudo disponible, trampa extra y exportación forense.'
                    : ($lic
                    ? 'FREE activa — esta instalación cuenta y sus eventos pueden viajar a la red de Vidal.'
                    : 'registrándose — la licencia FREE se activa sola al instalar el plugin; si la central aún no ha respondido, el registro se reintenta automáticamente. La trampa funciona igual en local mientras tanto.'))
                . '</p>'
                . $regalo_html // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Gift status lines built by the plugin itself from escaped option values and fixed text; they contain no raw user input.
                . $buy_btn // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Buy Pro button HTML built by the plugin itself from a fixed label and a fixed URL; it contains no user input.
                . ($lic ? '' :
                    '<p style="margin:8px 0 6px;color:#666;">Desde la 0.7.2 no hay botón: al instalar Decoy, tu sitio envía a la central de Vidal solo la URL, el nombre del plugin, su versión y el correo del administrador (para tu parte semanal). Ni usuarios, ni contenido.</p>')
                . '</div>';
        }

        // ---- Soporte por ticket (0.3.2; en la vista Panel desde 0.6.5) ----
        if ($vista === 'panel') {
        $ticket_url = add_query_arg(array(
            'site' => home_url(),
            'v'    => VIDASEDE_VERSION,
            'lang' => 'es',
        ), 'https://vidalforensics.com/decoy-support.html');
        echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">Soporte</h2>'
            . '<p>¿Algo no cuadra o tienes una duda? Abre un ticket y te respondemos <strong>por correo</strong>: '
            . 'tu sitio y la versión del plugin se rellenan solos en el formulario. Sin teléfonos ni registros raros.</p>'
            . '<p><a class="button button-primary" href="' . esc_url($ticket_url) . '" target="_blank" rel="noopener">Abrir un ticket de soporte</a></p>'
            . '</div>';
        }

        // ---- Licencia Pro con llave (0.4.2; en la vista Ajustes desde 0.6.5) ----
        if ($vista === 'ajustes') {
        echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">🔑 Licencia Pro</h2>';
        if ($pro) {
            $mascara = '';
            if (is_array($cont) && !empty($cont['clave_pro'])) {
                $mascara = substr((string) $cont['clave_pro'], 0, 9) . '••••';
            }
            echo '<p><span style="color:#008a20;"><strong>Pro activo en este sitio.</strong></span> '
                . ($mascara !== ''
                    ? 'Llave ligada: <code>' . esc_html($mascara) . '</code>. '
                    : 'La activación llegó desde la central de Vidal. ')
                . 'Las alertas, el Modo Escudo y la exportación del registro están en los ajustes y secciones de esta misma pantalla.</p>';
        } elseif (!$lic) {
            echo '<p>El Pro se activa con una <strong>llave de licencia</strong>: la recibes al contratarlo '
                . '(<strong>$4.99/mes</strong> por sitio, o <strong>incluido</strong> en cualquier plan de pago de Vidal Security AI). '
                . 'La llave se valida contra la central de Vidal y queda <strong>ligada a este sitio</strong>: nadie más puede usarla.</p>'
                . '<p>Para pegar tu llave primero necesitas la <strong>licencia FREE activa</strong> — es la identidad de tu sensor '
                . 'y la llave se amarra a ella. Se activa sola al instalar el plugin: si acabas de instalar Decoy, espera unos minutos y recarga esta pantalla.</p>';
        } else {
            echo '<p>¿Ya tienes tu llave Pro? Pégala aquí: se valida contra la central de Vidal y queda '
                . '<strong>ligada a este sitio</strong> (una llave, un sitio). El Pro se enciende al momento: alertas en vivo, '
                . 'cuarentena cada hora, Modo Escudo, trampa extra y exportación forense.</p>'
                . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin:2px 0 4px;">'
                . '<input type="hidden" name="action" value="vidasede_activar_pro">'
                . wp_nonce_field('vidasede_activar_pro', '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
                . '<input type="text" name="vidasede_clave_pro" size="30" placeholder="VSDP-XXXXXX-XXXXXX-XXXXXX" autocomplete="off" spellcheck="false" style="font-family:monospace;"> '
                . '<button type="submit" class="button button-primary">Activar Pro</button></form>'
                . '<p style="color:#666;margin-bottom:0;">Sin llave todavía: <strong>$4.99/mes</strong> por sitio, o incluido en cualquier plan de pago de '
                . '<a href="https://vidaldigitalmiami.com/vidal-security-ai.html" target="_blank" rel="noopener">Vidal Security AI</a>. '
                . 'Detalles en <a href="https://vidalforensics.com/decoy.html" target="_blank" rel="noopener">vidalforensics.com/decoy.html</a>.</p>';
        }
        echo '</div>';
        }

        // ---- La puerta secreta (0.2; en la vista Ajustes desde 0.6.5) ----
        if ($vista === 'ajustes') {
        $puerta_on = VIDASEDE_Door::activa();
        $slug_guardado = VIDASEDE_Door::slug();
        $sugerido = 'acceso-' . VIDASEDE_Store::codigo('puerta');
        echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">🚪 La puerta secreta ' . ($puerta_on ? '— <span style="color:#008a20;">ACTIVA</span>' : '— apagada') . '</h2>';
        if (function_exists('is_multisite') && is_multisite()) {
            echo '<p>Este sitio es una red multisite: la puerta no se activa ahí, porque la red comparte el login y sus rutas. La trampa por IP sigue funcionando.</p>';
        } elseif ($puerta_on) {
            echo '<p>Tu login real ya no está donde todo el mundo lo busca. Vive aquí, y solo tú conoces esta dirección:</p>'
                . '<p><strong>🔑 Tu puerta:</strong> <a href="' . esc_url(VIDASEDE_Door::url_puerta()) . '">' . esc_html(VIDASEDE_Door::url_puerta()) . '</a></p>'
                . '<p>Quien vaya a la puerta de siempre (<code>/wp-login.php</code>) sin una sesión real abierta se encuentra el <strong>login falso</strong>: detrás no hay nada, ningún intento entra jamás, cada intento queda registrado y la IP marcada desde el primero — y al superar el umbral de fallos, esa puerta le devuelve un 404, como en el Login 404. Si ya estás dentro de WordPress, la puerta clásica sigue siendo la de verdad para ti.</p>'
                . '<p><strong>Excepción de clientes (0.7.18):</strong> si tu sitio usa un plugin de acceso social (el botón «Entrar con Google» y equivalentes, estilo miniOrange), ese flujo entra por <code>wp-login.php</code> con el parámetro <code>loginSocial</code> — y <strong>no</strong> pasa por el login falso: la petición llega intacta al login real, sin evento, sin marca y sin bloqueo, porque son tus clientes entrando, no un ataque. La excepción es estrecha: cualquier envío con credenciales (el formulario de siempre) cae en el login falso lleve lo que lleve en la URL.</p>'
                . (VIDASEDE_Door::invisible() ? '<p><strong>👻 Puerta invisible ACTIVADA (0.7.16):</strong> esta dirección secreta responde <strong>404</strong> a cualquier IP que no esté en tu lista blanca — ni siquiera se ve que exista. Tu llave de rescate sigue abriendo el login real desde cualquier IP.</p>' : '')
                . '<p><strong>🛟 Rescate:</strong> si pierdes la dirección secreta, esta otra abre el login real una vez identificado el navegador: <a href="' . esc_url(VIDASEDE_Door::url_rescate()) . '">' . esc_html(VIDASEDE_Door::url_rescate()) . '</a> Guárdala como oro: es una llave. Y la red de seguridad final: desactivar este plugin (o renombrar su carpeta por FTP) apaga la puerta y todo vuelve a la normalidad.</p>';
        } else {
            echo '<p>La carpeta <code>wp-admin</code> no se puede renombrar en WordPress, pero la puerta que usan los atacantes es el <strong>login</strong>, y esa sí se mueve. Activa la puerta y elige tu slug: el login real pasa a vivir en <code>' . esc_html(home_url('/' . ($slug_guardado !== '' ? $slug_guardado : $sugerido))) . '</code> y la puerta de siempre (<code>/wp-login.php</code>) se convierte en un login falso sin nada detrás, con la misma doctrina del Login 404. Con sesión real abierta, nada cambia para ti.</p>'
                . '<p><strong>🛟 Rescate:</strong> tu llave de rescate actual vive en esta dirección: <a href="' . esc_url(VIDASEDE_Door::url_rescate()) . '">' . esc_html(VIDASEDE_Door::url_rescate()) . '</a> Hoy la puerta está apagada y el login de siempre es el real, así que no la necesitas — pero si regeneras la llave, la nueva es esta.</p>';
        }
        echo '</div>';
        }

        // ---- El login señuelo independiente (0.6.17; vista Ajustes) ----
        if ($vista === 'ajustes') {
        $ls_on = VIDASEDE_Senuelo::activa();
        echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
            . '<h2 style="margin-top:0;">🎣 Login 404 ' . ($ls_on ? '— <span style="color:#008a20;">ACTIVO</span>' : '— sin servir') . '</h2>';
        echo '<p style="color:#666;margin-top:-8px;">El login que no lleva a nada.</p>';
        if (function_exists('is_multisite') && is_multisite()) {
            echo '<p>Este sitio es una red multisite: el Login 404 no se activa ahí, porque la red comparte rutas. La trampa por IP sigue funcionando.</p>';
        } elseif ($ls_on) {
            echo '<p>Tu Login 404 vive aquí, y solo quien lo encuentre lo ve:</p>'
                . '<p><strong>🎣 Login 404:</strong> <a href="' . esc_url(VIDASEDE_Senuelo::url()) . '" target="_blank" rel="noopener">' . esc_html(VIDASEDE_Senuelo::url()) . '</a></p>'
                . '<p>Es un login normal, como el de WordPress de toda la vida — pero detrás <strong>no hay nada</strong>: no autentica contra ninguna cuenta y jamás da acceso. Todo intento falla con el error genérico. Y la regla es dura: <strong>desde el primer intento</strong>, la IP queda marcada como fuerza bruta y el intento se guarda completo en el registro local cifrado <strong>con todo lo que el atacante envió</strong>: usuario y contraseña probados tal cual, el cuerpo del formulario y sus cabeceras, y si su navegador ejecuta JavaScript, también su idioma y su zona horaria (las cookies no se capturan desde la 0.7.15). A la central viaja con la contraseña sustituida por su huella sha256 irreversible (variante prudente, 0.7.7) y sin la foto de cabeceras, que se queda en tu registro local: ninguna puerta falsa manda claves en claro a la red. Al llegar a <strong>' . esc_html((string) $umbral) . ' intentos</strong> en 10 minutos (el umbral de aquí abajo), la ruta pasa a devolverle un <strong>404</strong>: para esa IP, la pantalla «no existe». Tu login real no se mueve de donde está y tus sesiones reales nunca ven esta pantalla.</p>';
        } else {
            echo '<p>El Login 404 va <strong>siempre activo</strong> y no se puede apagar — pero la ruta guardada ahora mismo no es válida, así que la pantalla no se está sirviendo. Corrige la ruta en los ajustes de aquí abajo (por defecto <code>' . esc_html(home_url('/' . VIDASEDE_Senuelo::RUTA_DEF)) . '</code>) y volverá a servir al guardar.</p>';
        }
        echo '</div>';
        }

        // ---- Tráfico (0.4.5; repartido en vistas en 0.6.5) ----
        if ($vista === 'panel') {
            VIDASEDE_Trafico::bloque_titulares();
        }
        if ($vista === 'trafico') {
            VIDASEDE_Trafico::bloque_trafico();
        }
        if ($vista === 'ia') {
            VIDASEDE_Trafico::bloque_ia();
            self::tarjeta_politicas();
        }

        if ($vista === 'panel') {
        echo '<h2>Actividad registrada (' . esc_html((string) $total) . ' eventos en el registro)</h2>';
        if (!$conteo) {
            echo '<p>Todavía nada: nadie ha mordido el anzuelo.</p>';
        } else {
            echo '<table class="widefat striped" style="max-width:560px;"><tbody>';
            foreach ($conteo as $t => $n) {
                echo '<tr><td>' . esc_html($t) . '</td><td><strong>' . esc_html((string) $n) . '</strong></td></tr>';
            }
            echo '</tbody></table>';
        }
        }

        if ($vista === 'red') {
            // ---- Vista Red: estado de la cuarentena de la red ----
            echo '<div class="card" style="max-width:860px;padding:16px 20px;">'
                . '<h2 style="margin-top:0;">Red de señuelos</h2>'
                . '<p><strong>Red de señuelos:</strong> ' . $red_txt . '</p>' // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Network status line built by the plugin itself from escaped counts and fixed text; it contains no user input.
                . '<p style="color:#666;">Las IPs que la red entera condena se aplican solas en este sitio una vez al día, mientras el reporte a la red esté activo en los ajustes. Y lo que esta trampa caza viaja a la central dos veces al día (con la licencia FREE activa y el reporte encendido), para condenarlo en todos los sitios de la red.</p>'
                . '</div>';

            // ---- Denuncias de abuso automaticas (Pro, 0.6.16) ----
            $den = get_option('vidasede_denuncias', array());
            $den_auto = is_array($den) && !empty($den['automatico']);
            $den_lista = (is_array($den) && is_array($den['denuncias'] ?? null)) ? $den['denuncias'] : array();
            $den_pro = class_exists('VIDASEDE_Pro') && VIDASEDE_Pro::es_pro();
            echo '<div class="card" style="max-width:860px;padding:16px 20px;margin-top:16px;">'
                . '<h2 style="margin-top:0;">Denuncias de abuso</h2>';
            if ($den_auto) {
                echo '<p><strong>Denuncias automáticas: ACTIVAS</strong> — cuando una IP cae en tus trampas probando contraseñas (Login 404, puerta clásica o login real), la central de Vidal envía la denuncia al proveedor de esa IP en tu nombre, con la evidencia firmada. Sin duplicados: cada IP se denuncia una sola vez en toda la red.</p>';
                if (!$den_lista) {
                    echo '<p style="color:#666;">Todavía no se ha enviado ninguna denuncia desde tu sitio.</p>';
                } else {
                    echo '<table class="widefat striped"><thead><tr><th>Fecha</th><th>Proveedor</th><th>IPs denunciadas</th></tr></thead><tbody>';
                    foreach ($den_lista as $fila) {
                        $ips_txt = implode(', ', array_map('strval', (array) ($fila['ips'] ?? array())));
                        $fecha = !empty($fila['ts']) ? date_i18n('Y-m-d H:i', (int) strtotime((string) $fila['ts'])) : '';
                        echo '<tr><td>' . esc_html($fecha) . '</td><td>' . esc_html((string) ($fila['proveedor'] ?? '')) . '<br><span style="color:#666;">' . esc_html((string) ($fila['contacto'] ?? '')) . '</span></td><td>' . esc_html($ips_txt) . '</td></tr>';
                    }
                    echo '</tbody></table>';
                }
            } elseif ($den_pro) {
                echo '<p><strong>Denuncias automáticas: aún no activadas en tu sitio.</strong> Tu plan es Pro: el alta en el envío automático la hace la central de Vidal. Pídenosla y, desde ese momento, cada IP que caiga en tus trampas con fuerza bruta sale denunciada a su proveedor sin que tengas que hacer nada.</p>';
            } else {
                echo '<p><strong>Denuncias automáticas: función del plan Pro.</strong> Con Pro, cuando una IP cae en tus trampas probando contraseñas, la central de Vidal la denuncia sola a su proveedor, con la evidencia firmada y sin duplicados en toda la red. Con el plan Free, las denuncias se preparan en la central y se envían a mano.</p>';
            }
            echo '</div>';

        echo '<h2>IPs marcadas ahora mismo (' . esc_html((string) count($marcadas)) . ')</h2>'
            . '<p style="max-width:860px;">Desde la 0.7.14 cada fila trae sus acciones: <strong>«Desbloquear»</strong> quita la marca local de esa IP (y su bloqueo instantáneo, si lo tuviera), y <strong>«A lista blanca»</strong> la pasa a tu lista blanca manual permanente, con la marca y el bloqueo fuera en el mismo gesto.</p>';
        if (!$marcadas) {
            echo '<p>Ninguna.</p>';
        } else {
            echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>IP</th><th>Intentos</th><th>Fallos en ventana</th><th>Marcada hasta</th><th>Acción</th></tr></thead><tbody>';
            foreach ($marcadas as $ip => $v) {
                echo '<tr><td>' . esc_html($ip) . '</td><td>' . esc_html((string) ($v['toques'] ?? 0)) . '</td>'
                    . '<td>' . esc_html((string) count((array) ($v['fallos'] ?? array()))) . '</td>'
                    . '<td>' . esc_html(date_i18n('Y-m-d H:i', (int) ($v['hasta'] ?? 0))) . '</td>'
                    . '<td>' . self::botones_ip($ip, array(
                        array('vidasede_levantar_bloqueo', 'vidasede_levantar_bloqueo', 'Desbloquear'),
                        array('vidasede_a_blanca', 'vidasede_a_blanca', 'A lista blanca'),
                    )) . '</td></tr>';
            }
            echo '</tbody></table>';
        }

        // Bloqueos instantáneos (0.7.12): la lista que el vigilante
        // hace cumplir en todo el sitio, con su contador. Desde la
        // 0.7.13 cada fila trae su botón «Levantar bloqueo»: el
        // dueño perdona a esa IP sin vaciar todas las marcas. Desde
        // la 0.7.14, además, «A lista blanca» por fila y la
        // denegación por servidor: las IPs de esta tabla viven
        // también en las reglas del .htaccess, que mandan antes
        // que la caché del frontal.
        $bloqueos = VIDASEDE_Store::bloqueos_activos();
        echo '<h2>IPs con bloqueo instantáneo (' . esc_html((string) count($bloqueos)) . ')</h2>'
            . '<p style="max-width:860px;">Desde la 0.7.12, el primer intento contra una puerta falsa (el Login 404 o el login falso de <code>wp-login.php</code>) bloquea la IP <strong>al instante en todo el sitio</strong> durante 24 horas — cualquier ruta, también tu login real — y su reporte a la red sale en el momento, sin esperar al envío programado. La lista blanca, las sesiones con login válido y tu llave de rescate quedan fuera, como siempre. ¿Te bloqueaste a ti mismo probando la trampa? Levanta el bloqueo de esa IP con el botón de su fila: también se borra su marca local (la cuarentena de la red, si esa IP la tuviera, es de la central y no se toca). ¿Es una IP tuya o de un cliente? «A lista blanca» la deja exenta para siempre.</p>';
        // Estado de la denegación por servidor (0.7.14): las
        // reglas del .htaccess se aplican antes que la caché del
        // frontal (con LiteSpeed Cache, el vigilante PHP solo no
        // basta: la caché sirve la web sin que PHP corra). Si el
        // fichero no se puede mantener, el panel lo dice y el
        // vigilante PHP sigue denegando en cuanto la petición
        // llega a WordPress.
        if (class_exists('VIDASEDE_Servidor')) {
            $srv = VIDASEDE_Servidor::estado();
            if ($srv['ok']) {
                echo '<p style="max-width:860px;"><strong>Denegación por servidor (.htaccess): activa</strong> — '
                    . esc_html((string) $srv['ips']) . ' IP(s) en las reglas'
                    . ($srv['ts'] ? ', sincronizado el ' . esc_html(date_i18n('Y-m-d H:i', $srv['ts'])) : '')
                    . '. Las reglas mandan antes que la caché del frontal; el vigilante PHP queda como segunda capa.</p>';
            } elseif ($srv['ts']) {
                echo '<p style="max-width:860px;"><strong>Denegación por servidor (.htaccess): no disponible</strong> — '
                    . esc_html($srv['motivo']) . '. El vigilante PHP sigue denegando a estas IPs en cuanto su petición llega a WordPress (el login siempre; el frontal, si la caché no lo sirve antes).</p>';
            }
        }
        if (!$bloqueos) {
            echo '<p>Ninguna.</p>';
        } else {
            echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>IP</th><th>Puerta</th><th>Desde</th><th>Bloqueada hasta</th><th>Acción</th></tr></thead><tbody>';
            foreach ($bloqueos as $ip => $v) {
                $via_txt = (($v['via'] ?? '') === 'puerta') ? 'wp-login.php (puerta clásica)' : 'Login 404';
                echo '<tr><td>' . esc_html($ip) . '</td><td>' . esc_html($via_txt) . '</td>'
                    . '<td>' . esc_html(date_i18n('Y-m-d H:i', (int) ($v['desde'] ?? 0))) . '</td>'
                    . '<td>' . esc_html(date_i18n('Y-m-d H:i', (int) ($v['hasta'] ?? 0))) . '</td>'
                    . '<td>' . self::botones_ip($ip, array(
                        array('vidasede_levantar_bloqueo', 'vidasede_levantar_bloqueo', 'Levantar bloqueo'),
                        array('vidasede_a_blanca', 'vidasede_a_blanca', 'A lista blanca'),
                    )) . '</td></tr>';
            }
            echo '</tbody></table>';
        }

        echo '<h2>Marcar una IP a mano (lista negra)</h2>'
            . '<p style="max-width:860px;">¿Ves una IP sospechosa en tus registros? Márcala aquí sin esperar a que falle contraseñas: '
            . 'desde ese momento queda marcada, y con el Modo Escudo activo queda bloqueada de verdad en el login. '
            . 'Tu propia IP nunca se marca por accidente: si entras con la contraseña correcta, quedas bendecido como siempre.</p>'
            . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
            . '<input type="hidden" name="action" value="vidasede_marcar_ip">'
            . wp_nonce_field('vidasede_marcar_ip', '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
            . '<input type="text" name="vidasede_ip" size="18" placeholder="203.0.113.7" pattern="[0-9a-fA-F.:]+"> '
            . '<select name="vidasede_horas">'
            . '<option value="24">24 horas</option>'
            . '<option value="168">7 días</option>'
            . '<option value="720" selected>30 días</option>'
            . '</select> '
            . '<button type="submit" class="button">Marcar esta IP</button></form>';

        echo '<h2>Limpiar las marcas</h2>'
            . '<p style="max-width:860px;">Borra de golpe todas las marcas locales: ninguna IP queda marcada por esta lista. Las condenas que llegan de la cuarentena de la red se reaplican con el siguiente paquete diario.</p>'
            . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
            . '<input type="hidden" name="action" value="vidasede_guardar_ajustes">'
            . wp_nonce_field('vidasede_ajustes', '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
            . '<p><button type="submit" name="vidasede_limpiar_marcas" value="1" class="button">Borrar todas las marcas</button></p></form>';
        }

        if ($vista === 'panel') {
        echo '<h2>Últimos eventos</h2>';
        $ultimos = array_slice($recientes, 0, 20);
        if (!$ultimos) {
            echo '<p>Sin eventos.</p>';
        } else {
            echo '<table class="widefat striped" style="max-width:860px;"><thead><tr><th>Hora</th><th>Tipo</th><th>IP</th><th>Detalle</th></tr></thead><tbody>';
            foreach ($ultimos as $e) {
                $det = $e['ruta'] ?? ($e['usuario'] ?? ($e['detalle'] ?? ''));
                if (($e['tipo'] ?? '') === 'login_senuelo') {
                    // El intento contra una puerta falsa (Login 404 o
                    // la puerta clásica con la puerta secreta activa):
                    // abrir esa puerta sin permiso ya es un ataque —
                    // la IP quedó marcada desde el primer intento.
                    // En rojo, para que el dueño lo vea de un vistazo.
                    echo '<tr style="background:#fdecec;"><td>' . esc_html(date_i18n('m-d H:i', (int) ($e['ts'] ?? 0))) . '</td>'
                        . '<td><strong style="color:#b32d2e;">🟥 INTENTÓ EL LOGIN 404</strong> <span style="color:#666;">(login_senuelo)</span></td>'
                        . '<td><strong style="color:#b32d2e;">' . esc_html($e['ip'] ?? '') . '</strong></td><td>' . esc_html((string) $det) . '</td></tr>';
                } elseif (($e['tipo'] ?? '') === 'login_real_fallido') {
                    // El vigía de la puerta real (0.7.17): un fallo
                    // en el login AUTÉNTICO (slug secreto o llave de
                    // rescate). En rojo: ya no es un señuelo, es la
                    // puerta de verdad, y Bruno también lo sabe.
                    echo '<tr style="background:#fdecec;"><td>' . esc_html(date_i18n('m-d H:i', (int) ($e['ts'] ?? 0))) . '</td>'
                        . '<td><strong style="color:#b32d2e;">🟥 INTENTÓ LA PUERTA REAL</strong> <span style="color:#666;">(login_real_fallido)</span></td>'
                        . '<td><strong style="color:#b32d2e;">' . esc_html($e['ip'] ?? '') . '</strong></td><td>' . esc_html((string) $det) . '</td></tr>';
                } elseif (($e['tipo'] ?? '') === 'puerta_real_tocada') {
                    // La puerta invisible (0.7.16) respondió su 404 a
                    // un toque contra la ruta real (0.7.17): la IP no
                    // estaba en la lista blanca ni traía identidad.
                    echo '<tr style="background:#fdecec;"><td>' . esc_html(date_i18n('m-d H:i', (int) ($e['ts'] ?? 0))) . '</td>'
                        . '<td><strong style="color:#b32d2e;">🚪 TOCÓ LA PUERTA REAL INVISIBLE</strong> <span style="color:#666;">(puerta_real_tocada)</span></td>'
                        . '<td><strong style="color:#b32d2e;">' . esc_html($e['ip'] ?? '') . '</strong></td><td>' . esc_html('La puerta real le respondió 404, como si no existiera.') . '</td></tr>';
                } elseif (($e['tipo'] ?? '') === 'entrada_dueno') {
                    // La entrada válida del dueño por la puerta real
                    // (0.7.17): en verde — es él, por identidad, y
                    // este carril jamás lo marca ni lo bloquea.
                    echo '<tr style="background:#ecfdf3;"><td>' . esc_html(date_i18n('m-d H:i', (int) ($e['ts'] ?? 0))) . '</td>'
                        . '<td><strong style="color:#067647;">✅ ENTRÓ EL DUEÑO</strong> <span style="color:#666;">(entrada_dueno)</span></td>'
                        . '<td>' . esc_html($e['ip'] ?? '') . '</td><td>' . esc_html((string) $det) . '</td></tr>';
                } elseif (($e['tipo'] ?? '') === 'bloqueo_instantaneo') {
                    // El bloqueo instantáneo (0.7.12): la IP tocó una
                    // puerta falsa y quedó bloqueada en todo el sitio
                    // al momento. En rojo oscuro, como el intento.
                    $via_txt = (($e['via'] ?? '') === 'puerta') ? 'puerta clásica (wp-login.php)' : 'Login 404';
                    echo '<tr style="background:#fdecec;"><td>' . esc_html(date_i18n('m-d H:i', (int) ($e['ts'] ?? 0))) . '</td>'
                        . '<td><strong style="color:#b32d2e;">🚫 BLOQUEO INSTANTÁNEO</strong> <span style="color:#666;">(bloqueo_instantaneo)</span></td>'
                        . '<td><strong style="color:#b32d2e;">' . esc_html($e['ip'] ?? '') . '</strong></td><td>' . esc_html('Tocó la ' . $via_txt . ': bloqueada en todo el sitio durante ' . (string) ((int) ($e['horas'] ?? 24)) . ' h y reportada en el momento.') . '</td></tr>';
                } else {
                    echo '<tr><td>' . esc_html(date_i18n('m-d H:i', (int) ($e['ts'] ?? 0))) . '</td><td>' . esc_html($e['tipo'] ?? '') . '</td>'
                        . '<td>' . esc_html($e['ip'] ?? '') . '</td><td>' . esc_html((string) $det) . '</td></tr>';
                }
            }
            echo '</tbody></table>';
        }
        }

        if ($vista === 'ajustes') {
        echo '<h2>Ajustes</h2><form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
            . '<input type="hidden" name="action" value="vidasede_guardar_ajustes">'
            . wp_nonce_field('vidasede_ajustes', '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
            . '<table class="form-table"><tr><th>Fallos para marcar una IP</th><td><input type="number" name="vidasede_umbral" min="2" max="20" value="' . esc_attr((string) $umbral) . '"> <span class="description">en una ventana de 10 minutos; la marca dura 24 horas</span></td></tr>'
            . '<tr><th>Freno progresivo (tarpit)</th><td><label><input type="checkbox" name="vidasede_tarpit" value="1"' . checked(1, (int) get_option('vidasede_tarpit', 1), false) . '> Responder cada vez más lento a quien insiste (tope 3 segundos)</label></td></tr>'
            . '<tr><th>Reportar a la red</th><td><label><input type="checkbox" name="vidasede_reportar" value="1"' . checked(1, VIDASEDE_Reporter::reportar_activo() ? 1 : 0, false) . '> Enviar los eventos de la trampa a la central de Vidal (requiere licencia FREE activa)</label> <span class="description">Viaja solo lo que la red consume: la IP, el usuario probado, la huella sha256 de la contraseña (nunca la contraseña en claro), el navegador y los datos del intento — nunca las cookies ni la foto completa de cabeceras, que se quedan en tu registro local. En las instalaciones nuevas viene <strong>apagado</strong> hasta que lo enciendas aquí; las que ya reportaban siguen reportando.</span></td></tr>'
            . '<tr><th>Puerta secreta</th><td><input type="hidden" name="vidasede_puerta_present" value="1"><label><input type="checkbox" name="vidasede_puerta_activa" value="1"' . checked(1, (int) get_option(VIDASEDE_Door::OPT_ACTIVA, 0), false) . '> Mover mi login real a una dirección secreta y dejar el login falso en wp-login.php</label></td></tr>'
            . '<tr><th>Mi slug secreto</th><td>' . esc_html(home_url('/')) . '<input type="text" name="vidasede_puerta_slug" value="' . esc_attr(VIDASEDE_Door::slug()) . '" placeholder="' . esc_attr('acceso-' . VIDASEDE_Store::codigo('puerta')) . '" size="28"> <span class="description">minúsculas, números y guiones; 3–48 caracteres. Ej.: la casa, un apodo, algo que solo tú sepas — no el nombre del sitio.</span></td></tr>'
            . '<tr><th>Puerta invisible (0.7.16)</th><td><label><input type="checkbox" name="vidasede_puerta_invisible" value="1"' . checked(1, (int) get_option(VIDASEDE_Door::OPT_INVISIBLE, 0), false) . '> Ocultar la puerta real a quien no esté en mi lista blanca (modo estricto, apagado por defecto)</label><br><span class="description" style="display:block;margin-top:6px;padding:8px 10px;background:#fcf9e8;border:1px solid #dba617;color:#3c434a;"><strong>Aviso:</strong> Si activas esto, la puerta real responderá 404 a cualquier IP que no esté en tu lista blanca. Si tu IP cambia, la puerta no se verá ni para ti: solo podrás entrar con tu firma o con tu enlace de rescate. Las IPs de tu lista blanca (la de aquí abajo) entran como siempre, y la llave de rescate sigue abriendo el login real desde cualquier IP.</span></td></tr>'
            . '<tr><th>Login 404</th><td><input type="hidden" name="vidasede_senuelo_present" value="1"><strong>Activo</strong> — pantalla de login falsa en su propia ruta (detrás no hay nada: ningún intento entra nunca). Siempre activo desde la 0.7.4: no se puede apagar; solo puedes cambiar su ruta aquí abajo.</td></tr>'
            . '<tr><th>Ruta del Login 404</th><td>' . esc_html(home_url('/')) . '<input type="text" name="vidasede_senuelo_ruta" value="' . esc_attr(VIDASEDE_Senuelo::ruta()) . '" placeholder="login.php" size="28"> <span class="description">minúsculas, números y guiones, con o sin «.php»; 3–48 caracteres. Desde el primer intento la IP queda marcada, bloqueada al instante en todo el sitio (0.7.12) y reportada en el momento; al llegar al umbral de fallos de arriba, la ruta le devuelve un 404.</span></td></tr>'
            . '<tr><th>Lista blanca manual</th><td><textarea name="vidasede_lista_blanca" rows="4" cols="40" placeholder="140.248.44.1&#10;140.248.44.0/24">' . esc_textarea(implode("\n", VIDASEDE_Store::lista_blanca_manual())) . '</textarea><br><span class="description">Una por línea: una IP exacta o un rango CIDR (IPv4 o IPv6). Es <strong>permanente</strong> y manda sobre todo — también sobre la cuarentena de la red: desde estas direcciones los intentos se anotan en el registro, pero la IP no se marca ni se bloquea (en el Login 404, sin marca y sin escalada al 404). La bendición automática de 24 horas al entrar con tu contraseña sigue existiendo en paralelo. Las líneas que no sean una IP ni un CIDR válido se rechazan al guardar y se te avisa cuáles fueron.</span></td></tr>'
            . '<tr><th>Alertas por correo ' . ($pro ? '' : '(Pro)') . '</th><td><label><input type="checkbox" name="vidasede_alertas" value="1"' . checked(1, (int) get_option('vidasede_alertas', 1), false) . ($pro ? '' : ' disabled') . '> Avisarme al correo cuando un canario cante o una IP caiga en la trampa (máx. 1 por tipo y hora)</label></td></tr>'
            . '<tr><th>Modo Escudo ' . ($pro ? '' : '(Pro)') . '</th><td><label><input type="checkbox" name="vidasede_escudo" value="1"' . checked(1, (int) get_option('vidasede_escudo', 0), false) . ($pro ? '' : ' disabled') . '> Bloquear DE VERDAD el acceso de las IPs marcadas (la contraseña correcta de una cuenta real siempre entra y bendice su IP)</label></td></tr></table>'
            . '<p><button type="submit" class="button button-primary">Guardar ajustes</button> '
            . '<button type="submit" name="vidasede_limpiar_marcas" value="1" class="button">Borrar todas las marcas</button> '
            . '<button type="submit" name="vidasede_puerta_regenerar" value="1" class="button">Regenerar llave de rescate</button></p></form>';

        // Soporte (0.6.14): el resumen de diagnóstico se puede
        // descargar con cualquier plan — es la foto que el dueño le
        // manda a su técnico, no una función Pro.
        self::tarjeta_soporte();

        if ($pro) {
            echo '<h2>Evidencia forense</h2>'
                . '<p style="max-width:860px;">Descarga el registro completo de eventos de la trampa (todas las rotaciones, en orden cronológico) para conservarlo o entregarlo como evidencia.</p>'
                . '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">'
                . '<input type="hidden" name="action" value="vidasede_exportar">'
                . wp_nonce_field('vidasede_exportar', '_wpnonce', true, false) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- wp_nonce_field() output is generated by WordPress core and must be printed unescaped.
                . '<p><button type="submit" class="button">Exportar el registro (.jsonl)</button></p></form>';
        } else {
            echo '<h2>Decoy Pro — el señuelo que avisa y contraataca</h2>'
                . '<div style="max-width:860px;">'
                . '<p>El free caza y registra en local. El <strong>Pro</strong> suma:</p>'
                . '<ul style="list-style:disc;margin-left:20px;">'
                . '<li><strong>Alertas en vivo</strong> por correo cuando un canario canta o una IP cae.</li>'
                . '<li><strong>Cuarentena de la red cada hora</strong> y paquete extendido (500 IPs; el free va a diario y aplica 150).</li>'
                . '<li><strong>Modo Escudo</strong>: bloqueo real del acceso para las IPs marcadas (activable; tu contraseña correcta siempre entra).</li>'
                . '<li><strong>Trampa extra</strong>: el wp-config.bak falso, con credenciales canario.</li>'
                . '<li><strong>Exportación</strong> del registro forense con un clic y retención de evidencia x4.</li>'
                . '</ul>'
                . '<p><strong>$4.99/mes por sitio</strong> — y viene <strong>incluido</strong> en cualquier plan de pago de Vidal Security AI. Más información en <a href="https://vidalforensics.com/decoy.html" target="_blank" rel="noopener">vidalforensics.com/decoy.html</a>.</p>'
                . '</div>';
        }
        }

        echo '<p style="color:#666;max-width:860px;">Vidal Security Decoy ' . esc_html(VIDASEDE_VERSION) . ' · Parte de la familia Vidal Security. '
            . 'Quien toca una puerta falsa queda bloqueado al instante en todo el sitio (0.7.12); el castigo de red, si llega, lo decide la central fuera de tu sitio.</p></div>';
    }
}
