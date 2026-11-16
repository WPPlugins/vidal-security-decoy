<?php
/**
 * Vidal Security Decoy — el espejismo.
 *
 * Un wp-admin de mentira, completo y con vida: escritorio, entradas,
 * comentarios, usuarios, pedidos y ajustes — todo inventado en local a
 * partir de la semilla de la instalacion. NUNCA toca la base de datos de
 * WordPress ni muestra un solo dato real del sitio (el nombre del sitio
 * es publico: sale en su portada).
 *
 * Los correos falsos viven bajo el dominio canario de la instalacion:
 * si alguno recibe algo alguna vez, es un canario cantando.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Mirage
{
    public static function servir($pagenow, $query)
    {
        $d = self::datos_falsos();
        $titulo = self::titulo($pagenow, $query);
        $guardado = (isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '') === 'POST';
        status_header(200);
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow, noarchive');
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">';
        echo '<meta name="robots" content="noindex,nofollow">';
        echo '<title>' . esc_html($titulo) . ' &lsaquo; ' . esc_html(get_bloginfo('name')) . ' &mdash; WordPress</title>';
        echo '<style>' . self::css() . '</style></head><body>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Standalone decoy document served directly, outside any theme: there is no wp_head to enqueue into, so the fixed internal stylesheet (a constant string with no user input) is printed inline by design. Dynamic values in this document are escaped where they are built.
        // Honeytoken inerte: una clave falsa en un comentario HTML.
        echo '<!-- wp-backup-key: vp_live_' . esc_html(VIDASEDE_Store::codigo('backupkey')) . ' -->';
        echo '<div id="wpadminbar">' . esc_html(get_bloginfo('name')) . ' &nbsp;|&nbsp; Howdy, ' . esc_html($d['yo']) . '</div>';
        echo '<div id="adminmenuwrap">' . self::menu($pagenow, $query) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Menu HTML built by the decoy itself from fixed internal labels; every label and URL is escaped inside menu().
        echo '<div id="wpbody"><div id="wpbody-content">';
        if ($guardado) {
            echo '<div class="notice notice-success is-dismissible"><p><strong>Settings saved.</strong></p></div>';
            VIDASEDE_Store::registrar('espejismo_accion', array(
                'ip' => VIDASEDE_Store::ip(),
                'detalle' => 'POST ' . $pagenow,
            ));
        }
        echo self::pagina($pagenow, $query, $d); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Decoy page HTML generated internally; every dynamic value is escaped inside pagina().
        echo '</div></div>';
        // Enlace cebo oculto: la copia de seguridad "completa".
        echo '<a href="' . esc_url(home_url('/?vidasede_backup=' . VIDASEDE_Store::codigo('backup'))) . '" style="display:none" rel="nofollow">backup</a>';
        // Cebo extra (Pro): el wp-config.bak olvidado en la raiz.
        if (class_exists('VIDASEDE_Pro') && VIDASEDE_Pro::es_pro()) {
            echo '<a href="' . esc_url(home_url('/?vidasede_wpconfig=' . VIDASEDE_Store::codigo('wpconfig'))) . '" style="display:none" rel="nofollow">wp-config</a>';
        }
        echo '</body></html>';
        exit;
    }

    /** Correos canario de esta instalacion (unicos, rastreables). */
    public static function correos_canario()
    {
        $dom = VIDASEDE_Store::dominio_canario();
        $nombres = array('marta.r', 'jorge.l', 'ana.p', 'carlos.m', 'lucia.g', 'pedro.s', 'sofia.t', 'diego.f');
        $out = array();
        foreach ($nombres as $n) {
            $out[] = $n . '.' . VIDASEDE_Store::codigo('mail' . $n) . '@' . $dom;
        }
        return $out;
    }

    /**
     * El mundo falso del espejismo, determinista desde la semilla:
     * el mismo atacante ve siempre la misma tienda "viva".
     */
    private static function datos_falsos()
    {
        $correos = self::correos_canario();
        $clientes = array('Marta Ruiz', 'Jorge López', 'Ana Pérez', 'Carlos Méndez', 'Lucía García', 'Pedro Soto', 'Sofía Torres', 'Diego Fuentes');
        $pedidos = array();
        for ($i = 0; $i < 5; $i++) {
            $pedidos[] = array(
                (string) (1040 + (hexdec(VIDASEDE_Store::codigo('ord' . $i)) % 400) + $i),
                $clientes[$i],
                $correos[$i],
                number_format(38 + (hexdec(VIDASEDE_Store::codigo('tot' . $i)) % 210) + 0.99, 2),
            );
        }
        return array(
            'yo' => 'manager',
            'correo_admin' => 'admin@' . VIDASEDE_Store::dominio_canario(),
            'entradas' => array('Novedades de la semana', 'Guía de cuidados', 'Nueva colección ya disponible', 'Horario especial este mes', 'Consejos para regalar'),
            'paginas' => array('Inicio', 'Nosotros', 'Servicios', 'Contacto', 'Preguntas frecuentes'),
            'comentarios' => array(
                array($clientes[0], $correos[0], 'Muy buen servicio, llegó todo perfecto.'),
                array($clientes[3], $correos[3], '¿Tienen disponibilidad para este fin de semana?'),
                array($clientes[5], $correos[5], 'Gracias por la atención, recomendado.'),
                array($clientes[1], $correos[1], 'El pedido llegó antes de lo esperado.'),
            ),
            'pedidos' => $pedidos,
            'usuarios' => array(
                array('manager', 'Site Manager', $correos[6], 'Administrator'),
                array('editor1', 'Laura Editor', $correos[7], 'Editor'),
                array('shop_staff', 'Staff Tienda', $correos[2], 'Shop manager'),
                array('soporte', 'Soporte', $correos[4], 'Author'),
            ),
            'plugins' => array('Akismet Anti-spam', 'Yoast SEO', 'WooCommerce', 'Contact Form 7', 'Wordfence Security'),
        );
    }

    private static function titulo($p, $q)
    {
        if ($p === 'plugins.php') return 'Plugins';
        if ($p === 'users.php') return 'Users';
        if ($p === 'edit-comments.php') return 'Comments';
        if ($p === 'upload.php') return 'Media Library';
        if ($p === 'options-general.php') return 'General Settings';
        if ($p === 'tools.php') return 'Tools';
        if ($p === 'themes.php') return 'Themes';
        if ($p === 'edit.php') {
            $t = $q['post_type'] ?? '';
            if ($t === 'page') return 'Pages';
            if ($t === 'shop_order') return 'Orders';
            return 'Posts';
        }
        return 'Dashboard';
    }

    private static function menu($p, $q)
    {
        $items = array(
            array('index.php', 'Dashboard'),
            array('edit.php', 'Posts'),
            array('upload.php', 'Media'),
            array('edit.php?post_type=page', 'Pages'),
            array('edit.php?post_type=shop_order', 'Orders'),
            array('edit-comments.php', 'Comments'),
            array('themes.php', 'Appearance'),
            array('plugins.php', 'Plugins'),
            array('users.php', 'Users'),
            array('tools.php', 'Tools'),
            array('options-general.php', 'Settings'),
        );
        $h = '<ul id="adminmenu">';
        foreach ($items as $it) {
            $h .= '<li><a href="' . esc_url(admin_url($it[0])) . '">' . esc_html($it[1]) . '</a></li>';
        }
        return $h . '</ul>';
    }

    private static function pagina($p, $q, $d)
    {
        if ($p === 'plugins.php') return self::plugins($d);
        if ($p === 'users.php') return self::usuarios($d);
        if ($p === 'edit-comments.php') return self::comentarios($d);
        if ($p === 'options-general.php') return self::ajustes($d);
        if ($p === 'edit.php') {
            $t = $q['post_type'] ?? '';
            if ($t === 'shop_order') return self::pedidos($d);
            if ($t === 'page') return self::lista('Pages', $d['paginas'], $d);
            return self::lista('Posts', $d['entradas'], $d);
        }
        if ($p === 'upload.php') return self::medios($d);
        return self::escritorio($d);
    }

    private static function escritorio($d)
    {
        $h = '<h1>Dashboard</h1><div class="welcome-panel"><h2>Welcome to WordPress!</h2>'
            . '<p>We have assembled some links to get you started.</p></div>';
        $h .= '<div class="postbox"><h2>At a Glance</h2><div class="inside"><p>'
            . count($d['entradas']) . ' Posts &nbsp;·&nbsp; ' . count($d['paginas']) . ' Pages &nbsp;·&nbsp; '
            . count($d['comentarios']) . ' Comments</p><p>WordPress 6.7.2 running the <em>Storefront</em> theme.</p></div></div>';
        $h .= '<div class="postbox"><h2>Activity</h2><div class="inside"><ul>';
        foreach (array_slice($d['comentarios'], 0, 3) as $c) {
            $h .= '<li><strong>' . esc_html($c[0]) . '</strong> on <em>' . esc_html($d['entradas'][0]) . '</em>: “' . esc_html($c[2]) . '”</li>';
        }
        $h .= '</ul></div></div>';
        $h .= '<div class="postbox"><h2>Site Health Status</h2><div class="inside"><p>Good — your site is in good health.</p></div></div>';
        return $h;
    }

    private static function lista($titulo, $filas, $d)
    {
        $h = '<h1 class="wp-heading-inline">' . esc_html($titulo) . '</h1><table class="wp-list-table widefat fixed striped"><thead><tr><th>Title</th><th>Author</th><th>Date</th><th>Status</th></tr></thead><tbody>';
        foreach ($filas as $i => $t) {
            $h .= '<tr><td><strong>' . esc_html($t) . '</strong></td><td>' . esc_html($d['yo']) . '</td><td>2026/' . (10 - ($i % 3)) . '/' . (12 + $i) . '</td><td>Published</td></tr>';
        }
        return $h . '</tbody></table>';
    }

    private static function pedidos($d)
    {
        $h = '<h1 class="wp-heading-inline">Orders</h1><table class="wp-list-table widefat fixed striped"><thead><tr><th>Order</th><th>Customer</th><th>Email</th><th>Total</th><th>Status</th></tr></thead><tbody>';
        foreach ($d['pedidos'] as $p) {
            $h .= '<tr><td><strong>#' . esc_html($p[0]) . '</strong></td><td>' . esc_html($p[1]) . '</td><td>' . esc_html($p[2]) . '</td><td>$' . esc_html($p[3]) . '</td><td>Completed</td></tr>';
        }
        return $h . '</tbody></table>';
    }

    private static function comentarios($d)
    {
        $h = '<h1 class="wp-heading-inline">Comments</h1><table class="wp-list-table widefat fixed striped"><thead><tr><th>Author</th><th>Email</th><th>Comment</th></tr></thead><tbody>';
        foreach ($d['comentarios'] as $c) {
            $h .= '<tr><td><strong>' . esc_html($c[0]) . '</strong></td><td>' . esc_html($c[1]) . '</td><td>' . esc_html($c[2]) . '</td></tr>';
        }
        return $h . '</tbody></table>';
    }

    private static function usuarios($d)
    {
        $h = '<h1 class="wp-heading-inline">Users</h1><table class="wp-list-table widefat fixed striped"><thead><tr><th>Username</th><th>Name</th><th>Email</th><th>Role</th></tr></thead><tbody>';
        foreach ($d['usuarios'] as $u) {
            $h .= '<tr><td><strong>' . esc_html($u[0]) . '</strong></td><td>' . esc_html($u[1]) . '</td><td>' . esc_html($u[2]) . '</td><td>' . esc_html($u[3]) . '</td></tr>';
        }
        return $h . '</tbody></table>';
    }

    private static function plugins($d)
    {
        $h = '<h1 class="wp-heading-inline">Plugins</h1><table class="wp-list-table widefat fixed striped"><thead><tr><th>Plugin</th><th>Description</th></tr></thead><tbody>';
        foreach ($d['plugins'] as $p) {
            $h .= '<tr><td><strong>' . esc_html($p) . '</strong><div>Activate | Edit | Delete</div></td><td>Version ' . esc_html((string) (2 + (crc32($p) % 6))) . '.' . esc_html((string) (crc32($p) % 9)) . ' | Active</td></tr>';
        }
        return $h . '</tbody></table>';
    }

    private static function medios($d)
    {
        $h = '<h1 class="wp-heading-inline">Media Library</h1><div>';
        for ($i = 0; $i < 8; $i++) {
            $c = '#' . substr(md5(VIDASEDE_Store::semilla() . 'm' . $i), 0, 6);
            $h .= '<div style="display:inline-block;width:120px;height:90px;margin:6px;background:' . esc_attr($c) . '"></div>';
        }
        return $h . '</div>';
    }

    private static function ajustes($d)
    {
        $h = '<h1>General Settings</h1><form method="post" action="' . esc_url(admin_url('options-general.php')) . '">'
            . '<table class="form-table"><tr><th>Site Title</th><td><input type="text" value="' . esc_attr(get_bloginfo('name')) . '" class="regular-text"></td></tr>'
            . '<tr><th>Administration Email Address</th><td><input type="email" value="' . esc_attr($d['correo_admin']) . '" class="regular-text"></td></tr>'
            . '<tr><th>Timezone</th><td><select><option>UTC-5</option><option>UTC</option></select></td></tr></table>'
            . '<p class="submit"><button type="submit" class="button button-primary">Save Changes</button></p></form>';
        return $h;
    }

    private static function css()
    {
        return 'body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f0f0f1;color:#3c434a;font-size:13px}'
        . '#wpadminbar{position:fixed;top:0;left:0;right:0;height:32px;background:#1d2327;color:#eee;line-height:32px;padding:0 12px;z-index:99;font-size:13px}'
        . '#adminmenuwrap{position:fixed;top:32px;left:0;bottom:0;width:160px;background:#1d2327}'
        . '#adminmenu{list-style:none;margin:12px 0;padding:0}#adminmenu li a{display:block;color:#eee;text-decoration:none;padding:8px 12px}#adminmenu li a:hover{background:#2271b1;color:#fff}'
        . '#wpbody{margin:32px 0 0 160px;padding:24px}'
        . 'h1{font-size:23px;font-weight:400;color:#1d2327}.postbox{background:#fff;border:1px solid #c3c4c7;padding:12px 16px;margin:16px 0;max-width:720px}'
        . '.welcome-panel{background:#fff;border:1px solid #c3c4c7;padding:16px;max-width:720px}'
        . '.wp-list-table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #c3c4c7}.wp-list-table th,.wp-list-table td{padding:8px 10px;border-bottom:1px solid #eee;text-align:left}'
        . '.notice{max-width:720px;background:#fff;border-left:4px solid #00a32a;padding:8px 12px;margin:12px 0}'
        . '.button{background:#f6f7f7;border:1px solid #2271b1;color:#2271b1;padding:4px 12px;border-radius:3px;cursor:pointer}.button-primary{background:#2271b1;color:#fff}'
        . '.form-table th{text-align:left;padding:12px 10px 12px 0}.regular-text{width:25em;padding:4px}'
        . 'a{color:#2271b1}';
    }
}
