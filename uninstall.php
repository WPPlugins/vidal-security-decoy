<?php
/**
 * Vidal Security Decoy — desinstalacion.
 * Avisa a la central del contador (resta 1) y borra datos del plugin.
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

require_once __DIR__ . '/includes/vidal-contador.php';
Vidal_Contador::desinstalar('vidal-security-decoy');

delete_option('vidasede_semilla');
delete_option('vidasede_umbral');
delete_option('vidasede_tarpit');
delete_option('vidasede_reportar');
delete_option('vidasede_alertas');
delete_option('vidasede_escudo');
delete_option('vidasede_puerta_activa');
delete_option('vidasede_puerta_invisible');
delete_option('vidasede_puerta_slug');
delete_option('vidasede_puerta_rescate');
delete_option('vidasede_senuelo_activo');
delete_option('vidasede_senuelo_ruta');
delete_option('vidasede_lista_blanca');
delete_transient('vidasede_blanca_malas');
delete_option('vidasede_red_total');
delete_option('vidasede_red_ultima');
delete_option('vidasede_parte_correo');
delete_option('vidasede_parte_ts');
delete_option('vidasede_lote_en_vuelo');
delete_option('vidasede_clave_pro');
delete_option('vidasede_horas');
delete_option('vidasede_red_opt_in');
delete_option('vidasede_storage_key');
delete_option('vidasede_migracion_050');
delete_option('vidasede_migracion_0710');
delete_transient('vidasede_storage_error');
delete_transient('vidasede_update_info');

$vidasede_ts = wp_next_scheduled('vidasede_reportar_eventos');
if ($vidasede_ts) {
    wp_unschedule_event($vidasede_ts, 'vidasede_reportar_eventos');
}
$vidasede_ts = wp_next_scheduled('vidasede_red_paquete');
if ($vidasede_ts) {
    wp_unschedule_event($vidasede_ts, 'vidasede_red_paquete');
}

// Conservacion por defecto: las evidencias forenses se mantienen tras desinstalar.
// Para borrar completamente, el administrador debe habilitar previamente la opcion
// vidasede_delete_all_data desde una herramienta de mantenimiento controlada.
$vidasede_delete_all = (bool) get_option('vidasede_delete_all_data', false);
delete_option('vidasede_delete_all_data');
delete_option('vidasede_schema_version');
if ($vidasede_delete_all) {
    $vidasede_uploads = wp_upload_dir();
    // 0.7.10: el borrado total alcanza las carpetas PROPIAS del
    // sitio (las de sufijo y las heredadas de su wp-content y sus
    // subidas). El directorio privado SIN sufijo ya no se borra:
    // desde la 0.7.10 puede ser el compartido de varias
    // instalaciones hermanas y su contenido no es solo de este
    // sitio.
    $vidasede_sufijo = substr(hash('sha256', rtrim(str_replace('\\', '/', (string) realpath(ABSPATH)), '/') . '/'), 0, 10);
    $vidasede_paths = array(
        dirname(dirname(WP_CONTENT_DIR)) . '/vsd-private-' . $vidasede_sufijo,
        WP_CONTENT_DIR . '/vsd-data',
        WP_CONTENT_DIR . '/vsd-data-' . $vidasede_sufijo,
        (!empty($vidasede_uploads['basedir']) ? rtrim($vidasede_uploads['basedir'], '/') . '/vidasede-private' : ''),
        (!empty($vidasede_uploads['basedir']) ? rtrim($vidasede_uploads['basedir'], '/') . '/vidasede-private-' . $vidasede_sufijo : ''),
    );
    foreach ($vidasede_paths as $vidasede_dir) {
        $vidasede_real = realpath($vidasede_dir);
        if (!$vidasede_real || !is_dir($vidasede_real) || is_link($vidasede_dir)) { continue; }
        $vidasede_base = basename($vidasede_real);
        if (strpos($vidasede_base, 'vsd-private') !== 0 && strpos($vidasede_base, 'vsd-data') !== 0 && strpos($vidasede_base, 'vidasede-private') !== 0) { continue; }
        $vidasede_it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($vidasede_real, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($vidasede_it as $vidasede_entry) {
            if ($vidasede_entry->isLink()) { @unlink($vidasede_entry->getPathname()); continue; } // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Uninstall cleanup of the plugin own data directory, only when the owner enabled full data deletion.
            $vidasede_entry->isDir() ? @rmdir($vidasede_entry->getPathname()) : @unlink($vidasede_entry->getPathname()); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir, WordPress.WP.AlternativeFunctions.unlink_unlink -- Uninstall cleanup of the plugin own data directory, only when the owner enabled full data deletion.
        }
        @rmdir($vidasede_real); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Uninstall cleanup of the plugin own data directory, only when the owner enabled full data deletion.
    }
}
