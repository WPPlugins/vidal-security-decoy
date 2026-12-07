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
    $vidasede_paths = array(dirname(dirname(WP_CONTENT_DIR)) . '/vsd-private', WP_CONTENT_DIR . '/vsd-data',
        (!empty($vidasede_uploads['basedir']) ? rtrim($vidasede_uploads['basedir'], '/') . '/vidasede-private' : ''));
    foreach ($vidasede_paths as $vidasede_dir) {
        $vidasede_real = realpath($vidasede_dir);
        if (!$vidasede_real || !is_dir($vidasede_real) || is_link($vidasede_dir)) { continue; }
        if (!in_array(basename($vidasede_real), array('vsd-private', 'vsd-data', 'vidasede-private'), true)) { continue; }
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
