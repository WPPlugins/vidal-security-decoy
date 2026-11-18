<?php
/**
 * Vidal Security Decoy — el regalo de la activación: el parte semanal (0.6.9).
 *
 * Al activar la licencia FREE, esta instalación registra en la central
 * el correo del administrador del sitio para recibir cada lunes el
 * parte «Tu semana en la red Decoy»: lo que su trampa vio y lo que la
 * red entera marcó. Es la mitad visible del regalo; la otra mitad es
 * la lista de IPs marcadas por la red (VIDASEDE_Red).
 *
 * Reglas de la casa:
 *  - El correo viaja SOLO con licencia activa, en una llamada propia
 *    al endpoint /parte de la central, declarada en el panel (junto al
 *    botón de activar) y en el readme. Nada de usuarios ni contenido.
 *  - Se registra al detectar la activación (la siguiente carga del
 *    admin) y se re-sincroniza si el correo del admin cambia; el
 *    latido semanal del contador lleva el mismo gancho.
 *  - Si la central no responde, no pasa nada: se reintenta en la
 *    siguiente sincronización, en silencio.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Parte
{
    const URL_PARTE = 'https://v8.vidalbooking.com/flow/contador/parte';

    /** El correo del administrador del sitio, saneado. */
    public static function correo_admin()
    {
        $correo = sanitize_email((string) get_option('admin_email', ''));
        return is_email($correo) ? $correo : '';
    }

    /** ¿Ya confirmó la central este correo para el parte? */
    public static function registrado()
    {
        $guardado = (string) get_option('vidasede_parte_correo', '');
        return $guardado !== '' && $guardado === self::correo_admin();
    }

    /**
     * Registra el correo del admin en la central. Devuelve true si la
     * central lo aceptó (y lo deja anotado en las opciones).
     */
    public static function registrar()
    {
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        if (!is_array($cont) || empty($cont['id']) || empty($cont['licencia'])) {
            return false;
        }
        $correo = self::correo_admin();
        if ($correo === '') {
            return false;
        }
        $resp = wp_remote_post(self::URL_PARTE, array(
            'timeout'  => 4,
            'blocking' => true,
            'headers'  => array('Content-Type' => 'application/json'),
            'body'     => wp_json_encode(array(
                'plugin'       => 'vidal-security-decoy',
                'id'           => $cont['id'],
                'licencia'     => $cont['licencia'],
                'correo_parte' => $correo,
            )),
        ));
        if (is_wp_error($resp)) {
            return false;
        }
        $code = (int) wp_remote_retrieve_response_code($resp);
        if ($code < 200 || $code >= 300) {
            return false;
        }
        $d = json_decode((string) wp_remote_retrieve_body($resp), true);
        if (!is_array($d) || empty($d['ok'])) {
            return false;
        }
        update_option('vidasede_parte_correo', $correo, false);
        update_option('vidasede_parte_ts', time(), false);
        return true;
    }

    /**
     * Sincroniza el correo con la central SOLO si hay licencia y el
     * correo confirmado difiere del actual (recién activado o correo
     * cambiado). Sin red de por medio cuando no hay nada que hacer.
     */
    public static function sincronizar()
    {
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        if (!is_array($cont) || empty($cont['id']) || empty($cont['licencia'])) {
            return;
        }
        if (self::registrado()) {
            return;
        }
        self::registrar();
    }
}
