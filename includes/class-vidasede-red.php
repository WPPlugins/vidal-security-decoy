<?php
/**
 * Vidal Security Decoy — cliente de la red de señuelos (0.3.0).
 *
 * La otra mitad de la fase 7: una vez al dia el plugin pide a la
 * central el paquete de cuarentena (las IPs que la red entera ha
 * condenado con señal de verdad: honeytoken, canario usado fuera de
 * su sitio, masa de eventos o actividad en varios sensores).
 *
 * Reglas de la casa:
 *  - Solo recibe quien reporta (ajuste «Reportar a la red» activo y
 *    licencia FREE vigente): es el trato de la red.
 *  - El paquete llega firmado con HMAC-SHA256 usando la PROPIA
 *    licencia del sitio como clave. Sin firma valida no se aplica
 *    ni una sola IP: un paquete manipulado no puede marcar a nadie.
 *  - Las IPs de la red viven en un cajon separado de las marcas
 *    locales (Store::sincronizar_red): «Limpiar marcas» del panel
 *    limpia lo local, nunca la cuarentena de la red, y la lista
 *    blanca del dueño manda tambien sobre la red.
 */

if (!defined('ABSPATH')) {
    exit;
}

class VIDASEDE_Red
{
    const URL_PAQUETE = 'https://v8.vidalbooking.com/flow/senuelo/paquete';
    const URL_DENUNCIAS = 'https://v8.vidalbooking.com/flow/senuelo/denuncias';

    /** Cadena canonica que firman la central y este cliente. */
    public static function canonico($generado, array $ips)
    {
        $partes = array();
        foreach ($ips as $e) {
            if (is_array($e) && isset($e['ip'], $e['hasta'])) {
                $partes[] = (string) $e['ip'] . ':' . (int) $e['hasta'];
            }
        }
        return (string) $generado . '|' . implode(',', $partes);
    }

    /** La firma solo cuadra si el paquete viene intacto de la central. */
    public static function verificar($generado, array $ips, $firma, $licencia)
    {
        if (!is_string($firma) || $firma === '' || !is_string($licencia) || $licencia === '') {
            return false;
        }
        $esperada = hash_hmac('sha256', self::canonico($generado, $ips), $licencia);
        return hash_equals($esperada, $firma);
    }

    /** Cron diario: trae el paquete, lo verifica y lo aplica. */
    public static function traer()
    {
        if (!(int) get_option('vidasede_reportar', 1)) {
            return 0;
        }
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        if (!is_array($cont) || empty($cont['id']) || empty($cont['licencia'])) {
            return 0;
        }
        $resp = wp_remote_post(self::URL_PAQUETE, array(
            'timeout'  => 8,
            'blocking' => true,
            'headers'  => array('Content-Type' => 'application/json'),
            'body'     => wp_json_encode(array(
                'plugin'   => 'vidal-security-decoy',
                'id'       => $cont['id'],
                'licencia' => $cont['licencia'],
                'sitio'    => home_url(),
            )),
        ));
        if (is_wp_error($resp)) {
            return 0;
        }
        $code = (int) wp_remote_retrieve_response_code($resp);
        if ($code < 200 || $code >= 300) {
            return 0;
        }
        $d = json_decode((string) wp_remote_retrieve_body($resp), true);
        if (!is_array($d) || empty($d['ok']) || !isset($d['generado']) || !is_array($d['ips'] ?? null)) {
            return 0;
        }
        if (!self::verificar((string) $d['generado'], $d['ips'], (string) ($d['firma'] ?? ''), (string) $cont['licencia'])) {
            VIDASEDE_Store::registrar('red_firma_invalida', array());
            return 0;
        }
        // Paquete extendido para Pro (500 IPs); el free aplica 150.
        $tope = (class_exists('VIDASEDE_Pro') && VIDASEDE_Pro::es_pro()) ? 500 : 150;
        $n = VIDASEDE_Store::sincronizar_red($d['ips'], $tope);
        update_option('vidasede_red_total', $n, false);
        update_option('vidasede_red_ultima', time(), false);
        // La «version» del paquete aplicado es su sello «generado»:
        // se guarda para que el latido (0.6.15) pueda decir que
        // cuarentena lleva puesta el sensor, sin inventar numeracion.
        update_option('vidasede_red_generado', (string) $d['generado'], false);
        self::traer_denuncias();
        return $n;
    }

    /** Cadena canonica que firman la central y este cliente (denuncias). */
    public static function canonico_denuncias($generado, $sitio, $plan, $automatico, array $denuncias)
    {
        $partes = array();
        foreach ($denuncias as $d) {
            if (!is_array($d)) {
                continue;
            }
            $ips = array();
            foreach ((array) ($d['ips'] ?? array()) as $ip) {
                $ips[] = (string) $ip;
            }
            $partes[] = (string) ($d['ts'] ?? '') . ':' . (string) ($d['contacto'] ?? '') . ':' . implode(',', $ips);
        }
        return (string) $generado . '|' . (string) $sitio . '|' . (string) $plan . '|'
            . ($automatico ? '1' : '0') . '|' . implode(';', $partes);
    }

    /** La firma solo cuadra si el estado viene intacto de la central. */
    public static function verificar_denuncias($generado, $sitio, $plan, $automatico, array $denuncias, $firma, $licencia)
    {
        if (!is_string($firma) || $firma === '' || !is_string($licencia) || $licencia === '') {
            return false;
        }
        $esperada = hash_hmac('sha256', self::canonico_denuncias($generado, $sitio, $plan, $automatico, $denuncias), $licencia);
        return hash_equals($esperada, $firma);
    }

    /**
     * Estado de las denuncias de abuso automaticas de ESTE sitio
     * (funcion Pro, 0.6.14): la central las envia en nombre de los
     * sitios dados de alta cuando una IP cae en el espejismo con
     * fuerza bruta; aqui solo se pide el estado firmado para
     * mostrarlo en la vista Red. Sin firma valida no se guarda nada.
     */
    public static function traer_denuncias()
    {
        $cont = get_option('vidal_contador_vidal-security-decoy', array());
        if (!is_array($cont) || empty($cont['id']) || empty($cont['licencia'])) {
            return false;
        }
        $resp = wp_remote_post(self::URL_DENUNCIAS, array(
            'timeout'  => 8,
            'blocking' => true,
            'headers'  => array('Content-Type' => 'application/json'),
            'body'     => wp_json_encode(array(
                'plugin'   => 'vidal-security-decoy',
                'id'       => $cont['id'],
                'licencia' => $cont['licencia'],
                'sitio'    => home_url(),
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
        if (!is_array($d) || empty($d['ok']) || !is_array($d['denuncias'] ?? null)) {
            return false;
        }
        $denuncias = array();
        foreach ($d['denuncias'] as $fila) {
            if (!is_array($fila)) {
                continue;
            }
            $ips = array();
            foreach ((array) ($fila['ips'] ?? array()) as $ip) {
                $ips[] = (string) $ip;
            }
            $denuncias[] = array(
                'ts'        => (string) ($fila['ts'] ?? ''),
                'proveedor' => (string) ($fila['proveedor'] ?? ''),
                'contacto'  => (string) ($fila['contacto'] ?? ''),
                'ips'       => $ips,
                'asunto'    => (string) ($fila['asunto'] ?? ''),
            );
        }
        $automatico = !empty($d['automatico']);
        if (!self::verificar_denuncias((string) ($d['generado'] ?? ''), (string) ($d['sitio'] ?? ''), (string) ($d['plan'] ?? ''), $automatico, $denuncias, (string) ($d['firma'] ?? ''), (string) $cont['licencia'])) {
            VIDASEDE_Store::registrar('red_firma_invalida', array());
            return false;
        }
        update_option('vidasede_denuncias', array(
            'generado'   => (string) ($d['generado'] ?? ''),
            'sitio'      => (string) ($d['sitio'] ?? ''),
            'plan'       => (string) ($d['plan'] ?? ''),
            'automatico' => $automatico,
            'denuncias'  => $denuncias,
            'ultima'     => time(),
        ), false);
        return true;
    }
}
