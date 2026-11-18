/* Vidal Security Decoy — señal de navegador real (0.6.7).
   El panel deja la dirección en window.vidasedeBaliza: una URL del
   propio sitio con un token de un solo uso. Si este script se
   ejecuta, detrás hay un navegador de verdad; la mayoría de los
   raspadores disfrazados de navegador nunca lo ejecutan. Sin
   servicios externos, sin cookies, sin huella: una sola llamada. */
(function () {
    try {
        var c = window.vidasedeBaliza;
        if (!c || !c.u) {
            return;
        }
        if (window.fetch) {
            window.fetch(c.u, { method: 'GET', keepalive: true, credentials: 'same-origin' }).catch(function () {});
        } else {
            var i = new Image();
            i.src = c.u;
        }
    } catch (e) {}
})();
