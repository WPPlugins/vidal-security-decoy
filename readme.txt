=== Vidal Security Decoy ===
Contributors: jmvidal2013
Tags: security, honeypot, decoy, login, deception
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.7.15
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

The Login 404: a decoy login page with nothing behind it. Every attempt is recorded in full and the IP is flagged from the first try.

== Description ==

Vidal Security Decoy **watches, records and flags** whoever insists on guessing your password — and it keeps the evidence. At the decoy doors it goes one step further: since 0.7.12 the **first** attempt there blocks the IP instantly across the whole site (see point 2):

1. An IP that accumulates several failed logins (5 by default, in 10 minutes) at your real login gets flagged for 24 hours. At that door a correct password always gets in and clears the flag: the trap never catches the owner. One honest exception, and it belongs to point 2, not to this trap: an IP under an **instant block** is refused even at the real login, because the refusal happens before the login form is reached — its ways back in are the rescue link (where a correct login blesses the IP and lifts the block) or the owner lifting the block, or whitelisting the IP, in the panel. With the optional Pro Shield, flagged IPs are also blocked at the real login for real.
2. The **Login 404** (always on since 0.7.4 — there is no off switch): a normal-looking login page at a path you choose (by default `/login.php`) with **nothing behind it** — no account, no success path, and no real user who could ever belong there. From the **first** attempt the IP is flagged — and since 0.7.12 it is also **blocked instantly across the whole site for 24 hours**: every later request from that IP, the real login included, is refused with a 403, and its report to the network leaves **immediately**, flagged as an instant block (`bloqueo_instantaneo`) so the network can quarantine it at once instead of waiting for the scheduled batch. The same instant block applies at the classic door (point 3). Your whitelist, IPs blessed by a correct real login (a blessing also lifts the block) and any valid logged-in session are never blocked, and your rescue link still opens the real login even from a blocked IP. The attempt itself is recorded with everything the attacker himself sent to your server: the username and the password he tried (in plain text, in your site's own encrypted local log — at this door there is no account it could ever belong to; since 0.7.7 the network report carries only an irreversible SHA-256 fingerprint of it, the same prudent rule as the classic door), the form body including any extra fields his bot adds (without the password field itself, which is kept separately), the query string, the exact method and path, every header (User-Agent, Referer, Accept-Language, X-Forwarded-For), his IP and source port, and the sequence and cadence of his attempts. Cookies are not captured at all (since 0.7.15), and the header set stays in your local log — the network report carries only the curated fields listed under External services. If the page loads in a real browser, a tiny beacon adds what the browser itself hands over on load: that it ran JavaScript, its language and its time zone. Since 0.7.8 the decoy doors also **act** like a protected site (see point 4), and only after three full lockout cycles does the route answer that IP a plain **404** — for that IP, the page "does not exist".
3. The **secret door** (optional): your real login moves to a slug only you know, and the classic `/wp-login.php` becomes a decoy door under the same rules. Since 0.7.7 it also captures the tried password — prudently: in plain text it lives only in your site's own encrypted local log, and the network report carries an irreversible SHA-256 fingerprint of it instead, so repeated passwords can still be spotted across attacks without any plain-text password ever leaving your server by this route (up to 0.7.6 the classic door kept the password as metadata only). Since 0.7.7 the Login 404 report follows the same fingerprint-only rule: no decoy route sends a plain-text password to the network anymore. There is no account behind that screen either: whatever is typed there is attacker evidence.
4. A progressive slow-down at your real login (capped at 3 seconds) makes each attempt more expensive — and since 0.7.8 the decoy doors go much further in performance, not in delay: they answer at once (the slow, irregular answers of 0.7.8 — a random 3–12 seconds per attempt, growing up to a 20-second cap — were removed in 0.7.11, so an attack never holds your own server's processes hostage) and they **perform** the way a real site with a security plugin does. Each attacker (IP + username) gets a stable "personality" of the fake site: after 3–5 failures the "account" locks for 10–30 minutes and every answer during the lock is the lockout notice; some personalities demand a verification code "sent by email" that never validates anything (three wrong codes impose the lockout); others announce that the password has expired and point to the fake reset flow; occasionally the door answers a credible 503 "temporarily unavailable" that does not even count as a failure. The variety is between attackers — for any single IP + username the behaviour stays perfectly coherent, driven by stored state, never by a per-request dice roll. Every decoy event records which response was served, so the network learns which performance works on which bot.
5. Everything is logged locally in an encrypted evidence store. Passwords tried at your **real** login are stored only as metadata (length and composition) — never in plain text, never hashed for reversal. The plain-text capture exists only at the decoy doors, where no account exists and no legitimate user ever needs to type anything; if someone nevertheless typed a real password into a decoy door by mistake, it would live only in that same encrypted local log, and the network report would still carry nothing but its SHA-256 fingerprint.

Earlier versions (up to 0.6.18) also served a fake wp-admin "mirage" to flagged IPs. That is gone in 0.7.0: there is no fake panel anymore — what remains is the part that worked: flag, record with full evidence, report to the network, and (with Pro) block for real.

= The activation gift =

Activating the optional FREE licence used to only count your installation. Since 0.6.9 it gives you two things back, free and with no card:

* **The network's flagged-IP list, applied on your site.** The signed list of IP addresses the whole Decoy network has condemned is downloaded and applied locally (stored separately from your own flags; your whitelist always wins). Your first list arrives right after activation and it renews daily. The list is the network's side of the exchange described under External services: it is fetched and applied while "Report to the network" is on — on a fresh install (0.7.15+) that means turning that setting on in Settings first.
* **Your weekly digest by email.** Every Monday, the central service emails the site administrator a short report — «Your week in the Decoy network» — with the events your own trap reported that week and the network's current flagged-IP figures. Quiet weeks are reported as quiet weeks; nothing is invented.

To send that digest, activation on 0.6.9+ also registers the administrator's email address with the central service, as declared in the panel next to the activation button and in the External services section below. That is the only use made of it.

= The bait backup =

The decoy dangles one more prize: a "full site backup" download at a predictable address. Nobody legitimate has any reason to fetch it, so touching it is logged as a `honeytoken_backup` event. The backup is invented locally, and it carries marks:

* A list of canary email addresses under a subdomain of your own domain (unique to this installation, so a leaked copy names its source).
* A free companion add-on, distributed through the author's own channel to licensed installs, extends this bait with a larger synthetic customer export (invented locally, with canary addresses under your own domain and structurally invalid account numbers — no real person's data) and an HTML report that phones home to **your own site** when opened, logging a `regalo_visto` event with the session code. The add-on is not part of this package.

Those events are recorded locally like every other decoy event. They only leave your site if you turned on the optional sensor network described below.

= Traffic: how many of your visits are people? (new in 0.3.9) =

The panel now answers the question owners actually ask — "how many people are visiting my website?" — by quietly classifying the public front-end page loads it counts locally:

* **Likely person** — an ordinary browser with no marks against it.
* **Good bot** — a known crawler, named: Googlebot, Bingbot, DuckDuckBot, Yandex, Baidu, Applebot, and other recognisable crawlers.
* **Suspicious bot** — a tool or library user-agent (curl, Python, scrapers), an empty one, or one no browser would send.
* **Proven bad bot** — the visitor's IP is flagged by the decoy itself, or has decoy / bait-backup evidence in the local log. That verdict comes from this plugin's own evidence, not from a guess.

What exactly is counted, and where it stays:

* Only public front-end page loads are counted. The admin area, logged-in users, feeds, the REST API, assets and the decoy's own pages are not counted.
* Visits are counted at the moment WordPress serves the page, so if a full-page cache (a caching plugin or your hosting) serves a visit without running PHP, that visit is never counted: read every figure as a floor — the minimum that certainly happened — never as a complete census.
* The counting is entirely local: daily counters per class and a per-bot summary (name, verdict, visit count, last seen, and the IP of suspicious or proven-bad bots — the same kind of attacker IP data the decoy already stores in its event log). * The aggregate lives in the same evidence store as the rest of the decoy's data: a private folder outside the public root when the server allows it, otherwise a sealed folder under uploads or wp-content. Since 0.5.0 every data file is encrypted at rest with AES-256-GCM (the key lives in a WordPress option, never in the data folder) and saved as a PHP file with a guard line, so it is protected against direct web access even on Nginx or IIS servers; files written by older versions in plain form are migrated to the encrypted form automatically on first use.
* For visitors classified as people, no IP address or personal data is stored — only an irreversible one-way hash of IP + browser string, used to estimate how many visitors return from one day to the next. Those hashes are deleted after 48 hours.
* Since 0.6.7 the headline counts people, not pages: each distinct visitor counts once per day, and only as a "verified" person if their browser ran the plugin's own tiny JavaScript beacon (served by the plugin itself, calling back to the same site with a signed single-use token — no cookies, no external service). Distinct visitors without the beacon are shown separately as "unconfirmed", and page views remain visible as a secondary figure.
* This traffic data never leaves your site: it creates no decoy event and is never part of the sensor-network reports described below.
* The headline figure is labelled as what it is: a probable classification with a margin of error, shown next to the number in the panel. A bot disguised as a browser counts as an unconfirmed person until it either runs the beacon or the trap catches it.

The summary (people today and over 7 days, the class split, the named bot list with verdicts) is free. The Pro plan unlocks the 30-day daily history, the per-IP detail and the per-page time series for probable people.

= The secret door (new in 0.2) =
WordPress will not let anyone rename the wp-admin folder — but the door attackers actually use is the **login**, and that one moves:

1. You pick a secret slug (for example `/my-own-door-42`). Your real login now lives there, with your usual password.
2. The classic `/wp-login.php` becomes a decoy door: without a real session it serves a login page with nothing behind it — no attempt ever gets in, every attempt is recorded, the IP is flagged from the first attempt, and past the failure threshold that door answers the IP a 404.
3. Already logged in? The classic door stays real for you. A rescue link (shown only in your Decoy panel) opens the real login if you ever lose the secret address, and deactivating the plugin turns the door off.

And the door is never advertised: with the door on, `/wp-admin` answers **404** to anyone without a real session (WordPress would otherwise redirect strangers straight to your secret login URL), while `/wp-login.php` keeps playing the decoy. If your own session expires and you land on that 404, just open your secret door directly — that is the point of it.

Off by default; multisite networks are not supported for the door (the IP trap still works there).

= Honest limits =
No tool can promise 100% security. This decoy stops and studies guessers; it does not replace updates, real passwords or two-factor authentication on your real account. The secret door covers the web login form; XML-RPC and the REST API keep existing (the IP trap still watches authentication failures there), and the wp-admin folder itself keeps its name — what moves is the login.

== Installation ==

1. In WordPress, go to Plugins → Add New → Upload Plugin, select the ZIP, and activate it.
2. Open Vidal Decoy to review settings and confirm that the plugin can write its evidence store: a private folder outside the public root when the server allows it, otherwise a sealed folder under uploads or wp-content (denied to web access with an .htaccess rule and a silent index.php). The plugin needs that folder for local logging and IP marks, and it encrypts everything it stores there (AES-256-GCM; the key is kept in a WordPress option — if you ever restore a database backup without the plugin's options, old evidence can no longer be read, by design).
3. If upgrading from a build that stored evidence in wp-content/vsd-data, verify that the old directory is inaccessible over HTTP. The plugin migrates known files to the private directory when it can do so without overwriting existing evidence.

== External services ==

This plugin works fully on its own. It can optionally talk to two services operated by Vidal Digital Miami on https://v8.vidalbooking.com. Both are covered by the same legal texts:

* Service terms: https://v8.vidalbooking.com/downloads/vidal-security-decoy-terms.html
* Privacy policy: https://v8.vidalbooking.com/downloads/vidal-security-decoy-privacy.html

= Installation counter and free licence (/flow/contador) =

What it is: a plain counter of the active installations of Vidal's free plugins, run by Vidal Digital Miami so the author knows how many sites run them. The plugin is fully functional whether you join or not.

What data is sent, and when:

* Activation — only when an administrator clicks "Activate FREE Licence" in the plugin panel or the admin notice: the site URL, the plugin slug (vidal-security-decoy) and the plugin version. The service answers with an installation ID and a free licence key, which the plugin stores.
* Weekly digest registration — only on sites running 0.6.9 or later, and only while a licence is active: right after activation, and again on the weekly heartbeat if the address changed, the plugin sends the site administrator's email address in a separate call, together with the plugin slug, the installation ID and the licence. The service stores it on the installation record and uses it for one thing only: emailing the site its weekly decoy digest ("Your week in the Decoy network", every Monday) with the events its own trap reported and the network's flagged-IP figures. The panel declares this next to the activation button before you click it.
* Weekly heartbeat — only while a licence is active: the plugin slug, the installation ID, the licence and the current plugin version.
* Uninstall — only if a licence was active: the plugin slug, the installation ID and the licence, so the installation stops being counted and its counter record is deleted.

Apart from the digest registration described above (0.6.9+), nothing else is sent to this service: no users, no content and no visitor IP addresses.

This service is provided by Vidal Digital Miami. Terms of service: https://v8.vidalbooking.com/downloads/vidal-security-decoy-terms.html — Privacy policy: https://v8.vidalbooking.com/downloads/vidal-security-decoy-privacy.html

= Vidal sensor network (/flow/senuelo/reportar and /flow/senuelo/paquete) =

What it is: an optional, shared early-warning network among sites running Vidal decoys. Sites that opt in report decoy events to the central service and, in exchange, receive a signed daily list of the IP addresses the whole network has condemned, so those IPs are flagged on your site before they ever knock.

What data is sent, and when: only when an administrator turns on "Report to the network" under Vidal Decoy → Settings AND a free licence is active. The setting is off by default and both conditions are required. That is literally how a fresh install of 0.7.15 or later behaves; installations that already existed before 0.7.15 keep the behaviour they already had across the upgrade — if reporting was effectively on it stays on (the upgrade writes it explicitly) until the owner turns it off, and an owner-saved off stays off.

* Reports, twice a day — and immediately when a decoy door earns an instant block (0.7.12), so the network can quarantine that IP at once: the site URL, the installation ID and the licence, plus the queued decoy events. Each event contains the attacking visitor's IP address, the timestamp, the event type, the username that visitor attempted, the decoy route or action involved, and password metadata (length and character classes only — never the password itself, and never data of the site's real users). Since 0.3.7 the events also include `regalo_visto`: the unique code of a bait backup copy whose HTML report was opened somewhere, together with the IP address that opened it. Since 0.6.17 they also include `login_senuelo`: attempts against the independent decoy login page (a standalone fake login at a custom path, always on since 0.7.4), reported from the first attempt. Since 0.7.0 those decoy-login events carry the full capture of what the attacker himself sent to a page where no real user exists: at the Login 404 that is the password he typed (kept in plain text only in the site's own encrypted local log; the report itself carried it in plain text until 0.7.6, and since 0.7.7 carries an irreversible SHA-256 fingerprint of it in the `clave` field, prefixed `sha256:`, exactly as at the classic door), the form body (without the password field), his source port, and the sequence and cadence of his attempts. The full header set of the attempt stays in the site's own local log and is not part of the report, and cookies are not captured at all — both since 0.7.15; up to 0.7.14 the report also carried the headers and the cookies the visitor presented; a companion event (`login_senuelo_senal`) adds, when his browser ran the page's tiny beacon, that it executed JavaScript plus its language and time zone. At the classic door (secret door active) the tried password is captured too since 0.7.7 — but only the site's encrypted local log keeps it in plain text; the report carries a SHA-256 fingerprint of it (the `clave` field, prefixed `sha256:`) instead of the password itself, so the network can still tell when the same password is tried from many IPs without holding it. Events about your real login never carry a password — metadata only, as always.
* Heartbeat (since 0.6.15): under the same two conditions, every report batch leads with a heartbeat event about the plugin itself, and an hourly scheduled run sends one even when the event queue is empty, so the service can tell a healthy, quiet site from one that stopped reporting. The heartbeat contains the number of decoy events still queued, the time of the last accepted delivery, the scheduler's status by the site's own clock, the number of consecutive failed sends, the version of the last quarantine package applied and the plugin version. It carries no visitor data.
* Quarantine download, once a day: the plugin asks the service for the signed package, sending the site URL, the installation ID and the licence. The package is verified against an HMAC signature made with your own licence before a single IP is applied. Network marks are stored separately from local marks, and your own whitelist always wins over the network list.

Clear the reporting checkbox and save to stop new reports and stop applying the network list. Event reports already sent are kept by the service for up to 90 days and then deleted, as described in the privacy policy linked above.

This service is provided by Vidal Digital Miami. Terms of service: https://v8.vidalbooking.com/downloads/vidal-security-decoy-terms.html — Privacy policy: https://v8.vidalbooking.com/downloads/vidal-security-decoy-privacy.html

= Support link =

The "Open a support ticket" button in the plugin panel opens https://vidalforensics.com/decoy-support.html in your browser with the site URL, the plugin version and the form language prefilled. This happens only when you click the button; nothing is sent in the background.

== Changelog ==

= 0.7.15 =
* Privacy, for real this time: "Report to the network" is now opt-in on NEW installs. The setting is off by default and nothing is reported until the owner turns it on under Vidal Decoy → Settings — which is what this readme always promised and the code, until now, did not do (the setting used to default to on). Installations that already existed keep the behaviour they already had across the upgrade: if reporting was effectively on, the upgrade writes it on explicitly and the site keeps reporting exactly as before; an owner-saved off stays off.
* Privacy: cookies are no longer captured at all — neither their values nor the Cookie header — and the full header set of an attempt no longer travels to the central service. Headers stay in your site's own encrypted local log; a report now carries only what the network consumes: the attacking IP, the attempted username, the SHA-256 fingerprint of the tried password, the user agent as its own field, timestamps and the event type. Events queued by older versions are scrubbed of headers and cookies at send time too, so nothing old leaks on its way out.
* Documentation: this readme now matches the code where it did not — the decoy doors answer at once (the 3–20 second delays were removed in 0.7.11 and are no longer described as current), "a correct password always gets in" is qualified with the instant-block exception and its two ways back (rescue link or the panel), and the absolute claim that no legitimate credential could ever be typed at a decoy door is replaced with what is actually true.
* Privacidad, esta vez de verdad: «Reportar a la red» pasa a ser opt-in en las instalaciones NUEVAS. El ajuste nace apagado y nada se reporta hasta que el dueño lo encienda en Vidal Decoy → Ajustes — que es lo que este readme prometía desde siempre y el código, hasta ahora, no hacía (el ajuste venía activo por defecto). Las instalaciones que ya existían conservan el comportamiento que ya tenían al actualizar: si el reporte estaba efectivamente activo, la actualización lo escribe activo de forma explícita y el sitio sigue reportando igual que antes; un apagado guardado por el dueño se respeta.
* Privacidad: las cookies ya no se capturan en absoluto — ni sus valores ni la cabecera Cookie — y la foto completa de cabeceras de un intento ya no viaja a la central. Las cabeceras se quedan en el registro local cifrado de tu sitio; un reporte lleva ahora solo lo que la red consume: la IP atacante, el usuario probado, la huella SHA-256 de la contraseña probada, el agente de usuario como campo propio, las marcas de tiempo y el tipo de evento. Los eventos encolados por versiones anteriores también se limpian de cabeceras y cookies al enviar, para que nada viejo se cuele al salir.
* Documentación: este readme ahora coincide con el código donde no coincidía — las puertas falsas responden al instante (las demoras de 3 a 20 segundos se eliminaron en la 0.7.11 y ya no se describen como vigentes), «una contraseña correcta siempre entra» queda matizado con la excepción del bloqueo instantáneo y sus dos salidas (el enlace de rescate o el panel), y la afirmación absoluta de que ninguna credencial legítima podría teclearse jamás en una puerta falsa se sustituye por lo que es verdad.

= 0.7.14 =
* New: server-level denial. Instant blocks are now also written into the site's .htaccess, between the plugin's own markers, as one mod_rewrite denial per blocked IP — the rules run before any page cache, so on sites with a full-page cache (LiteSpeed Cache and similar) a blocked IP is refused across the whole site, not only at the never-cached login. Only instant blocks go into the file (the set is small and rotates every 24 hours); the section is regenerated on every change and disappears when no blocks remain. Only the marked section is ever touched — the rest of the file stays byte-for-byte intact, a backup of the previous content is kept in the plugin's protected storage, and the write is atomic. If the file cannot be maintained, the panel says so and the PHP watcher keeps denying as before.
* New: per-IP actions everywhere. The flagged-IPs table in the Network view gains «Unlock» and «Whitelist» on every row, and the instant-block table gains «Whitelist» next to «Lift block»: one click moves an IP into your permanent manual whitelist (the same list edited in Settings) and clears its block and flag in the same gesture.
* Nuevo: denegación por servidor. Los bloqueos instantáneos se escriben ahora también en el .htaccess del sitio, entre los marcadores propios del plugin, como una denegación mod_rewrite por cada IP bloqueada — las reglas se aplican antes que cualquier caché de página, así que en sitios con caché de página completa (LiteSpeed Cache y similares) la IP bloqueada queda rechazada en todo el sitio, no solo en el login, que nunca se cachea. Solo van al fichero los bloqueos instantáneos (el conjunto es pequeño y rota cada 24 horas); la sección se regenera con cada cambio y desaparece cuando no quedan bloqueos. Solo se toca el tramo marcado — el resto del fichero queda byte a byte intacto, el contenido previo se guarda como respaldo en el almacén protegido del plugin y la escritura es atómica. Si el fichero no se puede mantener, el panel lo dice y el vigilante PHP sigue denegando como hasta ahora.
* Nuevo: acciones por IP en todas las tablas. La tabla de IPs marcadas de la vista Red gana «Desbloquear» y «A lista blanca» en cada fila, y la de bloqueos instantáneos gana «A lista blanca» junto a «Levantar bloqueo»: un clic pasa la IP a tu lista blanca manual permanente (la misma que se edita en Ajustes) y quita su bloqueo y su marca en el mismo gesto.

= 0.7.13 =
* New: lift an instant block per IP. The «IPs with an instant block» table in the Network view gains a «Lift block» button on every row: one click forgives that IP on this site — its instant block and its local flag are removed — without wiping every flag with the nuclear clear-all. The network quarantine is not touched: if the network has condemned that IP too, that sentence is the central service's and keeps applying on its own.
* Nuevo: levantar el bloqueo instantáneo por IP. Hasta la 0.7.12 la tabla «IPs con bloqueo instantáneo» de la vista Red era de solo lectura: quien se bloqueaba a sí mismo probando su propia trampa (o atrapaba a un visitante legítimo) solo podía esperar 24 horas o pulsar «Borrar todas las marcas» y vaciar también las marcas buenas. Desde la 0.7.13 cada fila trae su botón «Levantar bloqueo»: fuera el bloqueo de esa IP y fuera su marca local, con el gesto anotado en el registro local del sitio (ese apunte no viaja a la red: es una decisión del dueño, no evidencia de un ataque). La cuarentena de la red NO se toca: si la central también condenó esa IP, seguirá marcada por esa vía y el panel lo avisa al levantar. Todo lo demás queda intacto.

= 0.7.12 =
* New: instant site-wide block. The first attempt at a decoy door (the Login 404 or the fake wp-login.php of the secret door) now blocks the IP across the whole site for 24 hours — every later request, the real login included, gets a 403 — and its report to the network leaves immediately, flagged as an instant block so the network can quarantine it at once. The whitelist, blessed IPs and valid logged-in sessions are never blocked, and the rescue link still works from a blocked IP.
* Nuevo: bloqueo instantáneo en todo el sitio. Hasta la 0.7.11, el primer intento contra una puerta falsa marcaba la IP y el evento esperaba en la cola al envío programado, pero el sitio seguía sirviendo a esa IP con normalidad. Desde la 0.7.12 ese primer toque — en el Login 404 o en el login falso de wp-login.php con la puerta secreta activa — bloquea la IP AL INSTANTE en todo el sitio durante 24 horas (la misma duración que la marca): un vigilante temprano responde 403 a cualquier petición suya posterior, la puerta real incluida, y el evento «bloqueo_instantaneo» (con su marca «instantaneo» y la vía que lo ganó) sale hacia la central en el momento, sin esperar al drenado de la cola, para que Bruno lo trate como cuarentena inmediata; si la central no responde, la cola espera al envío de siempre y el bloqueo local existe igual. No es un mecanismo paralelo: el bloqueo vive en un cajón propio del mismo almacén de marcas, y lo hacen cumplir las exenciones de siempre — la lista blanca manual y la bendición automática mandan (un login real correcto también levanta el bloqueo), ninguna sesión válida en curso se bloquea, wp-cron queda fuera y la llave de rescate del dueño sigue abriendo su login real aunque su IP esté bloqueada. La respuesta al intento que gana el bloqueo sigue siendo la del teatro; el bloqueo manda desde la siguiente petición. El panel lo refleja: contador de bloqueos instantáneos activos en la tarjeta principal, tabla propia en la vista Red (IP, puerta, desde y hasta), fila destacada en los últimos eventos y el dato en el resumen de soporte. Todo lo demás queda intacto: el teatro por IP+usuario, el Login 404 siempre activo, el almacén por sitio de la 0.7.10, el rescate de huérfanos de la 0.7.9, la variante prudente de contraseñas y la respuesta rápida sin tarpit de la 0.7.11.

= 0.7.11 =
* Removed the tarpit delays on the decoy routes: the fake door now answers immediately, so an attack no longer holds the site's own server processes.
* Cambio: fuera el tarpit de las puertas falsas. La demora irregular de la 0.7.8 (base al azar de 3 a 12 segundos que crecía 1,5 s por intento previo de la IP, con techo de 20 s, más el jitter corto de las vistas) dejaba ocupado un proceso del propio servidor por cada respuesta falsa; en un hosting compartido, bajo una campaña distribuida, el sitio podía agotar sus procesos defendiéndose. Desde la 0.7.11 el Login 404 y el login falso de wp-login.php responden al instante. No cambia nada más: el teatro sigue intacto (bloqueos, código de verificación falso, clave «caducada», 503 ocasional, 404 tras tres ciclos), la detección, la marca desde el primer intento y el reporte a la red no dependen de la espera, y los eventos siguen anotando «demora_s» (ahora siempre 0) por compatibilidad del registro. La trampa del login real conserva su tarpit corto de siempre: eso es la puerta de verdad, no la falsa.

= 0.7.10 =
* Arreglo: cada sitio tiene por fin SU carpeta de almacén. En las cuentas de hosting con varios WordPress en dominios añadidos, la carpeta privada preferida era la misma para todas las instalaciones hermanas (la del directorio que comparten), pero cada sitio cifra su evidencia con su propia clave: con el rescate de la 0.7.9, cada sitio que actuaba apartaba como ilegibles los ficheros del hermano, y las tablas locales se borraban unas a otras en cadena. Ahora el nombre de la carpeta lleva un sufijo propio de cada sitio, derivado de su ruta de instalación (no del dominio: mudarse de dominio no mueve el almacén), y el directorio compartido heredado ya no recibe datos nuevos.
* Migración: al estrenar la 0.7.10, el sitio adopta de ese directorio compartido solo lo que puede abrir con su propia clave — los ficheros vivos que son suyos y los que los rescates anteriores hubieran apartado como «.huerfano», incluido su registro de eventos línea a línea (en el registro compartido las líneas de los hermanos van entrelazadas: cada sitio se queda solo con las suyas, y si su carpeta nueva ya tenía registro, las recuperadas se anteponen sin duplicar). Nada se borra del directorio compartido: lo de los demás sitios queda intacto, y el panel muestra un aviso contando qué se recuperó.
* Arreglo: la comprobación de la clave ya no tiene el punto ciego del registro de eventos. Hasta la 0.7.9 la clave solo se probaba contra los ficheros pequeños (marcas, cola y tráfico): un registro de eventos cifrado con otra clave, con aquellos en claro o ausentes, no disparaba ni rescate ni aviso, y la tabla del panel se quedaba vacía en silencio porque sus líneas ilegibles se descartaban al leer. Ahora el registro también se prueba: si la clave vigente no abre ninguna de sus líneas cifradas, manda el mismo mecanismo de rescate y aviso que ya protegía al resto de ficheros.

= 0.7.9 =
* Arreglo: reinstalar el plugin ya no lo deja mudo. La desinstalación borra la clave del almacén pero conserva por defecto los ficheros de evidencia cifrados; al reactivar, el registro encontraba datos que su clave ya no podía abrir y fallaba en cerrado para siempre: la puerta seguía atrapando, pero no se registraba, no se encolaba ni se enviaba nada, y sin ningún error visible. Ahora, si la clave vigente no abre ningún fichero cifrado del almacén, esas evidencias se apartan sin borrar nada (quedan renombradas con el sufijo «.huerfano» y la fecha dentro del propio almacén), el registro renace con la clave actual y el panel muestra un aviso explicando el rescate. Borrar y reinstalar vuelve a ser lo que debe ser: el sensor sigue cazando desde el primer intento.
* Arreglo: un «reportar a la red» apagado heredado de una versión anterior ya no sobrevive a la actualización. Al migrar de versión, el envío se restablece; quien quiera no reportar lo apaga en Ajustes ya con la versión nueva, y ese apagado se respeta porque la migración no vuelve a correr. Antes, un sitio que hubiera quedado con esa opción a 0 en una versión vieja dejaba de enviar eventos y latidos en silencio tras actualizar, indistinguible de un sitio muerto.

= 0.7.8 =
* Nuevo: el teatro de las puertas falsas. El Login 404 y el login falso de wp-login.php (con la puerta secreta activa) dejan de responder siempre igual: ahora representan el comportamiento de un sitio con un plugin de seguridad de verdad, con un estado guardado por IP+usuario del que derivan todas las respuestas. Tras 3–5 fallos (el umbral exacto varía por atacante, de forma estable), la «cuenta» queda bloqueada de 10 a 30 minutos y durante el bloqueo toda respuesta es el aviso de bloqueo; algunas «personalidades» del sitio falso piden además un código de verificación «enviado por correo» que nunca valida nada (el tercer código incorrecto impone el bloqueo) y otras anuncian que la contraseña ha caducado y derivan al flujo de restablecimiento falso; de cuando en cuando la puerta responde un 503 creíble de servidor ocupado que ni siquiera cuenta como fallo. El 404 que antes llegaba al superar el umbral de la ventana ahora es la escalada final: solo tras tres ciclos completos de bloqueo la ruta «deja de existir» para esa IP. La variedad es entre atacantes; para cada IP+usuario el comportamiento es coherente dentro de su ventana, sin contradicciones.
* Nuevo: tarpit de las puertas falsas. Cada respuesta de una puerta falsa — intentos, códigos, restablecimientos y, con un jitter corto, las propias vistas de la pantalla — duerme una demora irregular: base al azar de 3 a 12 segundos que crece 1,5 s por intento previo de la IP, con techo de 20 s por petición (siempre por debajo de 25 s). Solo duermen las rutas falsas: el login real y el resto del sitio conservan su velocidad normal (la trampa del login real mantiene su propio tarpit corto de hasta 3 s). Insistir ahora cuesta tiempo de verdad: es defensa por costo.
* Registro: los eventos «login_senuelo» de ambas vías anotan ahora la respuesta servida («respuesta»: incorrecta, bloqueo, 2fa, caducada, ocupado o 404), la demora aplicada («demora_s») y una foto compacta del estado del atacante («estado»), para que el estudio de la red aprenda qué obra funciona con cada bot. El código probado en el paso de verificación viaja como «codigo» con el mismo trato prudente de la 0.7.7: en claro solo en el registro local cifrado; a la red, su huella sha256. Sin ajustes nuevos: el teatro va siempre activo mientras la puerta falsa lo esté.

= 0.7.7 =
* Cambio: la puerta clásica (el login falso que queda en wp-login.php cuando la puerta secreta está activa) ahora captura también la contraseña probada, en el campo «clave» — con la variante prudente: en claro queda SOLO en el registro local cifrado del sitio, y la copia que viaja a la central lleva en su lugar la huella sha256 irreversible de la clave (con prefijo «sha256:»), que basta para detectar qué claves se repiten entre IPs y ataques sin que la central guarde claves en claro de esta vía. Hasta la 0.7.6 esa puerta guardaba solo los metadatos de la clave (longitud y rasgos). El login real no cambia: sus eventos siguen llevando solo metadatos, jamás la clave.
* Unificación: la misma variante prudente se aplica también al Login 404. Hasta la 0.7.6, su evento «login_senuelo» viajaba a la central con la contraseña probada en claro (así desde la 0.7.0); desde la 0.7.7 la copia que viaja lleva solo la huella sha256 de la clave, igual que la puerta clásica, y el cuerpo del formulario del evento ya no incluye el campo de la contraseña en ninguna de las dos vías (la clave va una sola vez, en su campo «clave»). La captura local no cambia: el registro cifrado del sitio sigue guardando la clave en claro en ambas puertas falsas. Doctrina única: ninguna vía manda claves en claro a la central.

= 0.7.6 =
* Arreglo: tras actualizar el plugin, la version que la central conoce se pone al dia SIEMPRE. Las instalaciones que venian de versiones antiguas (0.6.x) guardaban su registro sin campo de version, y ese hueco dejaba el registro de la central congelado en la version vieja aunque el sitio ya corriera la nueva. Ahora, si la version guardada difiere de la que corre — o no hay version guardada — el plugin se re-registra solo al entrar al admin: la central reutiliza el mismo registro, rota la licencia y devuelve la nueva, sin duplicar la instalacion y sin clics. Si la central no responde, no se toca nada y se reintenta en la siguiente visita al admin.

= 0.7.5 =
* Arreglo: la instalacion ya no se queda congelada en la central. Si la central rechaza un latido (la licencia local ya no casa con su registro, por ejemplo tras una reinstalacion), el plugin se re-registra solo y recibe una licencia nueva para el mismo registro: sin clics y sin perder el historial. Y tras una actualizacion del plugin, la version que la central conoce se pone al dia en un dia como mucho, sin esperar al latido semanal — el registro de instalaciones deja de salir desfasado despues de actualizar.


= 0.7.4 =
* Cambio: el Login 404 ya no tiene interruptor: va SIEMPRE activo y desaparece la casilla de si/no de los Ajustes (el panel solo muestra su estado y su ruta, que sigue siendo editable). Un sitio que lo hubiera apagado en versiones anteriores lo recibe encendido al actualizar: cualquier valor guardado de la opcion antigua se ignora y se limpia al activar. La captura de intentos, la marca desde el primer intento y el reporte a la red quedan exactamente igual.


= 0.7.3 =
* Cambio: el Login 404 (la pantalla de login falsa en /login.php) ahora viene ENCENDIDO por defecto: al activar el plugin queda armado sin tocar ningun ajuste, y los sitios que actualicen sin haber guardado nunca los ajustes lo reciben encendido tambien. Quien lo apago en Ajustes lo sigue teniendo apagado: tu eleccion guardada manda sobre el nuevo defecto.


= 0.7.2 =
* Cambio: la licencia FREE ya no se activa con un clic — se registra sola al activar el plugin. Desaparecen el boton «Activar licencia FREE» del panel y el aviso de invitacion del admin; si la central no responde al instalar, el registro se reintenta solo hasta completarse. La tarjeta del primer ataque queda como aviso informativo. Viajan los mismos datos de siempre.


= 0.7.1 =
* La activación FREE se ofrece en el momento justo: cuando tu Login 404 frena su primer ataque, el panel muestra una tarjeta con la fecha y la IP de ese ataque y el botón de activación ahí mismo. Tu señuelo conoce a los que ya te atacaron a ti; con FREE conoce también a los que atacaron a los demás sitios de la red, porque su lista de IPs marcadas se aplica sola en tu sitio cada día, y cada lunes recibes tu parte semanal por correo. Sin coste, sin tarjeta, y el plugin funciona completo actives o no.

= 0.7.0 =
* Adiós al espejismo: el panel falso desaparece por completo. Hasta la 0.6.18, una IP marcada que volvía a probar suerte «entraba» a un wp-admin inventado; desde esta versión no hay ningún panel falso detrás de las trampas. Queda la doctrina que funciona: marcar, registrar con evidencia completa, reportar a la red y, con el Modo Escudo, bloquear de verdad. Los ajustes, rutas, la cookie de sesión del espejismo y sus textos se han retirado del plugin. Los eventos antiguos «espejismo_*» de registros anteriores siguen en tu historial local, pero ya no se genera ninguno nuevo.
* El Login 404 captura TODO lo que el atacante envía: como detrás de esa puerta no hay ningún usuario real, cada intento guarda ahora la contraseña probada tal cual, el cuerpo completo del formulario (con cualquier campo extra que el robot añada), las cookies que presentó, la query string, el método y la ruta exactos, todas las cabeceras (User-Agent, Referer, Accept-Language, X-Forwarded-For…), la IP y el puerto de origen, y la secuencia y cadencia de los intentos de cada IP (número de intento y segundos desde el anterior). Si la pantalla carga en un navegador real, una baliza mínima añade lo que el propio navegador entrega al cargar: si ejecutó JavaScript, su idioma y su zona horaria (evento «login_senuelo_senal»). Nada se va a buscar a la máquina del atacante: solo se guarda lo que él mismo envió a esta puerta. Y en el login REAL nada cambia: las contraseñas siguen guardándose solo como metadatos, porque allí sí hay usuarios legítimos.
* La puerta clásica, con la puerta secreta activa, adopta la doctrina del Login 404: ningún intento entra jamás, la IP queda marcada desde el primero y al superar el umbral la puerta le devuelve un 404. Sus intentos viajan como eventos «login_senuelo» con la vía «puerta» y la foto completa de la petición — salvo la contraseña, que aquí no se guarda en claro (solo metadatos): en la puerta clásica un usuario legítimo despistado sí puede teclear la suya.
* La central (Bruno) escucha ahora los intentos al Login 404 de punta a punta: el receptor acepta los eventos «login_senuelo» y «login_senuelo_senal» con su captura completa, las campañas correlacionan también los usuarios probados en esas puertas, y las denuncias automáticas se alimentan de los intentos a las puertas falsas igual que antes se alimentaban del espejismo — misma anti-duplicación global por IP, mismo alta de sitios Pro y mismo contacto de abuso verificado. El paquete de evidencia suma, por cada IP, su clasificación de origen (VPN, proxy, nodo Tor, centro de datos/hosting o conexión residencial/móvil) con país, ciudad aproximada, ASN y proveedor, marcada como «probable» siempre que la fuente no la confirme. El paquete que sale al proveedor sigue sin incluir contraseñas probadas ni cookies: eso queda en el registro interno de Bruno.

= 0.6.18 =
* Nuevo: lista blanca manual. En Ajustes puedes escribir tus propias direcciones — una IP exacta o un rango CIDR (IPv4 o IPv6), una por línea — y quedan exentas para siempre: la lista es permanente (no caduca como la bendición automática de 24 horas al entrar con tu contraseña, que sigue funcionando en paralelo) y manda sobre todo lo demás, incluida la cuarentena de la red. Desde una dirección de la lista, los intentos se anotan en el registro, pero la IP no se marca, no se desvía al espejismo ni se bloquea; en el Login 404 el intento se registra sin marca y sin escalada al 404. Al guardar, cada línea se valida: las que no sean una IP ni un CIDR válido se rechazan con un aviso que las nombra, y no se guardan.
* La función estrenada en la 0.6.17 como «login señuelo independiente» pasa a llamarse «Login 404»: el login que no lleva a nada. Solo cambia el nombre visible en el panel y en esta documentación; la función, sus ajustes y el tipo de evento «login_senuelo» son exactamente los mismos.

= 0.6.17 =
* Nuevo: Login 404. Una pantalla de login normal, estilo wp-login.php, servida en una ruta propia que eliges tú (por defecto /login.php) — no es el espejismo ni toca tu login real: detrás no hay nada, no autentica contra ninguna cuenta y ningún intento puede entrar jamás; todo envío falla con el error genérico de WordPress, sin enumeración de usuarios. Intentar abrir esa puerta sin permiso ya es un ataque: desde el PRIMER intento la IP queda marcada como fuerza bruta (24 horas, la misma marca de la trampa) y el intento viaja a la central con el nuevo tipo de evento «login_senuelo», para que la red la meta en cuarentena y sea elegible para las denuncias automáticas igual que cualquier IP del espejismo. El umbral de fallos solo manda en la escalada: al superarlo en 10 minutos, la ruta pasa a devolverle a esa IP un 404 real, como si el archivo no existiera. Interruptor y ruta en Ajustes, apagado por defecto, disponible con cualquier plan (como la puerta secreta) y desactivado en multisite.

= 0.6.16 =
* Nuevo (Pro): denuncias de abuso automáticas visibles en el panel. La vista «Red» estrena la tarjeta «Denuncias de abuso»: si tu sitio está dado de alta en el envío automático, la central de Vidal envía la denuncia al proveedor de cada IP que cae en tu espejismo probando contraseñas — con la evidencia firmada y sin duplicados en toda la red — y aquí ves cada denuncia enviada (fecha, proveedor e IPs). Con el plan Free la tarjeta explica la función; las denuncias del Free se siguen enviando a mano desde la central.


= 0.6.15 =
* Nuevo latido del sensor: cada envío a la central lleva al frente un evento «latido» con el estado del propio plugin — eventos en cola, último envío aceptado, estado del programador según su propio reloj, errores seguidos de envío, versión del paquete de cuarentena aplicado y versión del plugin — y un nuevo cron horario lo dispara aunque la cola esté vacía, para que la central distinga un sitio sano y tranquilo de un sitio que dejó de reportar. El latido solo existe si «Reportar a la red» está activo y hay licencia FREE: sin consentimiento no hay latido, igual que no hay eventos. No lleva datos de visitantes.

= 0.6.14 =
* Nuevo botón «Exportar resumen» en el panel, en la sección Soporte y disponible con cualquier plan: descarga un archivo .txt de diagnóstico con las versiones del plugin, de WordPress y de PHP, el plan, si la licencia del contador existe (su valor nunca viaja en el archivo), el estado del reporte a la red, los eventos en cola, el lote en vuelo, el próximo envío programado, las IPs marcadas, el Modo Escudo, la puerta secreta y los últimos 30 eventos de la trampa — listo para enviar a soporte y diagnosticar sin entrar al sitio.

= 0.6.13 =
* Los impostores ya no solo llevan la etiqueta: quien dice ser un bot conocido (Googlebot, GPTBot…) y no pasa la verificación (DNS inverso o los rangos de IP que su casa publica) queda marcado durante 24 horas, recibe un 403 y la trampa lo trata como a cualquier dirección condenada — espejismo si prueba el login y, con el Modo Escudo activo, bloqueo real. El evento «impostor» queda en el registro. Es la política por defecto y se puede cambiar en el panel.
* Nuevo: políticas por tipo de bot en la vista «Bots de IA» — Buscadores, Bots de IA, Redes sociales, Otros e Impostores — con un selector Permitir / Observar / Bloquear para cada uno, sin tocar código. Nunca se aplican a visitantes que parecen personas.
* La descarga del honeytoken de backup (el «regalito») marca durante 24 horas la IP que lo descarga y anota el evento ip_marcada, además del evento honeytoken_backup de siempre. Se respeta la lista blanca y las sesiones iniciadas. Flujo completo verificado de punta a punta en el banco de pruebas.
* La tarjeta de la Rifa Decoy Pro en el panel (solo del 23 de noviembre al 26 de diciembre y solo en sitios que no son Pro): 3 licencias Pro de 6 meses sorteadas por la IA entre los números vendidos, a $1 el número; los ganadores se publican el 26 de diciembre. Se puede ocultar con su enlace «No mostrar más» y desaparece sola al terminar la rifa.
* Probado con WordPress 7.2.

= 0.6.11 =
* Limpieza de lo ya guardado: las IPs de los rangos de Meta y Google que versiones anteriores contaron como sospechosas pasan al bot bueno de su operador (las marcadas y las herramientas no se tocan).
* Listas organizadas: los bots se agrupan por nombre y veredicto — una fila por bot con su total y su número de IPs — y el detalle por IP se abre por grupos desplegables con tope por grupo, en vez de una lista interminable.

= 0.6.10 =
* Rediseño claro del panel WordPress: tarjetas blancas, navegación azul suave, tablas legibles y métricas adaptables a móvil.
* Terminología más precisa: señal JavaScript del navegador en vez de persona humana verificada.
* Aclaraciones de clasificación probable frente a evidencia de trampas.
* Clasificador por origen: los rangos de rastreo publicados de Meta/Facebook (IPv6 2a03:2880::/32) y de Google se reconocen como bots buenos del operador aunque su user-agent no se presente, en vez de caer como sospechosos o inflar los visitantes sin confirmar. Sin consultas DNS en la visita: es comprobación de rango, no de nombre.
* Historial honesto: los días anteriores al primer registro se muestran como «sin datos», no como cero tráfico.
* No cambia las trampas, las licencias ni el almacenamiento.


= 0.6.9 =
* Activating the FREE licence now gives something back. (1) The network's flagged-IP list — until now downloaded once a day in the background — is fetched right after activation and its status is shown in Settings: how many marked IPs are applied on your site and when the list was last refreshed. (2) A weekly digest by email: every Monday the central service sends the site administrator "Your week in the Decoy network", built only from data the service really holds — the events your own trap reported that week and the network's current flagged-IP figures. To send it, activation also registers the administrator's email address with the central service (declared in the panel next to the activation button and in the External services section); it is stored on the installation record and used for nothing else. The Settings licence card announces the gift before you activate and shows its live status afterwards.

= 0.6.8 =
* Honest wording in the traffic statistics: the panel section is now simply called "Traffic" instead of "Real traffic", and the people filter is "People" instead of "Real customers". The figures were always a probable classification — verified people (browsers checked by the beacon), unconfirmed visitors and page views — and the labels now say exactly that, with no word claiming more certainty than the measurement has. Wording only — counting and classification are unchanged.

= 0.6.7 =
* Real traffic, honestly counted: the headline no longer counts page views as people. "Verified people" now counts each distinct visitor once per day — and only when their browser actually ran the plugin's own tiny JavaScript beacon (a real browser runs it; most disguised scrapers never do). Distinct visitors without the beacon stay listed as "Unconfirmed", and page views are still shown, as a secondary figure. The beacon is served by the plugin itself, calls back to the same site with a signed single-use token, sets no cookies and uses no external service. Visitor hashes still live only 48 hours; afterwards only their count is kept. Classification of good/suspicious/proven-bad bots is unchanged.

= 0.6.6 =
* Polish: the plugin's official icon now sits next to the panel title on every view, so the panel carries the Decoy brand like a proper product. Display only — no behaviour changes.

= 0.6.5 =
* The panel is now organised into views with navigation buttons at the top, like Vidal Security AI: Panel (trap status, network queue and the big traffic and network headlines), Traffic (the full "Real traffic" section with its tables), AI Bots (the AI bot registry with purposes and verification), Network (the decoy network quarantine, flagged IPs, flag-an-IP form and clear-flags) and Settings (licence with the "★ Buy Pro" button under it, the switches and the secret door with its slug). The plan badge and the view buttons show on every view, and each form now returns to its own view. Display only — no behaviour changes.

= 0.6.4 =
* Clarity: the top of the panel now shows only the site's current plan ("Plan: FREE" / "Plan: PRO" / "Plan: SIN ACTIVAR") with nothing beside or below it that could read as a second state. The "★ Buy Pro" button moved down into the licence section, under the licence status line, where it reads as the purchase action it is; it still shows only when the site is not Pro yet. Display only — no behaviour changes.

= 0.6.3 =
* Clarity: the plan badge at the top of the panel now reads "Plan: FREE" / "Plan: PRO" instead of a bare FREE / PRO, so the site's current plan can no longer be confused with the upgrade button next to it — and that button now reads "★ Buy Pro" in both panel languages. Display only — no behaviour changes.

= 0.6.2 =
* New: a "Go Pro" button at the top of the panel, next to the plan badge, shown whenever the site is not Pro yet — free licence or no licence — linking straight to the purchase page in a new tab. It hides itself once a Pro plan is active.

= 0.6.1 =
* Fix: the sensor-network report schedule could be lost forever on sites that upgraded from pre-0.5.0 builds. The 0.5.0 upgrade migration removed the old scheduled report (vsd_reportar_eventos), and nothing re-created the new one outside the activation hook — which an upgrade never runs — so on those sites the queued trap events never travelled to the Vidal central and the local queue grew without ever draining. The schedule is now self-healing: if the report event is missing, it is re-created automatically, exactly like the network quarantine schedule already was. Events already queued are kept and leave on the next run — nothing is lost.

= 0.6.0 =
* New: AI bot monitor in the traffic panel. The Decoy now names the AI crawlers that visit your site (GPTBot, OAI-SearchBot, ChatGPT-User, ClaudeBot, PerplexityBot and more), separates them by purpose — search indexing, fetched at a user's request, or training — and verifies them: anyone can claim an AI bot's name, so the panel checks the visitor IP's reverse DNS against the company's official domain and flags unverified impostors. The 7-day summary is free; Pro adds the pages each AI bot reads.

= 0.5.2 =
* Fix: the rescue address is now always visible in the secret-door card, even while the door is off — regenerating the rescue key no longer points to an address that is nowhere on the page.

= 0.5.1 =
* Fix: the verdict colours in the traffic panel now match the summary at the top — probable people are green, good bots are blue. Display only; the classification itself is unchanged.

= 0.5.0 =
* One single source: the WordPress.org package and the author's own channel now ship the same code (the only difference is the channel's own updater file, which this package omits). Prefixes are vidasede everywhere, as in 0.3.7+.
* The evidence store is now encrypted at rest with AES-256-GCM: IP marks, event log, report queue and traffic aggregates. The key lives in a WordPress option, never in the data folder; if encrypted evidence exists and its key is missing, the store refuses to write rather than fall back to plain text. Plain files from older versions are read as before and rewritten encrypted automatically, and stores from both old lines (the channel's private folder outside the public root, and the uploads folder used by this line) are found and kept in place — no evidence moves or is lost on upgrade.
* FREE licence activation no longer depends on the shared counter notice: the panel's own "Activate FREE license" button is served by a rescue handler in the plugin itself, so another Vidal plugin registering first on the shared activation hook can no longer kill the click ("The link you followed has expired").
* The panel now shows your plan at a glance: a PRO / FREE / NOT ACTIVATED badge next to the licence line.
* The bait backup keeps its canary list in the core. The extended bank bait (a large synthetic customer export whose account numbers are structurally invalid, plus the call-home HTML report) now ships as a separate free companion add-on through the author's own channel, for licensed installs only; it is not part of this package.

= 0.4.x (author's own channel) =
* Pro plan with licence key: login shield for flagged IPs, a wp-config bait link inside the mirage, email alerts and evidence export; larger network quarantine packages for Pro installs.
* Real traffic detail levels in the panel and the plan badge.
* The network reporter sends outside the queue lock with deterministic batch IDs (the same fix shipped here as 0.3.11).

= 0.3.11 =
* Under the hood (no visible change): the sensor-network reporter no longer holds the queue lock while it talks to the network — it prepares the batch, releases the lock, sends, and confirms in a short second step. Each batch carries a deterministic ID, so if a process dies between send and confirmation the retry re-sends the same batch with the same ID and the network can drop the duplicate instead of counting it twice.
* Data files are now stored protected against direct access on any server: they are saved as .php files with a guard line (the server executes them and outputs nothing instead of serving their contents), which closes the gap on Nginx/IIS hosts where .htaccess rules do not apply. Plain files from older versions are read as before and rewritten in the protected form automatically.
* Real traffic counting no longer rewrites the whole aggregate file on every visit: each visit appends a tiny increment (one short locked append) and the panel consolidates increments when it is read. Same figures, same caps — but under a burst of 30 simultaneous visits the old design made each visit wait for the full aggregate transaction (~30x slower per visit); the append design does not.

= 0.3.10 =
* Honesty fix in the Real traffic block: the headline figure is now labelled "probable people" (today and 7 days), matching the probable-classification note that already sits next to it. An advanced bot disguised as a browser can count as a person until the trap catches it, so the label no longer claims more certainty than the classification provides. Presentation only — the counting and classification are unchanged.

= 0.3.9 =
* New "Real traffic" block in the panel: the plugin now counts public front-end page loads locally and classifies each visit as a likely person, a good bot (known crawlers, named), a suspicious bot (tool/library user-agents) or a proven bad bot (an IP flagged by the decoy itself, or with mirage/bait evidence). The panel leads with "real people today" and the 7-day figure, shows the class split and the bot list with verdicts, and labels the figure as a probable classification with a margin of error.
* The counting is local and aggregated only: no IP is stored for visitors classified as people (returning visitors are estimated with a one-way hash that is deleted after 48 hours), and no traffic data ever leaves the site — it is not part of the sensor-network reports. Full detail in the Description section.
* Pro plan: 30-day daily history, per-IP detail and per-page time series for real customers.

= 0.3.8 =
* The panel now flags the moment of the catch: in the recent-events list, the row where a marked IP "logged in" to the mirage with a password (espejismo_login) is highlighted in red, with its IP in bold and an "ENTRÓ AL ESPEJISMO" label, so the site owner spots it at a glance. Presentation only — the trap itself is unchanged.

= 0.3.7 =
* The bait backup grows marks: it now also includes a small list of invented shop customers (all canary addresses under your own domain, generated locally — no real person's data) with one row carrying the downloading session's unique code, and an HTML customer report whose 1×1 image points back to your own site. Opening that report anywhere logs a regalo_visto event (code, opener IP, time) locally; like every decoy event, it only travels to the sensor network if you opted in.
* WordPress.org review fixes: every plugin prefix renamed from the too-short vsd to vidasede (classes, constants, options, cron hooks, transients, form fields and file names), as suggested by the review team.
* The evidence store now lives in a protected folder under the WordPress uploads directory (located with wp_upload_dir()), sealed with a silent index.php and a deny-all .htaccess; records kept by earlier builds in wp-content/vsd-data are migrated on upgrade. Uninstall cleans that same location when the full-wipe opt-in is set.

= 0.3.5 =
* WordPress.org review fixes: every superglobal input is sanitized on receipt and the visitor IP is validated before it is stored or reported; the decoy login pages no longer carry a "Powered by WordPress" credit link; login URLs are built with site_url() so installs with WordPress in a subdirectory resolve correctly; uninstall uses the store path saved at activation instead of deriving it from the content directory layout.
* The External services section now documents each Vidal service separately — what it is, what data is sent and when — and links to its terms of service and privacy policy.

= 0.3.4 =
* Uses the WordPress.org update channel.
* Requires a separate opt-in for network reports and the network IP list.
* Stores new forensic records only outside the public document root.

= 0.3.2 =
* New Support card in the Decoy panel: one button opens the ticket form (site URL and plugin version prefilled) and support answers by email — the email-first route, inside the plugin.

= 0.3.1 =
* The "Activar licencia FREE" button now lives permanently inside the Decoy panel itself (visible only while the licence is not active), instead of depending on the dismissible admin notice — the notice still appears on install day and weekly until activation, but the panel is now the always-there way in. Same one-click activation, same three data points (site URL, plugin name, version), still fully optional.

= 0.3.0 =
* The network is live: with reporting on and a free licence active, the decoy's queued events now travel to the Vidal central twice a day (the receiver exists and only listens to valid licences).
* In exchange, this site receives the network quarantine once a day: IPs condemned by the whole network with a real signal (honeytoken touched, a canary used outside its home site, a burst of events, or activity across several sensors) get marked here too — before they ever knock. The package is signed with your own licence as the key; a tampered package is rejected whole.
* Network marks live apart from local marks: clearing your local marks never clears the network quarantine, and your own whitelisted IP always wins over the network list.

= 0.2.3 =
* Fixed: the mirage now answers FIRST. After a fake login, WordPress used to bounce the visitor to the real login before the fake admin could render — the mirage existed but never got its turn. The decoy session is now served early, before that bounce.
* The decoy session cookie no longer depends on the visitor's IP (attackers behind NAT/proxies rotate IPs between requests, which silently killed the mirage session); it stays bound to the browser and expires in 2 hours.

= 0.2.2 =
* Storage hardening: file locks and atomic writes for the event log, the IP marks and the report queue (no more lost records under simultaneous hits); evidence files are 0600.
* Evidence now lives outside the public root when the server allows it (a private folder, 0700), migrating the old records without overwriting; where that is not writable it falls back to the protected wp-content folder (denied by .htaccess) — the trap never goes silent.
* Trusted IPs (whitelisted after a real login) now expire after 24 hours, and stale mark entries are cleaned up automatically.
* Door links: plain generated links to wp-login.php no longer publish the secret slug to strangers — but password-recovery links (with a key) always land on the real door, so a reset never dies in the fake login.
* Uninstall now preserves the evidence by default (it is forensic material); a full wipe requires an explicit opt-in set beforehand.
* The mirage no longer intercepts admin-ajax/admin-post: those endpoints answer like a real logged-out WordPress.

= 0.2.1 =
* The secret door no longer leaks: /wp-admin without a real session returns the site's 404 instead of redirecting to the secret login URL. admin-ajax/admin-post stay reachable and mirage visitors are unaffected.

= 0.2.0 =
* The secret door: move your real login to a slug only you know; /wp-login.php becomes the decoy's fake login (fake password-reset flow included). Rescue link in the owner panel, plugin deactivation always restores the classic login. Off by default; multisite not supported for the door.

= 0.1.0 =
* First release: login trap, fake admin mirage with per-install canary data, local event log, progressive tarpit, free-licence counter, queued network reporting.
