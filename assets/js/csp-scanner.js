/**
 * upkeep – Scanner der Content Security Policy (Schutz > Content Security Policy > Scanner).
 *
 * Läuft im Browser des Admins: Seiten aus der Sitemap (plus eigene Adressen) werden nacheinander in einem
 * unsichtbaren iframe geladen und durchgescrollt. Solange der Scan läuft, sendet das Frontend dem Admin zusätzlich
 * eine Report-Only-Richtlinie; die Meldungen des Browsers landen beim Server im Scan (Csp::storeReport()).
 *
 * Was der Scanner nicht selbst auslösen kann (Videos nach Klick, Einwilligungen, Formulare, Anmeldung …), merkt er
 * je Seite an. Diese Seiten werden danach aufgelistet und können mit der Testrichtlinie geöffnet und bedient werden.
 */
(function () {
    'use strict';

    const PARALLEL = 2;
    const PAGE_TIMEOUT = 20000;

    // Hinweise: Selektor → Kennung (Text kommt aus data-labels des Containers)
    const INTERACTION = [
        ['video', 'youtube-video, vimeo-video, video-js, media-controller, [data-video], [data-youtube], [data-vimeo], .plyr, lite-youtube, lite-vimeo'],
        ['consent', '[data-consent], [data-cookie-consent], .consent_manager-wrapper, [class*="consent-placeholder"], [class*="cookie-placeholder"]'],
        ['embed', 'iframe[data-src], [data-iframe], [data-embed], [data-map], .leaflet-container, [class*="map-placeholder"]'],
        ['login', 'input[type="password"]'],
    ];

    function $(sel, root) { return (root || document).querySelector(sel); }

    function init(box) {
        const cfg = {
            api: box.dataset.api,
            csrf: box.dataset.csrf,
            base: box.dataset.base.replace(/\/?$/, '/'),
            sitemap: box.dataset.sitemap,
            perSection: parseInt(box.dataset.perSection || '5', 10),
            max: parseInt(box.dataset.max || '300', 10),
            extra: (box.dataset.extra || '').split(/\s+/).filter(Boolean),
            done: box.dataset.done,
        };
        const bar = $('.upk-csp-progress-bar', box);
        const label = $('.upk-csp-progress-label', box);
        const log = $('.upk-csp-progress-log', box);
        const stage = document.createElement('div');
        stage.className = 'upk-csp-stage';
        stage.setAttribute('aria-hidden', 'true');
        document.body.appendChild(stage);

        const say = (text) => { label.textContent = text; };
        const note = (text) => {
            const li = document.createElement('li');
            li.textContent = text;
            log.appendChild(li);
            while (log.children.length > 6) log.removeChild(log.firstChild);
        };

        run().catch((e) => { say(box.dataset.labelError + ' ' + (e && e.message ? e.message : e)); });

        async function run() {
            say(box.dataset.labelCollect);
            const { urls, foreign } = await collect();
            const pages = foreign.map((u) => ({ url: u, status: 0, state: 'other-site', notes: [], detail: '' }));
            let i = 0;
            let next = 0;
            async function worker() {
                while (next < urls.length) {
                    const url = urls[next++];
                    const result = await scanPage(url);
                    pages.push(result);
                    i++;
                    bar.style.width = Math.round(100 * i / urls.length) + '%';
                    say(i + ' / ' + urls.length);
                    note(result.state + ' · ' + url.replace(cfg.base, '/'));
                }
            }
            await Promise.all(Array.from({ length: PARALLEL }, worker));
            say(box.dataset.labelWait);
            // Browser senden Meldungen kurz nach dem Laden – etwas warten, dann Ergebnis speichern
            await new Promise((r) => setTimeout(r, 3000));
            await fetch(cfg.api + '&func=pages&_csrf_token=' + encodeURIComponent(cfg.csrf), {
                method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(pages),
            });
            window.location.href = cfg.done;
        }

        /** Adressen aus Sitemap (auch Sitemap-Index) und eigener Liste; nur dieselbe Domain wird geprüft */
        async function collect() {
            const found = new Set([cfg.base]);
            const foreign = new Set();
            const seenMaps = new Set();
            async function readMap(url, depth) {
                if (depth > 2 || seenMaps.has(url) || seenMaps.size > 30) return;
                seenMaps.add(url);
                let xml;
                try {
                    const res = await fetch(url, { credentials: 'same-origin' });
                    if (!res.ok) return;
                    xml = new DOMParser().parseFromString(await res.text(), 'application/xml');
                } catch (e) { return; }
                const isIndex = xml.getElementsByTagName('sitemapindex').length > 0;
                for (const loc of xml.getElementsByTagName('loc')) {
                    const u = loc.textContent.trim();
                    if (isIndex) {
                        if (sameOrigin(u)) await readMap(u, depth + 1);
                    } else {
                        add(u);
                    }
                }
            }
            function add(u) {
                try {
                    const abs = new URL(u, cfg.base);
                    abs.hash = '';
                    if (abs.origin !== location.origin) { foreign.add(abs.href); return; }
                    found.add(abs.href);
                } catch (e) { /* keine Adresse */ }
            }
            if (cfg.sitemap) await readMap(new URL(cfg.sitemap, cfg.base).href, 0);
            cfg.extra.forEach(add);
            return { urls: sample([...found]), foreign: [...foreign].slice(0, 50) };
        }

        /** Je Bereich (Pfad ohne letztes Stück) höchstens perSection Seiten, insgesamt höchstens max */
        function sample(list) {
            const groups = new Map();
            const out = [];
            for (const u of list) {
                const path = new URL(u).pathname;
                const key = path.replace(/[^/]*$/, '');
                const n = groups.get(key) || 0;
                if (cfg.perSection > 0 && n >= cfg.perSection && !cfg.extra.includes(u)) continue;
                groups.set(key, n + 1);
                out.push(u);
            }
            return out.slice(0, cfg.max);
        }

        function sameOrigin(u) {
            try { return new URL(u, cfg.base).origin === location.origin; } catch (e) { return false; }
        }

        async function scanPage(url) {
            const result = { url: url, status: 0, state: 'ok', notes: [], detail: '' };
            // 1. Kopfzeilen prüfen: erreichbar? HTML? von REDAXO mit Testrichtlinie ausgeliefert?
            let res;
            try {
                res = await fetch(url, { credentials: 'same-origin', redirect: 'follow' });
            } catch (e) {
                return Object.assign(result, { state: 'error', detail: String(e.message || e) });
            }
            result.status = res.status;
            if (res.redirected && !sameOrigin(res.url)) {
                return Object.assign(result, { state: 'other-site', detail: res.url });
            }
            if (!res.ok) {
                return Object.assign(result, { state: [401, 403].includes(res.status) ? 'login' : 'error', detail: 'HTTP ' + res.status });
            }
            const type = res.headers.get('content-type') || '';
            if (!type.includes('html')) {
                return Object.assign(result, { state: 'not-html', detail: type });
            }
            const marker = res.headers.get('x-upkeep-csp');
            if (marker === 'skipped') {
                return Object.assign(result, { state: 'skipped' });
            }
            if (marker !== 'scan') {
                // nicht über REDAXO (z. B. Forum, statische Dateien) oder aus einem Zwischenspeicher
                return Object.assign(result, { state: 'not-covered' });
            }
            // 2. im iframe laden, durchscrollen, Hinweise auf nötige Interaktion sammeln
            const frame = document.createElement('iframe');
            frame.width = 1280;
            frame.height = 900;
            stage.appendChild(frame);
            try {
                await new Promise((resolve, reject) => {
                    const timer = setTimeout(() => reject(new Error('timeout')), PAGE_TIMEOUT);
                    frame.addEventListener('load', () => { clearTimeout(timer); resolve(); }, { once: true });
                    frame.src = url;
                });
                let doc;
                try { doc = frame.contentDocument; } catch (e) { doc = null; }
                if (!doc || doc.location.href === 'about:blank') {
                    return Object.assign(result, { state: 'frame-blocked' });
                }
                const win = frame.contentWindow;
                const height = Math.min(doc.documentElement.scrollHeight, 30000);
                for (let y = 0; y < height; y += 700) {
                    win.scrollTo(0, y);
                    await new Promise((r) => setTimeout(r, 80));
                }
                await new Promise((r) => setTimeout(r, 700));
                for (const [key, sel] of INTERACTION) {
                    if (doc.querySelector(sel)) result.notes.push(key);
                }
                for (const form of doc.querySelectorAll('form')) {
                    const action = form.getAttribute('action');
                    let target;
                    try { target = new URL(action || doc.location.href, doc.location.href); } catch (e) { continue; }
                    if (target.origin !== location.origin) {
                        if (!result.notes.includes('form-external')) result.notes.push('form-external');
                    } else if ((form.method || '').toLowerCase() === 'post' && !result.notes.includes('form')) {
                        result.notes.push('form');
                    }
                }
                if (result.notes.length) result.state = 'interact';
            } catch (e) {
                result.state = 'error';
                result.detail = String(e.message || e);
            } finally {
                frame.remove();
            }
            return result;
        }
    }

    function boot() {
        const box = document.getElementById('upk-csp-scanner');
        if (box && box.dataset.autostart === '1' && !box.dataset.started) {
            box.dataset.started = '1';
            init(box);
        }
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
    // REDAXO lädt Backend-Seiten per PJAX nach
    if (window.jQuery) window.jQuery(document).on('rex:ready', boot);
})();
