/*
 * PK95 DynDNS – the pages of the standalone web interface as Alpine components (loaded before
 * /ui/pk95.js, registered on alpine:init). They are the DynDNS pages of PK95 Core
 * (app/Modules/Dyndns, resources/views/modules/dyndns): same titles, texts, columns and order.
 * The data comes from the app's own API over the session: /ui-api/<route> is /api/<route>
 * (internal/ui). Secrets are write-only: the API answers {"set": true}, a typed value is read
 * from its input (data-secret) only for the save call and never kept in a component.
 */
(() => {
    'use strict';

    // ---- labels (DyndnsPage.php) -----------------------------------------------------------

    const ENTRY_STATES = {
        ok: ['Aktuell', 'green'], pending: ['Ausstehend', 'blue'], retrying: ['Neuer Versuch', 'amber'],
        blocked: ['Angehalten', 'rose'], disabled: ['Ausgeschaltet', 'gray'],
    };
    const BLOCK_REASONS = {
        badauth: 'Der Anbieter hat die Zugangsdaten abgelehnt.',
        nohost: 'Der Anbieter kennt den Namen nicht.',
        notfqdn: 'Der Name ist kein vollständiger Hostname.',
        numhost: 'Zu viele Namen in einer Anfrage.',
        notyours: 'Der Name gehört nicht zu diesem Konto.',
        abuse: 'Der Anbieter hat das Konto wegen zu vieler Anfragen gesperrt.',
        badagent: 'Der Anbieter lehnt das Programm ab.',
        limit: 'Zu viele Aktualisierungen in 24 Stunden.',
        config: 'Die Einstellungen passen nicht zum Eintrag.',
    };
    const ACCOUNT_STATES = { ok: ['In Ordnung', 'green'], auth_failed: ['Anmeldung abgelehnt', 'rose'] };
    const IP_STATES = {
        ok: ['Erkannt', 'green'], unconfirmed: ['Wird bestätigt', 'blue'], failed: ['Nicht ermittelt', 'rose'],
        cgnat: ['CGNAT', 'amber'], off: ['Nicht benutzt', 'gray'],
    };
    const IP_VERSIONS = { ipv4: 'Nur IPv4', ipv6: 'Nur IPv6', both: 'IPv4 und IPv6' };
    const FAMILIES = { ipv4: 'IPv4', ipv6: 'IPv6', ipv6_prefix: 'IPv6-Präfix', both: 'IPv4 und IPv6' };
    const KINDS = { update: 'Aktualisierung', ip_change: 'IP-Wechsel', detect_failed: 'Erkennung fehlgeschlagen' };
    const RESULTS = { ok: ['Erfolgreich', 'green'], error: ['Fehler', 'amber'], blocked: ['Angehalten', 'rose'] };
    const TRIGGERS = { change: 'IP geändert', forced: 'Regelmäßig', manual: 'Von Hand', retry: 'Neuer Versuch' };
    const TONES = {
        green: 'bg-green-100 text-green-800 dark:bg-green-900/60 dark:text-green-100',
        blue: 'bg-cerulean-100 text-cerulean-800 dark:bg-cerulean-900/60 dark:text-cerulean-100',
        amber: 'bg-amber-100 text-amber-900 dark:bg-amber-900/60 dark:text-amber-100',
        rose: 'bg-rose-100 text-rose-800 dark:bg-rose-900/60 dark:text-rose-100',
        gray: 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200',
    };
    const BADGE = 'inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium';

    // Overview.php
    const SOURCE_CODES = {
        ok: 'In Ordnung', timeout: 'Keine Antwort', invalid: 'Keine gültige Adresse', private: 'Private Adresse',
        cgnat: 'CGNAT-Adresse', wrong_family: 'Falsche Adressfamilie', disagree: 'Weicht ab', no_address: 'Keine Adresse',
        network: 'Nicht erreichbar', badauth: 'Anmeldung abgelehnt',
    };
    // where a warning is dealt with
    const WARNING_PAGES = {
        auth_failed: ['/konten', 'Zu den Konten'], blocked: ['/eintraege', 'Zu den Einträgen'], retrying: ['/eintraege', 'Zu den Einträgen'],
        detection_failed: ['/einstellungen', 'Zu den Einstellungen'], sources_disagree: ['/einstellungen', 'Zu den Einstellungen'],
        no_ipv6: ['/einstellungen', 'Zu den Einstellungen'], dns_differs: ['/einstellungen', 'Zu den Einstellungen'],
    };

    // Entries.php
    const ENTRY_FILTERS = [['', 'Alle'], ['ok', 'Aktuell'], ['pending', 'Ausstehend'], ['retrying', 'Neuer Versuch'], ['blocked', 'Angehalten'], ['disabled', 'Ausgeschaltet']];
    const IPV6_MODES = [['host', 'Adresse dieses Containers (LXC)'], ['prefix', 'Präfix + Interface-ID (Gerät hinter dem Router)']];

    // History.php
    const KIND_FILTERS = [['', 'Alle'], ['update', 'Aktualisierungen'], ['ip_change', 'IP-Wechsel'], ['detect_failed', 'Erkennung fehlgeschlagen']];
    const RESULT_FILTERS = [['', 'Alle Ergebnisse'], ['ok', 'Erfolgreich'], ['error', 'Fehler'], ['blocked', 'Angehalten']];
    const HISTORY_PAGE = 50;

    // Settings.php
    const SECTIONS = {
        check: ['check_interval_minutes', 'force_update_days', 'max_updates_per_day', 'dns_verify', 'history_days'],
        ipv4: ['ipv4_sources', 'ipv4_services'],
        ipv6: ['ipv6_sources', 'ipv6_services', 'ipv6_interface'],
        fritzbox: ['fritzbox'],
    };
    const NOTICES = { check: 'Prüfung gespeichert.', ipv4: 'IPv4-Quellen gespeichert.', ipv6: 'IPv6-Einstellungen gespeichert.', fritzbox: 'FRITZ!Box gespeichert.' };
    const INTS = ['check_interval_minutes', 'force_update_days', 'max_updates_per_day', 'history_days'];
    const SOURCES = {
        ipv4: { http: 'Webdienste', fritzbox: 'FRITZ!Box' },
        ipv6: { interface: 'Netzwerkschnittstelle des LXC', http: 'Webdienste', fritzbox: 'FRITZ!Box (nur Präfix)' },
    };
    const FRITZ_MODES = [['igd', 'UPnP (ohne Anmeldung)'], ['tr064', 'TR-064 (mit Anmeldung)']];
    const IFACE_FLAGS = { temporary: 'temporär', deprecated: 'veraltet', tentative: 'vorläufig', stable: 'stabil' };

    // field borders (x-input.text / select / textarea), red with an error
    const FIELD_OK = 'border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500';
    const FIELD_BAD = 'border-red-500 dark:border-red-500 focus:border-red-500 focus:ring-red-500';

    // ---- helpers ------------------------------------------------------------------------------

    const qs = (query) => {
        const p = new URLSearchParams();
        for (const [k, v] of Object.entries(query || {})) if (v !== '' && v !== null && v !== undefined) p.set(k, v);
        const s = p.toString();
        return s ? '?' + s : '';
    };
    const get = (path, query) => window.pk95.api('/ui-api' + path + qs(query));
    const send = (method, path, body) => window.pk95.api('/ui-api' + path, { method, body });
    const notice = (text) => window.pk95.notice('success', text);
    const list = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : []);

    const dateFormat = new Intl.DateTimeFormat('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
    const relative = new Intl.RelativeTimeFormat('de', { numeric: 'always' });

    /** Unix milliseconds → "14.11.2026, 08:14", "–" for 0. */
    const when = (ms) => (ms ? dateFormat.format(new Date(ms)) : '–');

    /** Unix milliseconds → "vor 5 Minuten" / "in 3 Minuten", "–" for 0. */
    const ago = (ms) => {
        if (!ms) return '–';
        const diff = (ms - Date.now()) / 1000;
        const units = [['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
        for (const [unit, sec] of units) {
            if (Math.abs(diff) >= sec || unit === 'second') {
                const n = Math.trunc(diff / sec);
                return relative.format(n === 0 ? (diff < 0 ? -1 : 1) : n, unit);
            }
        }
        return '–';
    };

    /** label and classes of a state badge */
    const badge = (map, state) => {
        const [label, tone] = map[state] || [state ? state : '–', 'gray'];
        return { label, cls: BADGE + ' ' + TONES[tone] };
    };

    /** "http:api.ipify.org" → "Webdienst api.ipify.org", "interface:eth0" → "Schnittstelle eth0" */
    const source = (id) => {
        const s = String(id || '');
        const at = s.indexOf(':');
        const [kind, name] = at < 0 ? [s, ''] : [s.slice(0, at), s.slice(at + 1)];
        return { http: 'Webdienst ' + name, interface: 'Schnittstelle ' + name, fritzbox: 'FRITZ!Box', '': '–' }[kind] ?? s;
    };
    const sourceCode = (code) => SOURCE_CODES[code] ?? (String(code).startsWith('http_') ? 'HTTP ' + code.slice(5) : code);

    const urlParam = (name, allowed) => {
        const v = new URLSearchParams(window.location.search).get(name) ?? '';
        return allowed && !allowed.includes(v) ? '' : v;
    };
    const setUrl = (params) => {
        const u = new URL(window.location.href);
        for (const [k, v] of Object.entries(params)) {
            if (v === '' || v === null || v === undefined) u.searchParams.delete(k);
            else u.searchParams.set(k, v);
        }
        window.history.replaceState(null, '', u);
    };

    // the provider catalog (static per app version), once per page
    let providerCache = null;
    const loadProviders = () => {
        providerCache ??= get('/providers')
            .then((l) => Object.fromEntries(list(l).filter((p) => p.id).map((p) => [String(p.id), p])))
            .catch((e) => { providerCache = null; throw e; });
        return providerCache;
    };

    // dynamic provider fields (DyndnsPage.php)
    const plainFields = (fields) => list(fields).filter((f) => !f.secret && f.key);
    const secretFields = (fields) => list(fields).filter((f) => f.secret && f.key);
    const fieldsToForm = (fields, values = {}) => {
        const form = {};
        for (const f of plainFields(fields)) {
            const v = Object.prototype.hasOwnProperty.call(values || {}, f.key) ? values[f.key] : (f.default ?? null);
            form[f.key] = f.type === 'bool' ? Boolean(v) : (v === null || typeof v === 'object' ? '' : String(v));
        }
        return form;
    };
    const fieldsToApi = (fields, form = {}) => {
        const out = {};
        for (const f of plainFields(fields)) {
            const v = form[f.key];
            if (f.type === 'bool') out[f.key] = Boolean(v);
            else if (f.type === 'int') {
                const t = String(v ?? '').trim();
                out[f.key] = /^-?\d+$/.test(t) ? parseInt(t, 10) : t;
            } else if (f.type === 'text') out[f.key] = String(v ?? '');
            else out[f.key] = String(v ?? '').trim();
        }
        return out;
    };
    /** typed secrets (non-empty) and null for the ones to clear; the others stay unchanged */
    const secretsToApi = (fields, typed = {}, clear = {}) => {
        const out = {};
        for (const f of secretFields(fields)) {
            if (clear[f.key] && !f.required) out[f.key] = null;
            else if (typeof typed[f.key] === 'string' && typed[f.key] !== '') out[f.key] = typed[f.key];
        }
        return out;
    };

    // Entries.php
    const versionsOf = (p) => {
        const allowed = (p && Array.isArray(p.ip_versions) ? p.ip_versions : ['ipv4']).map(String);
        const out = ['ipv4', 'ipv6', 'both'].filter((v) => allowed.includes(v));
        return out.length ? out : ['ipv4'];
    };
    const suffixOf = (p) => String((p && p.hostname_suffix) || '').toLowerCase();
    const withSuffix = (name, suffix) => {
        const n = String(name || '').trim().toLowerCase().replace(/\.+$/, '');
        return suffix === '' || n === '' || n.endsWith(suffix) ? n : n + suffix;
    };
    const withoutSuffix = (host, suffix) => (suffix !== '' && host.endsWith(suffix) ? host.slice(0, -suffix.length) : host);

    /** what every page shares: load error, field errors (keyed by the API's field names), busy actions */
    const page = () => ({
        loaded: false,
        loadError: '',
        errors: {},
        busy: {},
        editing: null,
        when,
        ago,
        err(key) { return this.errors[key] || ''; },
        border(key) { return this.errors[key] ? FIELD_BAD : FIELD_OK; },
        /** 422 → field errors, anything else → a toast */
        failed(e, map = (k) => k) {
            const fields = e && e.status === 422 && e.data && e.data.fields;
            if (fields && Object.keys(fields).length) {
                const out = {};
                for (const [k, v] of Object.entries(fields)) out[map(k)] ??= v;
                this.errors = out;
                return;
            }
            window.pk95.notice('error', e.message);
        },
        /** runs an action once at a time; its errors go to failed() */
        async run(key, fn, map) {
            if (this.busy[key]) return;
            this.busy[key] = true;
            try {
                await fn();
            } catch (e) {
                this.failed(e, map);
            } finally {
                this.busy[key] = false;
            }
        },
        /** reloads every 30 s while the tab is visible and nothing is being edited */
        poll(fn) {
            setInterval(() => { if (!document.hidden && this.editing === null) fn(); }, 30000);
        },
    });

    document.addEventListener('alpine:init', () => {
        const Alpine = window.Alpine;

        // ---- Übersicht ------------------------------------------------------------------------
        Alpine.data('overview', () => ({
            ...page(),
            status: null,
            recent: [],
            providers: {},
            detected: null,
            families: [['ipv4', 'Öffentliche IPv4'], ['ipv6', 'IPv6']],
            init() {
                this.load();
                this.poll(() => this.load());
            },
            async load() {
                try {
                    this.status = await get('/status');
                    this.loadError = '';
                } catch (e) {
                    this.status = null;
                    this.loadError = e.message;
                }
                try {
                    const h = await get('/history', { limit: 8 });
                    this.recent = list(h && h.items);
                } catch (e) { /* the status shows the error */ }
                this.loaded = true;
            },
            detect() {
                return this.run('detect', async () => { this.detected = await send('POST', '/ip/detect'); });
            },
            ip(family) { return (this.status && this.status.ip && this.status.ip[family]) || {}; },
            ipBadge(family) { return badge(IP_STATES, this.ip(family).state || ''); },
            source,
            sourceCode,
            counts() { return (this.status && this.status.entries) || {}; },
            scheduler() { return (this.status && this.status.scheduler) || {}; },
            warnings() { return list(this.status && this.status.warnings); },
            warningLink(code) { return WARNING_PAGES[code] || null; },
            countBadges() {
                const c = this.counts();
                return ['pending', 'retrying', 'blocked', 'disabled'].filter((s) => (c[s] | 0) > 0)
                    .map((s) => ({ state: s, n: c[s] | 0, ...badge(ENTRY_STATES, s) }));
            },
            detectedRows() {
                const rows = [];
                for (const [family, name] of [['ipv4', 'IPv4'], ['ipv6', 'IPv6']]) {
                    for (const src of list(this.detected && this.detected[family] && this.detected[family].sources)) rows.push({ name, ...src });
                }
                return rows;
            },
            resultBadge(r) { return badge(RESULTS, r.result || ''); },
            recentTitle(r) { return r.hostname ? r.hostname : (KINDS[r.kind] || ''); },
        }));

        // ---- Einträge -------------------------------------------------------------------------
        Alpine.data('entries', () => ({
            ...page(),
            entries: [],
            accounts: [],
            providers: {},
            state: urlParam('state', ENTRY_FILTERS.map(([k]) => k)),
            account: urlParam('konto'),
            form: {},
            preview: null, // null: nothing to show; '': no valid interface ID yet or no prefix known
            filters: ENTRY_FILTERS,
            ipv6Modes: IPV6_MODES,
            IP_VERSIONS,
            BLOCK_REASONS,
            init() {
                this.load();
                this.poll(() => this.load());
            },
            async load() {
                try {
                    const [entries, providers, accounts] = await Promise.all([
                        get('/entries', { state: this.state, account_id: this.account }), loadProviders(), get('/accounts'),
                    ]);
                    this.entries = list(entries);
                    this.providers = providers;
                    this.accounts = list(accounts);
                    this.loadError = '';
                } catch (e) {
                    this.loadError = e.message;
                }
                this.loaded = true;
            },
            setState(s) {
                this.state = s;
                setUrl({ state: s });
                this.load();
            },
            setAccount(a) {
                this.account = a;
                setUrl({ konto: a });
                this.load();
            },
            filtered() { return this.state !== '' || this.account !== ''; },
            providerName(id) { return (this.providers[id] && this.providers[id].name) || id; },
            accountName(e) {
                const a = this.accounts.find((x) => x.id === e.account_id);
                return a ? a.name : this.providerName(e.provider || '');
            },
            accountFull(a) {
                const max = (this.providers[a.provider] && this.providers[a.provider].max_entries) | 0;
                return max > 0 && (a.entries | 0) >= max;
            },
            /** accounts that cannot take another entry; the edited entry's own account stays selectable */
            fullAccount(a) {
                const own = this.editing !== null && this.editing !== 'new' ? this.form.account_id : null;
                return this.accountFull(a) && String(a.id) !== own;
            },
            accountOption(a) {
                return `${a.name || ''} (${this.providerName(a.provider || '')})` + (this.fullAccount(a) ? ' – kein weiterer Eintrag möglich' : '');
            },
            stateBadge(e) { return badge(ENTRY_STATES, e.state || ''); },
            targets(e) { return [e.target && e.target.ipv4, e.target && e.target.ipv6].filter(Boolean); },
            versionLine(e) {
                return (IP_VERSIONS[e.ip_version] || '') + (e.ipv6_mode === 'prefix' && e.ip_version !== 'ipv4' ? ', Präfix + Interface-ID' : '');
            },

            // dialog
            formProvider() { return this.providers[this.form.provider] || null; },
            versions() { return versionsOf(this.formProvider()); },
            suffix() { return suffixOf(this.formProvider()); },
            entryFields() { return plainFields(this.formProvider() && this.formProvider().entry_fields); },
            withIpv6() { return this.form.ip_version !== 'ipv4'; },
            prefixMode() { return this.withIpv6() && this.form.ipv6_mode === 'prefix'; },
            chosenFull() {
                const a = this.accounts.find((x) => String(x.id) === this.form.account_id);
                return Boolean(a) && this.fullAccount(a);
            },
            fullText() {
                const p = this.formProvider() || {};
                const max = p.max_entries | 0;
                return `Mit einem ${p.name || ''}-Konto ${max === 1 ? 'ist nur ein Eintrag' : 'sind höchstens ' + max + ' Einträge'} möglich. Bitte ein anderes Konto wählen oder ein eigenes anlegen.`;
            },
            dialogTitle() {
                return this.editing === 'new' ? 'Eintrag anlegen' : 'Eintrag ' + withSuffix(this.form.hostname, this.suffix());
            },
            create() {
                this.errors = {};
                const first = this.accounts.find((a) => !this.accountFull(a)) || this.accounts[0] || null;
                const form = { hostname: '', account_id: '', provider: '', ip_version: 'ipv4', ipv6_mode: 'host', ipv6_iid: '', options: {}, enabled: true };
                if (first) {
                    form.account_id = String(first.id);
                    form.provider = String(first.provider || '');
                    form.options = fieldsToForm(this.providers[form.provider] && this.providers[form.provider].entry_fields, {});
                    form.ip_version = versionsOf(this.providers[form.provider])[0];
                }
                this.form = form;
                this.preview = null;
                this.editing = 'new';
            },
            edit(id) {
                return this.run('edit', async () => {
                    this.errors = {};
                    const e = await get('/entries/' + id);
                    const provider = String(e.provider || '');
                    const p = this.providers[provider] || null;
                    this.form = {
                        hostname: withoutSuffix(String(e.hostname || ''), suffixOf(p)),
                        account_id: String(e.account_id || ''),
                        provider,
                        ip_version: String(e.ip_version || 'ipv4'),
                        ipv6_mode: String(e.ipv6_mode || 'host'),
                        ipv6_iid: String(e.ipv6_iid || ''),
                        options: fieldsToForm(p && p.entry_fields, e.options || {}),
                        enabled: e.enabled !== false,
                    };
                    this.preview = null;
                    this.editing = String(id);
                    this.loadPreview();
                });
            },
            /** another account may mean another provider: other options, IP versions and hostname ending */
            accountChanged(value) {
                this.form.account_id = value;
                const a = this.accounts.find((x) => String(x.id) === value);
                const provider = String((a && a.provider) || '');
                const old = this.form.provider;
                if (provider !== old) {
                    const full = withSuffix(this.form.hostname, suffixOf(this.providers[old]));
                    this.form.hostname = withoutSuffix(full, suffixOf(this.providers[provider]));
                    this.form.provider = provider;
                    this.form.options = fieldsToForm(this.providers[provider] && this.providers[provider].entry_fields, this.form.options);
                }
                const versions = versionsOf(this.providers[provider]);
                if (!versions.includes(this.form.ip_version)) this.form.ip_version = versions[0];
            },
            async loadPreview() {
                const iid = String(this.form.ipv6_iid || '').trim();
                if (!this.prefixMode() || iid === '') {
                    this.preview = null;
                    return;
                }
                try {
                    const d = await get('/interfaces', { iid });
                    this.preview = String((d && d.preview) || '');
                } catch (e) {
                    this.preview = '';
                }
            },
            save() {
                return this.run('save', async () => {
                    this.errors = {};
                    const p = this.formProvider();
                    const f = this.form;
                    const body = { hostname: withSuffix(f.hostname, suffixOf(p)), account_id: parseInt(f.account_id, 10) || 0, ip_version: f.ip_version };
                    if (f.ip_version !== 'ipv4') {
                        body.ipv6_mode = f.ipv6_mode;
                        if (f.ipv6_mode === 'prefix') body.ipv6_iid = String(f.ipv6_iid || '').trim();
                    }
                    body.options = fieldsToApi(p && p.entry_fields, f.options);
                    body.enabled = Boolean(f.enabled);
                    if (this.editing === 'new') {
                        await send('POST', '/entries', body);
                        notice(`Eintrag ${body.hostname} angelegt. Er wird in Kürze aktualisiert.`);
                    } else {
                        await send('PUT', '/entries/' + this.editing, body);
                        notice(`Eintrag ${body.hostname} gespeichert.`);
                    }
                    this.editing = null;
                    await this.load();
                });
            },

            // list actions
            updateNow(e) {
                return this.run('row' + e.id, async () => {
                    await send('POST', `/entries/${e.id}/update`);
                    notice(`${e.hostname} wird jetzt aktualisiert.`);
                    await this.load();
                });
            },
            unblock(e) {
                return this.run('row' + e.id, async () => {
                    await send('POST', `/entries/${e.id}/reset`);
                    notice(`Sperre von ${e.hostname} zurückgesetzt. Der Eintrag wird jetzt aktualisiert.`);
                    await this.load();
                });
            },
            askDelete(e) {
                Alpine.store('confirm').ask({
                    title: 'Eintrag löschen?',
                    text: `PK95 DynDNS hält ${e.hostname} nicht mehr aktuell. Der DNS-Eintrag beim Anbieter bleibt, wie er ist.`,
                    button: 'Löschen',
                    ok: () => this.run('row' + e.id, async () => {
                        await send('DELETE', '/entries/' + e.id);
                        notice(`Eintrag ${e.hostname} gelöscht.`);
                        await this.load();
                    }),
                });
            },
        }));

        // ---- Konten ---------------------------------------------------------------------------
        Alpine.data('accounts', () => ({
            ...page(),
            accounts: [],
            providers: {},
            form: { name: '', provider: '', config: {} },
            original: null, // the stored config of the account being edited
            secret: {}, // secret field → 'input' | 'set' | 'cleared'
            stored: {}, // secret field → a value is stored (the API's {"set": true})
            tested: null, // result of the last test
            init() {
                this.load();
                this.poll(() => this.load());
            },
            async load() {
                try {
                    const [accounts, providers] = await Promise.all([get('/accounts'), loadProviders()]);
                    this.accounts = list(accounts);
                    this.providers = providers;
                    this.loadError = '';
                } catch (e) {
                    this.loadError = e.message;
                }
                this.loaded = true;
            },
            providerList() { return Object.values(this.providers); },
            providerName(id) { return (this.providers[id] && this.providers[id].name) || id; },
            stateBadge(a) { return badge(ACCOUNT_STATES, a.state || ''); },
            canTest(a) { return Boolean(this.providers[a.provider] && this.providers[a.provider].can_test); },
            formProvider() { return this.providers[this.form.provider] || null; },
            fields() { return list(this.formProvider() && this.formProvider().account_fields); },
            plainList() { return plainFields(this.fields()); },
            secretList() { return secretFields(this.fields()); },
            dialogTitle() { return this.editing === 'new' ? 'Konto anlegen' : `Konto „${this.form.name}“`; },
            configToApi() {
                const out = {};
                for (const [k, v] of Object.entries(fieldsToApi(this.fields(), this.form.config))) out[k] = typeof v === 'boolean' ? (v ? 'true' : 'false') : String(v);
                return out;
            },
            create() {
                this.errors = {};
                const provider = Object.keys(this.providers)[0] || '';
                this.form = { name: '', provider, config: fieldsToForm(this.providers[provider] && this.providers[provider].account_fields, {}) };
                this.original = null;
                this.secret = {};
                this.stored = {};
                this.editing = 'new';
            },
            edit(id) {
                return this.run('edit', async () => {
                    this.errors = {};
                    const a = await get('/accounts/' + id);
                    const p = this.providers[a.provider] || null;
                    this.form = { name: String(a.name || ''), provider: String(a.provider || ''), config: fieldsToForm(p && p.account_fields, a.config || {}) };
                    this.original = JSON.stringify(this.configToApi());
                    const state = {};
                    const stored = {};
                    for (const [k, v] of Object.entries(a.secrets || {})) {
                        stored[k] = Boolean(v && v.set);
                        state[k] = stored[k] ? 'set' : 'input';
                    }
                    this.secret = state;
                    this.stored = stored;
                    this.editing = String(id);
                });
            },
            /** a new account: another provider has other fields */
            providerChanged(value) {
                this.form.provider = value;
                this.form.config = fieldsToForm(this.providers[value] && this.providers[value].account_fields, {});
                this.secret = {};
                this.stored = {};
                this.errors = {};
            },
            secretState(key) { return this.secret[key] || 'input'; },
            changeSecret(key) { this.secret[key] = 'input'; },
            clearSecret(key) { this.secret[key] = 'cleared'; },
            keepSecret(key) {
                this.secret[key] = 'set';
                delete this.errors['secrets.' + key];
            },
            /** typed: the filled write-only inputs of the dialog (modal.secrets()), used for this call only */
            save(typed) {
                return this.run('save', async () => {
                    this.errors = {};
                    const isNew = this.editing === 'new';
                    const clear = {};
                    if (!isNew) for (const [k, v] of Object.entries(this.secret)) clear[k] = v === 'cleared';
                    const config = this.configToApi();
                    const body = { name: String(this.form.name || '').trim(), config, secrets: secretsToApi(this.fields(), typed || {}, clear) };
                    if (!isNew && JSON.stringify(config) === this.original) delete body.config;
                    if (isNew) {
                        await send('POST', '/accounts', { name: body.name, provider: this.form.provider, config: body.config, secrets: body.secrets });
                        notice(`Konto „${body.name}“ angelegt.`);
                    } else {
                        await send('PUT', '/accounts/' + this.editing, body);
                        notice(`Konto „${body.name}“ gespeichert.`);
                    }
                    this.editing = null;
                    this.secret = {};
                    await this.load();
                });
            },
            test(a) {
                return this.run('test' + a.id, async () => {
                    const r = await send('POST', `/accounts/${a.id}/test`);
                    this.tested = { account: a.name || '', ok: typeof r.ok === 'boolean' ? r.ok : null, message: String(r.message || '') };
                });
            },
            testTitle() {
                const t = this.tested;
                return `Verbindung „${t.account}“: ` + (t.ok === true ? 'in Ordnung' : t.ok === false ? 'abgelehnt' : 'nicht prüfbar');
            },
            askDelete(a) {
                const n = a.entries | 0;
                Alpine.store('confirm').ask({
                    title: 'Konto löschen?',
                    text: `Das Konto „${a.name || ''}“ und seine Zugangsdaten werden gelöscht.` +
                        (n > 0 ? ` Es wird noch von ${n === 1 ? 'einem Eintrag' : n + ' Einträgen'} verwendet.` : ''),
                    button: 'Löschen',
                    ok: () => this.run('row' + a.id, async () => {
                        await send('DELETE', '/accounts/' + a.id);
                        notice(`Konto „${a.name || ''}“ gelöscht.`);
                        await this.load();
                    }),
                });
            },
        }));

        // ---- Verlauf --------------------------------------------------------------------------
        Alpine.data('history', () => ({
            ...page(),
            rows: [],
            nextBefore: 0,
            entries: [],
            providers: {},
            kind: urlParam('art', KIND_FILTERS.map(([k]) => k)),
            result: urlParam('ergebnis', RESULT_FILTERS.map(([k]) => k)),
            entry: /^\d+$/.test(urlParam('eintrag')) ? urlParam('eintrag') : '',
            kindFilters: KIND_FILTERS,
            resultFilters: RESULT_FILTERS,
            init() {
                this.reload();
                get('/entries').then((l) => { this.entries = list(l); }).catch(() => {});
                loadProviders().then((p) => { this.providers = p; }).catch(() => {});
            },
            query() { return { limit: HISTORY_PAGE, entry_id: this.entry, kind: this.kind, result: this.result }; },
            filtered() { return this.kind !== '' || this.result !== '' || this.entry !== ''; },
            /** the newest page again (filters changed, „Aktualisieren“) */
            reload() {
                setUrl({ art: this.kind, ergebnis: this.result, eintrag: this.entry });
                return this.run('reload', async () => {
                    try {
                        const d = await get('/history', this.query());
                        this.rows = list(d && d.items);
                        this.nextBefore = (d && d.next_before) | 0;
                        this.loadError = '';
                    } catch (e) {
                        this.rows = [];
                        this.nextBefore = 0;
                        this.loadError = e.message;
                    }
                    this.loaded = true;
                });
            },
            more() {
                if (this.nextBefore <= 0) return undefined;
                return this.run('more', async () => {
                    const d = await get('/history', { ...this.query(), before: this.nextBefore });
                    this.rows = [...this.rows, ...list(d && d.items)];
                    this.nextBefore = (d && d.next_before) | 0;
                });
            },
            setKind(k) {
                this.kind = k;
                this.reload();
            },
            resetFilters() {
                this.kind = '';
                this.result = '';
                this.entry = '';
                this.reload();
            },
            askClear() {
                Alpine.store('confirm').ask({
                    title: 'Verlauf löschen?',
                    text: 'Alle Einträge des Verlaufs werden gelöscht. Die DNS-Einträge selbst bleiben unverändert.',
                    button: 'Löschen',
                    ok: () => this.run('clear', async () => {
                        await send('DELETE', '/history');
                        this.rows = [];
                        this.nextBefore = 0;
                        notice('Verlauf gelöscht.');
                    }),
                });
            },
            resultBadge(r) { return badge(RESULTS, r.result || ''); },
            kindLabel(r) { return KINDS[r.kind] || r.kind || ''; },
            meta(r) {
                let s = FAMILIES[r.family] || r.family || '';
                if (r.provider) s += ' · ' + ((this.providers[r.provider] && this.providers[r.provider].name) || r.provider);
                if (r.trigger) s += ' · ' + (TRIGGERS[r.trigger] || r.trigger);
                return s;
            },
        }));

        // ---- Einstellungen --------------------------------------------------------------------
        Alpine.data('settings', () => ({
            ...page(),
            s: {}, // form values; services as text (one per line), sources as ordered lists
            interfaces: null,
            password: 'set', // the FRITZ!Box password: 'set' | 'input' | 'cleared'
            fritzResult: null,
            fritzModes: FRITZ_MODES,
            init() { this.retry(); },
            /** reads the settings (again after a failed first load: „Erneut versuchen“) */
            async retry() {
                try {
                    this.s = toForm(await get('/settings'));
                    this.password = this.s.fritzbox.password_set ? 'set' : 'input';
                    this.loadError = '';
                    this.loaded = true;
                    this.loadInterfaces();
                } catch (e) {
                    this.loadError = e.message;
                }
            },
            async loadInterfaces() {
                try { this.interfaces = await get('/interfaces'); } catch (e) { this.interfaces = null; }
            },
            /** each section PUTs only its own keys (the API takes a partial object) */
            save(section, typed = {}) {
                if (!this.loaded || !SECTIONS[section]) return undefined;
                const keys = SECTIONS[section];
                return this.run('save-' + section, async () => {
                    const kept = {};
                    for (const [k, v] of Object.entries(this.errors)) if (!keys.includes(k.split('.')[0])) kept[k] = v;
                    this.errors = kept;
                    const all = toApi(this.s);
                    const body = Object.fromEntries(keys.map((k) => [k, all[k]]));
                    if (section === 'fritzbox') {
                        if (this.password === 'cleared') body.fritzbox.password = null;
                        else if (typeof typed.password === 'string' && typed.password !== '') body.fritzbox.password = typed.password;
                    }
                    const saved = toForm(await send('PUT', '/settings', body));
                    // only this section: unsaved input elsewhere stays
                    for (const k of keys) this.s[k] = saved[k];
                    if (section === 'fritzbox') this.password = this.s.fritzbox.password_set ? 'set' : 'input';
                    if (section === 'ipv6') this.loadInterfaces();
                    notice(NOTICES[section]);
                }, (k) => k.replace(/^(ipv[46]_(?:services|sources))\.\d+$/, '$1'));
            },
            sourceRows(family) {
                const active = this.s[family + '_sources'] || [];
                const all = Object.keys(SOURCES[family]);
                return [...active.filter((id) => all.includes(id)), ...all.filter((id) => !active.includes(id))]
                    .map((id) => ({ id, label: SOURCES[family][id], pos: active.indexOf(id), count: active.length }));
            },
            toggleSource(family, id) {
                const key = family + '_sources';
                const l = this.s[key] || [];
                this.s[key] = l.includes(id) ? l.filter((x) => x !== id) : [...l, id];
            },
            moveSource(family, id, step) {
                const key = family + '_sources';
                const l = [...(this.s[key] || [])];
                const at = l.indexOf(id);
                const to = at + (step < 0 ? -1 : 1);
                if (at < 0 || to < 0 || to >= l.length) return;
                [l[at], l[to]] = [l[to], l[at]];
                this.s[key] = l;
            },
            testFritzbox() {
                this.fritzResult = null;
                return this.run('fritz-test', async () => {
                    const r = await send('POST', '/settings/fritzbox/test');
                    this.fritzResult = { ok: Boolean(r.ok), ipv4: String(r.ipv4 || ''), ipv6_prefix: String(r.ipv6_prefix || ''), message: String(r.message || '') };
                });
            },
            defaultIface() { return String((this.interfaces && this.interfaces.default_ipv6_interface) || ''); },
            ifaceList() { return list(this.interfaces && this.interfaces.interfaces); },
            ifaceMissing() {
                const name = this.s.ipv6_interface || '';
                return name !== '' && !this.ifaceList().some((i) => i.name === name);
            },
            shownAddresses() {
                const name = this.s.ipv6_interface || this.defaultIface();
                const i = this.ifaceList().find((x) => x.name === name);
                return i ? list(i.ipv6) : [];
            },
            addressNote(a) {
                if (a.usable) return '';
                const flags = (a.flags || []).map((f) => IFACE_FLAGS[f] || f);
                return '(nicht genutzt' + (flags.length ? ': ' + flags.join(', ') : '') + ')';
            },
        }));
    });

    // Settings.php toForm / toApi
    function toForm(v) {
        const form = {};
        for (const k of INTS) if (k in v) form[k] = String(v[k]);
        if ('dns_verify' in v) form.dns_verify = Boolean(v.dns_verify);
        for (const family of ['ipv4', 'ipv6']) {
            if (family + '_sources' in v) form[family + '_sources'] = (v[family + '_sources'] || []).map(String);
            if (family + '_services' in v) form[family + '_services'] = (v[family + '_services'] || []).map(String).join('\n');
        }
        if ('ipv6_interface' in v) form.ipv6_interface = String(v.ipv6_interface || '');
        const f = v.fritzbox && typeof v.fritzbox === 'object' ? v.fritzbox : {};
        form.fritzbox = {
            url: String(f.url || ''), mode: String(f.mode || 'igd'), username: String(f.username || ''),
            // write-only: only whether one is stored
            password_set: Boolean(f.password && f.password.set),
        };
        return form;
    }

    function toApi(s) {
        const body = {};
        for (const k of INTS) {
            const t = String(s[k] ?? '').trim();
            body[k] = /^-?\d+$/.test(t) ? parseInt(t, 10) : t;
        }
        body.dns_verify = Boolean(s.dns_verify);
        for (const family of ['ipv4', 'ipv6']) {
            body[family + '_sources'] = [...(s[family + '_sources'] || [])];
            body[family + '_services'] = String(s[family + '_services'] || '').split(/[\r\n]+/).map((l) => l.trim()).filter((l) => l !== '');
        }
        body.ipv6_interface = String(s.ipv6_interface || '');
        const f = s.fritzbox || {};
        body.fritzbox = { url: String(f.url || '').trim(), mode: String(f.mode || 'igd'), username: String(f.username || '').trim() };
        return body;
    }
})();
