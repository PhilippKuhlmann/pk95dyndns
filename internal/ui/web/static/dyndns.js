// PK95 DynDNS: what only DynDNS does, in plain JS on top of pk95-ui.js (PK95 Design), which brings
// dialogs, confirm, toast, tables, dropdowns, stored secrets and the connection notice. The pages
// render on the server from the API; actions call /ui-api/* (= /api/*) with the session cookie and
// the CSRF token, then reload the page part [data-page] (swap) and show a message. Stored secrets
// are write-only: the API answers {"set": true}; a typed value is read from its field only for
// the save call.
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const ui = () => window.pk95ui;
    const toast = (kind, text) => ui().toast(kind, text);
    const int = (v) => (/^-?\d+$/.test(String(v).trim()) ? parseInt(String(v).trim(), 10) : String(v).trim());
    const lines = (text) => String(text || '').split(/[\r\n]+/).map((l) => l.trim()).filter((l) => l !== '');

    // ------------------------------------------------------------------ the API

    class ApiError extends Error {
        constructor(status, message, data) {
            super(message);
            this.status = status;
            this.data = data;
        }
    }

    const csrf = () => $('meta[name="csrf-token"]')?.content || $('input[name="csrf_token"]')?.value || '';

    // api: JSON in and out. Without a connection the design's notice appears; an expired
    // session (401) goes to the login, or with unsaved input shows a notice (loggedOut). Signed in
    // again in another tab, a refused write fetches the new CSRF token and is sent once more.
    async function api(path, { method = 'GET', body, again = false } = {}) {
        const headers = { Accept: 'application/json', 'X-CSRF-Token': csrf() };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        let res;
        try {
            res = await fetch(path, { method, credentials: 'same-origin', headers, body: body === undefined ? undefined : JSON.stringify(body) });
        } catch {
            ui().checkConnection();
            throw new ApiError(0, 'PK95 DynDNS ist gerade nicht erreichbar. Deine Eingaben bleiben stehen.');
        }
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch { data = text; }
        if (res.status === 401 && !path.startsWith('/login')) loggedOut();
        if (res.status === 403 && method !== 'GET' && !again && !path.startsWith('/login') && await freshToken()) {
            return api(path, { method, body, again: true });
        }
        if (res.status >= 502) ui().checkConnection();
        if (res.ok) $('[data-logged-out]')?.remove();
        if (!res.ok) throw new ApiError(res.status, (data && typeof data === 'object' && (data.error || data.message)) || 'Fehler ' + res.status + '.', data);
        return data;
    }

    // ------------------------------------------------------------------ unsaved changes

    // the forms of a page that note their unsaved changes (the dialogs have pk95-ui's own)
    const formKinds = ['data-settings-form', 'data-passkey-add', 'data-passkey-confirm'];
    function formKey(form) {
        const kind = formKinds.find((k) => form.hasAttribute(k));
        if (!kind) return null;
        const v = form.getAttribute(kind);
        return '[' + kind + (v ? '="' + v + '"' : '') + ']';
    }
    for (const name of ['input', 'change']) {
        document.addEventListener(name, (e) => {
            const form = e.target.closest?.('[data-page] form');
            if (form && formKey(form)) form.dataset.dirty = '1';
        });
    }
    const saved = (form) => { delete form.dataset.dirty; };
    const unsaved = () => !!document.querySelector('[data-page] form[data-dirty], dialog[open][data-dirty]');

    // loggedOut: the session is gone (a restart, idle too long). With unsaved input the page stays
    // and says so, the login opens beside it; otherwise straight to the login.
    function loggedOut() {
        if (!unsaved()) {
            location.href = '/login';
            return;
        }
        if ($('[data-logged-out]')) return;
        const note = document.createElement('div');
        note.className = 'pk-note pk-note--red';
        note.setAttribute('role', 'alert');
        note.dataset.loggedOut = '';
        note.innerHTML = '<div><b>Du bist abgemeldet</b>Kopiere deine Eingaben und melde dich neu an.</div>' +
            '<a class="pk-btn pk-btn--plain pk-btn--small" href="/login" target="_blank" rel="noopener">Neu anmelden</a>';
        ($('dialog[open] .pk-dialog__body') || $('[data-page]'))?.prepend(note);
    }

    // freshToken: the CSRF token of the current session (after signing in again in another tab);
    // true when it changed.
    async function freshToken() {
        try {
            const res = await fetch(location.pathname, { credentials: 'same-origin', headers: { Accept: 'text/html' } });
            if (!res.ok || res.redirected) return false;
            const token = new DOMParser().parseFromString(await res.text(), 'text/html').querySelector('meta[name="csrf-token"]')?.content;
            const meta = $('meta[name="csrf-token"]');
            if (!token || !meta || token === meta.content) return false;
            meta.content = token;
            $$('input[name="csrf_token"]').forEach((i) => { i.value = token; });
            return true;
        } catch {
            return false;
        }
    }

    // busy: the button turns busy while fn runs (site/bausteine/knoepfe.html → Beschäftigt).
    async function busy(button, fn) {
        if (button?.disabled) return undefined;
        button?.setAttribute('aria-busy', 'true');
        if (button) button.disabled = true;
        try {
            return await fn();
        } finally {
            button?.removeAttribute('aria-busy');
            if (button) button.disabled = false;
        }
    }

    // ------------------------------------------------------------------ field errors

    const sprite = () => ($('svg.pk-icon use')?.getAttribute('href') || '/ui/icons.svg').split('#')[0];
    const icon = (name) => '<svg class="pk-icon" aria-hidden="true"><use href="' + sprite() + '#' + name + '"/></svg>';
    let errorIDs = 0;

    function clearErrors(form) {
        $$('[data-error]', form).forEach((slot) => { slot.hidden = true; slot.textContent = ''; });
        $$('[aria-invalid="true"]', form).forEach((c) => c.removeAttribute('aria-invalid'));
        const general = $('[data-general]', form);
        if (general) general.hidden = true;
    }

    // fieldError: the message under the field (site/bausteine/formulare.html); false without a slot
    function fieldError(form, key, msg) {
        const slot = form.querySelector('[data-error="' + CSS.escape(key) + '"]');
        if (!slot) return false;
        slot.id ||= 'dd-error-' + ++errorIDs;
        slot.innerHTML = icon('warn');
        slot.append(' ' + msg);
        slot.hidden = false;
        const control = form.querySelector('[name="' + CSS.escape(key) + '"]:not([disabled])');
        if (control) {
            control.setAttribute('aria-invalid', 'true');
            control.setAttribute('aria-describedby', slot.id);
        }
        return true;
    }

    // fail: field errors of a 422 at their fields; everything else in the form's general note
    // (dialogs) or as a message
    function fail(e, form, map = (k) => k) {
        const fields = e?.status === 422 && e.data && typeof e.data === 'object' ? e.data.fields : null;
        if (form && fields && Object.keys(fields).length > 0) {
            let shown = false;
            for (const [k, v] of Object.entries(fields)) shown = fieldError(form, map(k), v) || shown;
            if (shown) return;
        }
        const general = form && $('[data-general]', form);
        if (general) {
            general.firstElementChild.textContent = e?.message || 'PK95 DynDNS antwortet nicht.';
            general.hidden = false;
            return;
        }
        toast('error', e?.message || 'PK95 DynDNS antwortet nicht.');
    }

    document.addEventListener('input', (e) => {
        const control = e.target;
        if (!(control instanceof Element) || control.getAttribute('aria-invalid') !== 'true') return;
        const slot = control.form?.querySelector('[data-error="' + CSS.escape(control.name) + '"]');
        if (slot) { slot.hidden = true; control.removeAttribute('aria-invalid'); }
    });

    // ------------------------------------------------------------------ swap and live refresh

    let loading = null;
    let refreshTimer = null;

    // swap: loads url and replaces [data-page]; the focused field keeps its focus and caret,
    // sorted tables keep their order, unsaved forms move into the new page as they are.
    async function swap(url) {
        const target = url || location.pathname + location.search;
        loading?.abort();
        const ctl = new AbortController();
        loading = ctl;
        let res;
        try {
            res = await fetch(target, { credentials: 'same-origin', headers: { Accept: 'text/html' }, signal: ctl.signal });
        } catch (e) {
            if (e.name !== 'AbortError') ui().checkConnection();
            return;
        } finally {
            if (loading === ctl) loading = null;
        }
        if (res.redirected && new URL(res.url).pathname === '/login') {
            loggedOut();
            return;
        }
        if (res.status >= 500) ui().checkConnection();
        if (!res.ok) return;
        const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
        const next = doc.querySelector('[data-page]');
        const now = document.querySelector('[data-page]');
        if (!next || !now) return;
        const sorted = $$('table[id] th[aria-sort]', now).map((th) => [th.closest('table').id, th.cellIndex, th.getAttribute('aria-sort')]);
        const search = $$('[data-pk-filter]', now).map((i) => [i.dataset.pkFilter, i.value]).filter(([, v]) => v !== '');
        const active = document.activeElement;
        const id = active && now.contains(active) ? active.id : '';
        const sel = id && 'selectionStart' in active ? [active.selectionStart, active.selectionEnd] : null;
        const keep = $$('form[data-dirty]', now).map((f) => [formKey(f), f]).filter(([k]) => k);
        document.title = doc.title;
        now.replaceWith(document.adoptNode(next));
        for (const [key, form] of keep) $(key, next)?.replaceWith(form);
        for (const [table, index, dir] of sorted) {
            const t = document.getElementById(table);
            if (t && t.tHead?.rows[0]?.cells[index]) ui().sort(t, index, dir);
        }
        for (const [table, value] of search) {
            const input = $('[data-pk-filter="' + CSS.escape(table) + '"]', next);
            if (input) {
                input.value = value;
                input.dispatchEvent(new Event('input', { bubbles: true }));
            }
        }
        if (id) {
            const el = document.getElementById(id);
            if (el) {
                el.focus();
                if (sel) try { el.setSelectionRange(...sel); } catch { /* not a text field */ }
            }
        }
        startPage();
        scheduleRefresh();
    }

    // pageBusy: a dialog, the open source answers, unsaved input, a hidden tab or a focused field:
    // the page is not replaced by itself now.
    function pageBusy() {
        if (document.hidden || document.querySelector('dialog[open]') || unsaved() || $('[data-detected]:not([hidden])')) return true;
        const a = document.activeElement;
        return !!(a && a.closest('[data-page]') && a.matches('input, select, textarea, .pk-combo *'));
    }

    // scheduleRefresh: every data-refresh seconds of the page (0 or none: never)
    function scheduleRefresh() {
        clearTimeout(refreshTimer);
        const seconds = Number(document.querySelector('[data-page]')?.dataset.refresh || 0);
        if (seconds <= 0) return;
        refreshTimer = setTimeout(() => (pageBusy() ? scheduleRefresh() : swap()), seconds * 1000);
    }

    document.addEventListener('pk-online', () => { if (!pageBusy()) swap(); });
    window.addEventListener('popstate', () => swap());

    // the filters: one query parameter each, in the address of the page, then swap
    function setFilter(param, value) {
        const u = new URL(location.href);
        if (value) u.searchParams.set(param, value); else u.searchParams.delete(param);
        u.searchParams.delete('vor');
        history.pushState(null, '', u);
        swap(u.pathname + u.search);
    }

    // ------------------------------------------------------------------ the fields of a provider

    // fieldsHTML: the plain (non-secret) fields of a provider (GET /api/providers): prefix is the
    // API's key ("options" or "config"); type string | url | int | bool | select | text | regex.
    function providerFields(box, fields, prefix, values, idPrefix) {
        box.replaceChildren();
        for (const f of fields) {
            const name = prefix + '.' + f.key;
            const id = idPrefix + '-' + f.key;
            const has = Object.prototype.hasOwnProperty.call(values || {}, f.key);
            const value = has ? values[f.key] : (f.default ?? '');
            const field = document.createElement('div');
            field.className = 'pk-field' + (f.type === 'bool' || f.type === 'text' ? ' pk-form__wide' : '');
            if (f.type === 'bool') {
                const label = document.createElement('label');
                label.className = 'pk-check';
                label.innerHTML = '<input type="checkbox"><span></span>';
                const input = label.firstElementChild;
                input.name = name;
                input.checked = value === true || value === 'true';
                label.lastElementChild.textContent = f.label || f.key;
                if (f.help) {
                    const small = document.createElement('small');
                    small.textContent = f.help;
                    label.lastElementChild.append(small);
                }
                field.append(label);
            } else {
                const label = document.createElement('label');
                label.className = 'pk-label' + (f.required ? ' pk-label--required' : '');
                label.htmlFor = id;
                label.textContent = f.label || f.key;
                let input;
                if (f.type === 'select') {
                    input = document.createElement('select');
                    for (const o of f.options || []) input.append(new Option(o.label || o.value, o.value));
                } else if (f.type === 'text') {
                    input = document.createElement('textarea');
                    input.rows = 3;
                    input.spellcheck = false;
                } else {
                    input = document.createElement('input');
                    input.type = f.type === 'int' ? 'number' : f.type === 'url' ? 'url' : 'text';
                    if (f.type === 'int') {
                        if (f.min !== undefined) input.min = f.min;
                        if (f.max !== undefined) input.max = f.max;
                    } else {
                        input.autocomplete = 'off';
                        input.spellcheck = false;
                    }
                }
                input.className = 'pk-input' + (f.type === 'regex' || f.type === 'url' ? ' pk-mono' : '');
                input.id = id;
                input.name = name;
                if (f.required) input.required = true;
                if (f.placeholder) input.placeholder = f.placeholder;
                input.value = value === null || typeof value === 'object' ? '' : String(value);
                field.append(label, input);
                if (f.help) {
                    const help = document.createElement('span');
                    help.className = 'pk-help';
                    help.textContent = f.help;
                    field.append(help);
                }
            }
            const err = document.createElement('span');
            err.className = 'pk-error';
            err.dataset.error = name;
            err.hidden = true;
            field.append(err);
            box.append(field);
        }
    }

    // readFields: the values of the provider fields in the API's types
    function readFields(form, fields, prefix, asStrings) {
        const out = {};
        for (const f of fields) {
            const el = form.elements[prefix + '.' + f.key];
            if (!el) continue;
            let v;
            if (f.type === 'bool') v = el.checked;
            else if (f.type === 'int') v = int(el.value);
            else if (f.type === 'text') v = String(el.value ?? '');
            else v = String(el.value ?? '').trim();
            out[f.key] = asStrings ? (typeof v === 'boolean' ? (v ? 'true' : 'false') : String(v)) : v;
        }
        return out;
    }

    // setValue: a value set by the script; pk-sync updates the design's dropdown around a select
    const setValue = (el, v) => { el.value = v; el.dispatchEvent(new Event('pk-sync')); };

    const plainFields = (fields) => (fields || []).filter((f) => !f.secret && f.key);
    const secretFields = (fields) => (fields || []).filter((f) => f.secret && f.key);

    // ------------------------------------------------------------------ Einträge (Entries.php)

    const ipVersions = { ipv4: 'Nur IPv4', ipv6: 'Nur IPv6', both: 'IPv4 und IPv6' };
    const entry = { id: null, accountId: '' };
    const entryDialog = () => document.getElementById('entry-dialog');
    const entryForm = () => $('[data-entry-form]', entryDialog());
    const data = (d, key) => JSON.parse(d?.dataset[key] || '[]') || [];
    const providerOf = (d, id) => data(d, 'providers').find((p) => p.id === id) || null;
    const accountOf = (d, id) => data(d, 'accounts').find((a) => String(a.id) === String(id)) || null;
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
    const accountFull = (d, a) => {
        const max = (providerOf(d, a.provider)?.max_entries) | 0;
        return max > 0 && (a.entries | 0) >= max;
    };

    function entryProvider(form) {
        const d = entryDialog();
        return providerOf(d, accountOf(d, form.elements.account_id.value)?.provider);
    }

    // updateEntry: what the dialog shows for the chosen account, address families and IPv6 mode
    function updateEntry(form) {
        const p = entryProvider(form);
        const suffix = suffixOf(p);
        const tag = $('[data-suffix]', form);
        tag.textContent = suffix;
        tag.hidden = suffix === '';
        form.elements.hostname.placeholder = suffix ? 'home' : 'home.example.com';
        $('[data-host-help]', form).textContent = suffix ? 'Nur der Name vor ' + suffix + '.' : 'Der vollständige Name, z. B. home.example.com.';
        $('[data-provider-name]', form).textContent = p ? 'Anbieter: ' + p.name : '';
        const d = entryDialog();
        const a = accountOf(d, form.elements.account_id.value);
        const full = $('[data-account-full]', form);
        full.hidden = !(a && accountFull(d, a) && String(a.id) !== entry.accountId);
        if (!full.hidden) {
            const max = p?.max_entries | 0;
            full.textContent = 'Mit einem ' + (p?.name || '') + '-Konto ' + (max === 1 ? 'ist nur ein Eintrag' : 'sind höchstens ' + max + ' Einträge') +
                ' möglich. Bitte ein anderes Konto wählen oder ein eigenes anlegen.';
        }
        const version = form.elements.ip_version;
        const current = version.value;
        const versions = versionsOf(p);
        version.replaceChildren(...versions.map((v) => new Option(ipVersions[v], v)));
        setValue(version, versions.includes(current) ? current : versions[0]);
        const v6 = version.value !== 'ipv4';
        $('[data-with-ipv6]', form).hidden = !v6;
        const prefix = v6 && form.elements.ipv6_mode.value === 'prefix';
        $('[data-prefix-mode]', form).hidden = !prefix;
        if (!prefix) $('[data-iid-preview]', form).hidden = true;
    }

    function fillAccounts(form, selected) {
        const d = entryDialog();
        const select = form.elements.account_id;
        select.replaceChildren(...data(d, 'accounts').map((a) => {
            const full = accountFull(d, a) && String(a.id) !== entry.accountId;
            const o = new Option((a.name || '') + ' (' + (providerOf(d, a.provider)?.name || a.provider) + ')' + (full ? ' – kein weiterer Eintrag möglich' : ''), String(a.id));
            o.disabled = full;
            return o;
        }));
        setValue(select, String(selected));
    }

    let previewTimer = null;
    function preview(form) {
        clearTimeout(previewTimer);
        const out = $('[data-iid-preview]', form);
        const iid = form.elements.ipv6_iid.value.trim();
        if (iid === '' || $('[data-prefix-mode]', form).hidden) { out.hidden = true; return; }
        previewTimer = setTimeout(async () => {
            let text = 'Keine Vorschau: Die Interface-ID ist (noch) ungültig, oder es ist noch kein IPv6-Präfix bekannt.';
            try {
                const r = await api('/ui-api/interfaces?' + new URLSearchParams({ iid }));
                if (r?.preview) text = 'Mit dem aktuellen Präfix: ' + r.preview;
            } catch { /* the hint stays */ }
            out.textContent = text;
            out.hidden = false;
        }, 400);
    }

    function openEntry(form, title, submit) {
        clearErrors(form);
        $('#entry-dialog-title').textContent = title;
        $('[data-save]', form).textContent = submit;
        updateEntry(form);
        lastProvider = entryProvider(form);
        const d = entryDialog();
        delete d.dataset.dirty;
        d.showModal();
        form.elements.hostname.focus();
    }

    function createEntry() {
        const d = entryDialog();
        if (!d) return;
        const form = entryForm();
        form.reset();
        entry.id = null;
        entry.accountId = '';
        const accounts = data(d, 'accounts');
        const first = accounts.find((a) => !accountFull(d, a)) || accounts[0];
        fillAccounts(form, first ? first.id : '');
        setValue(form.elements.ip_version, versionsOf(providerOf(d, first?.provider))[0]);
        setValue(form.elements.ipv6_mode, 'host');
        form.elements.enabled.checked = true;
        providerFields($('[data-provider-fields]', form), plainFields(providerOf(d, first?.provider)?.entry_fields), 'options', {}, 'en-opt');
        openEntry(form, 'Eintrag anlegen', 'Anlegen');
    }

    async function editEntry(id) {
        let e;
        try { e = await api('/ui-api/entries/' + id); } catch (x) { fail(x); return; }
        const d = entryDialog();
        const form = entryForm();
        form.reset();
        entry.id = id;
        entry.accountId = String(e.account_id || '');
        fillAccounts(form, e.account_id);
        const p = providerOf(d, e.provider);
        form.elements.hostname.value = withoutSuffix(String(e.hostname || ''), suffixOf(p));
        updateEntry(form);
        setValue(form.elements.ip_version, String(e.ip_version || 'ipv4'));
        setValue(form.elements.ipv6_mode, String(e.ipv6_mode || 'host'));
        form.elements.ipv6_iid.value = String(e.ipv6_iid || '');
        form.elements.enabled.checked = e.enabled !== false;
        providerFields($('[data-provider-fields]', form), plainFields(p?.entry_fields), 'options', e.options || {}, 'en-opt');
        openEntry(form, 'Eintrag ' + withSuffix(form.elements.hostname.value, suffixOf(p)), 'Speichern');
        preview(form);
    }

    // another account may mean another provider: other options, IP versions and hostname ending
    let lastProvider = null; // the provider before an account change, set when the dialog opens
    function accountChanged(form) {
        const p = entryProvider(form);
        if (p?.id !== lastProvider?.id) {
            const full = withSuffix(form.elements.hostname.value, suffixOf(lastProvider));
            form.elements.hostname.value = withoutSuffix(full, suffixOf(p));
            const keep = readFields(form, plainFields(lastProvider?.entry_fields), 'options', false);
            providerFields($('[data-provider-fields]', form), plainFields(p?.entry_fields), 'options', keep, 'en-opt');
        }
        lastProvider = p;
        updateEntry(form);
    }

    async function saveEntry(form, button) {
        clearErrors(form);
        const p = entryProvider(form);
        const f = form.elements;
        const body = { hostname: withSuffix(f.hostname.value, suffixOf(p)), account_id: parseInt(f.account_id.value, 10) || 0, ip_version: f.ip_version.value };
        if (body.ip_version !== 'ipv4') {
            body.ipv6_mode = f.ipv6_mode.value;
            if (body.ipv6_mode === 'prefix') body.ipv6_iid = f.ipv6_iid.value.trim();
        }
        body.options = readFields(form, plainFields(p?.entry_fields), 'options', false);
        body.enabled = f.enabled.checked;
        await busy(button, async () => {
            try {
                if (entry.id === null) {
                    await api('/ui-api/entries', { method: 'POST', body });
                    toast('success', 'Eintrag ' + body.hostname + ' angelegt. Er wird in Kürze aktualisiert.');
                } else {
                    await api('/ui-api/entries/' + entry.id, { method: 'PUT', body });
                    toast('success', 'Eintrag ' + body.hostname + ' gespeichert.');
                }
                delete entryDialog().dataset.dirty;
                entryDialog().close();
                swap();
            } catch (e) { fail(e, form); }
        });
    }

    async function entryAction(button, path, text) {
        await busy(button, async () => {
            try {
                await api(path, { method: 'POST' });
                toast('success', text);
                swap();
            } catch (e) { fail(e); }
        });
    }

    async function deleteEntry(button) {
        const name = button.dataset.name;
        const yes = await ui().confirm({ title: 'Eintrag ' + name + ' löschen?', button: 'Löschen',
            text: 'PK95 DynDNS hält ' + name + ' nicht mehr aktuell. Der DNS-Eintrag beim Anbieter bleibt, wie er ist.' });
        if (!yes) return;
        try {
            await api('/ui-api/entries/' + button.dataset.entryDelete, { method: 'DELETE' });
            toast('success', 'Eintrag ' + name + ' gelöscht.');
            swap();
        } catch (e) { fail(e); }
    }

    // ------------------------------------------------------------------ Konten (Accounts.php)

    const accountState = { id: null, provider: '', original: '' };
    const accountDialog = () => document.getElementById('account-dialog');
    const accountForm = () => $('[data-account-form]', accountDialog());

    // secretField: a stored secret as in site/seiten/einstellungen.html (pk-secret)
    function secretField(f, isSet) {
        const name = 'secrets.' + f.key;
        const id = 'acc-secret-' + f.key;
        const field = document.createElement('div');
        field.className = 'pk-field' + (f.type === 'text' ? ' pk-form__wide' : '');
        const label = document.createElement('label');
        label.className = 'pk-label' + (f.required ? ' pk-label--required' : '');
        label.htmlFor = id;
        label.textContent = f.label || f.key;
        const box = document.createElement('div');
        box.className = 'pk-secret';
        box.dataset.state = isSet ? 'set' : 'edit';
        box.dataset.secret = f.key;
        box.innerHTML = (isSet ? '<div class="pk-secret__set"><span class="pk-tag pk-tag--green">' + icon('check') + ' gesetzt</span>' +
            '<button type="button" class="pk-link" data-pk-secret="edit">Ändern</button>' +
            (f.required ? '' : '<button type="button" class="pk-link pk-link--red" data-pk-secret="cleared">Entfernen</button>') + '</div>' : '') +
            '<div class="pk-secret__edit"><div class="pk-inputwrap"></div>' +
            (isSet ? '<button type="button" class="pk-link" data-pk-secret="set">Gespeicherten Wert behalten</button>' : '') + '</div>' +
            (isSet ? '<div class="pk-secret__cleared"><input type="hidden" name="' + name + '.clear" value="1" disabled><span>Wird beim Speichern entfernt.</span>' +
                '<button type="button" class="pk-link" data-pk-secret="set">Rückgängig</button></div>' : '');
        let input;
        if (f.type === 'text') {
            input = document.createElement('textarea');
            input.rows = 3;
        } else {
            input = document.createElement('input');
            input.type = 'password';
            input.autocomplete = 'new-password';
        }
        input.className = 'pk-input';
        input.id = id;
        input.name = name;
        input.spellcheck = false;
        if (isSet) {
            input.placeholder = 'Neuer Wert';
            input.disabled = true;
        }
        const wrap = $('.pk-inputwrap', box);
        wrap.append(input);
        if (f.type !== 'text') {
            wrap.insertAdjacentHTML('beforeend', '<button type="button" class="pk-iconbtn" data-pk-password aria-pressed="false" aria-label="Eingabe anzeigen">' + icon('eye') + '</button>');
        }
        field.append(label, box);
        if (f.help) {
            const help = document.createElement('span');
            help.className = 'pk-help';
            help.textContent = f.help;
            field.append(help);
        }
        const err = document.createElement('span');
        err.className = 'pk-error';
        err.dataset.error = name;
        err.hidden = true;
        field.append(err);
        return field;
    }

    function renderAccountFields(form, p, config, stored) {
        const box = $('[data-provider-fields]', form);
        providerFields(box, plainFields(p?.account_fields), 'config', config, 'acc-config');
        for (const f of secretFields(p?.account_fields)) box.append(secretField(f, !!stored[f.key]));
        const help = $('[data-provider-help]', form);
        help.hidden = !(p && (p.help || p.docs_url));
        help.firstElementChild.textContent = p?.help || '';
        const link = $('a', help);
        link.hidden = !p?.docs_url;
        if (p?.docs_url) link.href = p.docs_url;
    }

    function openAccount(form, isNew, title, submit) {
        clearErrors(form);
        for (const el of $$('[data-new-only]', form)) el.hidden = !isNew;
        for (const el of $$('[data-edit-only]', form)) el.hidden = isNew;
        const select = form.elements.provider;
        select.disabled = !isNew;
        select.closest('.pk-field').querySelector('.pk-combo')?.toggleAttribute('hidden', !isNew);
        $('#account-dialog-title').textContent = title;
        $('[data-save]', form).textContent = submit;
        const d = accountDialog();
        delete d.dataset.dirty;
        d.showModal();
        form.elements.name.focus();
    }

    function createAccount() {
        const d = accountDialog();
        if (!d) return;
        const form = accountForm();
        form.reset();
        accountState.id = null;
        accountState.original = '';
        const first = data(d, 'providers')[0];
        accountState.provider = first?.id || '';
        setValue(form.elements.provider, accountState.provider);
        renderAccountFields(form, first, {}, {});
        openAccount(form, true, 'Konto anlegen', 'Anlegen');
    }

    async function editAccount(id) {
        let a;
        try { a = await api('/ui-api/accounts/' + id); } catch (x) { fail(x); return; }
        const d = accountDialog();
        const form = accountForm();
        form.reset();
        accountState.id = id;
        accountState.provider = String(a.provider || '');
        const p = providerOf(d, accountState.provider);
        form.elements.name.value = String(a.name || '');
        $('[data-provider-fixed]', form).textContent = p?.name || accountState.provider;
        const stored = {};
        for (const [k, v] of Object.entries(a.secrets || {})) stored[k] = !!(v && v.set);
        renderAccountFields(form, p, a.config || {}, stored);
        accountState.original = JSON.stringify(readFields(form, plainFields(p?.account_fields), 'config', true));
        openAccount(form, false, 'Konto „' + form.elements.name.value + '“', 'Speichern');
    }

    async function saveAccount(form, button) {
        clearErrors(form);
        const d = accountDialog();
        const isNew = accountState.id === null;
        const p = providerOf(d, isNew ? form.elements.provider.value : accountState.provider);
        const fields = p?.account_fields || [];
        const config = readFields(form, plainFields(fields), 'config', true);
        const secrets = {};
        for (const f of secretFields(fields)) {
            const box = $('.pk-secret[data-secret="' + CSS.escape(f.key) + '"]', form);
            const state = box?.dataset.state;
            if (state === 'cleared' && !f.required) secrets[f.key] = null;
            else if (state === 'edit') {
                const v = form.elements['secrets.' + f.key]?.value || '';
                if (v !== '') secrets[f.key] = v;
            }
        }
        const body = { name: form.elements.name.value.trim(), config, secrets };
        if (isNew) body.provider = p?.id || '';
        else if (JSON.stringify(config) === accountState.original) delete body.config;
        await busy(button, async () => {
            try {
                if (isNew) {
                    await api('/ui-api/accounts', { method: 'POST', body });
                    toast('success', 'Konto „' + body.name + '“ angelegt.');
                } else {
                    await api('/ui-api/accounts/' + accountState.id, { method: 'PUT', body });
                    toast('success', 'Konto „' + body.name + '“ gespeichert.');
                }
                delete d.dataset.dirty;
                d.close();
                swap();
            } catch (e) { fail(e, form); }
        });
    }

    async function testAccount(button) {
        const name = button.dataset.name;
        await busy(button, async () => {
            try {
                const r = await api('/ui-api/accounts/' + button.dataset.accountTest + '/test', { method: 'POST' });
                const ok = typeof r.ok === 'boolean' ? r.ok : null;
                const note = $('[data-test-result]');
                note.className = 'pk-note ' + (ok === true ? 'pk-note--green' : ok === false ? 'pk-note--red' : 'pk-note--yellow');
                note.dataset.testResult = JSON.stringify(ok);
                $('b', note).textContent = 'Verbindung „' + name + '“: ' + (ok === true ? 'in Ordnung' : ok === false ? 'abgelehnt' : 'nicht prüfbar');
                $('span', note).textContent = ' ' + String(r.message || '');
                note.hidden = false;
            } catch (e) { fail(e); }
        });
    }

    async function deleteAccount(button) {
        const name = button.dataset.name;
        const n = Number(button.dataset.entries) | 0;
        const yes = await ui().confirm({ title: 'Konto „' + name + '“ löschen?', button: 'Löschen',
            text: 'Das Konto und seine Zugangsdaten werden gelöscht.' + (n > 0 ? ' Es wird noch von ' + (n === 1 ? 'einem Eintrag' : n + ' Einträgen') + ' verwendet.' : '') });
        if (!yes) return;
        try {
            await api('/ui-api/accounts/' + button.dataset.accountDelete, { method: 'DELETE' });
            toast('success', 'Konto „' + name + '“ gelöscht.');
            swap();
        } catch (e) { fail(e); }
    }

    // ------------------------------------------------------------------ Übersicht (Overview.php)

    const sourceCodes = {
        ok: 'In Ordnung', timeout: 'Keine Antwort', invalid: 'Keine gültige Adresse', private: 'Private Adresse',
        cgnat: 'CGNAT-Adresse', wrong_family: 'Falsche Adressfamilie', disagree: 'Weicht ab', no_address: 'Keine Adresse',
        network: 'Nicht erreichbar', badauth: 'Anmeldung abgelehnt',
    };
    const sourceCode = (code) => sourceCodes[code] ?? (String(code).startsWith('http_') ? 'HTTP ' + code.slice(5) : code);
    const sourceName = (id) => {
        const s = String(id || '');
        const at = s.indexOf(':');
        const [kind, name] = at < 0 ? [s, ''] : [s.slice(0, at), s.slice(at + 1)];
        return { http: 'Webdienst ' + name, interface: 'Schnittstelle ' + name, fritzbox: 'FRITZ!Box', '': '–' }[kind] ?? s;
    };

    async function detect(button) {
        await busy(button, async () => {
            let r;
            try { r = await api('/ui-api/ip/detect', { method: 'POST' }); } catch (e) { fail(e); return; }
            const body = $('[data-detected-rows]');
            body.replaceChildren();
            for (const [fam, name] of [['ipv4', 'IPv4'], ['ipv6', 'IPv6']]) {
                for (const s of (r?.[fam]?.sources || [])) {
                    const tr = document.createElement('tr');
                    const tone = s.code === 'ok' ? 'green' : s.code === 'disagree' ? 'yellow' : 'red';
                    tr.innerHTML = '<td></td><td data-label="Quelle"></td><td data-label="Adresse" class="pk-mono"><span class="dd-addr"></span></td>' +
                        '<td data-label="Ergebnis"><span class="pk-state pk-state--' + tone + '"></span></td><td data-label="Zeit" class="pk-table__num"></td>';
                    tr.cells[0].textContent = name;
                    tr.cells[1].textContent = sourceName(s.id);
                    tr.cells[2].firstElementChild.textContent = s.address || '–';
                    tr.cells[3].firstElementChild.textContent = sourceCode(s.code || '');
                    tr.cells[4].textContent = (s.ms | 0) + ' ms';
                    body.append(tr);
                }
            }
            if (!body.rows.length) body.innerHTML = '<tr><td colspan="5" class="pk-muted">Keine Quelle eingeschaltet.</td></tr>';
            $('[data-detected]').hidden = false;
        });
    }

    // ------------------------------------------------------------------ Verlauf (History.php)

    async function clearHistory() {
        const yes = await ui().confirm({ title: 'Verlauf löschen?', button: 'Löschen',
            text: 'Alle Einträge des Verlaufs werden gelöscht. Die DNS-Einträge selbst bleiben unverändert.' });
        if (!yes) return;
        try {
            await api('/ui-api/history', { method: 'DELETE' });
            toast('success', 'Verlauf gelöscht.');
            swap();
        } catch (e) { fail(e); }
    }

    // ------------------------------------------------------------------ Einstellungen (Settings.php)

    const notices = { check: 'Prüfung gespeichert.', ipv4: 'IPv4-Quellen gespeichert.', ipv6: 'IPv6-Einstellungen gespeichert.', fritzbox: 'FRITZ!Box gespeichert.' };

    function settingsBody(form, section) {
        const f = form.elements;
        if (section === 'check') {
            const body = { dns_verify: f.dns_verify.checked };
            for (const k of ['check_interval_minutes', 'force_update_days', 'max_updates_per_day', 'history_days']) body[k] = int(f[k].value);
            return body;
        }
        if (section === 'fritzbox') {
            const fb = { url: f['fritzbox.url'].value.trim(), mode: f['fritzbox.mode'].value, username: f['fritzbox.username'].value.trim() };
            const state = $('.pk-secret', form)?.dataset.state;
            if (state === 'cleared') fb.password = null;
            else if (state === 'edit' && f['fritzbox.password'].value !== '') fb.password = f['fritzbox.password'].value;
            return { fritzbox: fb };
        }
        const body = {};
        body[section + '_sources'] = $$('[data-sources] input[type="checkbox"]', form).filter((c) => c.checked).map((c) => c.value);
        body[section + '_services'] = lines(f[section + '_services'].value);
        if (section === 'ipv6') body.ipv6_interface = f.ipv6_interface.value;
        return body;
    }

    async function saveSettings(form, button) {
        const section = form.dataset.settingsForm;
        clearErrors(form);
        await busy(button, async () => {
            try {
                await api('/ui-api/settings', { method: 'PUT', body: settingsBody(form, section) });
                saved(form);
                toast('success', notices[section]);
                swap();
            } catch (e) { fail(e, form, (k) => k.replace(/^(ipv[46]_(?:services|sources))\.\d+$/, '$1')); }
        });
    }

    // the sources of a family: switched on first, in their order; up and down only among those
    function orderSources(list) {
        const items = $$(':scope > li', list);
        const on = items.filter((li) => $('input', li).checked);
        const off = items.filter((li) => !$('input', li).checked);
        list.append(...on, ...off);
        on.forEach((li, i) => {
            $('[data-pos]', li).textContent = (i + 1) + '.';
            const [up, down] = $$('[data-move]', li);
            up.hidden = down.hidden = on.length < 2;
            up.disabled = i === 0;
            down.disabled = i === on.length - 1;
        });
        for (const li of off) {
            $('[data-pos]', li).textContent = '';
            $$('[data-move]', li).forEach((b) => { b.hidden = true; });
        }
    }

    function moveSource(button) {
        const li = button.closest('li');
        const list = li.parentElement;
        if (Number(button.dataset.move) < 0) li.previousElementSibling?.before(li); else li.nextElementSibling?.after(li);
        orderSources(list);
        button.form.dataset.dirty = '1';
        button.focus();
    }

    function fritzMode(form) {
        const tr064 = form.elements['fritzbox.mode'].value === 'tr064';
        for (const el of $$('[data-tr064]', form)) el.hidden = !tr064;
        for (const el of $$('[data-igd]', form)) el.hidden = tr064;
    }

    async function testFritz(button) {
        const out = $('[data-fritz-result]', button.form);
        out.hidden = true;
        await busy(button, async () => {
            try {
                const r = await api('/ui-api/settings/fritzbox/test', { method: 'POST' });
                const state = out.firstElementChild;
                state.className = 'pk-state pk-state--' + (r.ok ? 'green' : 'red');
                const parts = [];
                if (r.ok) {
                    parts.push('Die FRITZ!Box antwortet.');
                    if (r.ipv4) parts.push('IPv4 ' + r.ipv4);
                    if (r.ipv6_prefix) parts.push('IPv6-Präfix ' + r.ipv6_prefix);
                }
                if (r.message) parts.push(r.message);
                state.textContent = parts.join(' ');
                out.dataset.fritzResult = r.ok ? 'ok' : 'failed';
                out.hidden = false;
            } catch (e) { fail(e); }
        });
    }

    function showInterface(form) {
        const box = $('[data-iface-addresses]', form);
        if (!box) return;
        const name = form.elements.ipv6_interface.value || box.dataset.default;
        for (const el of $$('[data-iface]', box)) el.hidden = el.dataset.iface !== name;
    }

    // ------------------------------------------------------------------ passkeys (passkeys.go)

    const b64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0)).buffer;
    const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    const webauthn = () => window.isSecureContext && typeof window.PublicKeyCredential === 'function';
    const aborted = (e) => ['NotAllowedError', 'AbortError'].includes(e?.name);

    async function createCredential(o) {
        const c = await navigator.credentials.create({ publicKey: { ...o, challenge: b64(o.challenge), user: { ...o.user, id: b64(o.user.id) },
            excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: b64(x.id) })) } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { attestationObject: enc(c.response.attestationObject), clientDataJSON: enc(c.response.clientDataJSON),
                transports: c.response.getTransports ? c.response.getTransports() : undefined } };
    }

    async function getCredential(o) {
        const allow = (o.allowCredentials || []).map((x) => ({ ...x, id: b64(x.id) }));
        const c = await navigator.credentials.get({ publicKey: { ...o, challenge: b64(o.challenge), allowCredentials: allow.length ? allow : undefined } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { authenticatorData: enc(c.response.authenticatorData), clientDataJSON: enc(c.response.clientDataJSON),
                signature: enc(c.response.signature), userHandle: c.response.userHandle ? enc(c.response.userHandle) : undefined } };
    }

    function explain(e, fallback) {
        if (e?.name === 'InvalidStateError') return 'Auf diesem Gerät gibt es schon einen Passkey für dein Konto.';
        if (e instanceof ApiError) {
            if (e.status === 403 && e.message) return e.message;
            if (e.status === 401 || e.status === 403) return 'Die Sitzung ist abgelaufen. Bitte lade die Seite neu.';
            if (e.status === 429) return 'Zu viele Versuche. Bitte warte einen Moment.';
            if (e.status === 422) return e.message || fallback;
            if (e.status === 0) return e.message;
            return 'Die App hat nicht richtig geantwortet. Bitte versuche es noch einmal.';
        }
        return 'Das hat nicht geklappt. Bitte versuche es noch einmal.';
    }

    function showError(el, text) {
        el.textContent = text;
        el.hidden = !text;
    }

    // the login page: "Mit Passkey anmelden" only when the app offers passkeys
    async function passkeyLogin(box) {
        if (box.dataset.ready || !webauthn()) return;
        box.dataset.ready = '1';
        try { await api('/login/passkey/options'); } catch { return; }
        box.hidden = false;
        const err = $('[data-passkey-error]', box);
        $('[data-passkey-signin]', box).addEventListener('click', (e) => busy(e.currentTarget, async () => {
            showError(err, '');
            try {
                const { options } = await api('/login/passkey/options');
                const credential = await getCredential(options);
                const { redirect } = await api('/login/passkey', { method: 'POST', body: { credential, remember: !!$('#remember_me')?.checked } });
                location.assign(redirect || '/');
            } catch (x) {
                if (!aborted(x)) showError(err, explain(x, 'Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an.'));
            }
        }));
    }

    const when = (s) => (s ? new Date(s * 1000).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');

    // the passkeys page: list, add (after the password when the app asks for it), remove
    function passkeyPage(box) {
        if (box.dataset.ready) return;
        box.dataset.ready = '1';
        const list = $('[data-passkey-list]', box);
        const body = $('[data-passkeys-body]', box);
        const err = $('[data-passkey-error]', box);
        const add = $('[data-passkey-add]', box);
        const confirmForm = $('[data-passkey-confirm]', box);
        const hint = $('[data-passkey-hint]', box);
        let reason = !window.isSecureContext ? 'Passkeys brauchen eine Adresse mit HTTPS. Öffne die App über ihre Domain.'
            : !webauthn() ? 'Dieser Browser unterstützt keine Passkeys.' : '';
        let available = true;
        let pending = null;

        const render = (items) => {
            $('[data-passkeys-loading]', box).hidden = true;
            list.replaceChildren(...items.map((p) => {
                const li = document.createElement('li');
                li.dataset.passkey = p.id;
                li.innerHTML = icon('key') + '<div><b></b><small></small></div>' +
                    '<button type="button" class="pk-iconbtn pk-iconbtn--red" data-pk-tip="Entfernen">' + icon('trash') + '</button>';
                li.querySelector('b').textContent = p.name;
                li.querySelector('small').textContent = [p.authenticator, p.created_at ? 'angelegt ' + when(p.created_at) : '',
                    p.last_used_at ? 'zuletzt benutzt ' + when(p.last_used_at) : 'noch nicht benutzt'].filter(Boolean).join(' · ');
                const button = li.querySelector('button');
                button.setAttribute('aria-label', 'Passkey ' + p.name + ' entfernen');
                button.addEventListener('click', () => remove(p, button));
                return li;
            }));
            list.hidden = items.length === 0;
            body.hidden = false;
            $('[data-passkey-empty]', box).hidden = items.length > 0 || !available || !!reason;
            hint.hidden = !reason;
            hint.firstElementChild.textContent = reason;
            add.hidden = !available || !!reason || !!pending;
        };
        const load = async () => {
            try {
                render(await api('/account/passkeys'));
            } catch (e) {
                if (e instanceof ApiError && e.status === 404) {
                    available = false;
                    reason = e.message || 'Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL).';
                } else showError(err, explain(e, ''));
                render([]);
            }
        };
        const run = async (fn, button) => busy(button, async () => {
            showError(err, '');
            try {
                const text = await fn();
                await load();
                toast('success', text);
            } catch (e) {
                if (e instanceof ApiError && e.status === 423) {
                    pending = fn;
                    add.hidden = true;
                    confirmForm.hidden = false;
                    confirmForm.elements.password.focus();
                } else if (!aborted(e)) showError(err, explain(e, 'Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.'));
            }
        });
        const remove = async (p, button) => {
            const yes = await ui().confirm({ title: 'Passkey „' + p.name + '“ entfernen?', button: 'Entfernen',
                text: 'Mit „' + p.name + '“ kannst du dich danach nicht mehr anmelden. Den Eintrag auf deinem Gerät löschst du dort selbst.' });
            if (yes) run(async () => { await api('/account/passkeys/' + encodeURIComponent(p.id), { method: 'DELETE' }); return 'Passkey entfernt.'; }, button);
        };
        add.addEventListener('submit', (e) => {
            e.preventDefault();
            const name = add.elements.name.value.trim();
            if (name === '') { showError(err, 'Bitte gib dem Passkey einen Namen.'); return; }
            run(async () => {
                const { options } = await api('/account/passkeys/options');
                const credential = await createCredential(options);
                await api('/account/passkeys', { method: 'POST', body: { name, credential } });
                add.reset();
                saved(add);
                return 'Passkey hinzugefügt. Du kannst dich ab jetzt damit anmelden.';
            }, e.submitter);
        });
        const closeConfirm = () => {
            confirmForm.reset();
            saved(confirmForm);
            confirmForm.hidden = true;
            pending = null;
            add.hidden = !available || !!reason;
        };
        confirmForm.addEventListener('submit', (e) => {
            e.preventDefault();
            busy(e.submitter, async () => {
                showError(err, '');
                try {
                    await api('/account/confirm', { method: 'POST', body: { password: confirmForm.elements.password.value } });
                } catch (x) { showError(err, explain(x, 'Das Passwort ist falsch.')); return; }
                const fn = pending;
                closeConfirm();
                await run(fn, null);
            });
        });
        $('[data-passkey-cancel]', box).addEventListener('click', () => { closeConfirm(); showError(err, ''); });
        load();
    }

    // ------------------------------------------------------------------ clicks and forms

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-entry-create]'))) createEntry();
        else if ((el = hit('[data-entry-edit]'))) editEntry(el.dataset.entryEdit);
        else if ((el = hit('[data-entry-update]'))) entryAction(el, '/ui-api/entries/' + el.dataset.entryUpdate + '/update', el.dataset.name + ' wird jetzt aktualisiert.');
        else if ((el = hit('[data-entry-reset]'))) entryAction(el, '/ui-api/entries/' + el.dataset.entryReset + '/reset', 'Sperre von ' + el.dataset.name + ' zurückgesetzt. Der Eintrag wird jetzt aktualisiert.');
        else if ((el = hit('[data-entry-delete]'))) deleteEntry(el);
        else if ((el = hit('[data-account-create]'))) createAccount();
        else if ((el = hit('[data-account-edit]'))) editAccount(el.dataset.accountEdit);
        else if ((el = hit('[data-account-test]'))) testAccount(el);
        else if ((el = hit('[data-account-delete]'))) deleteAccount(el);
        else if ((el = hit('[data-test-close]'))) el.closest('[data-test-result]').hidden = true;
        else if ((el = hit('[data-detect]'))) detect(el);
        else if ((el = hit('[data-detected-close]'))) { $('[data-detected]').hidden = true; scheduleRefresh(); }
        else if ((el = hit('[data-history-clear]'))) clearHistory();
        else if ((el = hit('[data-move]'))) moveSource(el);
        else if ((el = hit('[data-fritz-test]'))) testFritz(el);
    });

    document.addEventListener('change', (e) => {
        const t = e.target;
        if (t.matches?.('[data-filter-select]')) { setFilter(t.dataset.filterSelect, t.value); return; }
        const entryF = t.closest?.('[data-entry-form]');
        if (entryF) {
            if (t.name === 'account_id') accountChanged(entryF);
            else if (t.name === 'ip_version' || t.name === 'ipv6_mode') { updateEntry(entryF); preview(entryF); }
            return;
        }
        const accountF = t.closest?.('[data-account-form]');
        if (accountF && t.name === 'provider') {
            const d = accountDialog();
            renderAccountFields(accountF, providerOf(d, t.value), {}, {});
            return;
        }
        const settingsF = t.closest?.('[data-settings-form]');
        if (settingsF) {
            if (t.name === 'fritzbox.mode') fritzMode(settingsF);
            if (t.name === 'ipv6_interface') showInterface(settingsF);
            if (t.closest('[data-sources]')) orderSources(t.closest('[data-sources]'));
        }
    });

    document.addEventListener('input', (e) => {
        const form = e.target.closest?.('[data-entry-form]');
        if (form && e.target.name === 'ipv6_iid') preview(form);
    });

    document.addEventListener('submit', (e) => {
        const form = e.target;
        const run = (fn) => { e.preventDefault(); fn(form, e.submitter); };
        if (form.matches('[data-entry-form]')) run(saveEntry);
        else if (form.matches('[data-account-form]')) run(saveAccount);
        else if (form.matches('[data-settings-form]')) run(saveSettings);
    });

    // ------------------------------------------------------------------ start

    function startPage() {
        $$('[data-passkey-login]').forEach(passkeyLogin);
        $$('[data-passkeys]').forEach(passkeyPage);
        $$('[data-sources]').forEach(orderSources);
        $$('[data-settings-form="fritzbox"]').forEach(fritzMode);
        $$('[data-settings-form="ipv6"]').forEach(showInterface);
    }

    startPage();
    scheduleRefresh();
})();
