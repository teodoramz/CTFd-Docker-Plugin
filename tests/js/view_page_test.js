/*
 * The challenge window script (assets/view.js) with challenges opened and
 * closed the way CTFd's challenge board does it, on a small fake DOM with
 * fake timers and a fetch whose answers the test releases one by one.
 *
 * CTFd runs view.js again each time a challenge opens, before the new
 * challenge's HTML replaces the previous one in the hidden window. v2.1.2
 * then answered for the previous challenge and kept its timers: closing a
 * challenge while its instance started and opening another one showed
 * Extend/Restart/Terminate for the wrong challenge.
 *
 * Run: node tests/js/view_page_test.js   (tests/test_view_page.py runs it)
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const SOURCE = fs.readFileSync(path.join(__dirname, '..', '..', 'assets', 'view.js'), 'utf8');

// ---------------------------------------------------------------- fake DOM

function matches(el, selector) {
    // compound selectors only: tag#id.class[attr]
    const m = selector.match(/^([a-zA-Z]*)((?:#[\w-]+)?)((?:\.[\w-]+)*)((?:\[[\w-]+\])*)$/);
    if (!m) throw new Error('unsupported selector ' + selector);
    if (m[1] && el.tagName !== m[1].toUpperCase()) return false;
    if (m[2] && el.id !== m[2].slice(1)) return false;
    for (const cls of m[3].split('.').filter(Boolean)) {
        if (!el.classList.contains(cls)) return false;
    }
    for (const attr of (m[4].match(/[\w-]+/g) || [])) {
        if (!(attr in el.attributes)) return false;
    }
    return true;
}

class ClassList {
    constructor() { this.set = new Set(); }
    add(...names) { names.forEach(n => this.set.add(n)); }
    remove(...names) { names.forEach(n => this.set.delete(n)); }
    contains(name) { return this.set.has(name); }
    toggle(name, force) {
        const on = force === undefined ? !this.set.has(name) : !!force;
        if (on) this.set.add(name); else this.set.delete(name);
        return on;
    }
}

class Node {
    constructor(doc, tag) {
        this.ownerDocument = doc;
        this.tagName = tag ? tag.toUpperCase() : '#text';
        this.children = [];
        this.parentNode = null;
        this.attributes = {};
        this.classList = new ClassList();
        this.style = {};
        this.listeners = {};
        this._text = '';
        this.disabled = false;
        this.value = '';
    }
    get id() { return this.attributes.id || ''; }
    set id(v) { this.attributes.id = String(v); }
    get className() { return [...this.classList.set].join(' '); }
    set className(v) { this.classList = new ClassList(); this.classList.add(...String(v).split(/\s+/).filter(Boolean)); }
    getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; }
    setAttribute(name, value) {
        if (name === 'class') this.className = value; else this.attributes[name] = String(value);
    }
    get isConnected() {
        let n = this;
        while (n.parentNode) n = n.parentNode;
        return n === this.ownerDocument;
    }
    get lastChild() { return this.children[this.children.length - 1] || null; }
    get textContent() {
        return this.tagName === '#text' ? this._text : this._text + this.children.map(c => c.textContent).join('');
    }
    set textContent(v) { this._detachAll(); this._text = String(v); this.ownerDocument._mutated(); }
    set innerHTML(v) { this._detachAll(); this._text = ''; this.html = String(v); this.ownerDocument._mutated(); }
    _detachAll() { this.children.forEach(c => { c.parentNode = null; }); this.children = []; this.html = ''; }
    _adopt(node) {
        if (typeof node === 'string') { const t = new Node(this.ownerDocument); t._text = node; node = t; }
        if (node.parentNode) node.parentNode.removeChild(node);
        node.parentNode = this;
        return node;
    }
    appendChild(node) { this.children.push(this._adopt(node)); this.ownerDocument._mutated(); return node; }
    append(...nodes) { nodes.forEach(n => this.appendChild(n)); }
    insertBefore(node, ref) {
        const adopted = this._adopt(node);
        const i = this.children.indexOf(ref);
        this.children.splice(i < 0 ? this.children.length : i, 0, adopted);
        this.ownerDocument._mutated();
        return node;
    }
    removeChild(node) {
        const i = this.children.indexOf(node);
        if (i >= 0) { this.children.splice(i, 1); node.parentNode = null; }
        this.ownerDocument._mutated();
        return node;
    }
    remove() { if (this.parentNode) this.parentNode.removeChild(this); }
    after(node) {
        const parent = this.parentNode;
        const adopted = parent._adopt(node);
        parent.children.splice(parent.children.indexOf(this) + 1, 0, adopted);
        this.ownerDocument._mutated();
    }
    *_descendants() {
        for (const c of this.children) { yield c; yield* c._descendants(); }
    }
    querySelectorAll(selector) { return [...this._descendants()].filter(el => matches(el, selector)); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
    dispatchEvent(event) {
        event.target = event.target || this;
        for (let n = this; n; n = n.parentNode) {
            (n.listeners[event.type] || []).forEach(fn => fn(event));
            if (!event.bubbles) break;
        }
        return true;
    }
    select() {}
}

class FakeDocument extends Node {
    constructor() {
        super(null, '#document');
        this.ownerDocument = this;
        this.observers = [];
        this.pendingMutation = false;
        this.body = this.appendChild(new Node(this, 'body'));
    }
    get isConnected() { return true; }
    createElement(tag) { return new Node(this, tag); }
    getElementById(id) { return this.querySelector('#' + id); }
    execCommand() { return true; }
    _mutated() {
        if (this.pendingMutation || !this.observers) return;
        this.pendingMutation = true;
        queueMicrotask(() => {
            this.pendingMutation = false;
            this.observers.filter(o => o.active).forEach(o => o.callback([]));
        });
    }
}

// ------------------------------------------------------ fake time and fetch

class Page {
    constructor() {
        this.now = 1_800_000_000_000;
        this.timers = new Map();
        this.nextTimer = 1;
        this.requests = [];      // every fetch, in order
        this.document = new FakeDocument();
        this.modal = this.document.body.appendChild(this.document.createElement('div'));
        this.modal.id = 'challenge-window';
        this.modal.className = 'modal fade';
        this.ctfd = { _internal: { challenge: {} }, lib: {}, api: {},
                      _functions: { challenge: { displaySubmissionResponse: null } } };
        this.context = this._context();
    }

    _context() {
        const page = this;
        const doc = this.document;
        class MutationObserver {
            constructor(callback) { this.callback = callback; this.active = false; }
            observe() { this.active = true; if (!doc.observers.includes(this)) doc.observers.push(this); }
            disconnect() { this.active = false; }
        }
        class CustomEvent {
            constructor(type, init) { this.type = type; this.bubbles = !!(init && init.bubbles); this.detail = init && init.detail; }
        }
        const FakeDate = class extends Date {
            constructor(...args) { if (args.length === 0) super(page.now); else super(...args); }
            static now() { return page.now; }
        };
        const ctx = {
            document: doc,
            navigator: {},
            isSecureContext: false,
            console: { log() {}, warn() {}, error() {} },
            CTFd: this.ctfd,
            init: { csrfNonce: 'nonce' },
            MutationObserver,
            CustomEvent,
            Date: FakeDate,
            setTimeout: (fn, ms) => page._timer(fn, ms, false),
            setInterval: (fn, ms) => page._timer(fn, ms, true),
            clearTimeout: id => page.timers.delete(id),
            clearInterval: id => page.timers.delete(id),
            fetch: (url, opts) => page._fetch(url, opts),
            queueMicrotask,
            Promise,
            JSON,
            Math,
            Number,
            String,
            Object,
            Array,
            parseInt,
            parseFloat,
        };
        ctx.window = ctx;
        return vm.createContext(ctx);
    }

    _timer(fn, ms, repeat) {
        const id = this.nextTimer++;
        this.timers.set(id, { fn, at: this.now + Math.max(0, ms || 0), every: repeat ? Math.max(1, ms) : 0 });
        return id;
    }

    _fetch(url, opts) {
        const method = (opts && opts.method) || 'GET';
        let body = null;
        try { body = opts && opts.body ? JSON.parse(opts.body) : null; } catch (e) { /* not JSON */ }
        return new Promise((resolve, reject) => {
            this.requests.push({ url, method, body, resolve, reject, answered: false });
        });
    }

    /** The oldest unanswered request to url (or matching a RegExp) */
    pending(url) {
        const found = this.requests.find(r => !r.answered && (url instanceof RegExp ? url.test(r.url) : r.url === url));
        assert(found, 'no pending request to ' + url + '; requests: ' + this.requests.map(r => r.url).join(', '));
        return found;
    }

    async answer(url, status, body, headers) {
        const req = this.pending(url);
        req.answered = true;
        req.resolve({
            ok: status >= 200 && status < 300,
            status,
            headers: { get: name => (headers || {})[name] || null },
            json: async () => body,
        });
        await this.settle();
    }

    async settle() {
        for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r));
    }

    async advance(ms) {
        const until = this.now + ms;
        for (;;) {
            let next = null;
            for (const [id, t] of this.timers) if (t.at <= until && (!next || t.at < next[1].at)) next = [id, t];
            if (!next) break;
            const [id, t] = next;
            this.now = t.at;
            if (t.every) t.at += t.every; else this.timers.delete(id);
            t.fn();
            await this.settle();
        }
        this.now = until;
        await this.settle();
    }

    requestsTo(url) { return this.requests.filter(r => r.url === url); }

    /** CTFd's challenge board opening challenge `id` (CTFd.pages.challenge.displayChallenge) */
    async open(id, { render = true } = {}) {
        this.ctfd._internal.challenge = {};
        vm.runInContext(SOURCE, this.context);      // getScript: the old HTML is still there
        await this.settle();
        this.ctfd._internal.challenge.data = { id, name: 'Challenge ' + id };
        if (render) await this.render(id);
    }

    /** Alpine's x-html: the window's content replaced by the challenge's view */
    async render(id) {
        const d = this.document;
        this.modal.innerHTML = '';
        const body = this.modal.appendChild(d.createElement('div'));
        body.className = 'modal-body';
        const desc = body.appendChild(d.createElement('div'));
        desc.className = 'challenge-desc';
        desc.textContent = 'Challenge ' + id;
        const root = body.appendChild(d.createElement('div'));
        root.className = 'mb-3 text-center deployment-actions';
        root.setAttribute('data-challenge-id', String(id));
        const alert = root.appendChild(d.createElement('div'));
        alert.className = 'alert alert-primary';
        alert.id = 'deployment-info';
        const span = root.appendChild(d.createElement('span'));
        for (const [bid, label, hidden] of [['create-chal', 'Fetch Instance', false], ['extend-chal', 'Extend Time', true],
                                            ['restart-chal', 'Restart', true], ['terminate-chal', 'Terminate', true]]) {
            const b = span.appendChild(d.createElement('button'));
            b.id = bid;
            b.className = 'btn' + (hidden ? ' d-none' : '');
            const small = b.appendChild(d.createElement('small'));
            small.textContent = ' ' + label + ' ';
        }
        const input = body.appendChild(d.createElement('input'));
        input.id = 'challenge-id';
        input.value = String(id);
        this.shownId = id;
        await this.settle();
    }

    async close() {
        this.modal.dispatchEvent({ type: 'hidden.bs.modal', bubbles: true, target: this.modal });
        await this.settle();
    }

    /** The theme's submitChallenge (CTFd.pages.challenge.submitChallenge), answered with `status` */
    async submitted(status) {
        const response = { success: true, data: { status, message: status } };
        const hook = this.ctfd._functions.challenge.displaySubmissionResponse;
        if (hook) hook(response);
        await this.settle();
        return response;
    }

    click(fn, id) {
        vm.runInContext(fn + '(' + id + ')', this.context);
    }

    /** What the window shows: which buttons are visible, and the alert text */
    screen() {
        const root = this.modal.querySelector('.deployment-actions');
        const visible = ['create-chal', 'extend-chal', 'restart-chal', 'terminate-chal']
            .filter(id => !root.querySelector('#' + id).classList.contains('d-none'));
        return { id: Number(root.getAttribute('data-challenge-id')), visible,
                 text: root.querySelector('#deployment-info').textContent };
    }
}

const RUNNING = (page, port, minutes = 45) => ({
    status: 'running',
    instance_uuid: 'uuid-' + port,
    connection: { host: 'play.example.org', port, type: 'http', info: '',
                  endpoints: [{ label: 'terminal', protocol: 'http', host: 'play.example.org', port,
                                url: 'http://play.example.org:' + port }] },
    expires_at: page.now + minutes * 60000,
    renewal_count: 0, max_renewals: 3, renewals_left: 3, renew_minutes: 5, timeout_minutes: 45,
});
const NOT_FOUND = { status: 'not_found' };
const UPDATE = ['extend-chal', 'restart-chal', 'terminate-chal'];

// --------------------------------------------------------------------- tests

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test('late start answer of a closed challenge does not reach the next one', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
    page.click('container_request', 1);
    page.pending('/api/v1/containers/request');
    await page.close();
    await page.open(2);
    await page.answer('/api/v1/containers/info/2', 200, NOT_FOUND);
    // Challenge 1's instance finishes starting now
    await page.answer('/api/v1/containers/request', 200, { status: 'created', ...RUNNING(page, 28001) });
    const s = page.screen();
    assert.strictEqual(s.id, 2);
    assert.deepStrictEqual(s.visible, ['create-chal']);
    assert.match(s.text, /No active instance/);
});

test('late start answer that arrives before the next challenge\'s own answer', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
    page.click('container_request', 1);
    await page.close();
    await page.open(2);
    await page.answer('/api/v1/containers/request', 200, { status: 'created', ...RUNNING(page, 28001) });
    assert.deepStrictEqual(page.screen().visible, ['create-chal']);
    assert.doesNotMatch(page.screen().text, /28001/);
    await page.answer('/api/v1/containers/info/2', 200, NOT_FOUND);
    assert.deepStrictEqual(page.screen().visible, ['create-chal']);
    // Fetch on challenge 2 works and shows challenge 2's instance
    page.click('container_request', 2);
    assert.strictEqual(page.pending('/api/v1/containers/request').body.challenge_id, 2);
    await page.answer('/api/v1/containers/request', 200, { status: 'created', ...RUNNING(page, 28002) });
    assert.deepStrictEqual(page.screen().visible, UPDATE);
    assert.match(page.screen().text, /28002/);
});

test('the script never asks for the previous challenge while the next one opens', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
    await page.open(2, { render: false });   // script ran, challenge 1's HTML still there
    await page.advance(3000);
    await page.render(2);
    assert.deepStrictEqual(page.requests.map(r => r.url),
                           ['/api/v1/containers/info/1', '/api/v1/containers/info/2']);
});

test('closing a running challenge stops its expiry timer', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001, 1));
    assert.deepStrictEqual(page.screen().visible, UPDATE);
    await page.close();
    await page.open(2);
    await page.answer('/api/v1/containers/info/2', 200, RUNNING(page, 28002, 30));
    await page.advance(5 * 60000);  // challenge 1's instance expires meanwhile
    assert.strictEqual(page.requestsTo('/api/v1/containers/info/1').length, 1);
    assert.deepStrictEqual(page.screen().visible, UPDATE);
    assert.match(page.screen().text, /Expires in 25 minutes/);
});

test('the expiry timer of the open challenge still works', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001, 1));
    await page.advance(61000);
    assert.deepStrictEqual(page.screen().visible, ['create-chal']);
    assert.strictEqual(page.requestsTo('/api/v1/containers/info/1').length, 2);
});

test('the queue retry of a closed challenge is cancelled', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
    page.click('container_request', 1);
    await page.answer('/api/v1/containers/request', 503, { error: 'busy', code: 'busy' }, { 'Retry-After': '3' });
    assert.match(page.screen().text, /queue/);
    await page.close();
    await page.open(2);
    await page.answer('/api/v1/containers/info/2', 200, NOT_FOUND);
    await page.advance(150000);
    assert.strictEqual(page.requestsTo('/api/v1/containers/request').length, 1);
    assert.deepStrictEqual(page.screen().visible, ['create-chal']);
});

test('an instance still starting is polled until it runs, and only while open', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, { status: 'provisioning' });
    assert.match(page.screen().text, /Starting/);
    assert.deepStrictEqual(page.screen().visible, []);
    await page.advance(2000);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    assert.deepStrictEqual(page.screen().visible, UPDATE);

    const other = new Page();
    await other.open(1);
    await other.answer('/api/v1/containers/info/1', 200, { status: 'provisioning' });
    await other.close();
    await other.advance(60000);
    assert.strictEqual(other.requestsTo('/api/v1/containers/info/1').length, 1);
});

test('reopening the same challenge shows its state again', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    await page.close();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    assert.deepStrictEqual(page.screen().visible, UPDATE);
    page.click('container_stop', 1);
    await page.answer('/api/v1/containers/stop', 200, { success: true });
    assert.deepStrictEqual(page.screen().visible, ['create-chal']);
    assert.match(page.screen().text, /terminated/);
});

test('the same HTML kept by the window is used again', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
    await page.open(1, { render: false });   // nothing re-rendered
    await page.advance(2000);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    assert.deepStrictEqual(page.screen().visible, UPDATE);
});

test('a terminate answer for a closed challenge changes nothing', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    page.click('container_stop', 1);
    await page.close();
    await page.open(2);
    await page.answer('/api/v1/containers/info/2', 200, RUNNING(page, 28002));
    await page.answer('/api/v1/containers/stop', 200, { success: true });
    assert.deepStrictEqual(page.screen().visible, UPDATE);
    assert.match(page.screen().text, /28002/);
});

test('restart replaces the instance of the open challenge', async () => {
    const page = new Page();
    await page.open(3);
    await page.answer('/api/v1/containers/info/3', 200, RUNNING(page, 28003));
    page.click('container_restart', 3);
    assert.strictEqual(page.pending('/api/v1/containers/restart').body.challenge_id, 3);
    await page.answer('/api/v1/containers/restart', 200, { status: 'restarted', ...RUNNING(page, 28033) });
    assert.deepStrictEqual(page.screen().visible, UPDATE);
    assert.match(page.screen().text, /28033/);
});

test('a start stopped by another tab says so', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
    page.click('container_request', 1);
    await page.answer('/api/v1/containers/request', 409,
                      { error: 'This instance was stopped before it finished starting.', code: 'stopped' });
    assert.deepStrictEqual(page.screen().visible, ['create-chal']);
    assert.match(page.screen().text, /stopped before it finished/);
});

test('a missing image shows the server\'s message and is not asked for again', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
    page.click('container_request', 1);
    await page.answer('/api/v1/containers/request', 503,
                      { error: 'This challenge is not available right now. Please tell an organiser.',
                        code: 'image_missing' });
    assert.match(page.screen().text, /not available right now\. Please tell an organiser/);
    assert.deepStrictEqual(page.screen().visible, ['create-chal']);
    await page.advance(150000);
    assert.strictEqual(page.requestsTo('/api/v1/containers/request').length, 1);
});

for (const status of ['correct', 'already_solved']) {
    test('the instance block goes away after a flag answered ' + status, async () => {
        const page = new Page();
        await page.open(1);
        await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
        assert.deepStrictEqual(page.screen().visible, UPDATE);
        await page.submitted(status);
        // No loading indicator, no change until the answer
        assert.deepStrictEqual(page.screen().visible, UPDATE);
        await page.answer('/api/v1/containers/info/1', 200, NOT_FOUND);
        assert.deepStrictEqual(page.screen().visible, ['create-chal']);
        assert.doesNotMatch(page.screen().text, /28001|Expires/);
        // The expiry timer of the ended instance is gone too
        await page.advance(50 * 60000);
        assert.strictEqual(page.requestsTo('/api/v1/containers/info/1').length, 2);
    });
}

test('an instance that still runs after an already solved flag stays on screen', async () => {
    const page = new Page();   // replay: an old flag stops nothing
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    await page.submitted('already_solved');
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    assert.deepStrictEqual(page.screen().visible, UPDATE);
    assert.match(page.screen().text, /28001/);
});

test('a wrong or rate-limited flag asks for nothing', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    for (const status of ['incorrect', 'ratelimited', 'paused']) await page.submitted(status);
    assert.strictEqual(page.requestsTo('/api/v1/containers/info/1').length, 1);
    assert.deepStrictEqual(page.screen().visible, UPDATE);
});

test('a flag answered after the window was closed or during a start changes nothing', async () => {
    const page = new Page();
    await page.open(1);
    await page.answer('/api/v1/containers/info/1', 200, RUNNING(page, 28001));
    await page.close();
    await page.submitted('correct');
    assert.strictEqual(page.requests.length, 1);
    await page.open(2);
    await page.answer('/api/v1/containers/info/2', 200, NOT_FOUND);
    page.click('container_request', 2);
    await page.submitted('correct');
    assert.strictEqual(page.requestsTo('/api/v1/containers/info/2').length, 1);
    await page.answer('/api/v1/containers/request', 200, { status: 'created', ...RUNNING(page, 28002) });
    assert.deepStrictEqual(page.screen().visible, UPDATE);
});

test('one refresh per flag after many windows, and a theme\'s own handler still runs', async () => {
    const page = new Page();
    const seen = [];
    page.ctfd._functions.challenge.displaySubmissionResponse = r => seen.push(r.data.status);
    for (const id of [1, 2, 1, 2]) {
        await page.open(id);
        await page.answer('/api/v1/containers/info/' + id, 200, RUNNING(page, 28000 + id));
        await page.close();
    }
    await page.open(3);
    await page.answer('/api/v1/containers/info/3', 200, RUNNING(page, 28003));
    await page.submitted('correct');
    assert.deepStrictEqual(seen, ['correct']);
    assert.strictEqual(page.requestsTo('/api/v1/containers/info/3').length, 2);
});

(async () => {
    let failed = 0;
    for (const [name, fn] of tests) {
        try {
            await fn();
            console.log('ok   ' + name);
        } catch (e) {
            failed++;
            console.log('FAIL ' + name + '\n     ' + (e && e.stack ? e.stack.split("\n").slice(0, 14).join("\n     ") : e));
        }
    }
    console.log(`${tests.length - failed} passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
})();
