// Evaluated once per invocation. Native functions and module/timer state
// live only inside this closure. Node values are never evaluated as source.
((host, defaults) => {
    function arity(actual, required) {
        if (actual < required)
            throw new TypeError("Expected at least " + required + " arguments but received " + actual);
    }
    class Headers {
        constructor() { this.headers = {}; }
        append(key, value) {
            const name = Object.keys(this.headers).find(k => k.toLowerCase() === String(key).toLowerCase());
            Object.defineProperty(this.headers, name ?? String(key), {
                value: String(value), writable: true, enumerable: true, configurable: true
            });
        }
        parse(text) {
            this.headers = {};
            for (const line of String(text).split("\r\n")) {
                const sep = line.indexOf(":");
                if (sep >= 0) this.append(line.slice(0, sep), line.slice(sep + 2));
            }
        }
    }
    class Request {
        constructor() {
            Object.assign(this, { method: "GET", url: "", data: "", cookies: "", headers: { headers: {} } });
        }
    }
    // quickjspp exposes proxy via the prototype. Only an enumerable own
    // property of an object literal overrides the configuration proxy.
    Request.prototype.proxy = "";
    class Response {
        constructor() {
            Object.assign(this, { code: 200, data: "", cookies: "", headers: { headers: {} } });
        }
    }
    class Proxy {
        constructor() {
            for (const [name, value] of Object.entries(defaults)) {
                const field = name === "Server" ? "Hostname" : name;
                Object.defineProperty(this, field, {
                    value: Array.isArray(value) ? [] : typeof value === "object" ? {...value} : value,
                    writable: true
                });
            }
        }
    }
    const own = (obj, key) => Object.prototype.propertyIsEnumerable.call(obj, key);
    function fetch(request) {
        const headers = Object.create(null);
        for (const [key, value] of Object.entries(request.headers?.headers ?? {})) {
            headers[key] = String(value);
        }
        return host.fetch({
            method: own(request, "method") ? String(request.method).toUpperCase() : "GET",
            url: String(request.url), data: String(request.data), cookies: String(request.cookies),
            proxy: own(request, "proxy") ? String(request.proxy) : null, headers
        });
    }

    function loadFile(name) { return host.read(String(name), false) ?? null; }
    function loadScript(name) {
        const source = loadFile(name);
        if (source === null) throw new Error("Cannot load script");
        return (0,eval)(source);
    }
    const modules = new Map();
    function require(path) {
        const id = host.module(String(path));
        if (!id) throw new Error("Module not found");
        if (modules.has(id)) return modules.get(id).exports;
        const text = loadFile(id);
        if (text === null) throw new Error("Cannot read module");
        const mod = Object.seal({exports: {}});
        modules.set(id, mod);
        const loader = Function("exports","require","module","__filename","__dirname", text);
        loader(mod.exports, require, mod, id, id.slice(0, Math.max(1, id.lastIndexOf("/"))));
        return mod.exports;
    }
    const timers = new Map();
    let serial = 0;
    function setTimeout(fn, ms, ...args) {
        const id = ++serial;
        timers.set(id, { at: Date.now() + Math.max(0, ms | 0), run: () => fn(...args) });
        return id;
    }
    function sleep(ms) { arity(arguments.length, 1); host.sleep(ms | 0); }
    const os = Object.freeze({
        sleep, setTimeout, clearTimeout: id => { timers.delete(id); },
        sleepAsync: ms => new Promise(ok => setTimeout(ok, ms)),
        getcwd: () => [host.cwd, 0], platform: host.platform,
        getpid: () => host.pid, now: () => Date.now(),
        realpath: name => {
            const path = host.realpath(String(name));
            return path ? [path, 0] : [null, -2];
        }
    });
    function print(...args) { host.log(args.map(String).join(" ")); }
    const std = Object.freeze({
        loadFile, loadScript, evalScript: code => (0,eval)(code),
        getenv: name => host.env(String(name)) ?? undefined,
        puts: (...args) => host.log(args.join("")),
        urlGet: url => fetch({url, data: ""}).data
    });
    Object.assign(globalThis, {
        Request, Response, Headers, Proxy, fetch, std, os, require, print,
        scriptArgs: [], console: { log: print }, __loadScript: loadScript,
        time: host.time, sleep, getUrlArg: host.arg, atob: host.atob, btoa: host.btoa,
        msgbox() { arity(arguments.length, 3); return -1; },
        makeDataURI(text, encode) {
            arity(arguments.length, 2);
            return encode ? "data:text/plain;base64," + host.atob(String(text)) : "data:text/plain," + text;
        },
        fileGet(name, confined) {
            arity(arguments.length, 2);
            return host.read(String(name), Boolean(confined)) ?? "";
        },
        fileWrite(name, content, overwrite) {
            arity(arguments.length, 3);
            return host.write(String(name), String(content), Boolean(overwrite));
        }
    });
    return function drain() {
        let selected, timer;
        for (const [id, item] of timers) {
            if (!timer || item.at < timer.at) { selected = id; timer = item; }
        }
        if (!timer) return false;
        timers.delete(selected);
        sleep(timer.at - Date.now());
        timer.run();
        return true;
    };
})
