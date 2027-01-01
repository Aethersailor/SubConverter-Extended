// Evaluated once per invocation. Native functions and module/timer state
// live only inside this closure. Node values are never evaluated as source.
function bootstrap(host, defaults, stdio) {
    // Some QuickJS builds return a signed result for a small negative
    // BigInt with 32–63 bits. Preserve the native conversions and exceptions.
    const asUintN = BigInt.asUintN;
    if (asUintN(32, -1n) < 0n) {
        BigInt.asUintN = function asUintNCompat(bits, value) {
            const width = +bits;
            const result = asUintN(width, value);
            return width < 64 && result < 0n
                ? result + (1n << BigInt(Math.trunc(width))) : result;
        };
    }
    const io = stdio(host);
    const fields = new WeakMap();
    function arity(actual, required) {
        if (actual < required)
            throw new TypeError("Expected at least " + required + " arguments but received " + actual);
    }
    class Headers {
        constructor() { fields.set(this, { headers: {} }); }
        append(key, value) {
            arity(arguments.length, 2);
            const name = Object.keys(this.headers).find(k => k.toLowerCase() === String(key).toLowerCase());
            Object.defineProperty(this.headers, name ?? String(key), {
                value: String(value), writable: true, enumerable: true, configurable: true
            });
        }
        parse(text) {
            arity(arguments.length, 1);
            this.headers = {};
            for (const line of String(text).split("\r\n")) {
                const sep = line.indexOf(":");
                if (sep >= 0) this.append(line.slice(0, sep), line.slice(sep + 2));
            }
        }
    }
    class Request {
        constructor() {
            fields.set(this, { method: "GET", url: "", proxy: "", data: "", cookies: "", headers: { headers: {} } });
        }
    }
    class Response {
        constructor() {
            fields.set(this, { code: 200, data: "", cookies: "", headers: { headers: {} } });
        }
    }
    // quickjspp exposes class members on the prototype. Only enumerable own
    // method/proxy properties on an object literal override the fetch defaults.
    for (const cls of [Headers, Request, Response]) {
        for (const key of Object.keys(fields.get(new cls()))) {
            Object.defineProperty(cls.prototype, key, {
                get() { return fields.get(this)[key]; },
                set(value) {
                    fields.get(this)[key] = value instanceof Headers ? { headers: value.headers } : value;
                }
            });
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
        arity(arguments.length, 1);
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
        if (source === null) throw new ReferenceError("could not load '" + name + "'");
        return (0,eval)(source);
    }
    const modules = new Map();
    function require(path) {
        path = String(path);
        const kind = host.kind(path);
        if (kind === "dir") {
            const manifest = path + "/package.json";
            let pkg;
            if (host.kind(manifest) === "file") {
                try { pkg = JSON.parse(loadFile(manifest)); }
                catch (e) {
                    if (e instanceof SyntaxError && e.message.includes("property name"))
                        throw new SyntaxError("expecting property name");
                    throw e;
                }
            }
            const main = pkg?.main || "";
            const resolved = [main, "index.js", "main.js"].find(file =>
                file && host.kind(path + "/" + file) === "file");
            if (!resolved) throw new Error("错误：模块 " + path + " 是目录，但不是包");
            path += "/" + resolved;
        } else if (!kind) {
            if (path.endsWith(".js") || host.kind(path + ".js") !== "file")
                throw new Error("错误：未找到模块 " + path + "！");
            path += ".js";
        } else if (kind !== "file") {
            throw new Error("错误：模块文件类型不受支持 " + path);
        }
        const [real, err] = host.realpath(path);
        if (err) throw new Error("模块 require 错误：无法获取 " + path + " 的真实路径");
        const id = real.replaceAll("\\", "/");
        if (modules.has(id)) return modules.get(id).exports;
        const text = loadFile(id);
        if (text === null) throw new Error("无法加载脚本 " + id);
        const mod = Object.seal({exports: {}});
        modules.set(id, mod);
        const loader = Function("exports","require","module","__filename","__dirname", text);
        loader(mod.exports, require, mod, id, id.slice(0, Math.max(1, id.lastIndexOf("/"))));
        return mod.exports;
    }
    const timers = new Map();
    let serial = 0;
    function setTimeout(fn, ms, ...args) {
        if (typeof fn !== "function") throw new TypeError("not a function");
        const id = ++serial;
        timers.set(id, { at: host.now() + Math.max(0, ms | 0), run: () => fn(...args) });
        return id;
    }
    function sleep(ms) { arity(arguments.length, 1); host.sleep(ms | 0); }
    function stat(name, follow) {
        const [info, err] = host.stat(String(name), follow);
        return [info ?? null, err];
    }
    const os = Object.freeze({
        __proto__: null,
        sleep(ms) { host.sleep(ms | 0); return 0; },
        setTimeout, clearTimeout: id => { timers.delete(id); },
        sleepAsync: ms => new Promise(ok => setTimeout(ok, ms)),
        getcwd: () => [host.cwd, 0], platform: host.platform,
        getpid: () => host.pid, now: () => host.now(),
        realpath: name => host.realpath(String(name)),
        readlink: name => host.readlink(String(name)),
        stat: name => stat(name, true),
        lstat: name => stat(name, false),
        readdir: name => host.readdir(String(name)),
        S_IFMT: 0o170000, S_IFREG: 0o100000, S_IFDIR: 0o040000, S_IFLNK: 0o120000,
        S_IFBLK: 0o060000, S_IFCHR: 0o020000, S_IFIFO: 0o010000, S_IFSOCK: 0o140000,
        S_ISUID: 0o004000, S_ISGID: 0o002000
    });
    // std.parseExtJSON accepts comments, identifiers as keys, single quoted
    // strings, non-decimal integers and trailing commas. Never eval input.
    function parseExtJSON(input) {
        const source = String(input);
        const token = /\s+|\/\/[^\n\r]*|\/\*[^]*?\*\/|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[a-zA-Z_$][\w$]*|[+\-]?(?:Infinity|NaN|0[xX][\da-fA-F]+|0[oO][0-7]+|0[bB][01]+|\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)|[^]/y;
        let word;
        function next() {
            do {
                word = token.exec(source)?.[0] ?? "";
            } while (/^(?:\s|\/\/|\/\*)/.test(word));
        }
        function error() {
            throw new SyntaxError(word ? "unexpected token: '" + word + "'" : "unexpected end of input");
        }
        function accept(text) {
            if (word !== text) return false;
            next();
            return true;
        }
        function string() {
            let text = word;
            next();
            if (text[0] === "'") {
                text = '"' + text.slice(1, -1).replace(/\\.|"/g, part =>
                    part === "\\'" ? "'" : part === '"' ? '\\"' : part) + '"';
            }
            try { return JSON.parse(text); }
            catch (_) { throw new SyntaxError("Bad escaped character"); }
        }
        function value() {
            const key = word;
            if (accept("{")) {
                const result = {};
                while (word !== "}") {
                    let name = word;
                    if (/^['"]/.test(word)) name = string();
                    else if (/^[\w$]/.test(word)) next();
                    else throw new SyntaxError("expecting property name");
                    if (!accept(":")) error();
                    Object.defineProperty(result, name, {
                        value: value(), enumerable: true, configurable: true, writable: true
                    });
                    if (!accept(",")) break;
                }
                if (!accept("}")) error();
                return result;
            }
            if (accept("[")) {
                const result = [];
                while (word !== "]") {
                    result.push(value());
                    if (!accept(",")) break;
                }
                if (!accept("]")) error();
                return result;
            }
            if (/^['"]/.test(word)) return string();
            if (accept("true")) return true;
            if (accept("false")) return false;
            if (accept("null")) return null;
            if (word === "." || word.endsWith(".")) throw new SyntaxError("Unterminated fractional number");
            if (!word || (Number.isNaN(+word) && !/^[+-]?NaN$/.test(word))) error();
            next();
            return Number(key);
        }
        next();
        const result = value();
        if (word) error();
        return result;
    }
    function print(...args) { host.log(args.map(String).join(" ")); }
    const std = Object.freeze({
        __proto__: null,
        loadFile, loadScript, evalScript: code => (0,eval)(code),
        getenv: name => host.env(String(name)) ?? undefined,
        ...io.std, gc: host.gc, parseExtJSON,
        urlGet: url => fetch({url, data: ""}).data
    });
    Object.assign(globalThis, {
        Request, Response, Headers, Proxy, fetch, std, os, require, print,
        scriptArgs: [], console: { log: print }, __loadScript: loadScript,
        time: host.time, sleep,
        getUrlArg(url, name) {
            arity(arguments.length, 2);
            return host.arg(String(url), String(name));
        },
        atob(text) { arity(arguments.length, 1); return host.atob(String(text)); },
        btoa(text, safe, preserve) {
            arity(arguments.length, 3);
            return host.btoa(String(text), Boolean(safe), Boolean(preserve));
        },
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
        if (!timer) { io.finish(); return false; }
        timers.delete(selected);
        sleep(Math.ceil(timer.at - host.now()));
        timer.run();
        return true;
    };
}
