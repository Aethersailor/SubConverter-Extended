// Local stdio compatibility. Buffers and cursors belong to this invocation.
// No OS descriptor is exposed. Append commits only the newly written suffix.
function stdio(host) {
    const pending = new Set();
    function index(n) {
        const value = Math.trunc(+n) || 0;
        if (value < 0 || !Number.isSafeInteger(value))
            throw new RangeError("invalid array index");
        return value;
    }
    function view(buffer, offset, length) {
        if (!(buffer instanceof ArrayBuffer)) throw new TypeError("ArrayBuffer object expected");
        offset = index(offset);
        length = index(length);
        if (offset + length > buffer.byteLength)
            throw new RangeError("read/write array buffer overflow");
        return new Uint8Array(buffer, offset, length);
    }
    class File {
        #name; #mode; #bytes; #size; #saved;
        #pos = 0; #eof = false; #error = false;
        constructor(name, mode, buffer) {
            this.#name = name;
            this.#mode = mode;
            this.#bytes = new Uint8Array(buffer);
            this.#size = this.#saved = buffer.byteLength;
            if (mode === "a") this.#pos = this.#size;
        }
        #check() {
            if (!this.#bytes) throw new TypeError("invalid file handle");
        }
        #flush() {
            this.#check();
            if (!pending.has(this)) return 0;
            const append = this.#mode[0] === "a";
            const bytes = this.#bytes.slice(append ? this.#saved : 0, this.#size);
            const result = host.save(this.#name, bytes.buffer, append);
            if (result !== 0) this.#error = true;
            else {
                this.#saved = this.#size;
                pending.delete(this);
            }
            return result;
        }
        flush() { this.#flush(); }
        close() {
            const result = this.#flush();
            pending.delete(this);
            this.#bytes = null;
            return result;
        }
        tell() { this.#check(); return this.#pos; }
        tello() { return BigInt(this.tell()); }
        eof() { this.#check(); return this.#eof; }
        error() { this.#check(); return this.#error; }
        clearerr() { this.#check(); this.#eof = this.#error = false; }
        seek(offset, whence) {
            this.#check();
            const next = [0, this.#pos, this.#size][whence | 0] + Math.trunc(Number(offset));
            if (next < 0 || !Number.isSafeInteger(next)) return -22;
            const result = this.#flush();
            if (result !== 0) return result;
            this.#pos = next;
            this.#eof = false;
            return 0;
        }
        #take(count) {
            this.#check();
            if (this.#mode === "w" || this.#mode === "a" || this.#mode === "dir") {
                this.#error = true;
                return 0;
            }
            const n = Math.min(Math.max(0, this.#size - this.#pos), count);
            if (n < count) this.#eof = true;
            this.#pos += n;
            return n;
        }
        read(buffer, offset, length) {
            const dest = view(buffer, offset, length);
            const n = this.#take(dest.length);
            dest.set(this.#bytes.subarray(this.#pos - n, this.#pos));
            return n;
        }
        readAsString(length) {
            const n = this.#take(length === undefined ? Infinity : index(length));
            return n ? host.decode(this.#bytes.buffer, this.#pos - n, n) : "";
        }
        getByte() { return this.#take(1) ? this.#bytes[this.#pos - 1] : -1; }
        getline() {
            this.#check();
            const end = this.#bytes.indexOf(10, this.#pos);
            if (end < 0) return this.readAsString() || null;
            const text = this.readAsString(end - this.#pos);
            return this.getByte() < 0 ? null : text;
        }
        #put(data) {
            this.#check();
            if (!data.length) return 0;
            if (this.#mode[0] === "a") this.#pos = this.#size;
            const end = this.#pos + data.length;
            if (this.#mode === "r" || this.#mode === "dir" || end > host.maxIO) {
                this.#error = true;
                return 0;
            }
            if (end > this.#bytes.length) {
                const capacity = Math.min(host.maxIO, Math.max(end, 128, 2 * this.#bytes.length));
                const grown = new Uint8Array(capacity);
                grown.set(this.#bytes);
                this.#bytes = grown;
            }
            this.#bytes.set(data, this.#pos);
            this.#pos = end;
            this.#size = Math.max(this.#size, end);
            pending.add(this);
            return data.length;
        }
        putByte(n) { return this.#put(Uint8Array.of(n)) ? n & 255 : -1; }
        puts(...args) {
            for (const value of args) this.#put(new Uint8Array(host.encode(String(value))));
        }
        printf(...args) { return this.#put(new Uint8Array(host.encode(sprintf(...args)))); }
        write(buffer, offset, length) { return this.#put(view(buffer, offset, length)); }
    }
    function open(name, mode, error) {
        name = String(name);
        mode = String(mode);
        if (/[^rwa+b]/.test(mode)) throw new TypeError("invalid file mode");
        mode = (mode[0] ?? "") + (mode.includes("+") ? "+" : "");
        let [buffer, errno] = /^[rwa]/.test(mode) ? host.open(name, mode) : [null, 22];
        // POSIX fopen of a directory succeeds, but its first read fails.
        if (errno === 21 && mode === "r" && host.platform !== "win32") {
            mode = "dir";
            buffer = new ArrayBuffer(0);
            errno = 0;
        }
        if (error && typeof error === "object") error.errno = errno;
        return buffer ? new File(name, mode, buffer) : null;
    }
    const close = File.prototype.close;
    function finish() {
        for (const file of pending) close.call(file);
    }
    function puts(...args) {
        for (const value of args) host.puts(String(value));
    }
    function printf(...args) {
        const text = sprintf(...args);
        host.puts(text);
        return host.encode(text).byteLength;
    }
    const ErrorCodes = {};
    for (const [key, value] of Object.entries({
        EINVAL: 22, EIO: 5, EACCES: 13, EEXIST: 17, ENOSPC: 28, ENOSYS: 38,
        EBUSY: 16, ENOENT: 2, EPERM: 1, EPIPE: 32, EBADF: 9
    })) Object.defineProperty(ErrorCodes, key, { value });

    // QuickJS supports C conversions with a single 'l' for 64-bit integers.
    // Work in UTF-8 bytes for %s precision, padding and printf's return value.
    function sprintf(format, ...args) {
        if (!arguments.length) return "";
        let arg = 0;
        function take() {
            if (arg >= args.length)
                throw new ReferenceError("missing argument for conversion specifier");
            return args[arg++];
        }
        const spec = /%([#0 +'-]*)(\*|\d*)(?:\.(\*|\d*))?(l?)(.|$)/g;
        return String(format).replace(spec, (all, flags, w, p, long, type) => {
            if (all.length >= 32 || !type || !/[cdiouxXsefgaEFGA%]/.test(type))
                throw new TypeError("invalid conversion specifier in format string");
            let width = w === "*" ? take() | 0 : +w;
            const precision = p === "*" ? take() | 0 : p === undefined ? -1 : +p;
            if (width < 0) { flags += "-"; width = -width; }
            if (width > host.maxIO || precision > host.maxIO)
                throw new RangeError("formatted field too large");
            if (type === "%") return "%";
            const value = take();
            if (type === "c") {
                const code = typeof value === "string" ? value.codePointAt(0) ?? 0 : value | 0;
                return String.fromCodePoint(code < 0 || code > 0x10ffff ? 0xfffd : code);
            }
            const alt = flags.includes("#"), left = flags.includes("-");
            const positive = flags.includes("+") ? "+" : flags.includes(" ") ? " " : "";
            let text, prefix = "", zero = flags.includes("0") && !left;
            if (type === "s") {
                const data = host.encode(String(value).split("\0", 1)[0]);
                const n = precision < 0 ? data.byteLength : Math.min(precision, data.byteLength);
                text = host.decode(data, 0, n);
                width += text.length - n;
                zero = false;
            } else if ("diouxX".includes(type)) {
                const signed = type === "d" || type === "i";
                const num = Math.trunc(Number(value));
                const raw = typeof value === "bigint" ? value : BigInt(Number.isFinite(num) ? num : 0);
                const bits = long ? 64 : 32;
                let n = BigInt.asIntN(bits, raw);
                if (!signed && n < 0) n += 1n << BigInt(bits);
                if (signed) prefix = n < 0 ? "-" : positive;
                if (n < 0) n = -n;
                const base = type === "o" ? 8 : "xX".includes(type) ? 16 : 10;
                text = n === 0n && precision === 0 ? "" : n.toString(base);
                if (precision >= 0) { zero = false; text = text.padStart(precision, "0"); }
                if (alt && base === 8 && !text.startsWith("0")) prefix = "0";
                if (alt && base === 16 && n !== 0n) prefix = "0" + type;
            } else {
                const n = Number(value);
                prefix = n < 0 || Object.is(n, -0) ? "-" : positive;
                if (!Number.isFinite(n)) {
                    zero = false;
                    text = Number.isNaN(n) ? "nan" : "inf";
                } else {
                    text = host.float(Math.abs(n), type.toLowerCase(), precision, alt);
                    if (type.toLowerCase() === "a") prefix += type === "A" ? "0X" : "0x";
                }
            }
            if ("XEFGA".includes(type)) text = text.toUpperCase();
            if (zero) return prefix + text.padStart(width - prefix.length, "0");
            text = prefix + text;
            return left ? text.padEnd(width) : text.padStart(width);
        });
    }

    return {
        finish,
        std: {
            open, puts, printf, sprintf,
            Error: ErrorCodes, strerror: n => host.strerror(n | 0),
            SEEK_SET: 0, SEEK_CUR: 1, SEEK_END: 2
        }
    };
}
