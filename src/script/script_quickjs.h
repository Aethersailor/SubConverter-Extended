#ifndef SCRIPT_QUICKJS_H_INCLUDED
#define SCRIPT_QUICKJS_H_INCLUDED

#include "parser/config/proxy.h"
#include "utils/defer.h"

#ifndef NO_JS_RUNTIME

#include <cstddef>
#include <memory>
#include <quickjspp.hpp>
#include <stdexcept>
#include "runtime/quickjs_allocator.h"
#include "utils/network.h"

struct ScriptNestedRuntimeBudget {
    size_t heap_bytes = 0;
    size_t stack_bytes = 0;
    int (*interrupt_handler)(JSRuntime *, void *) = nullptr;
    void *interrupt_opaque = nullptr;
    bool active = false;
};

inline thread_local ScriptNestedRuntimeBudget script_nested_runtime_budget;

class ScopedScriptNestedRuntimeBudget {
public:
    ScopedScriptNestedRuntimeBudget(size_t heap_bytes,
                                    size_t stack_bytes,
                                    int (*interrupt_handler)(
                                        JSRuntime *, void *) = nullptr,
                                    void *interrupt_opaque = nullptr) noexcept
        : previous_(script_nested_runtime_budget) {
        script_nested_runtime_budget =
            {heap_bytes, stack_bytes, interrupt_handler,
             interrupt_opaque, heap_bytes != 0 && stack_bytes != 0};
    }
    ~ScopedScriptNestedRuntimeBudget() {
        script_nested_runtime_budget = previous_;
    }

    ScopedScriptNestedRuntimeBudget(
        const ScopedScriptNestedRuntimeBudget &) = delete;
    ScopedScriptNestedRuntimeBudget &operator=(
        const ScopedScriptNestedRuntimeBudget &) = delete;

private:
    ScriptNestedRuntimeBudget previous_;
};

inline ScriptNestedRuntimeBudget currentScriptNestedRuntimeBudget() noexcept {
    return script_nested_runtime_budget;
}

void script_runtime_init(qjs::Runtime &runtime);
int script_context_init(qjs::Context &context);
int script_cleanup(qjs::Context &context);
void script_print_stack(qjs::Context &context);

inline JSValue JS_NewString(JSContext *ctx, const std::string& str)
{
    return JS_NewStringLen(ctx, str.c_str(), str.size());
}

inline std::string JS_GetPropertyIndexToString(JSContext *ctx, JSValueConst obj, uint32_t index) {
    JSValue val = JS_GetPropertyUint32(ctx, obj, index);
    size_t len;
    const char *str = JS_ToCStringLen(ctx, &len, val);
    std::string result(str, len);
    JS_FreeCString(ctx, str);
    JS_FreeValue(ctx, val);
    return result;
}

namespace qjs
{
    template<typename T>
    static T unwrap_free(JSContext *ctx, JSValue v, const char* key) noexcept
    {
        auto obj = JS_GetPropertyStr(ctx, v, key);
        T t = js_traits<T>::unwrap(ctx, obj);
        JS_FreeValue(ctx, obj);
        return t;
    }

    template<>
    struct js_traits<tribool>
    {
        static JSValue wrap(JSContext *ctx, const tribool &t) noexcept
        {
            auto obj = JS_NewObject(ctx);
            JS_SetPropertyStr(ctx, obj, "value", JS_NewBool(ctx, t.get()));
            JS_SetPropertyStr(ctx, obj, "isDefined", JS_NewBool(ctx, !t.is_undef()));
            return obj;
        }

        static tribool unwrap(JSContext *ctx, JSValueConst v)
        {
            tribool t;
            bool defined = unwrap_free<bool>(ctx, v, "isDefined");
            if(defined)
            {
                bool value = unwrap_free<bool>(ctx, v, "value");
                t.set(value);
            }
            return t;
        }
    };

    template<>
    struct js_traits<StringArray>
    {
        static StringArray unwrap(JSContext *ctx, JSValueConst v) {
            StringArray arr;
            auto length = unwrap_free<uint32_t>(ctx, v, "length");
            for (uint32_t i = 0; i < length; i++) {
                arr.push_back(JS_GetPropertyIndexToString(ctx, v, i));
            }
            return arr;
        }

        static JSValue wrap(JSContext *ctx, const StringArray& arr) {
            JSValue jsArray = JS_NewArray(ctx);
            for (std::size_t i = 0; i < arr.size(); i++) {
                JS_SetPropertyUint32(ctx, jsArray, i, JS_NewString(ctx, arr[i]));
            }
            return jsArray;
        }
    };

    template<>
    struct js_traits<Proxy>
    {
        static JSValue wrap(JSContext *ctx, const Proxy &n) noexcept
        {
            JSValue obj = JS_NewObjectProto(ctx, JS_NULL);
            if (JS_IsException(obj)) {
                return obj;
            }

            JS_DefinePropertyValueStr(ctx, obj, "Type", js_traits<ProxyType>::wrap(ctx, n.Type), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Id", JS_NewUint32(ctx, n.Id), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "GroupId", JS_NewUint32(ctx, n.GroupId), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Group", JS_NewString(ctx, n.Group), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Remark", JS_NewString(ctx, n.Remark), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Server", JS_NewString(ctx, n.Hostname), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Port", JS_NewInt32(ctx, n.Port), JS_PROP_C_W_E);

            JS_DefinePropertyValueStr(ctx, obj, "Username", JS_NewString(ctx, n.Username), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Password", JS_NewString(ctx, n.Password), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "EncryptMethod", JS_NewString(ctx, n.EncryptMethod), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Plugin", JS_NewString(ctx, n.Plugin), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "PluginOption", JS_NewString(ctx, n.PluginOption), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Protocol", JS_NewString(ctx, n.Protocol), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "ProtocolParam", JS_NewString(ctx, n.ProtocolParam), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "OBFS", JS_NewString(ctx, n.OBFS), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "OBFSParam", JS_NewString(ctx, n.OBFSParam), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "UserId", JS_NewString(ctx, n.UserId), JS_PROP_C_W_E);

            JS_DefinePropertyValueStr(ctx, obj, "AlterId", JS_NewInt32(ctx, n.AlterId), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "TransferProtocol", JS_NewString(ctx, n.TransferProtocol), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "FakeType", JS_NewString(ctx, n.FakeType), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "TLSSecure", JS_NewBool(ctx, n.TLSSecure), JS_PROP_C_W_E);

            JS_DefinePropertyValueStr(ctx, obj, "Host", JS_NewString(ctx, n.Host), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Path", JS_NewString(ctx, n.Path), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Edge", JS_NewString(ctx, n.Edge), JS_PROP_C_W_E);

            JS_DefinePropertyValueStr(ctx, obj, "QUICSecure", JS_NewString(ctx, n.QUICSecure), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "QUICSecret", JS_NewString(ctx, n.QUICSecret), JS_PROP_C_W_E);

            JS_DefinePropertyValueStr(ctx, obj, "UDP", js_traits<tribool>::wrap(ctx, n.UDP), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "TCPFastOpen", js_traits<tribool>::wrap(ctx, n.TCPFastOpen), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "AllowInsecure", js_traits<tribool>::wrap(ctx, n.AllowInsecure), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "TLS13", js_traits<tribool>::wrap(ctx, n.TLS13), JS_PROP_C_W_E);

            JS_DefinePropertyValueStr(ctx, obj, "SnellVersion", JS_NewInt32(ctx, n.SnellVersion), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "SnellReuse", js_traits<tribool>::wrap(ctx, n.SnellReuse), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "SnellUserKey", JS_NewString(ctx, n.SnellUserKey), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "SnellNetwork", JS_NewString(ctx, n.SnellNetwork), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "SnellMode", JS_NewString(ctx, n.SnellMode), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "SnellUDPPort", JS_NewUint32(ctx, n.SnellUDPPort), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "ShadowTLSPassword", JS_NewString(ctx, n.ShadowTLSPassword), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "ShadowTLSSNI", JS_NewString(ctx, n.ShadowTLSSNI), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "ShadowTLSVersion", JS_NewUint32(ctx, n.ShadowTLSVersion), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "ServerName", JS_NewString(ctx, n.ServerName), JS_PROP_C_W_E);

            JS_DefinePropertyValueStr(ctx, obj, "SelfIP", JS_NewString(ctx, n.SelfIP), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "SelfIPv6", JS_NewString(ctx, n.SelfIPv6), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "PublicKey", JS_NewString(ctx, n.PublicKey), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "PrivateKey", JS_NewString(ctx, n.PrivateKey), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "PreSharedKey", JS_NewString(ctx, n.PreSharedKey), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "DnsServers", js_traits<StringArray>::wrap(ctx, n.DnsServers), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Mtu", JS_NewUint32(ctx, n.Mtu), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "AllowedIPs", JS_NewString(ctx, n.AllowedIPs), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "KeepAlive", JS_NewUint32(ctx, n.KeepAlive), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "TestUrl", JS_NewString(ctx, n.TestUrl), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "ClientId", JS_NewString(ctx, n.ClientId), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Ports", JS_NewString(ctx, n.Ports), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Auth", JS_NewString(ctx, n.Auth), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "AuthStr", JS_NewString(ctx, n.AuthStr), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Alpn", JS_NewString(ctx, n.Alpn), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "AlpnList", js_traits<StringArray>::wrap(ctx, n.AlpnList), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "UpMbps", JS_NewString(ctx, n.UpMbps), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "DownMbps", JS_NewString(ctx, n.DownMbps), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "HysteriaHopInterval", JS_NewString(ctx, n.HysteriaHopInterval), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "MieruProfile", JS_NewString(ctx, n.MieruProfile), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "MieruSourceId", JS_NewString(ctx, n.MieruSourceId), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "MieruSourceRemark", JS_NewString(ctx, n.MieruSourceRemark), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "MieruBindingIndex", JS_NewUint32(ctx, n.MieruBindingIndex), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "MieruHasUnknownParameters", JS_NewBool(ctx, n.MieruHasUnknownParameters), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "MieruHandshakeMode", JS_NewString(ctx, n.MieruHandshakeMode), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "MieruTrafficPattern", JS_NewString(ctx, n.MieruTrafficPattern), JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, obj, "Insecure", JS_NewString(ctx, n.Insecure), JS_PROP_C_W_E);
            return obj;
        }

        static Proxy unwrap(JSContext *ctx, JSValueConst v)
        {
            Proxy node;
            node.Type = unwrap_free<ProxyType>(ctx, v, "Type");
            node.Id = unwrap_free<int32_t>(ctx, v, "Id");
            node.GroupId = unwrap_free<int32_t>(ctx, v, "GroupId");
            node.Group = unwrap_free<std::string>(ctx, v, "Group");
            node.Remark = unwrap_free<std::string>(ctx, v, "Remark");
            node.Hostname = unwrap_free<std::string>(ctx, v, "Server");
            node.Port = unwrap_free<uint32_t>(ctx, v, "Port");

            node.Username = unwrap_free<std::string>(ctx, v, "Username");
            node.Password = unwrap_free<std::string>(ctx, v, "Password");
            node.EncryptMethod = unwrap_free<std::string>(ctx, v, "EncryptMethod");
            node.Plugin = unwrap_free<std::string>(ctx, v, "Plugin");
            node.PluginOption = unwrap_free<std::string>(ctx, v, "PluginOption");
            node.Protocol = unwrap_free<std::string>(ctx, v, "Protocol");
            node.ProtocolParam = unwrap_free<std::string>(ctx, v, "ProtocolParam");
            node.OBFS = unwrap_free<std::string>(ctx, v, "OBFS");
            node.OBFSParam = unwrap_free<std::string>(ctx, v, "OBFSParam");
            node.UserId = unwrap_free<std::string>(ctx, v, "UserId");
            node.AlterId = unwrap_free<uint32_t>(ctx, v, "AlterId");
            node.TransferProtocol = unwrap_free<std::string>(ctx, v, "TransferProtocol");
            node.FakeType = unwrap_free<std::string>(ctx, v, "FakeType");
            node.TLSSecure = unwrap_free<bool>(ctx, v, "TLSSecure");

            node.Host = unwrap_free<std::string>(ctx, v, "Host");
            node.Path = unwrap_free<std::string>(ctx, v, "Path");
            node.Edge = unwrap_free<std::string>(ctx, v, "Edge");

            node.QUICSecure = unwrap_free<std::string>(ctx, v, "QUICSecure");
            node.QUICSecret = unwrap_free<std::string>(ctx, v, "QUICSecret");

            node.UDP = unwrap_free<tribool>(ctx, v, "UDP");
            node.TCPFastOpen = unwrap_free<tribool>(ctx, v, "TCPFastOpen");
            node.AllowInsecure = unwrap_free<tribool>(ctx, v, "AllowInsecure");
            node.TLS13 = unwrap_free<tribool>(ctx, v, "TLS13");

            node.SnellVersion = unwrap_free<int32_t>(ctx, v, "SnellVersion");
            node.SnellReuse = unwrap_free<tribool>(ctx, v, "SnellReuse");
            node.SnellUserKey = unwrap_free<std::string>(ctx, v, "SnellUserKey");
            node.SnellNetwork = unwrap_free<std::string>(ctx, v, "SnellNetwork");
            node.SnellMode = unwrap_free<std::string>(ctx, v, "SnellMode");
            node.SnellUDPPort = unwrap_free<uint32_t>(ctx, v, "SnellUDPPort");
            node.ShadowTLSPassword = unwrap_free<std::string>(ctx, v, "ShadowTLSPassword");
            node.ShadowTLSSNI = unwrap_free<std::string>(ctx, v, "ShadowTLSSNI");
            node.ShadowTLSVersion = unwrap_free<uint32_t>(ctx, v, "ShadowTLSVersion");
            node.ServerName = unwrap_free<std::string>(ctx, v, "ServerName");

            node.SelfIP = unwrap_free<std::string>(ctx, v, "SelfIP");
            node.SelfIPv6 = unwrap_free<std::string>(ctx, v, "SelfIPv6");
            node.PublicKey = unwrap_free<std::string>(ctx, v, "PublicKey");
            node.PrivateKey = unwrap_free<std::string>(ctx, v, "PrivateKey");
            node.PreSharedKey = unwrap_free<std::string>(ctx, v, "PreSharedKey");
            node.DnsServers = unwrap_free<StringArray>(ctx, v, "DnsServers");
            node.Mtu = unwrap_free<uint32_t>(ctx, v, "Mtu");
            node.AllowedIPs = unwrap_free<std::string>(ctx, v, "AllowedIPs");
            node.KeepAlive = unwrap_free<uint32_t>(ctx, v, "KeepAlive");
            node.TestUrl = unwrap_free<std::string>(ctx, v, "TestUrl");
            node.ClientId = unwrap_free<std::string>(ctx, v, "ClientId");
            node.Ports = unwrap_free<std::string>(ctx, v, "Ports");
            node.Auth = unwrap_free<std::string>(ctx, v, "Auth");
            node.AuthStr = unwrap_free<std::string>(ctx, v, "AuthStr");
            node.Alpn = unwrap_free<std::string>(ctx, v, "Alpn");
            node.AlpnList = unwrap_free<StringArray>(ctx, v, "AlpnList");
            node.UpMbps = unwrap_free<std::string>(ctx, v, "UpMbps");
            node.DownMbps = unwrap_free<std::string>(ctx, v, "DownMbps");
            node.HysteriaHopInterval = unwrap_free<std::string>(ctx, v, "HysteriaHopInterval");
            node.MieruProfile = unwrap_free<std::string>(ctx, v, "MieruProfile");
            node.MieruSourceId = unwrap_free<std::string>(ctx, v, "MieruSourceId");
            node.MieruSourceRemark = unwrap_free<std::string>(ctx, v, "MieruSourceRemark");
            node.MieruBindingIndex = unwrap_free<uint32_t>(ctx, v, "MieruBindingIndex");
            node.MieruHasUnknownParameters = unwrap_free<bool>(ctx, v, "MieruHasUnknownParameters");
            node.MieruHandshakeMode = unwrap_free<std::string>(ctx, v, "MieruHandshakeMode");
            node.MieruTrafficPattern = unwrap_free<std::string>(ctx, v, "MieruTrafficPattern");
            node.Insecure = unwrap_free<std::string>(ctx, v, "Insecure");
            
            return node;
        }
    };
}

template <typename Fn>
void script_safe_runner(qjs::Runtime *runtime, qjs::Context *context, Fn runnable, bool clean_context = false)
{
    // Operator scripts can use QuickJS's os and std modules independently
    // of SCE's HTTP client. Offline generation cannot run them safely.
    if(offline_generation::blockExternalAccess())
        return;
    qjs::Runtime *internal_runtime = runtime;
    qjs::Context *internal_context = context;
    std::unique_ptr<qjs::Runtime> owned_runtime;
    std::unique_ptr<qjs::Context> owned_context;
    bool clean_context_initialized = false;
    defer(if(clean_context_initialized && internal_context)
              (void)script_cleanup(*internal_context);)
    if(clean_context)
    {
        owned_runtime = std::make_unique<qjs::Runtime>(forceMaxQuickJsAllocator());
        internal_runtime = owned_runtime.get();
        const ScriptNestedRuntimeBudget nested =
            currentScriptNestedRuntimeBudget();
        if(nested.active)
        {
            JS_SetMemoryLimit(internal_runtime->rt, nested.heap_bytes);
            JS_SetMaxStackSize(internal_runtime->rt, nested.stack_bytes);
            if(nested.interrupt_handler)
                JS_SetInterruptHandler(internal_runtime->rt,
                                       nested.interrupt_handler,
                                       nested.interrupt_opaque);
        }
        script_runtime_init(*internal_runtime);
        owned_context = std::make_unique<qjs::Context>(*internal_runtime);
        internal_context = owned_context.get();
        if(script_context_init(*internal_context) != 0)
        {
            (void)script_cleanup(*internal_context);
            throw std::runtime_error("QuickJS clean context initialization failed");
        }
        clean_context_initialized = true;
    }
    // A bounded QuickJS lane owns the runtime and lends only its initialized
    // Context to conversion code. The runtime pointer remains null so the
    // legacy extra_settings destructor cannot accidentally free lane-owned
    // state; a valid context is sufficient to execute the callback.
    if(internal_context)
        runnable(*internal_context);
}

#else
template <typename... Args>
void script_safe_runner(Args... args) { }
#endif // NO_JS_RUNTIME

#endif // SCRIPT_QUICKJS_H_INCLUDED
