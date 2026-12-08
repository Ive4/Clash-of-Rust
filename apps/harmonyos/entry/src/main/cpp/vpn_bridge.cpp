#include <napi/native_api.h>

#include <cmath>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <limits.h>
#include <memory>
#include <new>
#include <unistd.h>
#include <utility>

extern "C" int cor_harmony_vpn_available();
extern "C" int cor_harmony_scope_read(const char *root, char *output, size_t capacity);
extern "C" int cor_harmony_scope_save(const char *root, const char *draft);
extern "C" int cor_harmony_scope_resolve(const char *evidence, char *output, size_t capacity);
extern "C" int cor_harmony_vpn_reserve(const char *root, const char *generation, const char *scope);
extern "C" int cor_harmony_vpn_retire(const char *root, const char *generation, int failed);
extern "C" int cor_harmony_vpn_begin(const char *root, const char *generation, char *output, size_t capacity);
extern "C" int cor_harmony_vpn_prepare(const char *generation, const char *token);
extern "C" int cor_harmony_vpn_attach(const char *generation, int owned_fd);
extern "C" int cor_harmony_vpn_cancel(const char *generation);
extern "C" int cor_harmony_vpn_stop(const char *generation);
extern "C" int cor_harmony_vpn_finish(const char *generation, int failed);
extern "C" int cor_harmony_vpn_running(const char *generation);
extern "C" int cor_harmony_vpn_receipt(const char *root, char *output, size_t capacity);

namespace {
using Cancelled = int (*)(const void *);

struct MeowSymbols {
    char *(*run)(const char *, Cancelled, const void *) = nullptr;
    char *(*attach)(int, const char *) = nullptr;
    int (*active)() = nullptr;
    void (*stop_tun)() = nullptr;
    void (*stop_core)() = nullptr;
    void (*free_result)(char *) = nullptr;
};

template<typename T>
T symbol(void *library, const char *name) {
    // POSIX permits converting results of dlsym to the declared function pointer type.
    return reinterpret_cast<T>(dlsym(library, name));
}

MeowSymbols open_meow() {
    void *library = dlopen("libflclash_rust.so", RTLD_NOW | RTLD_LOCAL);
    if (library == nullptr) {
        return {};
    }
    MeowSymbols api;
    api.run = symbol<decltype(api.run)>(library, "FlClashRunH1");
    api.attach = symbol<decltype(api.attach)>(library, "FlClashStartTunH1");
    api.active = symbol<decltype(api.active)>(library, "FlClashTunActiveH1");
    api.stop_tun = symbol<decltype(api.stop_tun)>(library, "FlClashStopTun");
    api.stop_core = symbol<decltype(api.stop_core)>(library, "FlClashStopCore");
    api.free_result = symbol<decltype(api.free_result)>(library, "FlClashFree");
    if (!(api.run && api.attach && api.active && api.stop_tun && api.stop_core && api.free_result)) {
        dlclose(library);
        return {};
    }
    // Meow's process-wide runtime retains its worker threads between VPN sessions.
    return api;
}

const MeowSymbols &meow() {
    static const MeowSymbols api = open_meow();
    return api;
}

enum class Action {
    Reserve, Retire, Begin, Prepare, Attach, Stop, Finish, Running, Receipt,
    ScopeRead, ScopeSave, ScopeResolve
};

// A receipt can contain two 256-entry scopes; the extra byte terminates the JSON.
constexpr size_t JSON_CAPACITY = 72 * 1024 + 1;

struct VpnWork {
    Action action;
    char first[PATH_MAX] = {};
    char second[65] = {};
    std::unique_ptr<char[]> payload;
    std::unique_ptr<char[]> output;
    int fd = -1;
    bool failed = false;
    int result = -1;
    napi_deferred deferred = nullptr;
    napi_async_work work = nullptr;

    ~VpnWork() {
        if (fd >= 0) {
            close(fd);
        }
    }
};

napi_value fail(napi_env env) {
    napi_throw_error(env, nullptr, "Invalid or unavailable VPN operation");
    return nullptr;
}

bool string_arg(napi_env env, napi_value value, char *out, size_t capacity) {
    size_t length = 0;
    return napi_get_value_string_utf8(env, value, nullptr, 0, &length) == napi_ok &&
        length > 0 && length < capacity &&
        napi_get_value_string_utf8(env, value, out, capacity, nullptr) == napi_ok &&
        std::strlen(out) == length;
}

void execute(napi_env, void *data) {
    auto &work = *static_cast<VpnWork *>(data);
    switch (work.action) {
        case Action::Reserve:
            work.result = cor_harmony_vpn_reserve(work.first, work.second, work.payload.get());
            break;
        case Action::Retire: work.result = cor_harmony_vpn_retire(work.first, work.second, work.failed); break;
        case Action::Begin:
            work.result = cor_harmony_vpn_begin(work.first, work.second, work.output.get(), JSON_CAPACITY);
            break;
        case Action::Prepare: work.result = cor_harmony_vpn_prepare(work.first, work.second); break;
        case Action::Attach: work.result = cor_harmony_vpn_attach(work.first, std::exchange(work.fd, -1)); break;
        case Action::Stop: work.result = cor_harmony_vpn_stop(work.first); break;
        case Action::Finish: work.result = cor_harmony_vpn_finish(work.first, work.failed); break;
        case Action::Running: work.result = cor_harmony_vpn_running(work.first); break;
        case Action::Receipt:
            work.result = cor_harmony_vpn_receipt(work.first, work.output.get(), JSON_CAPACITY);
            break;
        case Action::ScopeRead:
            work.result = cor_harmony_scope_read(work.first, work.output.get(), JSON_CAPACITY);
            break;
        case Action::ScopeSave:
            work.result = cor_harmony_scope_save(work.first, work.payload.get());
            break;
        case Action::ScopeResolve:
            work.result = cor_harmony_scope_resolve(work.payload.get(), work.output.get(), JSON_CAPACITY);
            break;
    }
}

void complete(napi_env env, napi_status status, void *data) {
    std::unique_ptr<VpnWork> work(static_cast<VpnWork *>(data));
    napi_value value = nullptr;
    if (status == napi_ok && work->result >= 0) {
        switch (work->action) {
            case Action::Begin:
            case Action::Receipt:
            case Action::ScopeRead:
            case Action::ScopeResolve:
                status = napi_create_string_utf8(env, work->output.get(), NAPI_AUTO_LENGTH, &value);
                break;
            case Action::Prepare:
            case Action::Running:
                status = napi_get_boolean(env, work->result != 0, &value);
                break;
            default:
                status = napi_get_undefined(env, &value);
                break;
        }
    }
    if (status == napi_ok && value != nullptr) {
        napi_resolve_deferred(env, work->deferred, value);
    } else {
        napi_value message = nullptr;
        napi_value reason = nullptr;
        if ((napi_create_string_utf8(env, "VPN operation failed", NAPI_AUTO_LENGTH, &message) == napi_ok &&
             message != nullptr && napi_create_error(env, nullptr, message, &reason) == napi_ok && reason != nullptr) ||
            (napi_get_undefined(env, &reason) == napi_ok && reason != nullptr)) {
            napi_reject_deferred(env, work->deferred, reason);
        }
    }
    napi_delete_async_work(env, work->work);
}

template<Action action>
napi_value queue(napi_env env, napi_callback_info info) {
    constexpr bool two_strings = action == Action::Begin || action == Action::Prepare ||
        action == Action::Reserve || action == Action::Retire;
    constexpr bool reads_json = action == Action::Begin || action == Action::Receipt ||
        action == Action::ScopeRead || action == Action::ScopeResolve;
    constexpr bool sends_json = action == Action::Reserve || action == Action::ScopeSave ||
        action == Action::ScopeResolve;
    constexpr size_t expected = action == Action::Retire || action == Action::Reserve ? 3 :
        (two_strings || action == Action::Attach || action == Action::Finish || action == Action::ScopeSave ? 2 : 1);
    size_t count = 4;
    napi_value args[4];
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count < expected) {
        return fail(env);
    }

    int owned_fd = -1;
    if constexpr (action == Action::Attach) {
        double fd;
        if (napi_get_value_double(env, args[1], &fd) != napi_ok || !std::isfinite(fd) ||
            fd < 0 || fd > INT32_MAX || std::floor(fd) != fd) {
            return fail(env);
        }
        owned_fd = static_cast<int>(fd);
    }
    auto work = std::unique_ptr<VpnWork>(new (std::nothrow) VpnWork {action});
    if (!work) {
        if (owned_fd >= 0) {
            close(owned_fd);
        }
        return fail(env);
    }
    work->fd = owned_fd;
    if (count != expected) {
        return fail(env);
    }
    if constexpr (action != Action::ScopeResolve) {
        if (!string_arg(env, args[0], work->first, sizeof(work->first))) {
            return fail(env);
        }
    }
    if constexpr (two_strings) {
        if (!string_arg(env, args[1], work->second, sizeof(work->second))) {
            return fail(env);
        }
    }
    if constexpr (action == Action::Finish || action == Action::Retire) {
        if (napi_get_value_bool(env, args[expected - 1], &work->failed) != napi_ok) {
            return fail(env);
        }
    }
    if constexpr (sends_json) {
        work->payload.reset(new (std::nothrow) char[JSON_CAPACITY]);
        if (!work->payload || !string_arg(env, args[expected - 1], work->payload.get(), JSON_CAPACITY)) {
            return fail(env);
        }
    }
    if constexpr (reads_json) {
        work->output.reset(new (std::nothrow) char[JSON_CAPACITY]);
        if (!work->output) {
            return fail(env);
        }
    }
    napi_value promise;
    napi_value name;
    if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "ClashVpnSession", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, execute, complete, work.get(), &work->work) != napi_ok) {
        return fail(env);
    }
    if (napi_queue_async_work(env, work->work) != napi_ok) {
        napi_delete_async_work(env, work->work);
        return fail(env);
    }
    work.release();
    return promise;
}

napi_value available(napi_env env, napi_callback_info) {
    napi_value value;
    if (napi_get_boolean(env, cor_harmony_vpn_available() != 0, &value) != napi_ok) {
        return fail(env);
    }
    return value;
}

napi_value cancel(napi_env env, napi_callback_info info) {
    size_t count = 2;
    napi_value args[2];
    char generation[33];
    napi_value value;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 1 ||
        !string_arg(env, args[0], generation, sizeof(generation)) ||
        napi_get_boolean(env, cor_harmony_vpn_cancel(generation) == 0, &value) != napi_ok) {
        return fail(env);
    }
    return value;
}
} // namespace

extern "C" int cor_harmony_meow_available() { return meow().run != nullptr; }
extern "C" char *cor_harmony_meow_run(const char *settings, Cancelled cancelled, const void *context) {
    return meow().run(settings, cancelled, context);
}
extern "C" char *cor_harmony_meow_attach(int fd, const char *settings) { return meow().attach(fd, settings); }
extern "C" int cor_harmony_meow_tun_active() { return meow().active(); }
extern "C" void cor_harmony_meow_stop_tun() { meow().stop_tun(); }
extern "C" void cor_harmony_meow_stop_core() { meow().stop_core(); }
extern "C" void cor_harmony_meow_free(char *value) { meow().free_result(value); }

void define_vpn_exports(napi_env env, napi_value exports) {
    const napi_property_descriptor properties[] = {
        {"vpnAvailable", nullptr, available, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnReserve", nullptr, queue<Action::Reserve>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnRetire", nullptr, queue<Action::Retire>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnBegin", nullptr, queue<Action::Begin>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnPrepare", nullptr, queue<Action::Prepare>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnAttach", nullptr, queue<Action::Attach>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnCancel", nullptr, cancel, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnStop", nullptr, queue<Action::Stop>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnFinish", nullptr, queue<Action::Finish>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnRunning", nullptr, queue<Action::Running>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"vpnReceipt", nullptr, queue<Action::Receipt>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"scopeRead", nullptr, queue<Action::ScopeRead>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"scopeSave", nullptr, queue<Action::ScopeSave>, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"scopeResolve", nullptr, queue<Action::ScopeResolve>, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties);
}
