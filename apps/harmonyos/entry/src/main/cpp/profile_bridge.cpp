#include <napi/native_api.h>

#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <memory>
#include <new>
#include <unistd.h>
#include <utility>

extern "C" int cor_harmony_import_profile(const char *root, int owned_fd);
extern "C" int cor_harmony_saved_profile(const char *root);
void define_vpn_exports(napi_env env, napi_value exports);

namespace {
struct ProfileWork {
    char root[PATH_MAX];
    int fd = -1;
    int result = -1;
    napi_deferred deferred = nullptr;
    napi_async_work work = nullptr;

    ~ProfileWork() {
        if (fd >= 0) {
            close(fd);
        }
    }
};

napi_value fail(napi_env env, const char *message) {
    napi_throw_error(env, nullptr, message);
    return nullptr;
}

void execute(napi_env, void *data) {
    auto &work = *static_cast<ProfileWork *>(data);
    if (work.fd >= 0) {
        work.result = cor_harmony_import_profile(work.root, std::exchange(work.fd, -1));
    } else {
        work.result = cor_harmony_saved_profile(work.root);
    }
}

void complete(napi_env env, napi_status status, void *data) {
    std::unique_ptr<ProfileWork> work(static_cast<ProfileWork *>(data));
    napi_value result = nullptr;
    if (status == napi_ok && work->result >= 0 &&
        napi_get_boolean(env, work->result == 1, &result) == napi_ok && result != nullptr) {
        napi_resolve_deferred(env, work->deferred, result);
    } else {
        constexpr char message[] = "Unable to process the local profile";
        napi_value reason = nullptr;
        napi_value error = nullptr;
        if ((napi_create_string_utf8(env, message, NAPI_AUTO_LENGTH, &reason) == napi_ok && reason != nullptr &&
             napi_create_error(env, nullptr, reason, &error) == napi_ok && error != nullptr) ||
            (napi_get_undefined(env, &error) == napi_ok && error != nullptr)) {
            napi_reject_deferred(env, work->deferred, error);
        }
    }
    napi_delete_async_work(env, work->work);
}

napi_value queue(napi_env env, napi_callback_info info, bool importing) {
    size_t count = 2;
    napi_value args[2];
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != (importing ? 2 : 1)) {
        return fail(env, "Invalid local profile request");
    }

    auto work = std::unique_ptr<ProfileWork>(new (std::nothrow) ProfileWork {});
    if (!work) {
        return fail(env, "Unable to allocate local profile work");
    }
    size_t length;
    if (napi_get_value_string_utf8(env, args[0], nullptr, 0, &length) != napi_ok ||
        length == 0 || length >= sizeof(work->root) ||
        napi_get_value_string_utf8(env, args[0], work->root, sizeof(work->root), nullptr) != napi_ok ||
        std::strlen(work->root) != length) {
        return fail(env, "Invalid application files directory");
    }

    if (importing) {
        int32_t source_fd;
        if (napi_get_value_int32(env, args[1], &source_fd) != napi_ok || source_fd < 0) {
            return fail(env, "Invalid selected file descriptor");
        }
        work->fd = fcntl(source_fd, F_DUPFD_CLOEXEC, 0);
        if (work->fd < 0) {
            return fail(env, "Unable to read the selected file");
        }
    }

    napi_value promise;
    napi_value name;
    if (napi_create_promise(env, &work->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "ClashLocalProfile", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, execute, complete, work.get(), &work->work) != napi_ok) {
        return fail(env, "Unable to prepare local profile work");
    }
    if (napi_queue_async_work(env, work->work) != napi_ok) {
        napi_delete_async_work(env, work->work);
        return fail(env, "Unable to schedule local profile work");
    }
    work.release();
    return promise;
}

napi_value import_profile(napi_env env, napi_callback_info info) {
    return queue(env, info, true);
}

napi_value saved_profile(napi_env env, napi_callback_info info) {
    return queue(env, info, false);
}

napi_value init(napi_env env, napi_value exports) {
    const napi_property_descriptor properties[] = {
        {"importProfile", nullptr, import_profile, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"savedProfile", nullptr, saved_profile, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties);
    define_vpn_exports(env, exports);
    return exports;
}

napi_module module {1, 0, nullptr, init, "cor_harmony", nullptr, {0}};
} // namespace

extern "C" __attribute__((constructor)) void register_cor_harmony() {
    napi_module_register(&module);
}
