#include <napi.h>
#include <cstdint>
#include <new>
#include <vector>

extern "C" {
int curve25519_donna(uint8_t *mypublic, const uint8_t *secret, const uint8_t *basepoint);
int curve25519_sign(uint8_t *signature, const uint8_t *curve25519_privkey,
                    const uint8_t *msg, size_t msg_len);
int curve25519_verify(const uint8_t *signature, const uint8_t *curve25519_pubkey,
                      const uint8_t *msg, size_t msg_len);
}

namespace {

enum TaskType { DONNA, SIGN, VERIFY };

class Task : public Napi::AsyncWorker {
public:
    Napi::Reference<Napi::Buffer<uint8_t>> input1_ref;
    Napi::Reference<Napi::Buffer<uint8_t>> input2_ref;
    Napi::Reference<Napi::Buffer<uint8_t>> input3_ref;
    const uint8_t* input1_data;
    const uint8_t* input2_data;
    const uint8_t* input3_data;
    size_t input1_len;
    size_t input2_len;
    size_t input3_len;
    TaskType type;
    uint8_t result[64];
    size_t result_len;
    bool success;
    bool refs_released;

    Task(Napi::Function& callback, Napi::Buffer<uint8_t> i1,
         Napi::Buffer<uint8_t> i2, TaskType t)
        : Napi::AsyncWorker(callback), input1_data(i1.Data()), input2_data(i2.Data()),
          input3_data(nullptr), input1_len(i1.Length()), input2_len(i2.Length()),
          input3_len(0), type(t), result_len(0), success(false),
          refs_released(false) {
        input1_ref = Napi::Persistent(i1);
        input2_ref = Napi::Persistent(i2);
    }

    Task(Napi::Function& callback, Napi::Buffer<uint8_t> i1,
         Napi::Buffer<uint8_t> i2, Napi::Buffer<uint8_t> i3)
        : Napi::AsyncWorker(callback), input1_data(i1.Data()), input2_data(i2.Data()),
          input3_data(i3.Data()), input1_len(i1.Length()), input2_len(i2.Length()),
          input3_len(i3.Length()), type(VERIFY), result_len(0), success(false), refs_released(false) {
        input1_ref = Napi::Persistent(i1);
        input2_ref = Napi::Persistent(i2);
        input3_ref = Napi::Persistent(i3);
    }

protected:
    void Execute() override {
        switch (type) {
            case DONNA: {
                if (input1_len != 32 || input2_len != 32) {
                    SetError("Inputs must be 32 bytes");
                    return;
                }

                result_len = 32;
                if (curve25519_donna(result, input1_data, input2_data) != 0) {
                    SetError("curve25519_donna failed");
                    return;
                }
                success = true;
                break;
            }
            case SIGN: {
                if (input1_len != 32) {
                    SetError("Private key must be 32 bytes");
                    return;
                }

                result_len = 64;
                if (curve25519_sign(result, input1_data, input2_data, input2_len) != 0) {
                    SetError("curve25519_sign failed");
                    return;
                }
                success = true;
                break;
            }
            case VERIFY: {
                if (input1_len != 64) {
                    SetError("Signature must be 64 bytes");
                    return;
                }
                if (input2_len != 32) {
                    SetError("Public key must be 32 bytes");
                    return;
                }

                const int verify_result =
                    curve25519_verify(input1_data, input2_data, input3_data, input3_len);
                if (verify_result < -1) {
                    SetError("curve25519_verify internal failure");
                    return;
                }
                success = verify_result == 0;
                break;
            }
        }
    }

    void OnOK() override {
        ReleaseInputRefs();
        Napi::HandleScope scope(Env());

        if (type == VERIFY) {
            Callback().Call({Env().Null(), Napi::Boolean::New(Env(), success)});
            return;
        }

        auto resultBuffer = Napi::Buffer<uint8_t>::Copy(Env(), result, result_len);
        Callback().Call({Env().Null(), resultBuffer});
    }

    void OnError(const Napi::Error& e) override {
        ReleaseInputRefs();
        Napi::HandleScope scope(Env());
        Callback().Call({e.Value(), Env().Undefined()});
    }

private:
    void ReleaseInputRefs() {
        if (!refs_released) {
            refs_released = true;
            input1_ref.Reset();
            input2_ref.Reset();
            input3_ref.Reset();
        }
    }
};

template <typename MakeTaskFn>
Napi::Value EnqueueTask(Napi::Env env, MakeTaskFn&& make_task) {
    Task* worker = make_task();
    if (!worker) {
        Napi::Error::New(env, "Failed to allocate crypto worker").ThrowAsJavaScriptException();
        return env.Null();
    }

    worker->Queue();
    return env.Undefined();
}

}  // namespace

Napi::Value Curve25519_Donna(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();

    if (info.Length() != 3) {
        Napi::TypeError::New(env, "Wrong number of arguments").ThrowAsJavaScriptException();
        return env.Null();
    }

    if (!info[0].IsBuffer() || !info[1].IsBuffer() || !info[2].IsFunction()) {
        Napi::TypeError::New(env, "Wrong arguments").ThrowAsJavaScriptException();
        return env.Null();
    }

    auto secret = info[0].As<Napi::Buffer<uint8_t>>();
    auto basepoint = info[1].As<Napi::Buffer<uint8_t>>();
    auto callback = info[2].As<Napi::Function>();

    if (secret.Length() != 32 || basepoint.Length() != 32) {
        Napi::TypeError::New(env, "Inputs must be 32 bytes").ThrowAsJavaScriptException();
        return env.Null();
    }

    return EnqueueTask(env, [&]() {
        return new (std::nothrow) Task(
            callback,
            secret,
            basepoint,
            DONNA
        );
    });
}

Napi::Value Curve25519_Sign(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();

    if (info.Length() != 3) {
        Napi::TypeError::New(env, "Wrong number of arguments").ThrowAsJavaScriptException();
        return env.Null();
    }

    if (!info[0].IsBuffer() || !info[1].IsBuffer() || !info[2].IsFunction()) {
        Napi::TypeError::New(env, "Wrong arguments").ThrowAsJavaScriptException();
        return env.Null();
    }

    auto privkey = info[0].As<Napi::Buffer<uint8_t>>();
    auto msg = info[1].As<Napi::Buffer<uint8_t>>();
    auto callback = info[2].As<Napi::Function>();

    if (privkey.Length() != 32) {
        Napi::TypeError::New(env, "Private key must be 32 bytes").ThrowAsJavaScriptException();
        return env.Null();
    }

    return EnqueueTask(env, [&]() {
        return new (std::nothrow) Task(
            callback,
            privkey,
            msg,
            SIGN
        );
    });
}

Napi::Value Curve25519_Verify(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();

    if (info.Length() != 4) {
        Napi::TypeError::New(env, "Wrong number of arguments").ThrowAsJavaScriptException();
        return env.Null();
    }

    if (!info[0].IsBuffer() || !info[1].IsBuffer() || !info[2].IsBuffer() || !info[3].IsFunction()) {
        Napi::TypeError::New(env, "Wrong arguments").ThrowAsJavaScriptException();
        return env.Null();
    }

    auto signature = info[0].As<Napi::Buffer<uint8_t>>();
    auto pubkey = info[1].As<Napi::Buffer<uint8_t>>();
    auto msg = info[2].As<Napi::Buffer<uint8_t>>();
    auto callback = info[3].As<Napi::Function>();

    if (signature.Length() != 64) {
        Napi::TypeError::New(env, "Signature must be 64 bytes").ThrowAsJavaScriptException();
        return env.Null();
    }
    if (pubkey.Length() != 32) {
        Napi::TypeError::New(env, "Public key must be 32 bytes").ThrowAsJavaScriptException();
        return env.Null();
    }

    return EnqueueTask(env, [&]() {
        return new (std::nothrow) Task(
            callback,
            signature,
            pubkey,
            msg
        );
    });
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set("curve25519_donna", Napi::Function::New(env, Curve25519_Donna));
    exports.Set("curve25519_sign", Napi::Function::New(env, Curve25519_Sign));
    exports.Set("curve25519_verify", Napi::Function::New(env, Curve25519_Verify));
    return exports;
}

NODE_API_MODULE(signal_crypto, Init)
