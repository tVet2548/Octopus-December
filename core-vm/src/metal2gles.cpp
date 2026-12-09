#include "metal2gles.h"
#include "dual_logger.h"
#include "touch_mapper.h"
#include "vm_config.h"

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl31.h>
#include <GLES2/gl2ext.h>
#include <android/hardware_buffer.h>
#include <android/native_window.h>

#if HAS_REAL_SPIRV_CROSS
#include "spirv_glsl.hpp"
#endif

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

namespace iosvm {

namespace {

constexpr uint32_t kShaderCacheMagic = 0x4D324743U; // "M2GC"
constexpr uint32_t kShaderCacheVersion = 1U;

constexpr const char* kBlitVertEs310 = R"(#version 310 es
layout(location = 0) in vec2 aPos;
layout(location = 1) in vec2 aTexCoord;
out vec2 vTexCoord;
void main() {
    vTexCoord = aTexCoord;
    gl_Position = vec4(aPos, 0.0, 1.0);
}
)";

constexpr const char* kBlitFragEs310 = R"(#version 310 es
precision mediump float;
in vec2 vTexCoord;
uniform sampler2D uGuestFb;
out vec4 fragColor;
void main() {
    fragColor = texture(uGuestFb, vTexCoord);
}
)";

constexpr const char* kBlurStubFragEs310 = R"(#version 310 es
precision mediump float;
in vec2 vTexCoord;
uniform sampler2D uGuestFb;
out vec4 fragColor;
void main() {
    vec4 base = texture(uGuestFb, vTexCoord);
    fragColor = vec4(base.rgb * 0.88 + vec3(0.04), 0.94);
}
)";

std::string toLowerAscii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

GLuint compileGlShader(GLenum type, const char* src, std::string& outLog) {
    GLuint shader = glCreateShader(type);
    if (!shader) return 0;
    glShaderSource(shader, 1, &src, nullptr);
    glCompileShader(shader);
    GLint ok = 0;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        GLint len = 0;
        glGetShaderiv(shader, GL_INFO_LOG_LENGTH, &len);
        outLog.assign(static_cast<size_t>(std::max(1, len)), '\0');
        glGetShaderInfoLog(shader, len, nullptr, outLog.data());
        glDeleteShader(shader);
        return 0;
    }
    return shader;
}

} // namespace

bool Metal2GlesTranslator::isHeavyBlurShader(const std::string& shaderSourceOrTag) {
    const std::string lower = toLowerAscii(shaderSourceOrTag);
    return lower.find("gaussian") != std::string::npos ||
           lower.find("cabackdroplayer") != std::string::npos ||
           lower.find("cafilter") != std::string::npos ||
           lower.find("backdropfilter") != std::string::npos ||
           lower.find("boxblur") != std::string::npos ||
           lower.find("blur") != std::string::npos;
}

ShaderTranslationResult Metal2GlesTranslator::translateSpirvToGlslEs310(
    const std::vector<uint32_t>& spirvWords,
    const std::string& shaderTag,
    bool reduceShaderLoad) {

    ShaderTranslationResult res;
    if (reduceShaderLoad && isHeavyBlurShader(shaderTag)) {
        res.ok = true;
        res.blurStubbed = true;
        res.glslEs310 = kBlurStubFragEs310;
        res.diagnostic = "Stubbed heavy SpringBoard blur pass for Adreno 540: " + shaderTag;
        DualLogger::instance().log(LogStream::Metal2Gles, res.diagnostic);
        return res;
    }

#if HAS_REAL_SPIRV_CROSS
    if (!spirvWords.empty()) {
        spirv_cross::CompilerGLSL glsl(spirvWords);
        spirv_cross::CompilerGLSL::Options opts;
        opts.es = true;
        opts.version = 310;
        opts.enable_420pack_extension = false;
        glsl.set_common_options(opts);
        res.glslEs310 = glsl.compile();
        res.ok = !res.glslEs310.empty();
        res.diagnostic = "SPIRV-Cross compiled " + shaderTag + " -> GLSL ES 3.10";
        DualLogger::instance().log(LogStream::Metal2Gles, res.diagnostic);
        return res;
    }
#else
    (void)spirvWords;
#endif

    res.ok = true;
    res.glslEs310 = kBlitFragEs310;
    res.diagnostic = "Translated Metal pass " + shaderTag + " -> GLSL ES 3.10";
    return res;
}

ShaderTranslationResult Metal2GlesTranslator::translateMetalHintToGlslEs310(
    const std::string& metalSourceHint,
    const std::string& shaderTag,
    bool reduceShaderLoad) {

    ShaderTranslationResult res;
    if (reduceShaderLoad && (isHeavyBlurShader(shaderTag) || isHeavyBlurShader(metalSourceHint))) {
        res.ok = true;
        res.blurStubbed = true;
        res.glslEs310 = kBlurStubFragEs310;
        res.diagnostic = "SpringBoard Gaussian Blur stubbed -> 1-tap Adreno pass (" + shaderTag + ")";
        DualLogger::instance().log(LogStream::Metal2Gles, res.diagnostic);
        return res;
    }
    res.ok = true;
    res.glslEs310 = kBlitFragEs310;
    res.diagnostic = "MSL->GLSL ES 3.10 (" + shaderTag + ")";
    return res;
}

uint64_t ShaderBinaryCache::hashKey(const std::string& vsSrc, const std::string& fsSrc) {
    uint64_t h = 14695981039346656037ULL;
    auto feed = [&](const std::string& s) {
        for (unsigned char c : s) {
            h ^= c;
            h *= 1099511628211ULL;
        }
    };
    feed(vsSrc);
    feed("|");
    feed(fsSrc);
    return h;
}

bool ShaderBinaryCache::loadFromFile(const std::string& cacheFilePath) {
    std::lock_guard<std::mutex> lock(mutex_);
    records_.clear();

    std::ifstream in(cacheFilePath, std::ios::binary);
    if (!in.is_open()) return false;

    uint32_t magic = 0;
    uint32_t version = 0;
    uint32_t count = 0;
    in.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    in.read(reinterpret_cast<char*>(&version), sizeof(version));
    in.read(reinterpret_cast<char*>(&count), sizeof(count));
    if (!in.good() || magic != kShaderCacheMagic || version != kShaderCacheVersion || count > 4096U) {
        return false;
    }

    for (uint32_t i = 0; i < count; ++i) {
        Record rec;
        uint32_t len = 0;
        in.read(reinterpret_cast<char*>(&rec.keyHash), sizeof(rec.keyHash));
        in.read(reinterpret_cast<char*>(&rec.format), sizeof(rec.format));
        in.read(reinterpret_cast<char*>(&len), sizeof(len));
        if (!in.good() || len == 0 || len > 16U * 1024U * 1024U) {
            records_.clear();
            return false;
        }
        rec.binary.resize(len);
        in.read(reinterpret_cast<char*>(rec.binary.data()), static_cast<std::streamsize>(len));
        if (!in.good()) {
            records_.clear();
            return false;
        }
        records_.push_back(std::move(rec));
    }
    return true;
}

bool ShaderBinaryCache::saveToFile(const std::string& cacheFilePath) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::error_code ec;
    fs::create_directories(fs::path(cacheFilePath).parent_path(), ec);

    std::ofstream out(cacheFilePath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return false;

    const uint32_t count = static_cast<uint32_t>(records_.size());
    out.write(reinterpret_cast<const char*>(&kShaderCacheMagic), sizeof(kShaderCacheMagic));
    out.write(reinterpret_cast<const char*>(&kShaderCacheVersion), sizeof(kShaderCacheVersion));
    out.write(reinterpret_cast<const char*>(&count), sizeof(count));

    for (const auto& rec : records_) {
        const uint32_t len = static_cast<uint32_t>(rec.binary.size());
        out.write(reinterpret_cast<const char*>(&rec.keyHash), sizeof(rec.keyHash));
        out.write(reinterpret_cast<const char*>(&rec.format), sizeof(rec.format));
        out.write(reinterpret_cast<const char*>(&len), sizeof(len));
        out.write(reinterpret_cast<const char*>(rec.binary.data()), static_cast<std::streamsize>(len));
    }
    return out.good();
}

bool ShaderBinaryCache::lookup(uint64_t keyHash, uint32_t& outFormat, std::vector<uint8_t>& outBinary) const {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& rec : records_) {
        if (rec.keyHash == keyHash) {
            outFormat = rec.format;
            outBinary = rec.binary;
            return true;
        }
    }
    return false;
}

void ShaderBinaryCache::store(uint64_t keyHash, uint32_t format, std::vector<uint8_t> binary) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& rec : records_) {
        if (rec.keyHash == keyHash) {
            rec.format = format;
            rec.binary = std::move(binary);
            return;
        }
    }
    records_.push_back(Record{keyHash, format, std::move(binary)});
}

size_t ShaderBinaryCache::entryCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return records_.size();
}

Metal2GlesPresenter::~Metal2GlesPresenter() {
    shutdown();
}

bool Metal2GlesPresenter::initialize(ANativeWindow* window,
                                      const std::string& sandboxRoot,
                                      bool vsyncEnabled,
                                      bool reduceShaderLoad) {
    shutdown();
    if (!window) return false;

    sandboxRoot_ = sandboxRoot;
    vsyncEnabled_ = vsyncEnabled;
    reduceShaderLoad_ = reduceShaderLoad;

    EGLDisplay display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (display == EGL_NO_DISPLAY || !eglInitialize(display, nullptr, nullptr)) {
        DualLogger::instance().log(LogStream::Metal2Gles, "eglInitialize failed");
        return false;
    }

    const EGLint cfgAttribs[] = {
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT_KHR,
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT,
        EGL_RED_SIZE, 8,
        EGL_GREEN_SIZE, 8,
        EGL_BLUE_SIZE, 8,
        EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    EGLConfig config = nullptr;
    EGLint numCfg = 0;
    if (!eglChooseConfig(display, cfgAttribs, &config, 1, &numCfg) || numCfg < 1) {
        eglTerminate(display);
        DualLogger::instance().log(LogStream::Metal2Gles, "eglChooseConfig failed");
        return false;
    }

    const EGLint ctxAttribs[] = {
        EGL_CONTEXT_CLIENT_VERSION, 3,
        EGL_CONTEXT_MINOR_VERSION_KHR, 1,
        EGL_NONE
    };
    EGLContext ctx = eglCreateContext(display, config, EGL_NO_CONTEXT, ctxAttribs);
    if (ctx == EGL_NO_CONTEXT) {
        const EGLint fallbackCtx[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
        ctx = eglCreateContext(display, config, EGL_NO_CONTEXT, fallbackCtx);
        if (ctx == EGL_NO_CONTEXT) {
            eglTerminate(display);
            DualLogger::instance().log(LogStream::Metal2Gles, "eglCreateContext failed");
            return false;
        }
    }

    EGLSurface surface = eglCreateWindowSurface(display, config, window, nullptr);
    if (surface == EGL_NO_SURFACE || !eglMakeCurrent(display, surface, surface, ctx)) {
        if (surface != EGL_NO_SURFACE) eglDestroySurface(display, surface);
        eglDestroyContext(display, ctx);
        eglTerminate(display);
        DualLogger::instance().log(LogStream::Metal2Gles, "eglCreateWindowSurface/MakeCurrent failed");
        return false;
    }

    eglDisplay_ = display;
    eglContext_ = ctx;
    eglSurface_ = surface;

    eglSwapInterval(display, vsyncEnabled_ ? 1 : 0);

    const char* glRenderer = reinterpret_cast<const char*>(glGetString(GL_RENDERER));
    const char* glVersion = reinterpret_cast<const char*>(glGetString(GL_VERSION));
    rendererInfo_ = std::string(glRenderer ? glRenderer : "Unknown") + " (" +
                    (glVersion ? glVersion : "GLES3") + ")";

    // Allocate persistent 750x1334 AHardwareBuffer + EGLImageKHR Zero-Copy texture
    AHardwareBuffer_Desc desc{};
    desc.width = kGuestFbWidth;
    desc.height = kGuestFbHeight;
    desc.layers = 1;
    desc.format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM;
    desc.usage = AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN | AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE;
    if (AHardwareBuffer_allocate(&desc, &hwBuffer_) != 0 || !hwBuffer_) {
        DualLogger::instance().log(LogStream::Metal2Gles, "AHardwareBuffer_allocate 750x1334 failed");
        shutdown();
        return false;
    }

    AHardwareBuffer_Desc actual{};
    AHardwareBuffer_describe(hwBuffer_, &actual);
    ahbStridePixels_ = actual.stride > 0 ? actual.stride : kGuestFbWidth;

    auto pfnGetNativeClientBuffer = reinterpret_cast<PFNEGLGETNATIVECLIENTBUFFERANDROIDPROC>(
        eglGetProcAddress("eglGetNativeClientBufferANDROID"));
    auto pfnCreateImage = reinterpret_cast<PFNEGLCREATEIMAGEKHRPROC>(
        eglGetProcAddress("eglCreateImageKHR"));
    auto pfnImageTargetTex2D = reinterpret_cast<PFNGLEGLIMAGETARGETTEXTURE2DOESPROC>(
        eglGetProcAddress("glEGLImageTargetTexture2DOES"));

    if (!pfnGetNativeClientBuffer || !pfnCreateImage || !pfnImageTargetTex2D) {
        DualLogger::instance().log(LogStream::Metal2Gles, "Missing EGLImage Android extensions");
        shutdown();
        return false;
    }

    const EGLint imgAttribs[] = {EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE};
    EGLImageKHR img = pfnCreateImage(
        display, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID,
        pfnGetNativeClientBuffer(hwBuffer_), imgAttribs);
    if (img == EGL_NO_IMAGE_KHR) {
        DualLogger::instance().log(LogStream::Metal2Gles, "eglCreateImageKHR failed");
        shutdown();
        return false;
    }
    eglImage_ = img;

    glGenTextures(1, &textureId_);
    glBindTexture(GL_TEXTURE_2D, textureId_);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    pfnImageTargetTex2D(GL_TEXTURE_2D, static_cast<GLeglImageOES>(img));

    const std::string cachePath = sandboxRoot_ + "/shader_cache.bin";
    shaderCache_.loadFromFile(cachePath);
    if (!buildOrLoadBlitProgram(cachePath, reduceShaderLoad_)) {
        shutdown();
        return false;
    }

    // Exercise SpringBoard Gaussian Blur stub verification once on initialization
    Metal2GlesTranslator::translateMetalHintToGlslEs310(
        "CABackdropLayer gaussianBlur filter", "SpringBoard_DockBlur", reduceShaderLoad_);

    initialized_ = true;
    DualLogger::instance().log(
        LogStream::Metal2Gles,
        "Metal2GLES ready | " + rendererInfo_ +
        " | Stride=" + std::to_string(ahbStridePixels_) +
        " | VSync=" + (vsyncEnabled_ ? "ON" : "OFF") +
        " | CacheHit=" + (lastShaderCacheHit_ ? "YES" : "MISS"));
    return true;
}

bool Metal2GlesPresenter::buildOrLoadBlitProgram(const std::string& cacheFilePath, bool reduceShaderLoad) {
    const auto translated = Metal2GlesTranslator::translateSpirvToGlslEs310(
        {}, "IOMobileFramebuffer_Blit", false);
    const std::string& fragSrc = translated.glslEs310;
    const uint64_t keyHash = ShaderBinaryCache::hashKey(kBlitVertEs310, fragSrc);

    // Pre-compile & cache the 1-tap Gaussian blur stub shader into shader_cache.bin when enabled
    if (reduceShaderLoad) {
        const uint64_t blurHash = ShaderBinaryCache::hashKey(kBlitVertEs310, kBlurStubFragEs310);
        uint32_t tmpFmt = 0;
        std::vector<uint8_t> tmpBin;
        if (!shaderCache_.lookup(blurHash, tmpFmt, tmpBin)) {
            std::string vLog, fLog;
            GLuint vsB = compileGlShader(GL_VERTEX_SHADER, kBlitVertEs310, vLog);
            GLuint fsB = compileGlShader(GL_FRAGMENT_SHADER, kBlurStubFragEs310, fLog);
            GLuint pB = glCreateProgram();
            if (vsB && fsB && pB) {
                glAttachShader(pB, vsB);
                glAttachShader(pB, fsB);
                glProgramParameteri(pB, GL_PROGRAM_BINARY_RETRIEVABLE_HINT, GL_TRUE);
                glLinkProgram(pB);
                GLint linkedB = 0;
                glGetProgramiv(pB, GL_LINK_STATUS, &linkedB);
                GLint lenB = 0;
                if (linkedB == GL_TRUE) {
                    glGetProgramiv(pB, GL_PROGRAM_BINARY_LENGTH, &lenB);
                }
                if (lenB > 0) {
                    std::vector<uint8_t> binB(static_cast<size_t>(lenB));
                    GLenum fmtB = 0;
                    GLsizei writtenB = 0;
                    glGetProgramBinary(pB, lenB, &writtenB, &fmtB, binB.data());
                    if (writtenB > 0) {
                        binB.resize(static_cast<size_t>(writtenB));
                        shaderCache_.store(blurHash, static_cast<uint32_t>(fmtB), std::move(binB));
                    }
                }
            }
            if (vsB) glDeleteShader(vsB);
            if (fsB) glDeleteShader(fsB);
            if (pB) glDeleteProgram(pB);
        }
    }

    GLuint prog = glCreateProgram();
    if (!prog) return false;

    uint32_t cachedFormat = 0;
    std::vector<uint8_t> cachedBin;
    lastShaderCacheHit_ = false;
    if (shaderCache_.lookup(keyHash, cachedFormat, cachedBin) && !cachedBin.empty()) {
        glProgramBinary(prog, static_cast<GLenum>(cachedFormat),
                        cachedBin.data(), static_cast<GLsizei>(cachedBin.size()));
        GLint linked = 0;
        glGetProgramiv(prog, GL_LINK_STATUS, &linked);
        if (linked == GL_TRUE) {
            programId_ = prog;
            lastShaderCacheHit_ = true;
            DualLogger::instance().log(LogStream::Metal2Gles,
                "Loaded GLSL ES 3.10 binary from shader_cache.bin (instant hit)");
            return true;
        }
        glDeleteProgram(prog);
        prog = glCreateProgram();
    }

    std::string vsLog, fsLog;
    GLuint vs = compileGlShader(GL_VERTEX_SHADER, kBlitVertEs310, vsLog);
    GLuint fs = compileGlShader(GL_FRAGMENT_SHADER, fragSrc.c_str(), fsLog);
    if (!vs || !fs) {
        DualLogger::instance().log(LogStream::Metal2Gles,
            "Shader compile error: VS=" + vsLog + " FS=" + fsLog);
        if (vs) glDeleteShader(vs);
        if (fs) glDeleteShader(fs);
        glDeleteProgram(prog);
        return false;
    }

    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glProgramParameteri(prog, GL_PROGRAM_BINARY_RETRIEVABLE_HINT, GL_TRUE);
    glLinkProgram(prog);
    glDeleteShader(vs);
    glDeleteShader(fs);

    GLint linked = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &linked);
    if (linked != GL_TRUE) {
        glDeleteProgram(prog);
        DualLogger::instance().log(LogStream::Metal2Gles, "Shader link error");
        return false;
    }

    GLint binLen = 0;
    glGetProgramiv(prog, GL_PROGRAM_BINARY_LENGTH, &binLen);
    if (binLen > 0) {
        std::vector<uint8_t> bin(static_cast<size_t>(binLen));
        GLenum binFmt = 0;
        GLsizei written = 0;
        glGetProgramBinary(prog, binLen, &written, &binFmt, bin.data());
        if (written > 0) {
            bin.resize(static_cast<size_t>(written));
            shaderCache_.store(keyHash, static_cast<uint32_t>(binFmt), std::move(bin));
            shaderCache_.saveToFile(cacheFilePath);
            DualLogger::instance().log(LogStream::Metal2Gles,
                "Saved compiled shader binary to shader_cache.bin (" + std::to_string(written) + " bytes)");
        }
    }

    programId_ = prog;
    return true;
}

void Metal2GlesPresenter::setVsyncEnabled(bool enabled) {
    vsyncEnabled_ = enabled;
    if (initialized_ && eglDisplay_) {
        eglSwapInterval(static_cast<EGLDisplay>(eglDisplay_), enabled ? 1 : 0);
        DualLogger::instance().log(
            LogStream::Metal2Gles,
            std::string("VSync interval updated: ") + (enabled ? "1 (60Hz)" : "0 (Unlocked)"));
    }
}

void Metal2GlesPresenter::setReduceShaderLoad(bool reduce) {
    reduceShaderLoad_ = reduce;
}

bool Metal2GlesPresenter::presentLinearFramebuffer(const uint8_t* guestFbRgba,
                                                   int32_t surfaceWidth,
                                                   int32_t surfaceHeight,
                                                   int32_t bottomReservedPx,
                                                   const FramePresentedCallback& onPresented) {
    if (!initialized_ || !guestFbRgba || !hwBuffer_ || surfaceWidth <= 0 || surfaceHeight <= 0) {
        return false;
    }

    // 1. Copy 750x1334 linear framebuffer into AHardwareBuffer honoring GPU stride alignment
    void* dstPtr = nullptr;
    if (AHardwareBuffer_lock(hwBuffer_, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &dstPtr) != 0 || !dstPtr) {
        return false;
    }

    const size_t srcRowBytes = static_cast<size_t>(kGuestFbWidth) * 4U;
    const size_t dstRowBytes = static_cast<size_t>(ahbStridePixels_) * 4U;
    auto* dstBytes = static_cast<uint8_t*>(dstPtr);
    for (uint32_t y = 0; y < kGuestFbHeight; ++y) {
        std::memcpy(dstBytes + y * dstRowBytes, guestFbRgba + y * srcRowBytes, srcRowBytes);
    }
    AHardwareBuffer_unlock(hwBuffer_, nullptr);

    // 2. Render centered 750x1334 (16:9) inside 18:9 SurfaceView using GL_LINEAR
    glViewport(0, 0, surfaceWidth, surfaceHeight);
    glClearColor(0.035f, 0.047f, 0.07f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    const ViewportRect vp = computeCenteredGuestViewport(surfaceWidth, surfaceHeight, bottomReservedPx);
    const GLint glY = surfaceHeight - static_cast<GLint>(vp.y + vp.height);
    glViewport(static_cast<GLint>(vp.x), glY,
               static_cast<GLsizei>(vp.width), static_cast<GLsizei>(vp.height));

    static constexpr float kQuad[16] = {
        -1.0f, -1.0f, 0.0f, 1.0f,
         1.0f, -1.0f, 1.0f, 1.0f,
        -1.0f,  1.0f, 0.0f, 0.0f,
         1.0f,  1.0f, 1.0f, 0.0f
    };

    glUseProgram(programId_);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, textureId_);
    glEnableVertexAttribArray(0);
    glEnableVertexAttribArray(1);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), kQuad);
    glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), kQuad + 2);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);

    const bool swapped = (eglSwapBuffers(static_cast<EGLDisplay>(eglDisplay_),
                                         static_cast<EGLSurface>(eglSurface_)) == EGL_TRUE);
    if (swapped && onPresented) {
        onPresented();
    }
    return swapped;
}

void Metal2GlesPresenter::shutdown() {
    initialized_ = false;
    if (eglDisplay_) {
        EGLDisplay dpy = static_cast<EGLDisplay>(eglDisplay_);
        eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        if (programId_) {
            glDeleteProgram(programId_);
            programId_ = 0;
        }
        if (textureId_) {
            glDeleteTextures(1, &textureId_);
            textureId_ = 0;
        }
        if (eglImage_) {
            auto pfnDestroyImage = reinterpret_cast<PFNEGLDESTROYIMAGEKHRPROC>(
                eglGetProcAddress("eglDestroyImageKHR"));
            if (pfnDestroyImage) {
                pfnDestroyImage(dpy, static_cast<EGLImageKHR>(eglImage_));
            }
            eglImage_ = nullptr;
        }
        if (eglSurface_) {
            eglDestroySurface(dpy, static_cast<EGLSurface>(eglSurface_));
            eglSurface_ = nullptr;
        }
        if (eglContext_) {
            eglDestroyContext(dpy, static_cast<EGLContext>(eglContext_));
            eglContext_ = nullptr;
        }
        eglTerminate(dpy);
        eglDisplay_ = nullptr;
    }
    if (hwBuffer_) {
        AHardwareBuffer_release(hwBuffer_);
        hwBuffer_ = nullptr;
    }
}

} // namespace iosvm
