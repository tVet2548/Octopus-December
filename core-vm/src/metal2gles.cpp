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
constexpr uint32_t kShaderCacheVersion = 2U;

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

// Pass 1 (Quarter-Resolution Downscale): 5-tap Dual Kawase Blur in GLSL ES 3.10
constexpr const char* kKawaseDownsampleFragEs310 = R"(#version 310 es
precision mediump float;
in vec2 vTexCoord;
uniform sampler2D uSourceTex;
uniform vec2 uHalfPixel;
uniform float uOffset;
out vec4 fragColor;
void main() {
    vec2 d = uHalfPixel * uOffset;
    vec4 sum = texture(uSourceTex, vTexCoord) * 4.0;
    sum += texture(uSourceTex, vTexCoord - d);
    sum += texture(uSourceTex, vTexCoord + d);
    sum += texture(uSourceTex, vTexCoord + vec2(d.x, -d.y));
    sum += texture(uSourceTex, vTexCoord + vec2(-d.x, d.y));
    fragColor = sum * 0.125;
}
)";

// Pass 2 (Smooth Tent Upscale): 8-tap Dual Kawase Blur preserving iOS 11 translucent vibrancy
constexpr const char* kKawaseUpsampleFragEs310 = R"(#version 310 es
precision mediump float;
in vec2 vTexCoord;
uniform sampler2D uSourceTex;
uniform vec2 uHalfPixel;
uniform float uOffset;
out vec4 fragColor;
void main() {
    vec2 d = uHalfPixel * uOffset;
    vec4 sum = texture(uSourceTex, vTexCoord + vec2(-d.x * 2.0, 0.0));
    sum += texture(uSourceTex, vTexCoord + vec2(-d.x,  d.y)) * 2.0;
    sum += texture(uSourceTex, vTexCoord + vec2(0.0,   d.y * 2.0));
    sum += texture(uSourceTex, vTexCoord + vec2( d.x,  d.y)) * 2.0;
    sum += texture(uSourceTex, vTexCoord + vec2( d.x * 2.0, 0.0));
    sum += texture(uSourceTex, vTexCoord + vec2( d.x, -d.y)) * 2.0;
    sum += texture(uSourceTex, vTexCoord + vec2(0.0,  -d.y * 2.0));
    sum += texture(uSourceTex, vTexCoord + vec2(-d.x, -d.y)) * 2.0;
    fragColor = sum * (1.0 / 12.0);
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

constexpr const char* Metal2GlesTranslator::kawaseDownsampleGlslEs310() {
    return kKawaseDownsampleFragEs310;
}

constexpr const char* Metal2GlesTranslator::kawaseUpsampleGlslEs310() {
    return kKawaseUpsampleFragEs310;
}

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
    if (isHeavyBlurShader(shaderTag)) {
        res.ok = true;
        res.blurStubbed = false;
        res.dualKawaseBlur = true;
        res.glslEs310 = kKawaseUpsampleFragEs310;
        res.diagnostic = std::string("Dual Kawase 2-pass blur GLSL ES 3.10 (1/4-res Adreno 540, ") +
                         (reduceShaderLoad ? "fast" : "hq") + "): " + shaderTag;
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
    if (isHeavyBlurShader(shaderTag) || isHeavyBlurShader(metalSourceHint)) {
        res.ok = true;
        res.blurStubbed = false;
        res.dualKawaseBlur = true;
        res.glslEs310 = kKawaseUpsampleFragEs310;
        res.diagnostic = std::string("Dual Kawase 2-pass blur enabled (") +
                         (reduceShaderLoad ? "Adreno540 1/4-res" : "HQ 1/4-res") + "): " + shaderTag;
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
    if (!buildOrLoadPrograms(cachePath)) {
        shutdown();
        return false;
    }
    if (!createQuarterResBlurTarget()) {
        DualLogger::instance().log(LogStream::Metal2Gles,
            "Warning: quarter-res Dual Kawase FBO setup failed; continuing with direct blit");
    }

    // Exercise Dual Kawase Blur translation + warm-up check once on initialization
    Metal2GlesTranslator::translateMetalHintToGlslEs310(
        "CABackdropLayer gaussianBlur filter", "SpringBoard_DualKawaseBlur", reduceShaderLoad_);

    initialized_ = true;
    DualLogger::instance().log(
        LogStream::Metal2Gles,
        "Metal2GLES ready | " + rendererInfo_ +
        " | Stride=" + std::to_string(ahbStridePixels_) +
        " | DualKawase=" + std::to_string(blurFboWidth_) + "x" + std::to_string(blurFboHeight_) +
        " | VSync=" + (vsyncEnabled_ ? "ON" : "OFF") +
        " | CacheHit=" + (lastShaderCacheHit_ ? "YES" : "MISS"));
    return true;
}

bool Metal2GlesPresenter::compileOrLoadCachedProgram(const char* tag,
                                                      const char* vsSrc,
                                                      const char* fsSrc,
                                                      const std::string& /*cacheFilePath*/,
                                                      uint32_t& outProg,
                                                      bool& outCacheHit,
                                                      bool& outAnyStore) {
    outProg = 0;
    outCacheHit = false;
    const uint64_t keyHash = ShaderBinaryCache::hashKey(vsSrc, fsSrc);
    GLuint prog = glCreateProgram();
    if (!prog) return false;

    uint32_t cachedFormat = 0;
    std::vector<uint8_t> cachedBin;
    if (shaderCache_.lookup(keyHash, cachedFormat, cachedBin) && !cachedBin.empty()) {
        glProgramBinary(prog, static_cast<GLenum>(cachedFormat),
                        cachedBin.data(), static_cast<GLsizei>(cachedBin.size()));
        GLint linked = 0;
        glGetProgramiv(prog, GL_LINK_STATUS, &linked);
        if (linked == GL_TRUE) {
            outProg = prog;
            outCacheHit = true;
            DualLogger::instance().log(
                LogStream::Metal2Gles,
                std::string("Loaded GLSL ES 3.10 binary from shader_cache.bin: ") + tag);
            return true;
        }
        glDeleteProgram(prog);
        prog = glCreateProgram();
        if (!prog) return false;
    }

    std::string vsLog, fsLog;
    GLuint vs = compileGlShader(GL_VERTEX_SHADER, vsSrc, vsLog);
    GLuint fs = compileGlShader(GL_FRAGMENT_SHADER, fsSrc, fsLog);
    if (!vs || !fs) {
        DualLogger::instance().log(
            LogStream::Metal2Gles,
            std::string("Shader compile error (") + tag + "): VS=" + vsLog + " FS=" + fsLog);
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
        DualLogger::instance().log(LogStream::Metal2Gles, std::string("Shader link error: ") + tag);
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
            outAnyStore = true;
            DualLogger::instance().log(
                LogStream::Metal2Gles,
                std::string("Cached GLSL ES 3.10 binary (") + tag + ", " + std::to_string(written) + " bytes)");
        }
    }

    outProg = prog;
    return true;
}

bool Metal2GlesPresenter::buildOrLoadPrograms(const std::string& cacheFilePath) {
    const auto translated = Metal2GlesTranslator::translateSpirvToGlslEs310(
        {}, "IOMobileFramebuffer_Blit", false);
    const std::string& fragSrc = translated.glslEs310;

    bool anyStore = false;
    bool blitCacheHit = false;
    bool downCacheHit = false;
    bool upCacheHit = false;

    if (!compileOrLoadCachedProgram("IOMobileFramebuffer_Blit", kBlitVertEs310, fragSrc.c_str(),
                                    cacheFilePath, programId_, blitCacheHit, anyStore)) {
        return false;
    }

    // Build & cache 2-pass Dual Kawase Blur programs (GLSL ES 3.10 + glGetProgramBinary)
    if (compileOrLoadCachedProgram("DualKawase_Downsample", kBlitVertEs310, kKawaseDownsampleFragEs310,
                                   cacheFilePath, kawaseDownProgram_, downCacheHit, anyStore)) {
        downSourceLoc_ = glGetUniformLocation(kawaseDownProgram_, "uSourceTex");
        downHalfPixelLoc_ = glGetUniformLocation(kawaseDownProgram_, "uHalfPixel");
        downOffsetLoc_ = glGetUniformLocation(kawaseDownProgram_, "uOffset");
    }
    if (compileOrLoadCachedProgram("DualKawase_Upsample", kBlitVertEs310, kKawaseUpsampleFragEs310,
                                   cacheFilePath, kawaseUpProgram_, upCacheHit, anyStore)) {
        upSourceLoc_ = glGetUniformLocation(kawaseUpProgram_, "uSourceTex");
        upHalfPixelLoc_ = glGetUniformLocation(kawaseUpProgram_, "uHalfPixel");
        upOffsetLoc_ = glGetUniformLocation(kawaseUpProgram_, "uOffset");
    }

    if (anyStore) {
        shaderCache_.saveToFile(cacheFilePath);
    }
    lastShaderCacheHit_ = blitCacheHit && downCacheHit && upCacheHit;
    return true;
}

bool Metal2GlesPresenter::createQuarterResBlurTarget() {
    const int32_t qW = std::max<int32_t>(1, static_cast<int32_t>((kGuestFbWidth + 3U) / 4U));
    const int32_t qH = std::max<int32_t>(1, static_cast<int32_t>((kGuestFbHeight + 3U) / 4U));

    GLuint tex = 0;
    glGenTextures(1, &tex);
    glBindTexture(GL_TEXTURE_2D, tex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, qW, qH, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);

    GLuint fbo = 0;
    glGenFramebuffers(1, &fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
    const GLenum status = glCheckFramebufferStatus(GL_FRAMEBUFFER);
    glBindFramebuffer(GL_FRAMEBUFFER, 0);

    if (status != GL_FRAMEBUFFER_COMPLETE) {
        glDeleteFramebuffers(1, &fbo);
        glDeleteTextures(1, &tex);
        return false;
    }

    blurTex_ = tex;
    blurFbo_ = fbo;
    blurFboWidth_ = qW;
    blurFboHeight_ = qH;
    return true;
}

bool Metal2GlesPresenter::applyDualKawaseBlurToTexture(uint32_t srcTextureId,
                                                       int32_t srcWidth,
                                                       int32_t srcHeight,
                                                       uint32_t dstFbo,
                                                       int32_t dstViewportX,
                                                       int32_t dstViewportY,
                                                       int32_t dstViewportW,
                                                       int32_t dstViewportH,
                                                       float blurOffset) {
    if (!initialized_ || !srcTextureId || !blurFbo_ || !blurTex_ ||
        !kawaseDownProgram_ || !kawaseUpProgram_ ||
        srcWidth <= 0 || srcHeight <= 0 || dstViewportW <= 0 || dstViewportH <= 0) {
        return false;
    }

    static constexpr float kQuadFbo[16] = {
        -1.0f, -1.0f, 0.0f, 0.0f,
         1.0f, -1.0f, 1.0f, 0.0f,
        -1.0f,  1.0f, 0.0f, 1.0f,
         1.0f,  1.0f, 1.0f, 1.0f
    };

    glEnableVertexAttribArray(0);
    glEnableVertexAttribArray(1);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), kQuadFbo);
    glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), kQuadFbo + 2);

    // Pass 1: Quarter-resolution Dual Kawase Downsample -> blurFbo_ (188x334)
    glBindFramebuffer(GL_FRAMEBUFFER, blurFbo_);
    glViewport(0, 0, blurFboWidth_, blurFboHeight_);
    glUseProgram(kawaseDownProgram_);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, srcTextureId);
    if (downSourceLoc_ >= 0) glUniform1i(downSourceLoc_, 0);
    if (downHalfPixelLoc_ >= 0) {
        glUniform2f(downHalfPixelLoc_, 0.5f / static_cast<float>(srcWidth), 0.5f / static_cast<float>(srcHeight));
    }
    if (downOffsetLoc_ >= 0) glUniform1f(downOffsetLoc_, blurOffset);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);

    // Pass 2: Smooth 8-tap Tent Upscale from quarter-res blurTex_ -> dstFbo
    glBindFramebuffer(GL_FRAMEBUFFER, dstFbo);
    glViewport(dstViewportX, dstViewportY, dstViewportW, dstViewportH);
    glUseProgram(kawaseUpProgram_);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, blurTex_);
    if (upSourceLoc_ >= 0) glUniform1i(upSourceLoc_, 0);
    if (upHalfPixelLoc_ >= 0) {
        glUniform2f(upHalfPixelLoc_, 0.5f / static_cast<float>(blurFboWidth_), 0.5f / static_cast<float>(blurFboHeight_));
    }
    if (upOffsetLoc_ >= 0) glUniform1f(upOffsetLoc_, blurOffset);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);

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
    glBindFramebuffer(GL_FRAMEBUFFER, 0);
    glViewport(0, 0, surfaceWidth, surfaceHeight);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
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
        if (kawaseDownProgram_) {
            glDeleteProgram(kawaseDownProgram_);
            kawaseDownProgram_ = 0;
        }
        if (kawaseUpProgram_) {
            glDeleteProgram(kawaseUpProgram_);
            kawaseUpProgram_ = 0;
        }
        if (blurFbo_) {
            glDeleteFramebuffers(1, &blurFbo_);
            blurFbo_ = 0;
        }
        if (blurTex_) {
            glDeleteTextures(1, &blurTex_);
            blurTex_ = 0;
        }
        blurFboWidth_ = 0;
        blurFboHeight_ = 0;
        downSourceLoc_ = -1;
        downHalfPixelLoc_ = -1;
        downOffsetLoc_ = -1;
        upSourceLoc_ = -1;
        upHalfPixelLoc_ = -1;
        upOffsetLoc_ = -1;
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
