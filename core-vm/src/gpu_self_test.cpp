#include "gpu_self_test.h"
#include "dual_logger.h"
#include "touch_mapper.h"
#include "vm_config.h"

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl31.h>
#include <GLES2/gl2ext.h>
#include <android/hardware_buffer.h>
#include <android/native_window.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

namespace fs = std::filesystem;

namespace iosvm {

namespace {

constexpr const char* kVertShaderEs310 = R"(#version 310 es
layout(location = 0) in vec2 aPos;
layout(location = 1) in vec2 aTexCoord;
out vec2 vTexCoord;
void main() {
    vTexCoord = aTexCoord;
    gl_Position = vec4(aPos, 0.0, 1.0);
}
)";

constexpr const char* kFragShaderEs310 = R"(#version 310 es
precision mediump float;
in vec2 vTexCoord;
uniform sampler2D uGuestFb;
out vec4 fragColor;
void main() {
    fragColor = texture(uGuestFb, vTexCoord);
}
)";

GLuint compileShader(GLenum type, const char* src, std::string& outLog) {
    GLuint shader = glCreateShader(type);
    if (!shader) return 0;
    glShaderSource(shader, 1, &src, nullptr);
    glCompileShader(shader);
    GLint compiled = 0;
    glGetShaderiv(shader, GL_COMPILE_STATUS, &compiled);
    if (!compiled) {
        GLint len = 0;
        glGetShaderiv(shader, GL_INFO_LOG_LENGTH, &len);
        std::string msg(static_cast<size_t>(std::max(1, len)), '\0');
        glGetShaderInfoLog(shader, len, nullptr, msg.data());
        outLog = msg;
        glDeleteShader(shader);
        return 0;
    }
    return shader;
}

void fillCalibrationPatternRgba(uint8_t* dst, int32_t stridePixels, uint32_t w, uint32_t h) {
    for (uint32_t y = 0; y < h; ++y) {
        uint8_t* row = dst + static_cast<size_t>(y) * static_cast<size_t>(stridePixels) * 4U;
        for (uint32_t x = 0; x < w; ++x) {
            const bool border = (x < 6 || x >= w - 6 || y < 6 || y >= h - 6);
            const bool grid = ((x % 75) == 0 || (y % 75) == 0);
            uint8_t r = static_cast<uint8_t>((x * 40) / w + 14);
            uint8_t g = static_cast<uint8_t>((y * 70) / h + 26);
            uint8_t b = 56;
            if (grid) {
                r = 45;
                g = 82;
                b = 128;
            }
            if (border) {
                r = 38;
                g = 132;
                b = 255; // MIUI accent blue calibration frame
            }
            const size_t px = static_cast<size_t>(x) * 4U;
            row[px + 0] = r;
            row[px + 1] = g;
            row[px + 2] = b;
            row[px + 3] = 255;
        }
    }
}

struct EglSession {
    EGLDisplay display = EGL_NO_DISPLAY;
    EGLContext context = EGL_NO_CONTEXT;
    EGLSurface surface = EGL_NO_SURFACE;
    EGLConfig config = nullptr;

    ~EglSession() {
        if (display != EGL_NO_DISPLAY) {
            eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
            if (surface != EGL_NO_SURFACE) eglDestroySurface(display, surface);
            if (context != EGL_NO_CONTEXT) eglDestroyContext(display, context);
            eglTerminate(display);
        }
    }

    bool init(ANativeWindow* windowOrNull) {
        display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
        if (display == EGL_NO_DISPLAY) return false;
        if (!eglInitialize(display, nullptr, nullptr)) return false;

        const EGLint surfaceType = windowOrNull ? EGL_WINDOW_BIT : EGL_PBUFFER_BIT;
        const EGLint cfgAttribs[] = {
            EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT_KHR,
            EGL_SURFACE_TYPE, surfaceType,
            EGL_RED_SIZE, 8,
            EGL_GREEN_SIZE, 8,
            EGL_BLUE_SIZE, 8,
            EGL_ALPHA_SIZE, 8,
            EGL_NONE
        };
        EGLint numConfigs = 0;
        if (!eglChooseConfig(display, cfgAttribs, &config, 1, &numConfigs) || numConfigs < 1) {
            return false;
        }

        const EGLint ctxAttribs[] = {
            EGL_CONTEXT_CLIENT_VERSION, 3,
            EGL_CONTEXT_MINOR_VERSION_KHR, 1,
            EGL_NONE
        };
        context = eglCreateContext(display, config, EGL_NO_CONTEXT, ctxAttribs);
        if (context == EGL_NO_CONTEXT) {
            // Fallback to ES 3.0 header request; GL_VERSION checked below.
            const EGLint fallbackCtx[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
            context = eglCreateContext(display, config, EGL_NO_CONTEXT, fallbackCtx);
            if (context == EGL_NO_CONTEXT) return false;
        }

        if (windowOrNull) {
            surface = eglCreateWindowSurface(display, config, windowOrNull, nullptr);
        } else {
            const EGLint pbufAttribs[] = {EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE};
            surface = eglCreatePbufferSurface(display, config, pbufAttribs);
        }
        if (surface == EGL_NO_SURFACE) return false;

        return eglMakeCurrent(display, surface, surface, context) == EGL_TRUE;
    }
};

} // namespace

GpuSelfTestResult runAdrenoGpuSelfTest(const std::string& sandboxRoot) {
    GpuSelfTestResult res;

    // 1. Allocate 750x1334 AHardwareBuffer (API 26+/28)
    AHardwareBuffer_Desc desc{};
    desc.width = kGuestFbWidth;
    desc.height = kGuestFbHeight;
    desc.layers = 1;
    desc.format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM;
    desc.usage = AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN | AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE;

    AHardwareBuffer* hwBuf = nullptr;
    if (AHardwareBuffer_allocate(&desc, &hwBuf) != 0 || hwBuf == nullptr) {
        res.diagnosticDetail = "AHardwareBuffer_allocate thất bại cho 750x1334 RGBA8888";
        return res;
    }

    AHardwareBuffer_Desc actualDesc{};
    AHardwareBuffer_describe(hwBuf, &actualDesc);

    void* lockedPtr = nullptr;
    if (AHardwareBuffer_lock(hwBuf, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &lockedPtr) == 0 && lockedPtr) {
        fillCalibrationPatternRgba(
            static_cast<uint8_t*>(lockedPtr),
            static_cast<int32_t>(actualDesc.stride),
            kGuestFbWidth,
            kGuestFbHeight);
        AHardwareBuffer_unlock(hwBuf, nullptr);
        res.hardwareBufferOk = true;
    } else {
        AHardwareBuffer_release(hwBuf);
        res.diagnosticDetail = "AHardwareBuffer_lock thất bại";
        return res;
    }

    // 2. Initialize EGL + OpenGL ES 3.1 context
    EglSession egl;
    if (!egl.init(nullptr)) {
        AHardwareBuffer_release(hwBuf);
        res.diagnosticDetail = "Không khởi tạo được EGL + OpenGL ES 3.x PBuffer";
        return res;
    }

    const char* renderer = reinterpret_cast<const char*>(glGetString(GL_RENDERER));
    const char* version = reinterpret_cast<const char*>(glGetString(GL_VERSION));
    res.glRenderer = renderer ? renderer : "Unknown";
    res.glVersion = version ? version : "Unknown";

    GLint majorVer = 0;
    GLint minorVer = 0;
    glGetIntegerv(GL_MAJOR_VERSION, &majorVer);
    glGetIntegerv(GL_MINOR_VERSION, &minorVer);
    res.gles31Ok = (majorVer > 3) || (majorVer == 3 && minorVer >= 1);

    // 3. Zero-copy AHardwareBuffer -> EGLImageKHR -> GL_TEXTURE_2D
    auto pfnGetNativeClientBuffer = reinterpret_cast<PFNEGLGETNATIVECLIENTBUFFERANDROIDPROC>(
        eglGetProcAddress("eglGetNativeClientBufferANDROID"));
    auto pfnCreateImage = reinterpret_cast<PFNEGLCREATEIMAGEKHRPROC>(
        eglGetProcAddress("eglCreateImageKHR"));
    auto pfnDestroyImage = reinterpret_cast<PFNEGLDESTROYIMAGEKHRPROC>(
        eglGetProcAddress("eglDestroyImageKHR"));
    auto pfnImageTargetTex2D = reinterpret_cast<PFNGLEGLIMAGETARGETTEXTURE2DOESPROC>(
        eglGetProcAddress("glEGLImageTargetTexture2DOES"));

    if (pfnGetNativeClientBuffer && pfnCreateImage && pfnDestroyImage && pfnImageTargetTex2D) {
        EGLClientBuffer clientBuffer = pfnGetNativeClientBuffer(hwBuf);
        const EGLint imgAttribs[] = {EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE};
        EGLImageKHR eglImage = pfnCreateImage(
            egl.display, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID, clientBuffer, imgAttribs);
        if (eglImage != EGL_NO_IMAGE_KHR) {
            GLuint tex = 0;
            glGenTextures(1, &tex);
            glBindTexture(GL_TEXTURE_2D, tex);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
            pfnImageTargetTex2D(GL_TEXTURE_2D, static_cast<GLeglImageOES>(eglImage));
            if (glGetError() == GL_NO_ERROR) {
                res.eglImageZeroCopyOk = true;
            }
            glDeleteTextures(1, &tex);
            pfnDestroyImage(egl.display, eglImage);
        }
    }

    // 4. Compile GLSL ES 3.10 shader and test glGetProgramBinary cache write
    std::string shaderLog;
    GLuint vs = compileShader(GL_VERTEX_SHADER, kVertShaderEs310, shaderLog);
    GLuint fs = compileShader(GL_FRAGMENT_SHADER, kFragShaderEs310, shaderLog);
    if (vs && fs) {
        GLuint prog = glCreateProgram();
        glAttachShader(prog, vs);
        glAttachShader(prog, fs);
        glProgramParameteri(prog, GL_PROGRAM_BINARY_RETRIEVABLE_HINT, GL_TRUE);
        glLinkProgram(prog);

        GLint linked = 0;
        glGetProgramiv(prog, GL_LINK_STATUS, &linked);
        if (linked) {
            GLint binLen = 0;
            glGetProgramiv(prog, GL_PROGRAM_BINARY_LENGTH, &binLen);
            if (binLen > 0) {
                std::vector<uint8_t> binBuf(static_cast<size_t>(binLen));
                GLenum binFormat = 0;
                GLsizei writtenLen = 0;
                glGetProgramBinary(prog, binLen, &writtenLen, &binFormat, binBuf.data());
                if (writtenLen > 0) {
                    const std::string cacheDir = sandboxRoot + "/shader_cache";
                    std::error_code ec;
                    fs::create_directories(cacheDir, ec);
                    std::ofstream out(cacheDir + "/selftest_es310.bin", std::ios::binary);
                    if (out.is_open()) {
                        out.write(reinterpret_cast<const char*>(&binFormat), sizeof(binFormat));
                        out.write(reinterpret_cast<const char*>(binBuf.data()), writtenLen);
                        res.shaderCacheOk = out.good();
                    }
                }
            }
        }
        glDeleteProgram(prog);
    }
    if (vs) glDeleteShader(vs);
    if (fs) glDeleteShader(fs);

    AHardwareBuffer_release(hwBuf);

    res.diagnosticDetail =
        "Renderer=" + res.glRenderer +
        " | Version=" + res.glVersion +
        " | AHardwareBuffer=" + (res.hardwareBufferOk ? "OK" : "FAIL") +
        " | EGLImageZeroCopy=" + (res.eglImageZeroCopyOk ? "OK" : "FAIL") +
        " | ShaderBinaryCache=" + (res.shaderCacheOk ? "OK" : "UNSUPPORTED_OR_FAIL");

    DualLogger::instance().log(LogStream::Metal2Gles, res.diagnosticDetail);
    return res;
}

bool renderCalibrationFrameToWindow(ANativeWindow* window,
                                    int32_t surfaceWidth,
                                    int32_t surfaceHeight,
                                    int32_t bottomReservedPx) {
    if (!window || surfaceWidth <= 0 || surfaceHeight <= 0) {
        return false;
    }

    EglSession egl;
    if (!egl.init(window)) {
        return false;
    }

    AHardwareBuffer_Desc desc{};
    desc.width = kGuestFbWidth;
    desc.height = kGuestFbHeight;
    desc.layers = 1;
    desc.format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM;
    desc.usage = AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN | AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE;

    AHardwareBuffer* hwBuf = nullptr;
    if (AHardwareBuffer_allocate(&desc, &hwBuf) != 0 || !hwBuf) {
        return false;
    }

    AHardwareBuffer_Desc actualDesc{};
    AHardwareBuffer_describe(hwBuf, &actualDesc);
    void* ptr = nullptr;
    if (AHardwareBuffer_lock(hwBuf, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &ptr) == 0 && ptr) {
        fillCalibrationPatternRgba(static_cast<uint8_t*>(ptr),
                                   static_cast<int32_t>(actualDesc.stride),
                                   kGuestFbWidth,
                                   kGuestFbHeight);
        AHardwareBuffer_unlock(hwBuf, nullptr);
    }

    auto pfnGetNativeClientBuffer = reinterpret_cast<PFNEGLGETNATIVECLIENTBUFFERANDROIDPROC>(
        eglGetProcAddress("eglGetNativeClientBufferANDROID"));
    auto pfnCreateImage = reinterpret_cast<PFNEGLCREATEIMAGEKHRPROC>(
        eglGetProcAddress("eglCreateImageKHR"));
    auto pfnDestroyImage = reinterpret_cast<PFNEGLDESTROYIMAGEKHRPROC>(
        eglGetProcAddress("eglDestroyImageKHR"));
    auto pfnImageTargetTex2D = reinterpret_cast<PFNGLEGLIMAGETARGETTEXTURE2DOESPROC>(
        eglGetProcAddress("glEGLImageTargetTexture2DOES"));

    bool ok = false;
    if (pfnGetNativeClientBuffer && pfnCreateImage && pfnDestroyImage && pfnImageTargetTex2D) {
        EGLImageKHR img = pfnCreateImage(
            egl.display,
            EGL_NO_CONTEXT,
            EGL_NATIVE_BUFFER_ANDROID,
            pfnGetNativeClientBuffer(hwBuf),
            nullptr);
        if (img != EGL_NO_IMAGE_KHR) {
            std::string log;
            GLuint vs = compileShader(GL_VERTEX_SHADER, kVertShaderEs310, log);
            GLuint fs = compileShader(GL_FRAGMENT_SHADER, kFragShaderEs310, log);
            GLuint prog = glCreateProgram();
            glAttachShader(prog, vs);
            glAttachShader(prog, fs);
            glLinkProgram(prog);
            glDeleteShader(vs);
            glDeleteShader(fs);

            GLuint tex = 0;
            glGenTextures(1, &tex);
            glBindTexture(GL_TEXTURE_2D, tex);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            pfnImageTargetTex2D(GL_TEXTURE_2D, static_cast<GLeglImageOES>(img));

            glViewport(0, 0, surfaceWidth, surfaceHeight);
            glClearColor(0.03f, 0.04f, 0.06f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);

            const ViewportRect vp = computeCenteredGuestViewport(
                surfaceWidth, surfaceHeight, bottomReservedPx);
            // Convert top-left Android Surface coordinates to OpenGL bottom-left glViewport Y
            const GLint glY = surfaceHeight - static_cast<GLint>(vp.y + vp.height);
            glViewport(static_cast<GLint>(vp.x), glY,
                       static_cast<GLsizei>(vp.width), static_cast<GLsizei>(vp.height));

            const float quad[] = {
                -1.0f, -1.0f, 0.0f, 1.0f,
                 1.0f, -1.0f, 1.0f, 1.0f,
                -1.0f,  1.0f, 0.0f, 0.0f,
                 1.0f,  1.0f, 1.0f, 0.0f
            };

            glUseProgram(prog);
            glEnableVertexAttribArray(0);
            glEnableVertexAttribArray(1);
            glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), quad);
            glVertexAttribPointer(1, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), quad + 2);
            glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);

            ok = (eglSwapBuffers(egl.display, egl.surface) == EGL_TRUE);

            glDeleteTextures(1, &tex);
            glDeleteProgram(prog);
            pfnDestroyImage(egl.display, img);
        }
    }

    AHardwareBuffer_release(hwBuf);
    return ok;
}

} // namespace iosvm
