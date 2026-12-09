#pragma once

#include <string>

struct ANativeWindow;

namespace iosvm {

struct GpuSelfTestResult {
    bool hardwareBufferOk = false;
    bool eglImageZeroCopyOk = false;
    bool gles31Ok = false;
    bool shaderCacheOk = false;
    std::string glRenderer;
    std::string glVersion;
    std::string diagnosticDetail;
};

/// Runs real AHardwareBuffer (750x1334 RGBA_8888) + EGLImage + OpenGL ES 3.1 shader compilation
/// and glGetProgramBinary cache persistence inside `<sandboxRoot>/shader_cache`.
GpuSelfTestResult runAdrenoGpuSelfTest(const std::string& sandboxRoot);

/// Renders the Phase 1 750x1334 calibration frame onto the Android SurfaceView ANativeWindow
/// centered with GL_LINEAR upscaling and bottom bezel clearance.
bool renderCalibrationFrameToWindow(ANativeWindow* window,
                                    int32_t surfaceWidth,
                                    int32_t surfaceHeight,
                                    int32_t bottomReservedPx);

} // namespace iosvm
