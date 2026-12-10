#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

struct ANativeWindow;
struct AHardwareBuffer;

namespace iosvm {

struct ShaderTranslationResult {
    bool ok = false;
    bool blurStubbed = false;
    bool dualKawaseBlur = false;
    bool cacheHit = false;
    std::string glslEs310;
    std::string diagnostic;
};

/// Translates SPIR-V bytecode (when compiled with Khronos SPIRV-Cross) or Apple Metal MSL/AIR
/// descriptors to GLSL ES 3.10 for Adreno 540, replacing expensive multi-tap Gaussian blur passes
/// with a lightweight 2-pass Dual Kawase Blur (quarter-res downscale -> smooth tent upscale).
class Metal2GlesTranslator {
public:
    static bool isHeavyBlurShader(const std::string& shaderSourceOrTag);

    static constexpr const char* kawaseDownsampleGlslEs310();
    static constexpr const char* kawaseUpsampleGlslEs310();

    static ShaderTranslationResult translateSpirvToGlslEs310(
        const std::vector<uint32_t>& spirvWords,
        const std::string& shaderTag,
        bool reduceShaderLoad);

    static ShaderTranslationResult translateMetalHintToGlslEs310(
        const std::string& metalSourceHint,
        const std::string& shaderTag,
        bool reduceShaderLoad);
};

/// Persistent shader binary cache (`<sandboxRoot>/shader_cache.bin`) storing compiled OpenGL ES 3.1
/// program binaries keyed by 64-bit FNV-1a source hash.
class ShaderBinaryCache {
public:
    bool loadFromFile(const std::string& cacheFilePath);
    bool saveToFile(const std::string& cacheFilePath) const;

    bool lookup(uint64_t keyHash, uint32_t& outFormat, std::vector<uint8_t>& outBinary) const;
    void store(uint64_t keyHash, uint32_t format, std::vector<uint8_t> binary);
    size_t entryCount() const;

    static uint64_t hashKey(const std::string& vsSrc, const std::string& fsSrc);

private:
    struct Record {
        uint64_t keyHash = 0;
        uint32_t format = 0;
        std::vector<uint8_t> binary;
    };

    mutable std::mutex mutex_;
    std::vector<Record> records_;
};

/// Zero-Copy AHardwareBuffer (750x1334) -> EGLImageKHR -> OpenGL ES 3.1 presenter
/// with Dual Kawase 2-pass backdrop blur support, dynamic VSync toggling, and Adreno stride alignment.
class Metal2GlesPresenter {
public:
    using FramePresentedCallback = std::function<void()>;

    Metal2GlesPresenter() = default;
    ~Metal2GlesPresenter();

    Metal2GlesPresenter(const Metal2GlesPresenter&) = delete;
    Metal2GlesPresenter& operator=(const Metal2GlesPresenter&) = delete;

    bool initialize(ANativeWindow* window,
                    const std::string& sandboxRoot,
                    bool vsyncEnabled,
                    bool reduceShaderLoad);
    void shutdown();

    void setVsyncEnabled(bool enabled);
    bool isVsyncEnabled() const { return vsyncEnabled_; }

    void setReduceShaderLoad(bool reduce);
    bool presentLinearFramebuffer(const uint8_t* guestFbRgba,
                                  int32_t surfaceWidth,
                                  int32_t surfaceHeight,
                                  int32_t bottomReservedPx,
                                  const FramePresentedCallback& onPresented);

    /// Executes 2-pass Dual Kawase Blur on an OpenGL ES 3.1 texture:
    /// Pass 1: quarter-res downscale (188x334 FBO), Pass 2: smooth tent upscale to dstFbo.
    bool applyDualKawaseBlurToTexture(uint32_t srcTextureId,
                                      int32_t srcWidth,
                                      int32_t srcHeight,
                                      uint32_t dstFbo,
                                      int32_t dstViewportX,
                                      int32_t dstViewportY,
                                      int32_t dstViewportW,
                                      int32_t dstViewportH,
                                      float blurOffset = 1.75f);

    bool lastFrameUsedCache() const { return lastShaderCacheHit_; }
    size_t shaderCacheEntries() const { return shaderCache_.entryCount(); }
    std::string rendererSummary() const { return rendererInfo_; }

private:
    bool buildOrLoadPrograms(const std::string& cacheFilePath);
    bool compileOrLoadCachedProgram(const char* tag,
                                    const char* vsSrc,
                                    const char* fsSrc,
                                    const std::string& cacheFilePath,
                                    uint32_t& outProg,
                                    bool& outCacheHit,
                                    bool& outAnyStore);
    bool createQuarterResBlurTarget();

    void* eglDisplay_ = nullptr;
    void* eglContext_ = nullptr;
    void* eglSurface_ = nullptr;
    void* eglImage_ = nullptr;
    AHardwareBuffer* hwBuffer_ = nullptr;
    uint32_t ahbStridePixels_ = 0;
    uint32_t textureId_ = 0;
    uint32_t programId_ = 0;
    uint32_t kawaseDownProgram_ = 0;
    uint32_t kawaseUpProgram_ = 0;
    uint32_t blurFbo_ = 0;
    uint32_t blurTex_ = 0;
    int32_t blurFboWidth_ = 0;
    int32_t blurFboHeight_ = 0;
    int32_t downSourceLoc_ = -1;
    int32_t downHalfPixelLoc_ = -1;
    int32_t downOffsetLoc_ = -1;
    int32_t upSourceLoc_ = -1;
    int32_t upHalfPixelLoc_ = -1;
    int32_t upOffsetLoc_ = -1;

    bool initialized_ = false;
    bool vsyncEnabled_ = true;
    bool reduceShaderLoad_ = true;
    bool lastShaderCacheHit_ = false;
    std::string sandboxRoot_;
    std::string rendererInfo_;
    ShaderBinaryCache shaderCache_;
};

} // namespace iosvm
