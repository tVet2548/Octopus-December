#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace iosvm {

/// Renders the Early Boot white Apple Logo + progress bar (0.0 .. 1.0) on pure black
/// into a 750x1334 RGBA_8888 linear framebuffer.
void renderAppleBootLogoToFb(uint8_t* fbRgba,
                             uint32_t width,
                             uint32_t height,
                             float progress);

/// Renders Verbose Boot (-v) UART text lines into the 750x1334 RGBA_8888 framebuffer.
void renderVerboseConsoleToFb(uint8_t* fbRgba,
                              uint32_t width,
                              uint32_t height,
                              const std::vector<std::string>& lines);

/// Renders the post-boot SpringBoard placeholder/handoff frame (750x1334 RGBA_8888)
/// with status bar, app icons grid, and Metal2GLES active indicator.
void renderSpringBoardFrameToFb(uint8_t* fbRgba,
                                uint32_t width,
                                uint32_t height,
                                bool reduceShaderBlur,
                                uint64_t frameTick);

} // namespace iosvm
