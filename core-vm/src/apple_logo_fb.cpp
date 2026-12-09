#include "apple_logo_fb.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace iosvm {

namespace {

inline void putPixel(uint8_t* fb, uint32_t w, uint32_t h, int32_t x, int32_t y,
                     uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255) {
    if (x < 0 || y < 0 || x >= static_cast<int32_t>(w) || y >= static_cast<int32_t>(h)) return;
    const size_t idx = (static_cast<size_t>(y) * w + static_cast<size_t>(x)) * 4U;
    fb[idx + 0] = r;
    fb[idx + 1] = g;
    fb[idx + 2] = b;
    fb[idx + 3] = a;
}

inline void blendWhite(uint8_t* fb, uint32_t w, uint32_t h, int32_t x, int32_t y, float alpha) {
    if (alpha <= 0.0f) return;
    if (x < 0 || y < 0 || x >= static_cast<int32_t>(w) || y >= static_cast<int32_t>(h)) return;
    const float a = std::clamp(alpha, 0.0f, 1.0f);
    const size_t idx = (static_cast<size_t>(y) * w + static_cast<size_t>(x)) * 4U;
    fb[idx + 0] = static_cast<uint8_t>(std::min(255.0f, fb[idx + 0] * (1.0f - a) + 255.0f * a));
    fb[idx + 1] = static_cast<uint8_t>(std::min(255.0f, fb[idx + 1] * (1.0f - a) + 255.0f * a));
    fb[idx + 2] = static_cast<uint8_t>(std::min(255.0f, fb[idx + 2] * (1.0f - a) + 255.0f * a));
    fb[idx + 3] = 255;
}

// Signed distance helper for a smooth circle
inline float sdCircle(float px, float py, float cx, float cy, float r) {
    const float dx = px - cx;
    const float dy = py - cy;
    return std::sqrt(dx * dx + dy * dy) - r;
}

// Signed distance to a classic Apple silhouette in normalized [-1, 1] space
float sdAppleSilhouette(float nx, float ny) {
    // Main apple lobes (left & right upper shoulders tapering to lower rounded base)
    const float dLeftUpper = sdCircle(nx, ny, -0.32f, -0.10f, 0.44f);
    const float dRightUpper = sdCircle(nx, ny, 0.32f, -0.10f, 0.44f);
    const float dLeftLower = sdCircle(nx, ny, -0.22f, 0.34f, 0.35f);
    const float dRightLower = sdCircle(nx, ny, 0.22f, 0.34f, 0.35f);
    const float dCore = sdCircle(nx, ny, 0.0f, 0.14f, 0.56f);

    float body = std::min({dLeftUpper, dRightUpper, dLeftLower, dRightLower, dCore});

    // Top dimple & bottom cleft
    const float dTopDip = sdCircle(nx, ny, 0.0f, -0.63f, 0.20f);
    const float dBottomDip = sdCircle(nx, ny, 0.0f, 0.80f, 0.18f);
    body = std::max(body, -dTopDip);
    body = std::max(body, -dBottomDip);

    // Classic right-side bite
    const float dBite = sdCircle(nx, ny, 0.78f, -0.06f, 0.33f);
    body = std::max(body, -dBite);

    // Leaf tilted ~40deg at top right: intersection of two offset circles
    const float dLeafA = sdCircle(nx, ny, 0.02f, -0.86f, 0.28f);
    const float dLeafB = sdCircle(nx, ny, 0.24f, -0.66f, 0.28f);
    const float leaf = std::max(dLeafA, dLeafB);

    return std::min(body, leaf);
}

void fillRoundedRect(uint8_t* fb, uint32_t w, uint32_t h,
                     int32_t x0, int32_t y0, int32_t rw, int32_t rh, int32_t rad,
                     uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255) {
    for (int32_t y = y0; y < y0 + rh; ++y) {
        for (int32_t x = x0; x < x0 + rw; ++x) {
            const int32_t lx = x - x0;
            const int32_t ly = y - y0;
            bool inside = true;
            if (lx < rad && ly < rad) {
                const int dx = rad - lx;
                const int dy = rad - ly;
                inside = (dx * dx + dy * dy <= rad * rad);
            } else if (lx >= rw - rad && ly < rad) {
                const int dx = lx - (rw - rad - 1);
                const int dy = rad - ly;
                inside = (dx * dx + dy * dy <= rad * rad);
            } else if (lx < rad && ly >= rh - rad) {
                const int dx = rad - lx;
                const int dy = ly - (rh - rad - 1);
                inside = (dx * dx + dy * dy <= rad * rad);
            } else if (lx >= rw - rad && ly >= rh - rad) {
                const int dx = lx - (rw - rad - 1);
                const int dy = ly - (rh - rad - 1);
                inside = (dx * dx + dy * dy <= rad * rad);
            }
            if (inside) {
                putPixel(fb, w, h, x, y, r, g, b, a);
            }
        }
    }
}

// Compact 5x7 ASCII font (columns encoded LSB-top) for printable ASCII 32..95 (uppercased fallback)
uint8_t glyphRowMask(char ch, int col) {
    if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
    switch (ch) {
        case 'A': { static const uint8_t g[5] = {0x7E,0x09,0x09,0x09,0x7E}; return g[col]; }
        case 'B': { static const uint8_t g[5] = {0x7F,0x49,0x49,0x49,0x36}; return g[col]; }
        case 'C': { static const uint8_t g[5] = {0x3E,0x41,0x41,0x41,0x22}; return g[col]; }
        case 'D': { static const uint8_t g[5] = {0x7F,0x41,0x41,0x22,0x1C}; return g[col]; }
        case 'E': { static const uint8_t g[5] = {0x7F,0x49,0x49,0x49,0x41}; return g[col]; }
        case 'F': { static const uint8_t g[5] = {0x7F,0x09,0x09,0x09,0x01}; return g[col]; }
        case 'G': { static const uint8_t g[5] = {0x3E,0x41,0x49,0x49,0x7A}; return g[col]; }
        case 'H': { static const uint8_t g[5] = {0x7F,0x08,0x08,0x08,0x7F}; return g[col]; }
        case 'I': { static const uint8_t g[5] = {0x00,0x41,0x7F,0x41,0x00}; return g[col]; }
        case 'J': { static const uint8_t g[5] = {0x20,0x40,0x41,0x3F,0x01}; return g[col]; }
        case 'K': { static const uint8_t g[5] = {0x7F,0x08,0x14,0x22,0x41}; return g[col]; }
        case 'L': { static const uint8_t g[5] = {0x7F,0x40,0x40,0x40,0x40}; return g[col]; }
        case 'M': { static const uint8_t g[5] = {0x7F,0x02,0x0C,0x02,0x7F}; return g[col]; }
        case 'N': { static const uint8_t g[5] = {0x7F,0x04,0x08,0x10,0x7F}; return g[col]; }
        case 'O': { static const uint8_t g[5] = {0x3E,0x41,0x41,0x41,0x3E}; return g[col]; }
        case 'P': { static const uint8_t g[5] = {0x7F,0x09,0x09,0x09,0x06}; return g[col]; }
        case 'Q': { static const uint8_t g[5] = {0x3E,0x41,0x51,0x21,0x5E}; return g[col]; }
        case 'R': { static const uint8_t g[5] = {0x7F,0x09,0x19,0x29,0x46}; return g[col]; }
        case 'S': { static const uint8_t g[5] = {0x46,0x49,0x49,0x49,0x31}; return g[col]; }
        case 'T': { static const uint8_t g[5] = {0x01,0x01,0x7F,0x01,0x01}; return g[col]; }
        case 'U': { static const uint8_t g[5] = {0x3F,0x40,0x40,0x40,0x3F}; return g[col]; }
        case 'V': { static const uint8_t g[5] = {0x1F,0x20,0x40,0x20,0x1F}; return g[col]; }
        case 'W': { static const uint8_t g[5] = {0x3F,0x40,0x38,0x40,0x3F}; return g[col]; }
        case 'X': { static const uint8_t g[5] = {0x63,0x14,0x08,0x14,0x63}; return g[col]; }
        case 'Y': { static const uint8_t g[5] = {0x07,0x08,0x70,0x08,0x07}; return g[col]; }
        case 'Z': { static const uint8_t g[5] = {0x61,0x51,0x49,0x45,0x43}; return g[col]; }
        case '0': { static const uint8_t g[5] = {0x3E,0x51,0x49,0x45,0x3E}; return g[col]; }
        case '1': { static const uint8_t g[5] = {0x00,0x42,0x7F,0x40,0x00}; return g[col]; }
        case '2': { static const uint8_t g[5] = {0x42,0x61,0x51,0x49,0x46}; return g[col]; }
        case '3': { static const uint8_t g[5] = {0x21,0x41,0x45,0x4B,0x31}; return g[col]; }
        case '4': { static const uint8_t g[5] = {0x18,0x14,0x12,0x7F,0x10}; return g[col]; }
        case '5': { static const uint8_t g[5] = {0x27,0x45,0x45,0x45,0x39}; return g[col]; }
        case '6': { static const uint8_t g[5] = {0x3C,0x4A,0x49,0x49,0x30}; return g[col]; }
        case '7': { static const uint8_t g[5] = {0x01,0x71,0x09,0x05,0x03}; return g[col]; }
        case '8': { static const uint8_t g[5] = {0x36,0x49,0x49,0x49,0x36}; return g[col]; }
        case '9': { static const uint8_t g[5] = {0x06,0x49,0x49,0x29,0x1E}; return g[col]; }
        case '-': { static const uint8_t g[5] = {0x08,0x08,0x08,0x08,0x08}; return g[col]; }
        case '.': { static const uint8_t g[5] = {0x00,0x60,0x60,0x00,0x00}; return g[col]; }
        case ':': { static const uint8_t g[5] = {0x00,0x36,0x36,0x00,0x00}; return g[col]; }
        case '/': { static const uint8_t g[5] = {0x20,0x10,0x08,0x04,0x02}; return g[col]; }
        case '[': { static const uint8_t g[5] = {0x00,0x7F,0x41,0x41,0x00}; return g[col]; }
        case ']': { static const uint8_t g[5] = {0x00,0x41,0x41,0x7F,0x00}; return g[col]; }
        case '=': { static const uint8_t g[5] = {0x14,0x14,0x14,0x14,0x14}; return g[col]; }
        case ' ': return 0x00;
        default:  return 0x00;
    }
}

void drawTextLine(uint8_t* fb, uint32_t w, uint32_t h,
                  int32_t startX, int32_t startY, int32_t scale,
                  const std::string& text, uint8_t r, uint8_t g, uint8_t b) {
    int32_t x = startX;
    for (char c : text) {
        if (x + 6 * scale >= static_cast<int32_t>(w)) break;
        for (int col = 0; col < 5; ++col) {
            const uint8_t bits = glyphRowMask(c, col);
            for (int row = 0; row < 7; ++row) {
                if ((bits >> row) & 1U) {
                    for (int sy = 0; sy < scale; ++sy) {
                        for (int sx = 0; sx < scale; ++sx) {
                            putPixel(fb, w, h, x + col * scale + sx, startY + row * scale + sy, r, g, b);
                        }
                    }
                }
            }
        }
        x += 6 * scale;
    }
}

} // namespace

void renderAppleBootLogoToFb(uint8_t* fbRgba,
                             uint32_t width,
                             uint32_t height,
                             float progress) {
    if (!fbRgba || width == 0 || height == 0) return;

    // Pure black background (#000000), alpha 255
    const size_t totalPixels = static_cast<size_t>(width) * static_cast<size_t>(height);
    for (size_t i = 0; i < totalPixels; ++i) {
        fbRgba[i * 4 + 0] = 0;
        fbRgba[i * 4 + 1] = 0;
        fbRgba[i * 4 + 2] = 0;
        fbRgba[i * 4 + 3] = 255;
    }

    // Center Apple Logo around (width/2, height * 0.43), radius ~96px on 750x1334
    const float cx = static_cast<float>(width) * 0.5f;
    const float cy = static_cast<float>(height) * 0.43f;
    const float logoRadius = static_cast<float>(width) * 0.135f;
    const int32_t minX = std::max(0, static_cast<int32_t>(cx - logoRadius * 1.4f));
    const int32_t maxX = std::min(static_cast<int32_t>(width) - 1, static_cast<int32_t>(cx + logoRadius * 1.4f));
    const int32_t minY = std::max(0, static_cast<int32_t>(cy - logoRadius * 1.5f));
    const int32_t maxY = std::min(static_cast<int32_t>(height) - 1, static_cast<int32_t>(cy + logoRadius * 1.3f));

    const float aaWidth = 1.6f / logoRadius;
    for (int32_t y = minY; y <= maxY; ++y) {
        const float ny = (static_cast<float>(y) - cy) / logoRadius;
        for (int32_t x = minX; x <= maxX; ++x) {
            const float nx = (static_cast<float>(x) - cx) / logoRadius;
            const float dist = sdAppleSilhouette(nx, ny);
            if (dist < aaWidth) {
                const float alpha = std::clamp(0.5f - dist / aaWidth, 0.0f, 1.0f);
                blendWhite(fbRgba, width, height, x, y, alpha);
            }
        }
    }

    // Apple boot progress bar below logo
    const float clampedProg = std::clamp(progress, 0.0f, 1.0f);
    const int32_t barW = static_cast<int32_t>(width * 0.46f);
    const int32_t barH = 10;
    const int32_t barX = (static_cast<int32_t>(width) - barW) / 2;
    const int32_t barY = static_cast<int32_t>(height * 0.60f);

    fillRoundedRect(fbRgba, width, height, barX, barY, barW, barH, 5, 42, 42, 46);
    const int32_t fillW = std::max(10, static_cast<int32_t>(barW * clampedProg));
    if (clampedProg > 0.01f) {
        fillRoundedRect(fbRgba, width, height, barX, barY, fillW, barH, 5, 245, 245, 247);
    }
}

void renderVerboseConsoleToFb(uint8_t* fbRgba,
                              uint32_t width,
                              uint32_t height,
                              const std::vector<std::string>& lines) {
    if (!fbRgba || width == 0 || height == 0) return;

    const size_t totalPixels = static_cast<size_t>(width) * static_cast<size_t>(height);
    for (size_t i = 0; i < totalPixels; ++i) {
        fbRgba[i * 4 + 0] = 6;
        fbRgba[i * 4 + 1] = 8;
        fbRgba[i * 4 + 2] = 12;
        fbRgba[i * 4 + 3] = 255;
    }

    drawTextLine(fbRgba, width, height, 24, 36, 2,
                 "IOS 11.4.1 D10AP VERBOSE BOOT -V", 230, 236, 245);

    int32_t y = 84;
    const size_t maxRows = std::min<size_t>(lines.size(), 44);
    const size_t startIdx = lines.size() > maxRows ? (lines.size() - maxRows) : 0;
    for (size_t i = startIdx; i < lines.size(); ++i) {
        drawTextLine(fbRgba, width, height, 24, y, 2, lines[i], 210, 224, 240);
        y += 24;
        if (y + 24 >= static_cast<int32_t>(height)) break;
    }
}

void renderSpringBoardFrameToFb(uint8_t* fbRgba,
                                uint32_t width,
                                uint32_t height,
                                bool reduceShaderBlur,
                                uint64_t frameTick) {
    if (!fbRgba || width == 0 || height == 0) return;

    // iOS 11 wallpaper gradient (deep ocean blue -> dusk violet-teal)
    for (uint32_t y = 0; y < height; ++y) {
        const float t = static_cast<float>(y) / static_cast<float>(height);
        const uint8_t r = static_cast<uint8_t>(18 + t * 28);
        const uint8_t g = static_cast<uint8_t>(48 + (1.0f - t) * 74);
        const uint8_t b = static_cast<uint8_t>(110 + (1.0f - t) * 95);
        uint8_t* row = fbRgba + static_cast<size_t>(y) * width * 4U;
        for (uint32_t x = 0; x < width; ++x) {
            row[x * 4 + 0] = r;
            row[x * 4 + 1] = g;
            row[x * 4 + 2] = b;
            row[x * 4 + 3] = 255;
        }
    }

    // Status bar
    drawTextLine(fbRgba, width, height, 26, 20, 2, "10.0.2.15 WIFI", 245, 247, 250);
    drawTextLine(fbRgba, width, height, 326, 20, 2, "9:41", 255, 255, 255);
    drawTextLine(fbRgba, width, height, 575, 20, 2, "100 BAT", 245, 247, 250);

    // App icon grid (4x4 clean iOS 11 rounded-square icons)
    const uint8_t palette[4][3] = {
        {52, 199, 89},
        {10, 132, 255},
        {255, 159, 10},
        {175, 82, 222}
    };
    const int32_t iconSize = 114;
    const int32_t gapX = 52;
    const int32_t startX = 64;
    const int32_t startY = 120;

    for (int row = 0; row < 3; ++row) {
        for (int col = 0; col < 4; ++col) {
            const auto& c = palette[(row + col) % 4];
            fillRoundedRect(
                fbRgba, width, height,
                startX + col * (iconSize + gapX),
                startY + row * (iconSize + 72),
                iconSize, iconSize, 26,
                c[0], c[1], c[2]);
        }
    }

    // Dock (translucent or lightweight blur-stubbed backdrop)
    const uint8_t dockAlpha = reduceShaderBlur ? 220 : 235;
    fillRoundedRect(fbRgba, width, height, 28, height - 186, width - 56, 154, 34, 42, 62, 92, dockAlpha);
    for (int col = 0; col < 4; ++col) {
        const auto& c = palette[(col + 1) % 4];
        fillRoundedRect(
            fbRgba, width, height,
            startX + col * (iconSize + gapX),
            height - 166,
            iconSize, iconSize, 26,
            c[0], c[1], c[2]);
    }

    drawTextLine(
        fbRgba, width, height, 42, height - 250, 2,
        reduceShaderBlur ? "METAL2GLES: BLUR STUB ON" : "METAL2GLES: FULL SHADER",
        240, 245, 255);
    (void)frameTick;
}

} // namespace iosvm
