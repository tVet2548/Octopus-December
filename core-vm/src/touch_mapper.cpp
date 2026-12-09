#include "touch_mapper.h"
#include "vm_config.h"

#include <algorithm>

namespace iosvm {

ViewportRect computeCenteredGuestViewport(int32_t surfaceWidth,
                                          int32_t surfaceHeight,
                                          int32_t bottomBarReservedPx) {
    if (surfaceWidth <= 0 || surfaceHeight <= 0) {
        return ViewportRect{0.0f, 0.0f, 0.0f, 0.0f};
    }

    const int32_t safeBottom = std::max(0, std::min(bottomBarReservedPx, surfaceHeight / 4));
    const float usableWidth = static_cast<float>(surfaceWidth);
    const float usableHeight = static_cast<float>(surfaceHeight - safeBottom);

    constexpr float kGuestAspect =
        static_cast<float>(kGuestFbWidth) / static_cast<float>(kGuestFbHeight); // 750 / 1334

    float targetW = usableWidth;
    float targetH = targetW / kGuestAspect;
    if (targetH > usableHeight) {
        targetH = usableHeight;
        targetW = targetH * kGuestAspect;
    }

    const float offsetX = (usableWidth - targetW) * 0.5f;
    const float offsetY = (usableHeight - targetH) * 0.5f;
    return ViewportRect{offsetX, offsetY, targetW, targetH};
}

MappedTouchPoint mapTouchToGuest(int32_t pointerId,
                                   float rawX,
                                   float rawY,
                                   float touchSize,
                                   uint64_t holdDurationMs,
                                   const ViewportRect& viewport) {
    MappedTouchPoint out{};
    out.pointerId = pointerId;

    if (viewport.width <= 0.0f || viewport.height <= 0.0f) {
        out.insideActiveViewport = false;
        return out;
    }

    const bool inside =
        rawX >= viewport.x &&
        rawX <= (viewport.x + viewport.width) &&
        rawY >= viewport.y &&
        rawY <= (viewport.y + viewport.height);

    out.insideActiveViewport = inside;

    const float clampedX = std::clamp((rawX - viewport.x) / viewport.width, 0.0f, 1.0f);
    const float clampedY = std::clamp((rawY - viewport.y) / viewport.height, 0.0f, 1.0f);

    out.guestX = clampedX * static_cast<float>(kGuestFbWidth);
    out.guestY = clampedY * static_cast<float>(kGuestFbHeight);

    // Combine contact size (MotionEvent.getSize()) and long-press (>350ms) for iOS 11 3D Touch.
    const float sizeFactor = std::clamp(touchSize / std::max(0.01f, kThreeDTouchSizeThreshold), 0.0f, 1.0f);
    const float holdFactor = holdDurationMs >= kThreeDTouchHoldMs
        ? 1.0f
        : static_cast<float>(holdDurationMs) / static_cast<float>(kThreeDTouchHoldMs) * 0.6f;

    out.forceNormalized = std::max(sizeFactor * 0.75f, holdFactor);
    out.threeDTouchTriggered = inside &&
        (touchSize >= kThreeDTouchSizeThreshold || holdDurationMs >= kThreeDTouchHoldMs);

    return out;
}

} // namespace iosvm
