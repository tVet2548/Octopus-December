#pragma once

#include <cstdint>

namespace iosvm {

struct ViewportRect {
    float x;
    float y;
    float width;
    float height;
};

struct MappedTouchPoint {
    int32_t pointerId;
    float guestX;        // [0.0, 750.0]
    float guestY;        // [0.0, 1334.0]
    float forceNormalized; // [0.0, 1.0], >= 0.65 triggers iOS 11 3D Touch Peek/Pop
    bool insideActiveViewport;
    bool threeDTouchTriggered;
};

/// Computes centered 16:9 (750x1334) viewport inside an arbitrary SurfaceView (e.g., 1440x2880 18:9),
/// reserving bottom bezel space for the quick Home/telemetry bar when height allows.
ViewportRect computeCenteredGuestViewport(int32_t surfaceWidth,
                                          int32_t surfaceHeight,
                                          int32_t bottomBarReservedPx);

/// Maps Android MotionEvent coordinates, contact size, and hold duration into iOS 11 IOHID coordinates.
MappedTouchPoint mapTouchToGuest(int32_t pointerId,
                                   float rawX,
                                   float rawY,
                                   float touchSize,
                                   uint64_t holdDurationMs,
                                   const ViewportRect& viewport);

} // namespace iosvm
