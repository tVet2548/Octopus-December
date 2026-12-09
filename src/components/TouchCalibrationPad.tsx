import React, { useEffect, useRef, useState } from 'react';
import {
  computeCenteredGuestViewport,
  MappedTouchResult,
  mapTouchToGuest,
  VM_CONSTANTS,
} from '../utils/vmLogic';

interface TouchCalibrationPadProps {
  onHomePressed: () => void;
  onLogEvent: (stream: 'uart' | 'gpu', line: string) => void;
}

const PAD_WIDTH = 270;
const PAD_HEIGHT = 540; // Exact 18:9 (1440x2880 scaled 1:5.33)
const BEZEL_BAR_HEIGHT = 44;

export const TouchCalibrationPad: React.FC<TouchCalibrationPadProps> = ({
  onHomePressed,
  onLogEvent,
}) => {
  const viewport = computeCenteredGuestViewport(PAD_WIDTH, PAD_HEIGHT, BEZEL_BAR_HEIGHT);
  const padRef = useRef<HTMLDivElement | null>(null);
  const pressStartRef = useRef<number | null>(null);
  const holdTimerRef = useRef<number | null>(null);

  const [contactSize, setContactSize] = useState<number>(0.16);
  const [holdMs, setHoldMs] = useState<number>(0);
  const [activePointer, setActivePointer] = useState<{
    localX: number;
    localY: number;
    mapped: MappedTouchResult;
  } | null>(null);

  useEffect(() => {
    return () => {
      if (holdTimerRef.current !== null) {
        window.clearInterval(holdTimerRef.current);
      }
    };
  }, []);

  const updateTouchAt = (clientX: number, clientY: number, currentHoldMs: number) => {
    const rect = padRef.current?.getBoundingClientRect();
    if (!rect) return;
    const localX = Math.max(0, Math.min(PAD_WIDTH, clientX - rect.left));
    const localY = Math.max(0, Math.min(PAD_HEIGHT - BEZEL_BAR_HEIGHT, clientY - rect.top));
    const mapped = mapTouchToGuest(0, localX, localY, contactSize, currentHoldMs, viewport);
    setActivePointer({ localX, localY, mapped });
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    pressStartRef.current = performance.now();
    setHoldMs(0);
    updateTouchAt(e.clientX, e.clientY, 0);

    if (holdTimerRef.current !== null) {
      window.clearInterval(holdTimerRef.current);
    }
    const startX = e.clientX;
    const startY = e.clientY;
    holdTimerRef.current = window.setInterval(() => {
      if (pressStartRef.current === null) return;
      const elapsed = Math.round(performance.now() - pressStartRef.current);
      setHoldMs(elapsed);
      updateTouchAt(startX, startY, elapsed);
    }, 50);
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (pressStartRef.current === null) return;
    const elapsed = Math.round(performance.now() - pressStartRef.current);
    setHoldMs(elapsed);
    updateTouchAt(e.clientX, e.clientY, elapsed);
  };

  const handlePointerUp = () => {
    if (holdTimerRef.current !== null) {
      window.clearInterval(holdTimerRef.current);
      holdTimerRef.current = null;
    }
    if (activePointer?.mapped.threeDTouchTriggered) {
      onLogEvent(
        'uart',
        `[IOHID] 3D Touch Peek/Pop tại (${activePointer.mapped.guestX}, ${activePointer.mapped.guestY}) lực=${activePointer.mapped.forceNormalized}`
      );
    }
    pressStartRef.current = null;
  };

  return (
    <section
      id="display-section"
      className="bg-white rounded-[24px] border border-[#E5E8EF] p-5 flex flex-col items-center"
    >
      <div className="w-full flex items-baseline justify-between gap-2 mb-3">
        <h2 className="text-base font-semibold text-[#141821]">
          Hiệu chuẩn 18:9 &rarr; 750&times;1334 &amp; 3D Touch
        </h2>
        <span className="text-xs font-mono tabular-nums text-[#61697A]">
          {VM_CONSTANTS.HOST_PHYSICAL_WIDTH}&times;{VM_CONSTANTS.HOST_PHYSICAL_HEIGHT}
        </span>
      </div>

      {/* Contact size simulator slider */}
      <div className="w-full mb-4 flex items-center justify-between gap-3 text-xs text-[#61697A]">
        <label htmlFor="contact-size-slider" className="whitespace-nowrap">
          Diện tích chạm (getSize): <strong className="font-mono tabular-nums text-[#141821]">{contactSize.toFixed(2)}</strong>
        </label>
        <input
          id="contact-size-slider"
          type="range"
          min="0.08"
          max="0.34"
          step="0.02"
          value={contactSize}
          onChange={(e) => setContactSize(parseFloat(e.target.value))}
          className="w-32 accent-[#0D84FF]"
        />
      </div>

      {/* Physical 18:9 HTC U11+ Screen Frame */}
      <div
        className="relative rounded-[20px] bg-[#090C12] overflow-hidden border border-[#1E2534] select-none"
        style={{ width: `${PAD_WIDTH}px`, height: `${PAD_HEIGHT}px` }}
      >
        {/* Touch SurfaceView (excludes bottom bezel bar) */}
        <div
          ref={padRef}
          data-testid="touch-calibration-surface"
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
          onPointerLeave={handlePointerUp}
          className="relative w-full cursor-crosshair touch-none"
          style={{ height: `${PAD_HEIGHT - BEZEL_BAR_HEIGHT}px` }}
        >
          {/* Centered 750x1334 (16:9) AHardwareBuffer Guest Viewport */}
          <div
            className="absolute border border-[#0D84FF]/70 bg-[#101B2E] flex flex-col items-center justify-between p-3 pointer-events-none"
            style={{
              left: `${viewport.x}px`,
              top: `${viewport.y}px`,
              width: `${viewport.width}px`,
              height: `${viewport.height}px`,
            }}
          >
            <div className="w-full flex justify-between text-[10px] font-mono tabular-nums text-[#8AB4F8]">
              <span>iOS 11.4.1 (D10AP)</span>
              <span>750&times;1334 @2x</span>
            </div>

            <div className="text-center px-2">
              <p className="text-xs font-medium text-white">
                Khung hình AHardwareBuffer GL_LINEAR
              </p>
              <p className="text-[11px] text-[#9FB0C9] mt-1">
                Chạm hoặc nhấn giữ &gt;350ms để thử 3D Touch
              </p>
            </div>

            <div className="w-full flex justify-between text-[10px] font-mono tabular-nums text-[#8AB4F8]">
              <span>VSync 60Hz</span>
              <span>RGBA_8888</span>
            </div>
          </div>

          {/* Live Touch Crosshair */}
          {activePointer && (
            <div
              className={`absolute -translate-x-1/2 -translate-y-1/2 rounded-full pointer-events-none border-2 ${
                activePointer.mapped.threeDTouchTriggered
                  ? 'w-8 h-8 border-[#F59E0B] bg-[#F59E0B]/25'
                  : activePointer.mapped.insideActiveViewport
                  ? 'w-5 h-5 border-[#0D84FF] bg-[#0D84FF]/25'
                  : 'w-4 h-4 border-[#DC2626] bg-[#DC2626]/25'
              }`}
              style={{
                left: `${activePointer.localX}px`,
                top: `${activePointer.localY}px`,
              }}
            />
          )}
        </div>

        {/* Fixed Bottom Bezel Toolbar (outside 750x1334 guest viewport) */}
        <div
          className="absolute bottom-0 left-0 right-0 bg-[#121722] border-t border-[#202838] px-2.5 flex items-center justify-between gap-2"
          style={{ height: `${BEZEL_BAR_HEIGHT}px` }}
        >
          <button
            type="button"
            onClick={() => {
              onHomePressed();
              onLogEvent('uart', '[IOHID] Đã gửi nút Home ảo iOS 11 từ thanh đáy');
            }}
            className="px-3 py-1.5 rounded-xl bg-[#0D84FF] text-white text-xs font-medium whitespace-nowrap shrink-0 hover:bg-[#0A6ED6] transition-colors cursor-pointer"
          >
            Home iOS 11
          </button>
          <span className="text-[11px] font-mono tabular-nums text-[#D5DCE8] truncate">
            60 FPS · 1.5GB Cap
          </span>
        </div>
      </div>

      {/* Coordinate & 3D Touch Readout */}
      <div
        data-testid="touch-readout"
        className="w-full mt-3 pt-3 border-t border-[#E5E8EF] text-xs font-mono tabular-nums text-[#61697A] flex flex-col gap-1"
      >
        {activePointer ? (
          <>
            <div className="flex justify-between">
              <span>
                Vùng chạm:{' '}
                <strong
                  className={
                    activePointer.mapped.insideActiveViewport ? 'text-[#159947]' : 'text-[#DC2626]'
                  }
                >
                  {activePointer.mapped.insideActiveViewport ? 'Trong IOHID 750×1334' : 'Viền đen (bỏ qua)'}
                </strong>
              </span>
              <span>Giữ: {holdMs}ms</span>
            </div>
            <div className="flex justify-between text-[#141821]">
              <span>
                Tọa độ IOHID: ({activePointer.mapped.guestX}, {activePointer.mapped.guestY})
              </span>
              <span>
                Lực: {activePointer.mapped.forceNormalized.toFixed(2)}{' '}
                {activePointer.mapped.threeDTouchTriggered ? '· 3D TOUCH' : ''}
              </span>
            </div>
          </>
        ) : (
          <span>Chạm hoặc kéo trên màn hình mô phỏng để kiểm tra TouchMapper.</span>
        )}
      </div>
    </section>
  );
};
