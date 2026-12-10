import React, { useEffect, useRef, useState } from 'react';
import {
  computeCenteredGuestViewport,
  computeVsyncFrameBudget,
  MappedTouchResult,
  mapTouchToGuest,
  VM_CONSTANTS,
} from '../utils/vmLogic';

interface TouchCalibrationPadProps {
  verboseBoot: boolean;
  vmRunning: boolean;
  springBoardReady: boolean;
  bootProgress: number;
  vsyncEnabled: boolean;
  reduceShaderLoad: boolean;
  edgeSenseEnabled: boolean;
  screenAsleep: boolean;
  volumeLevel: number;
  hasSnapshotSaved: boolean;
  uartLines: string[];
  onToggleVsync: () => void;
  onToggleEdgeSense: (enabled: boolean) => void;
  onHomePressed: (source: 'HOME_BUTTON' | 'EDGE_SENSE_HOME') => void;
  onHardwareKey: (key: 'POWER_LOCK' | 'VOLUME_UP' | 'VOLUME_DOWN') => void;
  onSendQuickText: (text: string) => void;
  onSaveSnapshot: () => void;
  onLoadSnapshot: () => void;
  onPasteToIos: () => void;
  onCopyFromIos: () => void;
  onTakeScreenshot: () => void;
  onExportLogsZip: () => void;
  onLogEvent: (stream: 'uart' | 'gpu', line: string) => void;
}

const PAD_WIDTH = 270;
const PAD_HEIGHT = 540; // Exact 18:9 (1440x2880 scaled 1:5.33)
const BEZEL_BAR_HEIGHT = 44;

export const TouchCalibrationPad: React.FC<TouchCalibrationPadProps> = ({
  verboseBoot,
  vmRunning,
  springBoardReady,
  bootProgress,
  vsyncEnabled,
  reduceShaderLoad,
  edgeSenseEnabled,
  screenAsleep,
  volumeLevel,
  hasSnapshotSaved,
  uartLines,
  onToggleVsync,
  onToggleEdgeSense,
  onHomePressed,
  onHardwareKey,
  onSendQuickText,
  onSaveSnapshot,
  onLoadSnapshot,
  onPasteToIos,
  onCopyFromIos,
  onTakeScreenshot,
  onExportLogsZip,
  onLogEvent,
}) => {
  const viewport = computeCenteredGuestViewport(PAD_WIDTH, PAD_HEIGHT, BEZEL_BAR_HEIGHT);
  const vsyncBudget = computeVsyncFrameBudget(vsyncEnabled);
  const padRef = useRef<HTMLDivElement | null>(null);
  const pressStartRef = useRef<number | null>(null);
  const holdTimerRef = useRef<number | null>(null);

  const [contactSize, setContactSize] = useState<number>(0.16);
  const [holdMs, setHoldMs] = useState<number>(0);
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [miniConsoleOpen, setMiniConsoleOpen] = useState<boolean>(false);
  const [volumeHudVisible, setVolumeHudVisible] = useState<boolean>(false);
  const [quickText, setQuickText] = useState<string>('');
  const volumeTimerRef = useRef<number | null>(null);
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
      if (volumeTimerRef.current !== null) {
        window.clearTimeout(volumeTimerRef.current);
      }
    };
  }, []);

  const triggerVolumeButton = (key: 'VOLUME_UP' | 'VOLUME_DOWN') => {
    onHardwareKey(key);
    setVolumeHudVisible(true);
    if (volumeTimerRef.current !== null) {
      window.clearTimeout(volumeTimerRef.current);
    }
    volumeTimerRef.current = window.setTimeout(() => {
      setVolumeHudVisible(false);
    }, 1600);
  };

  const updateTouchAt = (clientX: number, clientY: number, currentHoldMs: number) => {
    const rect = padRef.current?.getBoundingClientRect();
    if (!rect) return;
    const localX = Math.max(0, Math.min(PAD_WIDTH, clientX - rect.left));
    const localY = Math.max(0, Math.min(PAD_HEIGHT - BEZEL_BAR_HEIGHT, clientY - rect.top));
    const mapped = mapTouchToGuest(0, localX, localY, contactSize, currentHoldMs, viewport);
    setActivePointer({ localX, localY, mapped });
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (drawerOpen) return;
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
    if (drawerOpen || pressStartRef.current === null) return;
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

  const submitQuickText = () => {
    const trimmed = quickText.trim();
    if (!trimmed) return;
    onSendQuickText(trimmed);
    setQuickText('');
  };

  const renderGuestScreenContent = () => {
    if (screenAsleep) {
      return (
        <div
          data-testid="guest-fb-blackout"
          className="w-full h-full bg-black flex flex-col items-center justify-center p-4 text-center"
        >
          <span className="text-[9px] font-mono text-[#64748B] leading-relaxed">
            Màn hình iOS đang tắt (Blackout)
            <br />
            Mở Bubble → Bật màn (Nguồn)
          </span>
        </div>
      );
    }
    if (springBoardReady) {
      return (
        <div
          data-testid="guest-fb-springboard"
          className="w-full h-full flex flex-col justify-between p-2.5 bg-gradient-to-b from-[#174880] via-[#1C366B] to-[#111D3B] text-white"
        >
          <div className="flex justify-between text-[9px] font-mono tabular-nums opacity-90">
            <span>10.0.2.15</span>
            <span className="font-semibold">9:41</span>
            <span>100%</span>
          </div>

          <div className="grid grid-cols-4 gap-2 px-1 my-auto">
            {[
              { bg: '#34C759', label: 'Tel' },
              { bg: '#0A84FF', label: 'Safari' },
              { bg: '#FF9F0A', label: 'Notes' },
              { bg: '#AF52DE', label: 'Media' },
              { bg: '#5AC8FA', label: 'Mail' },
              { bg: '#FF3B30', label: 'Clock' },
              { bg: '#5856D6', label: 'Files' },
              { bg: '#8E8E93', label: 'Set' },
            ].map((icon) => (
              <div key={icon.label} className="flex flex-col items-center gap-0.5">
                <div
                  className="w-9 h-9 rounded-[10px]"
                  style={{ backgroundColor: icon.bg }}
                />
                <span className="text-[8px] text-white/85">{icon.label}</span>
              </div>
            ))}
          </div>

          <div className="space-y-1.5">
            <div className="text-[8px] font-mono text-center text-[#93C5FD]">
              {reduceShaderLoad ? 'METAL2GLES · BLUR STUB ON' : 'METAL2GLES · FULL SHADER'}
            </div>
            <div
              className={`rounded-2xl p-1.5 grid grid-cols-4 gap-2 ${
                reduceShaderLoad ? 'bg-[#1E2E4A]/90' : 'bg-white/20 backdrop-blur-md'
              }`}
            >
              {['#34C759', '#0A84FF', '#FF9F0A', '#AF52DE'].map((bg, i) => (
                <div
                  key={i}
                  className="w-8 h-8 rounded-[9px] mx-auto"
                  style={{ backgroundColor: bg }}
                />
              ))}
            </div>
          </div>
        </div>
      );
    }

    if (verboseBoot && vmRunning) {
      return (
        <div
          data-testid="guest-fb-verbose"
          className="w-full h-full bg-[#06080C] p-2.5 flex flex-col justify-between text-[#D6E4F7] font-mono"
        >
          <div className="text-[9px] font-semibold text-[#8AB4F8] border-b border-[#1E293B] pb-1">
            IOS 11.4.1 D10AP VERBOSE -V
          </div>
          <div className="flex-1 overflow-hidden py-1.5 space-y-1 text-[8px] leading-tight">
            {uartLines.slice(-11).map((line, idx) => (
              <div key={idx} className="truncate">
                {line}
              </div>
            ))}
          </div>
          <div className="text-[8px] text-[#64748B]">0x850000000 · 750×1334</div>
        </div>
      );
    }

    const clampedPct = Math.round(Math.max(8, Math.min(100, bootProgress * 100)));
    return (
      <div
        data-testid="guest-fb-apple-logo"
        className="w-full h-full bg-black flex flex-col items-center justify-center p-4"
      >
        <svg
          viewBox="0 0 170 200"
          className="w-12 h-14 text-white mb-6"
          fill="currentColor"
          aria-label="Apple Boot Logo"
        >
          <path d="M150.37 130.25c-2.45 5.66-5.35 10.87-8.71 15.66-4.58 6.53-8.33 11.05-11.22 13.56-4.48 4.12-9.28 6.23-14.42 6.35-3.69 0-8.14-1.05-13.32-3.18-5.19-2.12-9.97-3.17-14.34-3.17-4.58 0-9.49 1.05-14.75 3.17-5.26 2.13-9.5 3.24-12.74 3.35-4.35.13-9.13-1.9-14.34-6.08-3.69-3.03-7.61-7.82-11.77-14.37-5.04-7.86-9.19-16.84-12.46-26.94C18.37 107.47 16.7 97.69 16.7 88.24c0-10.91 2.75-19.95 8.24-27.14 5.49-7.18 12.66-10.97 21.52-11.37 4.78 0 10.22 1.38 16.32 4.12 6.1 2.75 10.03 4.17 11.78 4.28 1.56 0 5.95-1.64 13.17-4.91 7.22-3.27 13.32-4.63 18.29-4.08 13.5 1.09 23.66 6.42 30.49 16.01-12.06 7.31-18.01 17.56-17.85 30.73.13 10.27 3.87 18.81 11.2 25.63 4.91 4.58 10.67 7.6 17.27 9.07-1.39 4.02-2.85 7.91-4.76 11.67zM119.22 31.01c0 8.03-2.93 15.51-8.79 22.44-7.07 8.27-15.63 13.06-24.94 12.3-.13-1-.2-2.06-.2-3.18 0-7.72 3.34-15.98 9.27-22.71 2.94-3.38 6.69-6.19 11.24-8.43 4.55-2.23 8.85-3.47 12.9-3.71.34 1.12.52 2.23.52 3.29z" />
        </svg>

        <div className="w-32 h-1.5 rounded-full bg-[#2A2A2E] overflow-hidden">
          <div
            className="h-full bg-[#F5F5F7] transition-all duration-150"
            style={{ width: `${clampedPct}%` }}
          />
        </div>
        <span className="mt-3 text-[9px] font-mono tabular-nums text-[#8E8E93]">
          {vmRunning ? `Linear FB 0x850000000 · ${clampedPct}%` : 'Sẵn sàng Early Boot Logo'}
        </span>
      </div>
    );
  };

  return (
    <section
      id="display-section"
      className="bg-white rounded-[24px] border border-[#E5E8EF] p-5 flex flex-col items-center"
    >
      <div className="w-full flex items-baseline justify-between gap-2 mb-3">
        <h2 className="text-base font-semibold text-[#141821]">
          Khung hình 18:9 &rarr; 750&times;1334 &amp; Game Turbo
        </h2>
        <span className="text-xs font-mono tabular-nums text-[#61697A]">
          {VM_CONSTANTS.HOST_PHYSICAL_WIDTH}&times;{VM_CONSTANTS.HOST_PHYSICAL_HEIGHT}
        </span>
      </div>

      {/* Contact size + Quick Game Turbo Trigger */}
      <div className="w-full mb-3 flex items-center justify-between gap-2 text-xs text-[#61697A]">
        <label htmlFor="contact-size-slider" className="whitespace-nowrap">
          getSize:{' '}
          <strong className="font-mono tabular-nums text-[#141821]">{contactSize.toFixed(2)}</strong>
        </label>
        <input
          id="contact-size-slider"
          type="range"
          min="0.08"
          max="0.34"
          step="0.02"
          value={contactSize}
          onChange={(e) => setContactSize(parseFloat(e.target.value))}
          className="w-24 accent-[#0D84FF]"
        />
        <button
          type="button"
          data-testid="toggle-game-turbo-btn"
          onClick={() => setDrawerOpen((o) => !o)}
          className="px-2.5 py-1 rounded-xl bg-[#EEF4FF] text-[#0D84FF] font-medium hover:bg-[#DCE9FF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          {drawerOpen ? 'Đóng Game Turbo' : 'Mở Game Turbo'}
        </button>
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
            className="absolute border border-[#0D84FF]/60 overflow-hidden pointer-events-none"
            style={{
              left: `${viewport.x}px`,
              top: `${viewport.y}px`,
              width: `${viewport.width}px`,
              height: `${viewport.height}px`,
            }}
          >
            {renderGuestScreenContent()}
          </div>

          {/* Volume HUD Overlay */}
          {volumeHudVisible && (
            <div
              data-testid="volume-hud-overlay"
              className="absolute top-3 left-1/2 -translate-x-1/2 z-20 w-40 rounded-xl bg-[#0F172A]/95 border border-white/15 px-3 py-2 text-white shadow-lg pointer-events-none"
            >
              <div className="text-[10px] font-mono text-center mb-1">
                Âm lượng iOS: {volumeLevel}%
              </div>
              <div className="w-full h-1.5 rounded-full bg-[#1E293B] overflow-hidden">
                <div
                  className="h-full bg-[#4FD1C5] transition-all duration-150"
                  style={{ width: `${volumeLevel}%` }}
                />
              </div>
            </div>
          )}

          {/* Floating Mini-Console Window (Corner Frosted Glass) */}
          {miniConsoleOpen && (
            <div
              data-testid="gt-mini-console"
              onPointerDown={(e) => e.stopPropagation()}
              className="absolute top-2.5 left-2.5 right-2.5 z-20 rounded-xl bg-[#0F172A]/90 backdrop-blur-md border border-white/15 p-2 text-white shadow-lg"
            >
              <div className="flex items-center justify-between gap-2 pb-1 border-b border-white/10">
                <span className="text-[9px] font-semibold text-[#93C5FD]">
                  Mini-Console · UART / Metal2GLES
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={onExportLogsZip}
                    className="px-1.5 py-0.5 rounded-md border border-[#2E5B58] text-[#4FD1C5] text-[9px] cursor-pointer"
                  >
                    Xuất .zip
                  </button>
                  <button
                    type="button"
                    onClick={() => setMiniConsoleOpen(false)}
                    className="text-[9px] text-[#CBD5E1] cursor-pointer"
                  >
                    Ẩn
                  </button>
                </div>
              </div>
              <div className="mt-1 space-y-0.5 max-h-20 overflow-y-auto font-mono text-[8px] leading-tight text-[#E2E8F0]">
                {uartLines.slice(-4).map((l, idx) => (
                  <div key={idx} className="truncate">
                    {l}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Left-Edge MIUI Game Turbo Floating Bubble */}
          {!drawerOpen && (
            <button
              type="button"
              data-testid="game-turbo-handle"
              onPointerDown={(e) => e.stopPropagation()}
              onClick={() => setDrawerOpen(true)}
              aria-label="Mở bong bóng MIUI Game Turbo"
              className="absolute left-0 top-1/3 z-20 w-8 h-12 rounded-r-full bg-[#0F172A]/90 hover:bg-[#0D84FF] border-y border-r border-[#38BDF8]/60 text-[#93C5FD] hover:text-white text-[10px] font-mono font-bold flex items-center justify-center cursor-pointer transition-colors"
            >
              iOS
            </button>
          )}

          {/* MIUI Game Turbo Slide-Out Frosted Overlay Sidebar */}
          {drawerOpen && (
            <div
              data-testid="game-turbo-drawer"
              onPointerDown={(e) => e.stopPropagation()}
              className="absolute top-2 bottom-2 left-2 w-[238px] z-30 rounded-2xl bg-[#0F172A]/95 backdrop-blur-md border border-white/15 p-2.5 text-white flex flex-col gap-2 overflow-y-auto shadow-2xl"
            >
              <div className="flex items-center justify-between border-b border-white/10 pb-1.5">
                <span className="text-[11px] font-bold text-white">MIUI Game Turbo · iOS 11</span>
                <button
                  type="button"
                  onClick={() => setDrawerOpen(false)}
                  className="text-[10px] text-[#93C5FD] cursor-pointer"
                >
                  Thu gọn
                </button>
              </div>

              {/* 1. 3s Snapshot */}
              <div className="space-y-1">
                <div className="text-[9px] font-semibold text-[#94A3B8]">
                  Snapshot tức thì (snapshot.vm)
                </div>
                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    type="button"
                    data-testid="gt-save-snapshot-btn"
                    onClick={onSaveSnapshot}
                    className="py-1 rounded-lg bg-[#0D84FF] text-[10px] font-medium text-white hover:bg-[#0A6ED6] cursor-pointer"
                  >
                    Lưu State
                  </button>
                  <button
                    type="button"
                    data-testid="gt-load-snapshot-btn"
                    onClick={onLoadSnapshot}
                    className={`py-1 rounded-lg border text-[10px] font-medium cursor-pointer ${
                      hasSnapshotSaved
                        ? 'border-[#2E5B58] text-[#4FD1C5] bg-[#16282A]'
                        : 'border-white/20 text-white/70'
                    }`}
                  >
                    Nạp Nhanh 3s
                  </button>
                </div>
              </div>

              {/* 2. 2-Way Clipboard Sync */}
              <div className="space-y-1">
                <div className="text-[9px] font-semibold text-[#94A3B8]">
                  Đồng bộ Clipboard 2 chiều
                </div>
                <button
                  type="button"
                  data-testid="gt-paste-android-ios-btn"
                  onClick={onPasteToIos}
                  className="w-full py-1 rounded-lg border border-white/15 text-[10px] text-white hover:bg-white/10 cursor-pointer"
                >
                  Dán từ Android sang iOS
                </button>
                <button
                  type="button"
                  data-testid="gt-copy-ios-android-btn"
                  onClick={onCopyFromIos}
                  className="w-full py-1 rounded-lg border border-white/15 text-[10px] text-white hover:bg-white/10 cursor-pointer"
                >
                  Chép từ iOS sang Android
                </button>
              </div>

              {/* 3. Send Input + Hardware Keys + Screenshot */}
              <div className="space-y-1">
                <div className="text-[9px] font-semibold text-[#94A3B8]">
                  Send Input &amp; Phím cứng
                </div>
                <div
                  data-testid="gt-hardware-state"
                  className="text-[9px] font-mono text-[#4FD1C5]"
                >
                  Màn hình: {screenAsleep ? 'Tắt (Blackout)' : 'Bật'} · Âm lượng: {volumeLevel}%
                </div>
                <div className="grid grid-cols-2 gap-1">
                  <button
                    type="button"
                    onClick={() => onHomePressed('HOME_BUTTON')}
                    className="py-1 rounded-lg border border-white/15 text-[10px] hover:bg-white/10 cursor-pointer"
                  >
                    Nút Home
                  </button>
                  <button
                    type="button"
                    data-testid="gt-power-btn"
                    onClick={() => onHardwareKey('POWER_LOCK')}
                    className={`py-1 rounded-lg border text-[10px] hover:bg-white/10 cursor-pointer ${
                      screenAsleep
                        ? 'border-[#2E5B58] text-[#4FD1C5] bg-[#16282A]'
                        : 'border-white/15 text-white'
                    }`}
                  >
                    {screenAsleep ? 'Bật màn (Nguồn)' : 'Tắt màn (Nguồn)'}
                  </button>
                </div>
                <div className="grid grid-cols-3 gap-1">
                  <button
                    type="button"
                    data-testid="gt-vol-up-btn"
                    onClick={() => triggerVolumeButton('VOLUME_UP')}
                    className="py-1 rounded-lg border border-white/15 text-[10px] hover:bg-white/10 cursor-pointer"
                  >
                    Âm +
                  </button>
                  <button
                    type="button"
                    data-testid="gt-vol-down-btn"
                    onClick={() => triggerVolumeButton('VOLUME_DOWN')}
                    className="py-1 rounded-lg border border-white/15 text-[10px] hover:bg-white/10 cursor-pointer"
                  >
                    Âm -
                  </button>
                  <button
                    type="button"
                    data-testid="gt-screenshot-btn"
                    onClick={onTakeScreenshot}
                    className="py-1 rounded-lg border border-white/15 text-[10px] text-[#93C5FD] hover:bg-white/10 cursor-pointer"
                  >
                    Chụp FB
                  </button>
                </div>
                <div className="flex gap-1 pt-0.5">
                  <input
                    type="text"
                    data-testid="gt-quick-input"
                    value={quickText}
                    onChange={(e) => setQuickText(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') submitQuickText();
                    }}
                    placeholder="Gõ nhanh vào VM..."
                    className="flex-1 min-w-0 px-2 py-1 rounded-lg bg-[#1E293B] border border-white/15 text-[10px] text-white placeholder-[#94A3B8]"
                  />
                  <button
                    type="button"
                    data-testid="gt-send-input-btn"
                    onClick={submitQuickText}
                    className="px-2 py-1 rounded-lg bg-[#0D84FF] text-[10px] font-medium text-white shrink-0 cursor-pointer"
                  >
                    Gửi
                  </button>
                </div>
              </div>

              {/* 4. Mini-Console + Edge Sense + Zip */}
              <div className="space-y-1.5 pt-1 border-t border-white/10">
                <label className="flex items-center justify-between text-[10px] cursor-pointer">
                  <span>Cửa sổ Log nổi</span>
                  <input
                    type="checkbox"
                    data-testid="gt-mini-console-toggle"
                    checked={miniConsoleOpen}
                    onChange={(e) => setMiniConsoleOpen(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[#0D84FF]"
                  />
                </label>

                <label className="flex items-center justify-between text-[10px] cursor-pointer">
                  <span>Edge Sense &rarr; Home iOS</span>
                  <input
                    type="checkbox"
                    checked={edgeSenseEnabled}
                    onChange={(e) => onToggleEdgeSense(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[#0D84FF]"
                  />
                </label>

                <button
                  type="button"
                  data-testid="gt-edge-sense-btn"
                  disabled={!edgeSenseEnabled}
                  onClick={() => onHomePressed('EDGE_SENSE_HOME')}
                  className="w-full py-1 rounded-lg border border-white/15 text-[10px] text-[#E2E8F0] disabled:opacity-40 hover:bg-white/10 cursor-pointer"
                >
                  Thử bóp viền Edge Sense
                </button>

                <button
                  type="button"
                  data-testid="gt-export-zip-btn"
                  onClick={onExportLogsZip}
                  className="w-full py-1.5 rounded-lg border border-[#2E5B58] text-[#4FD1C5] text-[10px] font-medium hover:bg-[#16282A] cursor-pointer"
                >
                  Xuất gói Log (.zip)
                </button>
              </div>
            </div>
          )}

          {/* Live Touch Crosshair */}
          {activePointer && !drawerOpen && (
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
          className="absolute bottom-0 left-0 right-0 bg-[#121722] border-t border-[#202838] px-2 flex items-center justify-between gap-1.5"
          style={{ height: `${BEZEL_BAR_HEIGHT}px` }}
        >
          <button
            type="button"
            onClick={() => onHomePressed('HOME_BUTTON')}
            className="px-2.5 py-1.5 rounded-xl bg-[#0D84FF] text-white text-[11px] font-medium whitespace-nowrap shrink-0 hover:bg-[#0A6ED6] transition-colors cursor-pointer"
          >
            Home iOS 11
          </button>

          <span className="text-[10px] font-mono tabular-nums text-[#D5DCE8] truncate">
            {vsyncBudget.targetFpsLabel}
          </span>

          <button
            type="button"
            data-testid="vsync-toggle-btn"
            onClick={onToggleVsync}
            className={`px-2.5 py-1.5 rounded-xl border text-[11px] font-mono font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              vsyncEnabled
                ? 'border-[#2E5B58] text-[#4FD1C5] bg-[#16282A]'
                : 'border-[#5B4522] text-[#FFB74D] bg-[#261D12]'
            }`}
          >
            {vsyncEnabled ? 'VSync: BẬT' : 'VSync: TẮT'}
          </button>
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
          <span>Chạm khung hình hoặc vuốt thanh cạnh trái để mở MIUI Game Turbo.</span>
        )}
      </div>
    </section>
  );
};
