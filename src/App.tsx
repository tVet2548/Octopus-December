import React, { useEffect, useRef, useState } from 'react';
import { TouchCalibrationPad } from './components/TouchCalibrationPad';
import { WatchdogSimulatorCard } from './components/WatchdogSimulatorCard';
import {
  buildD10ApBootSequence,
  buildPhase1SelfTestChecks,
  computeClipboardPayloadMeta,
  computePowerVolumeButtonState,
  computeVsyncFrameBudget,
  createSnapshotMetadata,
  formatLogZipFilename,
  KEPT_ESSENTIAL_SERVICES,
  lookupShaderCacheBin,
  planSplitArchiveImport,
  runSlirpNatSimulation,
  SelfTestCheckItem,
  SnapshotSummary,
  summarizeSymbioticStubs,
  SYMBIOTIC_STUB_CATALOG,
  translateMetalBlurStub,
  VM_CONSTANTS,
} from './utils/vmLogic';

export default function App() {
  const [verboseBoot, setVerboseBoot] = useState(false);
  const [hostWifiSlirp, setHostWifiSlirp] = useState(true);
  const [dummyStubs, setDummyStubs] = useState(true);
  const [watchdog30s, setWatchdog30s] = useState(true);
  const [vsyncEnabled, setVsyncEnabled] = useState(true);
  const [reduceShaderLoad, setReduceShaderLoad] = useState(true);
  const [edgeSenseEnabled, setEdgeSenseEnabled] = useState(true);
  const [safeModeNextBoot, setSafeModeNextBoot] = useState(false);
  const [hasIpswInSandbox, setHasIpswInSandbox] = useState(false);
  const [vmRunning, setVmRunning] = useState(false);
  const [bootProgress, setBootProgress] = useState(0.25);
  const [springBoardReady, setSpringBoardReady] = useState(false);
  const [screenAsleep, setScreenAsleep] = useState(false);
  const [volumeLevel, setVolumeLevel] = useState(65);
  const [shaderCacheMap, setShaderCacheMap] = useState<Record<string, string>>({});
  const [savedSnapshot, setSavedSnapshot] = useState<SnapshotSummary | null>(null);
  const [androidClipboard, setAndroidClipboard] = useState<string>('https://apple.com/ios/ios-11');
  const [iosPasteboard, setIosPasteboard] = useState<string>('iOS 11.4.1 D10AP UIPasteboard');
  const [slirpStatusText, setSlirpStatusText] = useState<string>(
    'libslirp 10.0.2.15 (Sẵn sàng)'
  );
  const [archiveImportStatus, setArchiveImportStatus] = useState<string>(
    'Hỗ trợ chọn cùng lúc ios11_sandbox_pack.7z.part01, .7z.part02, .part, .7z hoặc .zip'
  );
  const bootTimersRef = useRef<number[]>([]);

  const [selfTestResults, setSelfTestResults] = useState<SelfTestCheckItem[] | null>(null);
  const [consoleLogs, setConsoleLogs] = useState<string[]>([
    '[UART] Phase 4 D10AP Sandbox ready: ios11_sandbox/',
    '[Metal2GLES] SPIRV-Cross ES 3.10 + AHardwareBuffer 750x1334 + shader_cache.bin',
  ]);

  useEffect(() => {
    return () => {
      bootTimersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  const appendLog = (stream: 'uart' | 'gpu', line: string) => {
    const prefix = stream === 'uart' ? '[UART]' : '[Metal2GLES]';
    setConsoleLogs((prev) => [...prev.slice(-13), `${prefix} ${line}`]);
  };

  const handleToggleVsync = () => {
    const next = !vsyncEnabled;
    setVsyncEnabled(next);
    const budget = computeVsyncFrameBudget(next);
    appendLog(
      'gpu',
      `eglSwapInterval(${budget.swapInterval}) -> ${budget.targetFpsLabel}`
    );
  };

  const stopD10ApBoot = () => {
    bootTimersRef.current.forEach((id) => window.clearTimeout(id));
    bootTimersRef.current = [];
    setVmRunning(false);
    setSpringBoardReady(false);
    setScreenAsleep(false);
    setBootProgress(0.25);
    appendLog('uart', 'D10AP MTTCG stopped · 1536 MiB munmap() released cleanly');
  };

  const startD10ApBoot = () => {
    bootTimersRef.current.forEach((id) => window.clearTimeout(id));
    bootTimersRef.current = [];
    setVmRunning(true);
    setSpringBoardReady(false);
    setScreenAsleep(false);
    setBootProgress(0.12);

    const sequence = buildD10ApBootSequence({
      verboseBoot,
      hostWifiSlirp,
      dummyStubs,
      safeMode: safeModeNextBoot,
      hasKernelCacheRaw: hasIpswInSandbox,
    });
    if (safeModeNextBoot) {
      setSafeModeNextBoot(false);
    }

    sequence.forEach((item, index) => {
      const tid = window.setTimeout(() => {
        setBootProgress(Math.min(0.92, ((index + 1) / sequence.length) * 0.92));
        if (verboseBoot || item.line.startsWith('D10AP') || item.line.startsWith('ParavirtStubs')) {
          appendLog('uart', item.line);
        }
      }, item.delayMs);
      bootTimersRef.current.push(tid);
    });

    const logoHoldTid = window.setTimeout(() => {
      appendLog(
        'gpu',
        'Linear FB (0x850000000) holding White Apple Logo — waiting for guest iOS IOMobileFramebuffer write'
      );
    }, 1500);
    bootTimersRef.current.push(logoHoldTid);
  };

  const simulateGuestFbHandoff = () => {
    if (!vmRunning) return;
    const stub = translateMetalBlurStub('SpringBoard_CABackdropLayer_Blur', reduceShaderLoad);
    setBootProgress(1.0);
    setSpringBoardReady(true);
    appendLog('gpu', `Guest iOS wrote Linear FB (0x850000000) -> SpringBoard | ${stub.diagnostic}`);
  };

  const handleSaveSnapshot = () => {
    const snap = createSnapshotMetadata({
      bootProgress: vmRunning ? bootProgress : 1.0,
      springBoardReady: springBoardReady || !vmRunning,
      insnCount: vmRunning ? 28000 : 14000,
      hasKernelCacheRaw: hasIpswInSandbox,
    });
    setSavedSnapshot(snap);
    appendLog(
      'uart',
      `[Snapshot] Đã đóng băng snapshot.vm (${snap.dirtyBlocks} blocks 64KiB · ${snap.sizeMiB} MiB)`
    );
  };

  const handleLoadSnapshot = () => {
    bootTimersRef.current.forEach((id) => window.clearTimeout(id));
    bootTimersRef.current = [];
    const target =
      savedSnapshot ??
      createSnapshotMetadata({
        bootProgress: 1.0,
        springBoardReady: true,
        insnCount: 28000,
        hasKernelCacheRaw: hasIpswInSandbox,
      });
    setSavedSnapshot(target);
    setVmRunning(true);
    setBootProgress(1.0);
    setSpringBoardReady(true);
    appendLog(
      'uart',
      `[Snapshot] Đã khôi phục thẳng vào SpringBoard iOS 11 trong ${target.restoreTimeMs} ms (${target.dirtyBlocks} blocks)`
    );
  };

  const handlePasteToIos = () => {
    const meta = computeClipboardPayloadMeta('android_to_ios', androidClipboard);
    setIosPasteboard(meta.clippedText);
    appendLog('uart', `[Clipboard] ${meta.summaryVi}`);
  };

  const handleCopyFromIos = () => {
    const meta = computeClipboardPayloadMeta('ios_to_android', iosPasteboard);
    setAndroidClipboard(meta.clippedText);
    appendLog('uart', `[Clipboard] ${meta.summaryVi}`);
  };

  const handleSendQuickText = (text: string) => {
    appendLog('uart', `[IOHID_KEYBD] Inject (${text.length}B) via AIC IRQ 41: ${text}`);
  };

  const handleHardwareKey = (key: 'POWER_LOCK' | 'VOLUME_UP' | 'VOLUME_DOWN') => {
    const next = computePowerVolumeButtonState({ asleep: screenAsleep, volumePercent: volumeLevel }, key);
    setScreenAsleep(next.asleep);
    setVolumeLevel(next.volumePercent);
    appendLog('uart', `[D10AP_GPIO] PMU Hardware Key (IRQ 25): ${next.uartDetail}`);
  };

  const handleHomePressed = (source: 'HOME_BUTTON' | 'EDGE_SENSE_HOME') => {
    appendLog(
      'uart',
      source === 'EDGE_SENSE_HOME'
        ? '[EDGE_SENSE] HTC U11+ side squeeze -> Home iOS 11 (AIC IRQ 24)'
        : '[D10AP_GPIO] Home iOS 11 pressed (AIC IRQ 24)'
    );
  };

  const handleTakeScreenshot = () => {
    appendLog('gpu', 'Saved Linear FB 750x1334 PNG -> ios11_sandbox/screenshots/');
  };

  const handleExportLogsZip = () => {
    const name = formatLogZipFilename();
    appendLog('uart', `[Export] Đã nén logs + manifest -> ios11_sandbox/exports/${name}`);
  };

  const testShaderCache = () => {
    const blurCheck = translateMetalBlurStub('CABackdropLayer_GaussianBlur', reduceShaderLoad);
    const lookup = lookupShaderCacheBin('IOMobileFramebuffer_Blit_ES310', shaderCacheMap);
    if (!lookup.hit) {
      setShaderCacheMap((prev) => ({
        ...prev,
        IOMobileFramebuffer_Blit_ES310: 'gl_binary_adreno540',
      }));
      appendLog(
        'gpu',
        `shader_cache.bin MISS (${lookup.compileTimeMs}ms compile) -> Saved entry #${lookup.cacheEntriesCount} | ${blurCheck.diagnostic}`
      );
    } else {
      appendLog(
        'gpu',
        `shader_cache.bin HIT (${lookup.compileTimeMs}ms instant glProgramBinary) | ${blurCheck.diagnostic}`
      );
    }
  };

  const testSlirpNat = () => {
    const res = runSlirpNatSimulation(hostWifiSlirp);
    setSlirpStatusText(res.summary);
    appendLog('uart', `[SLIRP] ${res.summary}`);
  };

  const handleSimulatedArchivePick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files ? Array.from(e.target.files) : [];
    if (files.length === 0) return;
    const plan = planSplitArchiveImport(files.map((f) => f.name));
    setArchiveImportStatus(plan.summaryVi);
    if (!plan.missingLeadingPart) {
      setHasIpswInSandbox(true);
    }
    appendLog('uart', `[ArchiveImporter] ${plan.summaryVi}`);
  };

  const runSelfTest = () => {
    const items = buildPhase1SelfTestChecks(hasIpswInSandbox);
    setSelfTestResults(items);
    appendLog(
      'gpu',
      `Self-Test hoàn tất: ${items.filter((i) => i.passed).length}/${items.length} hạng mục đạt chuẩn`
    );
  };

  const passedCount = selfTestResults ? selfTestResults.filter((c) => c.passed).length : 0;
  const vsyncBudget = computeVsyncFrameBudget(vsyncEnabled);
  const stubSummary = summarizeSymbioticStubs(dummyStubs, hostWifiSlirp);

  return (
    <div className="min-h-screen bg-[#F2F4F8] text-[#141821]">
      {/* 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur-sm border-b border-[#E5E8EF]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#overview-section"
            className="text-lg font-bold tracking-tight text-[#141821] whitespace-nowrap shrink-0"
          >
            iOS 11.4.1 Userspace
          </a>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-[#61697A]">
            <a
              href="#overview-section"
              className="hover:text-[#141821] transition-colors whitespace-nowrap shrink-0"
            >
              Tổng quan
            </a>
            <a
              href="#selftest-section"
              className="hover:text-[#141821] transition-colors whitespace-nowrap shrink-0"
            >
              Nhân XNU &amp; Snapshot
            </a>
            <a
              href="#display-section"
              className="hover:text-[#141821] transition-colors whitespace-nowrap shrink-0"
            >
              Game Turbo 18:9
            </a>
            <a
              href="#watchdog-section"
              className="hover:text-[#141821] transition-colors whitespace-nowrap shrink-0"
            >
              Watchdog
            </a>
          </nav>

          <button
            type="button"
            onClick={vmRunning ? stopD10ApBoot : startD10ApBoot}
            className={`px-4 py-2 rounded-xl text-white text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              vmRunning ? 'bg-[#DC2626] hover:bg-[#B91C1C]' : 'bg-[#0D84FF] hover:bg-[#0A6ED6]'
            }`}
          >
            {vmRunning ? 'Dừng VM D10AP' : 'Khởi Động XNU'}
          </button>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-6 space-y-6">
        {/* Overview & MIUI 14 Hardware Bar */}
        <section
          id="overview-section"
          className="bg-white rounded-[24px] border border-[#E5E8EF] p-5 sm:p-6"
        >
          <div className="flex flex-col sm:flex-row sm:items-baseline sm:justify-between gap-2 pb-4 border-b border-[#E5E8EF]">
            <div>
              <h1 className="text-xl sm:text-2xl font-bold text-[#141821] [text-wrap:balance]">
                Bảng điều khiển VM Non-Root cho HTC U11+
              </h1>
              <p className="text-xs sm:text-sm text-[#61697A] mt-1">
                {VM_CONSTANTS.GUEST_MODEL} · Board {VM_CONSTANTS.GUEST_BOARD} · iOS{' '}
                {VM_CONSTANTS.GUEST_IOS_BUILD} · Android 9 API 28 (arm64-v8a)
              </p>
            </div>
            <div className="text-xs font-mono tabular-nums text-[#61697A]">
              Phase 4 · {vmRunning ? (springBoardReady ? 'SpringBoard Metal2GLES' : 'Early Boot Logo/XNU') : 'Game Turbo + Snapshot'}
            </div>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pt-4">
            <div>
              <div className="text-xs text-[#61697A]">Giới hạn RAM Guest</div>
              <div className="text-lg font-bold font-mono tabular-nums text-[#141821] mt-0.5">
                {VM_CONSTANTS.MAX_RAM_MIB} MiB
              </div>
            </div>
            <div>
              <div className="text-xs text-[#61697A]">Metal2GLES &amp; VSync</div>
              <div className="text-lg font-bold font-mono tabular-nums text-[#141821] mt-0.5">
                {vsyncBudget.targetFpsLabel}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#61697A]">Mạng libslirp</div>
              <div className="text-lg font-bold font-mono tabular-nums text-[#141821] mt-0.5">
                {hostWifiSlirp ? VM_CONSTANTS.SLIRP_GUEST_IP : 'Đang tắt'}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#61697A]">Snapshot &amp; Edge Sense</div>
              <div
                data-testid="snapshot-status-badge"
                className={`text-lg font-bold font-mono tabular-nums mt-0.5 ${
                  savedSnapshot ? 'text-[#159947]' : safeModeNextBoot ? 'text-[#D97706]' : 'text-[#141821]'
                }`}
              >
                {savedSnapshot
                  ? `SNP1 (${savedSnapshot.sizeMiB} MiB)`
                  : safeModeNextBoot
                  ? 'Safe Mode'
                  : 'Chuẩn D10AP'}
              </div>
            </div>
          </div>
        </section>

        {/* Two-Column Workspace */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column: MIUI 14 Toggles, Self-Test, Snapshot, Clipboard, Watchdog, Console */}
          <div className="lg:col-span-7 space-y-6">
            {/* MIUI 14 Boot Toggles */}
            <section className="bg-white rounded-[24px] border border-[#E5E8EF] p-5">
              <h2 className="text-base font-semibold text-[#141821] mb-3">
                Tùy chọn khởi động MIUI 14
              </h2>

              <div className="divide-y divide-[#E5E8EF]">
                {[
                  {
                    id: 'verbose',
                    label: 'Hiện dòng chữ khi khởi động (Verbose Boot -v)',
                    checked: verboseBoot,
                    onChange: setVerboseBoot,
                  },
                  {
                    id: 'vsync',
                    label: 'Đồng bộ VSync 60Hz (Chống xé hình)',
                    checked: vsyncEnabled,
                    onChange: (v: boolean) => {
                      setVsyncEnabled(v);
                      const b = computeVsyncFrameBudget(v);
                      appendLog('gpu', `eglSwapInterval(${b.swapInterval}) -> ${b.targetFpsLabel}`);
                    },
                  },
                  {
                    id: 'blurstub',
                    label: 'Giảm tải GPU Adreno (Stub làm mờ SpringBoard)',
                    checked: reduceShaderLoad,
                    onChange: setReduceShaderLoad,
                  },
                  {
                    id: 'edgesense',
                    label: 'Cảm ứng viền HTC U11+ (Edge Sense → Home iOS)',
                    checked: edgeSenseEnabled,
                    onChange: setEdgeSenseEnabled,
                  },
                  {
                    id: 'wifi',
                    label: 'Dùng chung Wi-Fi máy chủ (libslirp NAT)',
                    checked: hostWifiSlirp,
                    onChange: setHostWifiSlirp,
                  },
                  {
                    id: 'stubs',
                    label: 'Giảm tải dịch vụ nền an toàn (Dummy Stubs)',
                    checked: dummyStubs,
                    onChange: setDummyStubs,
                  },
                  {
                    id: 'watchdog',
                    label: 'Tự động ngắt nếu treo quá 30 giây (Watchdog)',
                    checked: watchdog30s,
                    onChange: setWatchdog30s,
                  },
                ].map((item) => (
                  <label
                    key={item.id}
                    className="flex items-center justify-between gap-4 py-3 cursor-pointer min-h-[44px]"
                  >
                    <span className="text-sm text-[#141821]">{item.label}</span>
                    <input
                      type="checkbox"
                      checked={item.checked}
                      onChange={(e) => item.onChange(e.target.checked)}
                      className="h-5 w-5 accent-[#0D84FF] rounded cursor-pointer shrink-0"
                    />
                  </label>
                ))}
              </div>
            </section>

            {/* Hardware Self-Test, Snapshot 3s & XNU Actions */}
            <section
              id="selftest-section"
              className="bg-white rounded-[24px] border border-[#E5E8EF] p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
                <div>
                  <h2 className="text-base font-semibold text-[#141821]">
                    Nhân XNU D10AP, Snapshot 3 giây &amp; Phần cứng
                  </h2>
                  <p className="text-xs text-[#61697A] mt-0.5">
                    {slirpStatusText}
                  </p>
                </div>

                <label className="flex items-center gap-2 text-xs text-[#61697A] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={hasIpswInSandbox}
                    onChange={(e) => setHasIpswInSandbox(e.target.checked)}
                    className="h-4 w-4 accent-[#0D84FF]"
                  />
                  <span>Giả lập đã chép IPSW</span>
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 mb-4">
                <button
                  type="button"
                  onClick={startD10ApBoot}
                  className="px-4 py-2.5 rounded-xl bg-[#0D84FF] text-white text-sm font-medium hover:bg-[#0A6ED6] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Khởi Động Nhân XNU (D10AP)
                </button>
                {vmRunning && !springBoardReady && (
                  <button
                    type="button"
                    data-testid="simulate-guest-fb-btn"
                    onClick={simulateGuestFbHandoff}
                    className="px-4 py-2.5 rounded-xl bg-[#EEF4FF] text-[#0D84FF] text-sm font-medium hover:bg-[#DCE9FF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Mô phỏng Guest ghi FB
                  </button>
                )}
                <button
                  type="button"
                  data-testid="save-snapshot-btn"
                  onClick={handleSaveSnapshot}
                  className="px-4 py-2.5 rounded-xl bg-[#EEF4FF] text-[#0D84FF] text-sm font-medium hover:bg-[#DCE9FF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Lưu Trạng Thái (Save)
                </button>
                <button
                  type="button"
                  data-testid="load-snapshot-btn"
                  onClick={handleLoadSnapshot}
                  className="px-4 py-2.5 rounded-xl bg-[#EAFBF0] text-[#159947] text-sm font-medium hover:bg-[#D5F6E0] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Khôi Phục Nhanh (3s)
                </button>
                <button
                  type="button"
                  onClick={runSelfTest}
                  className="px-4 py-2.5 rounded-xl bg-[#F2F4F8] text-[#141821] text-sm font-medium hover:bg-[#E5E8EF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Chạy Kiểm Tra Phần Cứng Ảo
                </button>
                <button
                  type="button"
                  onClick={testShaderCache}
                  className="px-4 py-2.5 rounded-xl bg-[#F2F4F8] text-[#141821] text-sm font-medium hover:bg-[#E5E8EF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Kiểm Tra Shader Cache
                </button>
                <button
                  type="button"
                  onClick={testSlirpNat}
                  className="px-4 py-2.5 rounded-xl bg-[#F2F4F8] text-[#141821] text-sm font-medium hover:bg-[#E5E8EF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Kiểm Tra Wi-Fi libslirp
                </button>
                {selfTestResults && (
                  <span
                    data-testid="selftest-summary"
                    className="text-xs font-mono tabular-nums text-[#61697A]"
                  >
                    Kết quả: {passedCount}/{selfTestResults.length} hạng mục sẵn sàng
                  </span>
                )}
              </div>

              <div className="mb-4 p-3 rounded-2xl bg-[#F8FAFC] border border-[#E5E8EF] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div className="text-xs text-[#61697A]">{archiveImportStatus}</div>
                <label className="inline-flex items-center justify-center px-3 py-1.5 rounded-xl bg-[#EEF4FF] text-[#0D84FF] text-xs font-medium hover:bg-[#DCE9FF] cursor-pointer whitespace-nowrap shrink-0">
                  <span>Thử ghép .7z.part / .part</span>
                  <input
                    type="file"
                    multiple
                    onChange={handleSimulatedArchivePick}
                    className="sr-only"
                  />
                </label>
              </div>

              {selfTestResults ? (
                <ul className="divide-y divide-[#E5E8EF]" data-testid="selftest-list">
                  {selfTestResults.map((chk) => (
                    <li
                      key={chk.id}
                      className="py-2.5 flex items-start justify-between gap-4 text-sm"
                    >
                      <div>
                        <div className="font-medium text-[#141821]">{chk.label}</div>
                        <div className="text-xs text-[#61697A]">{chk.detail}</div>
                      </div>
                      <span
                        className={`text-xs font-mono font-semibold whitespace-nowrap shrink-0 ${
                          chk.passed ? 'text-[#159947]' : 'text-[#D97706]'
                        }`}
                      >
                        {chk.passed ? 'ĐẠT' : 'CHỜ IPSW'}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-[#61697A]">
                  Nhấn <strong>Lưu Trạng Thái</strong> để đóng băng thanh ghi CPU + trang RAM 64KiB xuống{' '}
                  <code className="font-mono">snapshot.vm</code>, sau đó thử{' '}
                  <strong>Khôi Phục Nhanh (3s)</strong> vào thẳng SpringBoard.
                </p>
              )}
            </section>

            <WatchdogSimulatorCard
              onSafeModeTriggered={() => setSafeModeNextBoot(true)}
              onLogEvent={appendLog}
            />

            {/* Symbiotic Paravirt Stubs & Non-Root Services (msm8998) */}
            <section
              data-testid="symbiotic-stubs-card"
              className="bg-white rounded-[24px] border border-[#E5E8EF] p-5 space-y-4"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-[#141821]">
                    Dịch vụ Paravirt &amp; Chặn Telemetry Apple (Non-Root msm8998)
                  </h2>
                  <p className="text-xs text-[#61697A] mt-0.5">
                    Stub hóa daemon nặng CPU/RAM để không cần giả lập toàn bộ phần cứng iPhone 7
                  </p>
                </div>
                <span className="text-xs font-mono tabular-nums font-semibold text-[#159947]">
                  {dummyStubs
                    ? `${stubSummary.totalStubs} Stubs · Tiết kiệm ~${stubSummary.savedRamMiB} MiB`
                    : 'Đang tắt Stub'}
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="rounded-2xl bg-[#F8FAFC] border border-[#E5E8EF] p-3">
                  <div className="font-semibold text-[#141821] mb-1.5">
                    Đã stub ({SYMBIOTIC_STUB_CATALOG.length} daemons)
                  </div>
                  <div className="space-y-1 max-h-40 overflow-y-auto pr-1 text-[#61697A]">
                    {SYMBIOTIC_STUB_CATALOG.map((item) => (
                      <div key={item.daemon} className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[#141821]">{item.daemon}</span>
                        <span className="font-mono tabular-nums text-[11px] text-[#159947]">
                          -{item.savedRamMiB}MiB
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="rounded-2xl bg-[#F8FAFC] border border-[#E5E8EF] p-3 flex flex-col justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[#141821] mb-1.5">
                      Dịch vụ cốt lõi giữ nguyên ({KEPT_ESSENTIAL_SERVICES.length})
                    </div>
                    <div className="flex flex-wrap gap-1.5 font-mono text-[11px] text-[#0D84FF]">
                      {KEPT_ESSENTIAL_SERVICES.map((svc) => (
                        <span
                          key={svc}
                          className="px-2 py-0.5 rounded-lg bg-[#EEF4FF] border border-[#DCE9FF]"
                        >
                          {svc}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="pt-2 border-t border-[#E5E8EF] text-[11px] font-mono text-[#61697A]">
                    MMIO: PMGR 0x20E020000 · PMU 0x20E140000 · {stubSummary.wifiLabel}
                  </div>
                </div>
              </div>
            </section>

            {/* DualLogger Mini-Console */}
            <section className="bg-white rounded-[24px] border border-[#E5E8EF] p-5">
              <div className="flex items-baseline justify-between gap-2 mb-2.5">
                <h2 className="text-base font-semibold text-[#141821]">
                  Nhật ký DualLogger (Ring Buffer)
                </h2>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={handleExportLogsZip}
                    className="text-xs font-medium text-[#0D84FF] hover:underline cursor-pointer"
                  >
                    Xuất gói Log (.zip)
                  </button>
                  <button
                    type="button"
                    onClick={() => setConsoleLogs([])}
                    className="text-xs font-medium text-[#61697A] hover:text-[#141821] cursor-pointer"
                  >
                    Xóa log
                  </button>
                </div>
              </div>
              <pre
                data-testid="console-output"
                className="bg-[#F2F4F8] rounded-2xl p-3.5 text-xs font-mono text-[#141821] overflow-x-auto leading-relaxed"
              >
                {consoleLogs.length > 0 ? consoleLogs.join('\n') : '[Trống]'}
              </pre>
            </section>
          </div>

          {/* Right Column: TouchMapper 18:9 + Game Turbo Sidebar + Clipboard State */}
          <div className="lg:col-span-5 space-y-6">
            <TouchCalibrationPad
              verboseBoot={verboseBoot}
              vmRunning={vmRunning}
              springBoardReady={springBoardReady}
              bootProgress={bootProgress}
              vsyncEnabled={vsyncEnabled}
              reduceShaderLoad={reduceShaderLoad}
              edgeSenseEnabled={edgeSenseEnabled}
              screenAsleep={screenAsleep}
              volumeLevel={volumeLevel}
              hasSnapshotSaved={savedSnapshot !== null}
              uartLines={consoleLogs}
              onToggleVsync={handleToggleVsync}
              onToggleEdgeSense={setEdgeSenseEnabled}
              onHomePressed={handleHomePressed}
              onHardwareKey={handleHardwareKey}
              onSendQuickText={handleSendQuickText}
              onSaveSnapshot={handleSaveSnapshot}
              onLoadSnapshot={handleLoadSnapshot}
              onPasteToIos={handlePasteToIos}
              onCopyFromIos={handleCopyFromIos}
              onTakeScreenshot={handleTakeScreenshot}
              onExportLogsZip={handleExportLogsZip}
              onLogEvent={appendLog}
            />

            {/* 2-Way Clipboard State Inspector */}
            <section className="bg-white rounded-[24px] border border-[#E5E8EF] p-5 space-y-3">
              <h2 className="text-base font-semibold text-[#141821]">
                Bộ đệm Clipboard 2 chiều (Android ↔ iOS)
              </h2>
              <div className="space-y-2 text-xs">
                <div>
                  <label htmlFor="android-clip-input" className="block text-[#61697A] mb-1">
                    Clipboard Android (ClipboardManager):
                  </label>
                  <input
                    id="android-clip-input"
                    type="text"
                    value={androidClipboard}
                    onChange={(e) => setAndroidClipboard(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl border border-[#E5E8EF] bg-[#F8FAFC] font-mono text-xs text-[#141821]"
                  />
                </div>
                <div>
                  <div className="text-[#61697A] mb-1">
                    iOS UIPasteboard (clipboard/pasteboard.txt):
                  </div>
                  <div
                    data-testid="ios-pasteboard-value"
                    className="px-3 py-2 rounded-xl border border-[#E5E8EF] bg-[#F2F4F8] font-mono text-xs text-[#141821] truncate"
                  >
                    {iosPasteboard}
                  </div>
                </div>
              </div>
            </section>
          </div>
        </div>
      </main>
    </div>
  );
}
