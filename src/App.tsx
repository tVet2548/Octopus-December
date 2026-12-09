import React, { useState } from 'react';
import { TouchCalibrationPad } from './components/TouchCalibrationPad';
import { WatchdogSimulatorCard } from './components/WatchdogSimulatorCard';
import {
  buildPhase1SelfTestChecks,
  SelfTestCheckItem,
  VM_CONSTANTS,
} from './utils/vmLogic';

export default function App() {
  const [verboseBoot, setVerboseBoot] = useState(true);
  const [hostWifiSlirp, setHostWifiSlirp] = useState(true);
  const [dummyStubs, setDummyStubs] = useState(true);
  const [watchdog30s, setWatchdog30s] = useState(true);
  const [safeModeNextBoot, setSafeModeNextBoot] = useState(false);
  const [hasIpswInSandbox, setHasIpswInSandbox] = useState(false);

  const [selfTestResults, setSelfTestResults] = useState<SelfTestCheckItem[] | null>(null);
  const [consoleLogs, setConsoleLogs] = useState<string[]>([
    '[UART] Phase 1 Sandbox initialized: ios11_sandbox/',
    '[Metal2GLES] Adreno 540 OpenGL ES 3.1 + AHardwareBuffer ready (750x1334)',
  ]);

  const appendLog = (stream: 'uart' | 'gpu', line: string) => {
    const prefix = stream === 'uart' ? '[UART]' : '[Metal2GLES]';
    setConsoleLogs((prev) => [...prev.slice(-11), `${prefix} ${line}`]);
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
              Phần cứng ảo
            </a>
            <a
              href="#display-section"
              className="hover:text-[#141821] transition-colors whitespace-nowrap shrink-0"
            >
              Màn hình 18:9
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
            onClick={runSelfTest}
            className="px-4 py-2 rounded-xl bg-[#0D84FF] text-white text-sm font-medium hover:bg-[#0A6ED6] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Chạy Self-Test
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
              Phase 1 · Userspace Sandbox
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
              <div className="text-xs text-[#61697A]">Khung hình ảo</div>
              <div className="text-lg font-bold font-mono tabular-nums text-[#141821] mt-0.5">
                {VM_CONSTANTS.FB_WIDTH}&times;{VM_CONSTANTS.FB_HEIGHT} @2x
              </div>
            </div>
            <div>
              <div className="text-xs text-[#61697A]">Mạng libslirp</div>
              <div className="text-lg font-bold font-mono tabular-nums text-[#141821] mt-0.5">
                {VM_CONSTANTS.SLIRP_GUEST_IP}
              </div>
            </div>
            <div>
              <div className="text-xs text-[#61697A]">Chế độ lần chạy tới</div>
              <div
                className={`text-lg font-bold font-mono tabular-nums mt-0.5 ${
                  safeModeNextBoot ? 'text-[#D97706]' : 'text-[#159947]'
                }`}
              >
                {safeModeNextBoot ? 'Safe Mode' : 'Chuẩn D10AP'}
              </div>
            </div>
          </div>
        </section>

        {/* Two-Column Workspace */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column: MIUI 14 Toggles, Self-Test, Watchdog, Console */}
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

            {/* Hardware Self-Test Section */}
            <section
              id="selftest-section"
              className="bg-white rounded-[24px] border border-[#E5E8EF] p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
                <div>
                  <h2 className="text-base font-semibold text-[#141821]">
                    Kiểm tra phần cứng ảo (Phase 1 Self-Test)
                  </h2>
                  <p className="text-xs text-[#61697A] mt-0.5">
                    Xác minh sẵn sàng trước khi nạp file IPSW 2.7GB vào ios11_sandbox/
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

              <div className="flex flex-wrap items-center gap-3 mb-4">
                <button
                  type="button"
                  onClick={runSelfTest}
                  className="px-4 py-2.5 rounded-xl bg-[#0D84FF] text-white text-sm font-medium hover:bg-[#0A6ED6] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Chạy Kiểm Tra Phần Cứng Ảo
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
                  Nhấn &ldquo;Chạy Kiểm Tra Phần Cứng Ảo&rdquo; để kiểm định mmap 1.5GB,
                  AHardwareBuffer, OpenGL ES 3.1, libslirp socket và Rust VFS.
                </p>
              )}
            </section>

            <WatchdogSimulatorCard
              onSafeModeTriggered={() => setSafeModeNextBoot(true)}
              onLogEvent={appendLog}
            />

            {/* DualLogger Mini-Console */}
            <section className="bg-white rounded-[24px] border border-[#E5E8EF] p-5">
              <div className="flex items-baseline justify-between gap-2 mb-2.5">
                <h2 className="text-base font-semibold text-[#141821]">
                  Nhật ký DualLogger (Ring Buffer)
                </h2>
                <button
                  type="button"
                  onClick={() => setConsoleLogs([])}
                  className="text-xs font-medium text-[#61697A] hover:text-[#141821] cursor-pointer"
                >
                  Xóa log
                </button>
              </div>
              <pre className="bg-[#F2F4F8] rounded-2xl p-3.5 text-xs font-mono text-[#141821] overflow-x-auto leading-relaxed">
                {consoleLogs.length > 0 ? consoleLogs.join('\n') : '[Trống]'}
              </pre>
            </section>
          </div>

          {/* Right Column: TouchMapper 18:9 Calibration & Prepare IPSW Guide */}
          <div className="lg:col-span-5 space-y-6">
            <TouchCalibrationPad
              onHomePressed={() => appendLog('uart', 'Virtual Home key event dispatched')}
              onLogEvent={appendLog}
            />

            <section className="bg-white rounded-[24px] border border-[#E5E8EF] p-5">
              <h2 className="text-base font-semibold text-[#141821] mb-2">
                Chuẩn bị IPSW trên PC (tools/prepare_ipsw.py)
              </h2>
              <p className="text-xs text-[#61697A] leading-relaxed mb-3">
                Giải nén IPSW iPhone9,1 (15G77), vá KTRR/AMFI và chèn 4 Dummy Mach-O Stubs
                (CommCenter, locationd, biometrickitd, cloudd) tiết kiệm ~300MB RAM.
              </p>
              <pre className="bg-[#F2F4F8] rounded-xl p-3 text-[11px] font-mono text-[#141821] overflow-x-auto">
                python3 tools/prepare_ipsw.py --download --out ./ios11_sandbox
              </pre>
            </section>
          </div>
        </div>
      </main>
    </div>
  );
}
