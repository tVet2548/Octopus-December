import React, { useState } from 'react';
import { evaluateWatchdogTick, WatchdogEvaluation } from '../utils/vmLogic';

interface WatchdogSimulatorCardProps {
  onSafeModeTriggered: () => void;
  onLogEvent: (stream: 'uart' | 'gpu', line: string) => void;
}

export const WatchdogSimulatorCard: React.FC<WatchdogSimulatorCardProps> = ({
  onSafeModeTriggered,
  onLogEvent,
}) => {
  const [evaluation, setEvaluation] = useState<WatchdogEvaluation>(() =>
    evaluateWatchdogTick({
      springBoardActive: false,
      uartSilenceMs: 400,
      gpuSilenceMs: 0,
      lastUartLine: 'iBoot-4076.60.16 D10AP userspace ready',
    })
  );

  const triggerScenario = (
    label: string,
    params: Parameters<typeof evaluateWatchdogTick>[0]
  ) => {
    const next = evaluateWatchdogTick(params);
    setEvaluation(next);
    if (next.safeModeNextBoot) {
      onSafeModeTriggered();
    }
    onLogEvent('uart', `[WATCHDOG:${label}] ${next.statusMessageVi}`);
  };

  const stateColor =
    evaluation.state === 'kernel_hang' ||
    evaluation.state === 'gpu_stall' ||
    evaluation.state === 'kernel_panic_safe_mode'
      ? 'text-[#DC2626]'
      : evaluation.state === 'uart_io_warning'
      ? 'text-[#D97706]'
      : evaluation.state === 'springboard_active'
      ? 'text-[#159947]'
      : 'text-[#0D84FF]';

  return (
    <section
      id="watchdog-section"
      className="bg-white rounded-[24px] border border-[#E5E8EF] p-5"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-base font-semibold text-[#141821]">
          Giám sát nhịp tim &amp; Bắt treo (Watchdog)
        </h2>
        <span className="text-xs font-mono tabular-nums text-[#61697A]">
          15s cảnh báo · 30s UART · 20s GPU
        </span>
      </div>

      <p data-testid="watchdog-status-text" className={`mt-2.5 text-sm font-medium ${stateColor}`}>
        {evaluation.statusMessageVi}
      </p>

      <div className="mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() =>
            triggerScenario('BOOT_OK', {
              springBoardActive: false,
              uartSilenceMs: 500,
              gpuSilenceMs: 0,
              lastUartLine: 'Darwin Kernel Version 17.7.0: D10AP RELEASE_ARM64_T8010',
            })
          }
          className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[#F2F4F8] text-[#141821] hover:bg-[#E5E8EF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Boot XNU bình thường
        </button>

        <button
          type="button"
          onClick={() =>
            triggerScenario('UART_16S', {
              springBoardActive: false,
              uartSilenceMs: 16200,
              gpuSilenceMs: 0,
              lastUartLine: 'apfs_vfsop_mount: mounting rootfs',
            })
          }
          className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[#F2F4F8] text-[#141821] hover:bg-[#E5E8EF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Thử im lặng 16s
        </button>

        <button
          type="button"
          onClick={() =>
            triggerScenario('UART_30S_HANG', {
              springBoardActive: false,
              uartSilenceMs: 31000,
              gpuSilenceMs: 0,
              lastUartLine: 'AppleARMPE::waitForSystemReady',
            })
          }
          className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[#F2F4F8] text-[#141821] hover:bg-[#E5E8EF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Thử treo 30s (Kernel Hang)
        </button>

        <button
          type="button"
          onClick={() =>
            triggerScenario('GPU_20S_STALL', {
              springBoardActive: true,
              uartSilenceMs: 400,
              gpuSilenceMs: 21000,
              lastUartLine: 'launchd: SpringBoard started',
            })
          }
          className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[#F2F4F8] text-[#141821] hover:bg-[#E5E8EF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Thử treo GPU 20s
        </button>

        <button
          type="button"
          onClick={() =>
            triggerScenario('PANIC', {
              springBoardActive: false,
              uartSilenceMs: 100,
              gpuSilenceMs: 0,
              lastUartLine: 'panic(cpu 0 caller 0xfffffff0070912a0): KTRR lockdown',
            })
          }
          className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[#F2F4F8] text-[#DC2626] hover:bg-[#FEE2E2] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Giả lập panic(cpu
        </button>
      </div>
    </section>
  );
};
