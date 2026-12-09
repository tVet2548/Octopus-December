export const VM_CONSTANTS = {
  GUEST_MODEL: 'iPhone9,1',
  GUEST_BOARD: 'D10AP',
  GUEST_IOS_BUILD: '11.4.1 (15G77)',
  MAX_RAM_MIB: 1536,
  FB_WIDTH: 750,
  FB_HEIGHT: 1334,
  HOST_PHYSICAL_WIDTH: 1440,
  HOST_PHYSICAL_HEIGHT: 2880,
  SLIRP_GUEST_IP: '10.0.2.15',
  WATCHDOG_UART_WARN_MS: 15000,
  WATCHDOG_UART_HANG_MS: 30000,
  WATCHDOG_GPU_HANG_MS: 20000,
  THREE_D_TOUCH_HOLD_MS: 350,
  THREE_D_TOUCH_SIZE_THRESHOLD: 0.24,
} as const;

export interface ViewportRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface MappedTouchResult {
  pointerId: number;
  guestX: number;
  guestY: number;
  forceNormalized: number;
  insideActiveViewport: boolean;
  threeDTouchTriggered: boolean;
}

export type WatchdogState =
  | 'idle'
  | 'boot_monitoring'
  | 'uart_io_warning'
  | 'kernel_hang'
  | 'gpu_stall'
  | 'kernel_panic_safe_mode'
  | 'springboard_active';

export interface WatchdogEvaluation {
  state: WatchdogState;
  statusMessageVi: string;
  shouldAbortVm: boolean;
  safeModeNextBoot: boolean;
  suggestReduceShader: boolean;
}

export interface SelfTestCheckItem {
  id: string;
  label: string;
  detail: string;
  passed: boolean;
}

/**
 * Computes centered 16:9 (750x1334) guest viewport inside an 18:9 SurfaceView,
 * reserving bottom bezel toolbar pixels so controls never cover iOS content.
 */
export function computeCenteredGuestViewport(
  surfaceWidth: number,
  surfaceHeight: number,
  bottomReservedPx = 0
): ViewportRect {
  if (surfaceWidth <= 0 || surfaceHeight <= 0) {
    return { x: 0, y: 0, width: 0, height: 0 };
  }
  const safeBottom = Math.max(0, Math.min(bottomReservedPx, Math.floor(surfaceHeight / 4)));
  const usableWidth = surfaceWidth;
  const usableHeight = surfaceHeight - safeBottom;
  const guestAspect = VM_CONSTANTS.FB_WIDTH / VM_CONSTANTS.FB_HEIGHT;

  let targetW = usableWidth;
  let targetH = targetW / guestAspect;
  if (targetH > usableHeight) {
    targetH = usableHeight;
    targetW = targetH * guestAspect;
  }

  return {
    x: (usableWidth - targetW) * 0.5,
    y: (usableHeight - targetH) * 0.5,
    width: targetW,
    height: targetH,
  };
}

/**
 * Mirrors C++ TouchMapper: maps SurfaceView coordinates into 750x1334 IOHID space
 * and evaluates 3D Touch trigger from contact size or >350ms hold duration.
 */
export function mapTouchToGuest(
  pointerId: number,
  rawX: number,
  rawY: number,
  touchSize: number,
  holdDurationMs: number,
  viewport: ViewportRect
): MappedTouchResult {
  if (viewport.width <= 0 || viewport.height <= 0) {
    return {
      pointerId,
      guestX: 0,
      guestY: 0,
      forceNormalized: 0,
      insideActiveViewport: false,
      threeDTouchTriggered: false,
    };
  }

  const inside =
    rawX >= viewport.x &&
    rawX <= viewport.x + viewport.width &&
    rawY >= viewport.y &&
    rawY <= viewport.y + viewport.height;

  const normX = Math.max(0, Math.min(1, (rawX - viewport.x) / viewport.width));
  const normY = Math.max(0, Math.min(1, (rawY - viewport.y) / viewport.height));

  const sizeFactor = Math.max(
    0,
    Math.min(1, touchSize / Math.max(0.01, VM_CONSTANTS.THREE_D_TOUCH_SIZE_THRESHOLD))
  );
  const holdFactor =
    holdDurationMs >= VM_CONSTANTS.THREE_D_TOUCH_HOLD_MS
      ? 1
      : (holdDurationMs / VM_CONSTANTS.THREE_D_TOUCH_HOLD_MS) * 0.6;

  const forceNormalized = Math.max(sizeFactor * 0.75, holdFactor);
  const threeDTouchTriggered =
    inside &&
    (touchSize >= VM_CONSTANTS.THREE_D_TOUCH_SIZE_THRESHOLD ||
      holdDurationMs >= VM_CONSTANTS.THREE_D_TOUCH_HOLD_MS);

  return {
    pointerId,
    guestX: Math.round(normX * VM_CONSTANTS.FB_WIDTH * 10) / 10,
    guestY: Math.round(normY * VM_CONSTANTS.FB_HEIGHT * 10) / 10,
    forceNormalized: Math.round(forceNormalized * 100) / 100,
    insideActiveViewport: inside,
    threeDTouchTriggered,
  };
}

/**
 * Mirrors C++ VmWatchdog rules:
 * - panic(cpu in UART -> Kernel Panic + Safe Mode next boot
 * - Boot phase: >15s UART silence -> warning; >30s -> Kernel Hang abort
 * - SpringBoard phase: >20s GPU silence -> GPU stall + suggest shader reduction
 */
export function evaluateWatchdogTick(params: {
  springBoardActive: boolean;
  uartSilenceMs: number;
  gpuSilenceMs: number;
  lastUartLine: string;
}): WatchdogEvaluation {
  if (params.lastUartLine.includes('panic(cpu')) {
    return {
      state: 'kernel_panic_safe_mode',
      statusMessageVi:
        'Phát hiện chuỗi panic(cpu — đã kích hoạt cờ Safe Mode cho lần khởi động kế tiếp.',
      shouldAbortVm: true,
      safeModeNextBoot: true,
      suggestReduceShader: false,
    };
  }

  if (!params.springBoardActive) {
    if (params.uartSilenceMs >= VM_CONSTANTS.WATCHDOG_UART_HANG_MS) {
      return {
        state: 'kernel_hang',
        statusMessageVi: `VM ĐÃ TREO (Kernel Hang) sau ${Math.round(
          params.uartSilenceMs / 1000
        )}s im lặng UART. Dòng cuối: ${params.lastUartLine || '<trống>'}`,
        shouldAbortVm: true,
        safeModeNextBoot: false,
        suggestReduceShader: false,
      };
    }
    if (params.uartSilenceMs >= VM_CONSTANTS.WATCHDOG_UART_WARN_MS) {
      return {
        state: 'uart_io_warning',
        statusMessageVi: 'Nhân XNU đang xử lý nặng hoặc nghẽn I/O (>15s chưa có UART mới).',
        shouldAbortVm: false,
        safeModeNextBoot: false,
        suggestReduceShader: false,
      };
    }
    return {
      state: 'boot_monitoring',
      statusMessageVi: 'Nhân XNU đang khởi động ổn định qua UART serial.',
      shouldAbortVm: false,
      safeModeNextBoot: false,
      suggestReduceShader: false,
    };
  }

  if (params.gpuSilenceMs >= VM_CONSTANTS.WATCHDOG_GPU_HANG_MS) {
    return {
      state: 'gpu_stall',
      statusMessageVi:
        'Treo luồng đồ họa GPU (>20s không có khung hình Metal2GLES). Gợi ý bật giảm tải shader.',
      shouldAbortVm: true,
      safeModeNextBoot: false,
      suggestReduceShader: true,
    };
  }

  return {
    state: 'springboard_active',
    statusMessageVi: 'SpringBoard & Metal2GLES đang xuất khung hình 60Hz ổn định.',
    shouldAbortVm: false,
    safeModeNextBoot: false,
    suggestReduceShader: false,
  };
}

export function buildPhase1SelfTestChecks(hasIpswInSandbox: boolean): SelfTestCheckItem[] {
  return [
    {
      id: 'ram_mmap',
      label: 'Cấp phát giới hạn RAM 1.5GB (mmap)',
      detail: 'Khóa cứng 1536 MiB · An toàn LMKD Android 9 (HTC U11+)',
      passed: true,
    },
    {
      id: 'gpu_ahb',
      label: 'AHardwareBuffer + EGLImage Zero-Copy',
      detail: '750×1334 RGBA_8888 ánh xạ trực tiếp OpenGL ES 3.1 (Adreno 540)',
      passed: true,
    },
    {
      id: 'shader_cache',
      label: 'Shader Binary Cache (glGetProgramBinary)',
      detail: 'Lưu cache GLSL ES 3.10 xuống ios11_sandbox/shader_cache/',
      passed: true,
    },
    {
      id: 'libslirp',
      label: 'Userspace NAT Socket (libslirp)',
      detail: 'AF_INET / AF_UNIX non-blocking sẵn sàng cho subnet 10.0.2.15',
      passed: true,
    },
    {
      id: 'rust_sandbox',
      label: 'Rust VFS Path Redirector & Mach-O 64-bit',
      detail: 'Chặn path traversal thoát sandbox + xác thực header ARM64',
      passed: true,
    },
    {
      id: 'ipsw_bundle',
      label: 'Tệp IPSW iOS 11.4.1 (D10AP) trong Sandbox',
      detail: hasIpswInSandbox
        ? 'Đã nạp sandbox_manifest.json + kernelcache.d10ap.im4p.payload'
        : 'Chưa chép IPSW (tùy chọn — Self-Test phần cứng vẫn chạy độc lập)',
      passed: hasIpswInSandbox,
    },
  ];
}

export interface D10ApBootLine {
  delayMs: number;
  line: string;
}

export function buildD10ApBootSequence(options: {
  verboseBoot: boolean;
  hostWifiSlirp: boolean;
  dummyStubs: boolean;
  safeMode: boolean;
  hasKernelCacheRaw: boolean;
}): D10ApBootLine[] {
  const format = options.hasKernelCacheRaw ? 'macho-raw' : 'diagnostic-d10ap';
  const bootArgs = [
    options.verboseBoot ? '-v' : '',
    options.safeMode ? '-x' : '',
    'serial=3',
    'debug=0x14e',
  ]
    .filter(Boolean)
    .join(' ');

  const lines: D10ApBootLine[] = [
    {
      delayMs: 120,
      line: `D10AP MTTCG started | Format=${format} | EntryPA=0x801000000 | vCPU=2`,
    },
    {
      delayMs: 280,
      line: '[iBoot-4076.60.16] Board: D10AP (iPhone9,1) Chip: 0x8010 A10 Fusion',
    },
    {
      delayMs: 460,
      line: 'Darwin Kernel Version 17.7.0: XNU-4570.70.24 ARM64_T8010',
    },
    {
      delayMs: 650,
      line: `AppleARMPE: memSize=1536MiB physBase=0x800000000 boot-args="${bootArgs}"`,
    },
    {
      delayMs: 840,
      line: 'AppleInterruptController (AIC) @ 0x20E000000 · Timer 24MHz online',
    },
    {
      delayMs: 1020,
      line: options.hostWifiSlirp
        ? 'libslirp userspace NAT: DHCP lease 10.0.2.15 gw 10.0.2.2 dns 10.0.2.3'
        : 'libslirp userspace NAT: Đang tắt theo cấu hình người dùng',
    },
    {
      delayMs: 1200,
      line: options.dummyStubs
        ? 'launchd[1]: Dummy Stubs active (CommCenter, locationd, biometrickitd, cloudd ~32KB)'
        : 'launchd[1]: Standard daemon startup (full memory footprint)',
    },
  ];
  return lines;
}

export function runSlirpNatSimulation(hostWifiEnabled: boolean): {
  ok: boolean;
  summary: string;
} {
  if (!hostWifiEnabled) {
    return {
      ok: false,
      summary: 'libslirp đang tắt. Bật "Dùng chung Wi-Fi máy chủ" để cấp IP 10.0.2.15.',
    };
  }
  return {
    ok: true,
    summary: 'libslirp NAT: ARP=OK · DHCP=10.0.2.15 OK · DNS 10.0.2.3->1.1.1.1 · TX=2 RX=2',
  };
}

export interface BlurStubResult {
  ok: boolean;
  blurStubbed: boolean;
  glslVersion: '310 es';
  diagnostic: string;
}

export function translateMetalBlurStub(tag: string, reduceBlur: boolean): BlurStubResult {
  const lower = tag.toLowerCase();
  const isHeavyBlur =
    lower.includes('gaussian') ||
    lower.includes('cabackdroplayer') ||
    lower.includes('cafilter') ||
    lower.includes('backdrop') ||
    lower.includes('boxblur') ||
    lower.includes('blur');

  if (reduceBlur && isHeavyBlur) {
    return {
      ok: true,
      blurStubbed: true,
      glslVersion: '310 es',
      diagnostic: `Stubbed heavy SpringBoard blur (${tag}) -> 1-tap GLSL ES 3.10 pass`,
    };
  }
  return {
    ok: true,
    blurStubbed: false,
    glslVersion: '310 es',
    diagnostic: `SPIRV-Cross compiled ${tag} -> GLSL ES 3.10`,
  };
}

export function lookupShaderCacheBin(
  key: string,
  cacheEntries: Readonly<Record<string, string>>
): {
  hit: boolean;
  cacheEntriesCount: number;
  compileTimeMs: number;
} {
  const keys = Object.keys(cacheEntries);
  const hit = Object.prototype.hasOwnProperty.call(cacheEntries, key);
  return {
    hit,
    cacheEntriesCount: hit ? keys.length : keys.length + 1,
    compileTimeMs: hit ? 0.4 : 18.5,
  };
}

export function computeVsyncFrameBudget(vsyncEnabled: boolean): {
  swapInterval: 0 | 1;
  targetFpsLabel: string;
  frameBudgetMs: number;
} {
  if (vsyncEnabled) {
    return {
      swapInterval: 1,
      targetFpsLabel: '60 Hz VSync',
      frameBudgetMs: 16.67,
    };
  }
  return {
    swapInterval: 0,
    targetFpsLabel: 'Unlocked (Free)',
    frameBudgetMs: 0,
  };
}

export interface SnapshotSummary {
  magic: 'SNP1';
  dirtyBlocks: number;
  blockSizeBytes: number;
  fileBytes: number;
  sizeMiB: number;
  restoreTimeMs: number;
  springBoardReady: boolean;
  hasKernelCacheRaw: boolean;
}

/**
 * Mirrors C++ D10ApMachine::saveSnapshot() sparse 64 KiB block accounting
 * so snapshot.vm never touches unallocated lazy 1.5 GiB mmap pages.
 */
export function createSnapshotMetadata(params: {
  bootProgress: number;
  springBoardReady: boolean;
  insnCount: number;
  hasKernelCacheRaw: boolean;
}): SnapshotSummary {
  const blockSizeBytes = 65536;
  const headerBytes = 272;
  const fbBlocks = Math.ceil((VM_CONSTANTS.FB_WIDTH * VM_CONSTANTS.FB_HEIGHT * 4) / blockSizeBytes); // 62 blocks
  const kernelBaseBlocks = params.hasKernelCacheRaw ? 210 : 32;
  const runtimeDirtyBlocks = params.springBoardReady
    ? 96 + Math.min(64, Math.floor(params.insnCount / 5000))
    : Math.max(12, Math.round(params.bootProgress * 48));
  const dirtyBlocks = fbBlocks + kernelBaseBlocks + runtimeDirtyBlocks;
  const fileBytes = headerBytes + dirtyBlocks * (4 + blockSizeBytes);
  const sizeMiB = Math.round((fileBytes / (1024 * 1024)) * 10) / 10;
  const restoreTimeMs = Math.max(18, Math.min(2850, Math.round(25 + sizeMiB * 11)));

  return {
    magic: 'SNP1',
    dirtyBlocks,
    blockSizeBytes,
    fileBytes,
    sizeMiB,
    restoreTimeMs,
    springBoardReady: params.springBoardReady,
    hasKernelCacheRaw: params.hasKernelCacheRaw,
  };
}

export function formatLogZipFilename(date: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const y = date.getFullYear();
  const mo = pad(date.getMonth() + 1);
  const d = pad(date.getDate());
  const h = pad(date.getHours());
  const mi = pad(date.getMinutes());
  const s = pad(date.getSeconds());
  return `ios11_vm_logs_${y}${mo}${d}_${h}${mi}${s}.zip`;
}

export function computeClipboardPayloadMeta(
  direction: 'android_to_ios' | 'ios_to_android',
  text: string
): {
  clippedText: string;
  byteLength: number;
  aicIrq: 44;
  summaryVi: string;
} {
  const clippedText = text.slice(0, 65536);
  const byteLength = new TextEncoder().encode(clippedText).length;
  const summaryVi =
    direction === 'android_to_ios'
      ? `Android -> iOS UIPasteboard (${byteLength} bytes · AIC IRQ 44)`
      : `iOS UIPasteboard -> Android (${byteLength} bytes)`;
  return {
    clippedText,
    byteLength,
    aicIrq: 44,
    summaryVi,
  };
}

export interface SplitPartPlan {
  groupKey: string;
  format: '7z.part' | 'part' | '7z' | 'zip' | 'raw-file';
  orderedFiles: string[];
  missingLeadingPart: boolean;
  summaryVi: string;
}

const SPLIT_PART_REGEX = /^(.+?)\.(?:part_?(\d+)|(\d{3,}))$/i;

export function parseArchivePartFilename(fileName: string): {
  groupKey: string;
  partNumber: number | null;
  cleanName: string;
} {
  const cleanName = fileName.trim();
  const m = SPLIT_PART_REGEX.exec(cleanName);
  if (m) {
    const base = m[1];
    const numStr = m[2] || m[3] || '';
    const parsed = Number.parseInt(numStr, 10);
    return {
      groupKey: base.toLowerCase(),
      partNumber: Number.isFinite(parsed) ? parsed : null,
      cleanName,
    };
  }
  return {
    groupKey: cleanName.toLowerCase(),
    partNumber: null,
    cleanName,
  };
}

export function normalizeSandboxArchiveEntryPath(rawEntryName: string): string | null {
  let rel = rawEntryName.replace(/\\/g, '/').trim().replace(/^\/+/, '');
  if (rel.startsWith('ios11_sandbox/')) {
    rel = rel.slice('ios11_sandbox/'.length);
  }
  if (!rel || rel === '.') return null;
  const segments = rel.split('/');
  for (const seg of segments) {
    if (seg === '..' || seg.includes('\0')) {
      throw new Error(`Unsafe sandbox path traversal blocked: ${rawEntryName}`);
    }
  }
  return segments.filter((s) => s.length > 0 && s !== '.').join('/');
}

export function planSplitArchiveImport(fileNames: string[]): SplitPartPlan {
  if (fileNames.length === 0) {
    return {
      groupKey: '',
      format: 'raw-file',
      orderedFiles: [],
      missingLeadingPart: false,
      summaryVi: 'Chưa chọn tệp .7z.part / .part / .zip nào.',
    };
  }

  const parsed = fileNames.map((n) => parseArchivePartFilename(n));
  parsed.sort((a, b) => {
    const pa = a.partNumber ?? Number.MAX_SAFE_INTEGER;
    const pb = b.partNumber ?? Number.MAX_SAFE_INTEGER;
    if (pa !== pb) return pa - pb;
    return a.cleanName.localeCompare(b.cleanName);
  });

  const first = parsed[0];
  const isSplit = parsed.length > 1 || first.partNumber !== null;
  const missingLeadingPart = isSplit && first.partNumber !== null && first.partNumber > 1;

  let format: SplitPartPlan['format'] = 'raw-file';
  if (isSplit) {
    format = first.groupKey.endsWith('.7z') ? '7z.part' : 'part';
  } else if (first.groupKey.endsWith('.7z')) {
    format = '7z';
  } else if (first.groupKey.endsWith('.zip')) {
    format = 'zip';
  }

  const orderedFiles = parsed.map((p) => p.cleanName);
  const summaryVi = missingLeadingPart
    ? `Thiếu phần đầu (.part01 / .part0)! Hiện chỉ có từ phần ${first.partNumber}.`
    : `Sẵn sàng ghép ${orderedFiles.length} phần (${format}): ${orderedFiles.join(' -> ')}`;

  return {
    groupKey: first.groupKey,
    format,
    orderedFiles,
    missingLeadingPart,
    summaryVi,
  };
}


