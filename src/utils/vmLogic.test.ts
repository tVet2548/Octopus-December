import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildD10ApBootSequence,
  computeCenteredGuestViewport,
  computeClipboardPayloadMeta,
  computeVsyncFrameBudget,
  createSnapshotMetadata,
  evaluateWatchdogTick,
  formatLogZipFilename,
  lookupShaderCacheBin,
  mapTouchToGuest,
  normalizeSandboxArchiveEntryPath,
  planSplitArchiveImport,
  runSlirpNatSimulation,
  translateMetalBlurStub,
  VM_CONSTANTS,
} from './vmLogic';

test('computeCenteredGuestViewport centers 750x1334 inside 1440x2880 with bottom bezel clearance', () => {
  const vp = computeCenteredGuestViewport(1440, 2880, 140);
  assert.equal(Math.round(vp.width), 1440);
  const expectedHeight = (1440 * VM_CONSTANTS.FB_HEIGHT) / VM_CONSTANTS.FB_WIDTH;
  assert.ok(Math.abs(vp.height - expectedHeight) < 0.01);
  assert.ok(vp.y > 0);
  assert.ok(vp.y + vp.height <= 2880 - 140);
});

test('mapTouchToGuest discards black bezel touches and detects 3D Touch >= 350ms', () => {
  const vp = computeCenteredGuestViewport(1440, 2880, 140);
  const center = mapTouchToGuest(0, vp.x + vp.width / 2, vp.y + vp.height / 2, 0.15, 360, vp);
  assert.equal(center.insideActiveViewport, true);
  assert.equal(center.threeDTouchTriggered, true);
  assert.ok(Math.abs(center.guestX - 375) <= 1);
  assert.ok(Math.abs(center.guestY - 667) <= 1);

  const bezel = mapTouchToGuest(1, 720, 2850, 0.15, 50, vp);
  assert.equal(bezel.insideActiveViewport, false);
  assert.equal(bezel.threeDTouchTriggered, false);
});

test('evaluateWatchdogTick handles 15s warning, 30s hang, 20s GPU stall, and panic safe mode', () => {
  const warn = evaluateWatchdogTick({
    springBoardActive: false,
    uartSilenceMs: 16000,
    gpuSilenceMs: 0,
    lastUartLine: 'IOPlatformExpert: D10AP',
  });
  assert.equal(warn.state, 'uart_io_warning');
  assert.equal(warn.shouldAbortVm, false);

  const hang = evaluateWatchdogTick({
    springBoardActive: false,
    uartSilenceMs: 31000,
    gpuSilenceMs: 0,
    lastUartLine: 'AppleARMPE::waitForSystemReady',
  });
  assert.equal(hang.state, 'kernel_hang');
  assert.equal(hang.shouldAbortVm, true);

  const gpuStall = evaluateWatchdogTick({
    springBoardActive: true,
    uartSilenceMs: 500,
    gpuSilenceMs: 21000,
    lastUartLine: 'SpringBoard launched',
  });
  assert.equal(gpuStall.state, 'gpu_stall');
  assert.equal(gpuStall.suggestReduceShader, true);

  const panic = evaluateWatchdogTick({
    springBoardActive: false,
    uartSilenceMs: 100,
    gpuSilenceMs: 0,
    lastUartLine: 'panic(cpu 0 caller 0xfffffff007123456): KTRR violation',
  });
  assert.equal(panic.state, 'kernel_panic_safe_mode');
  assert.equal(panic.safeModeNextBoot, true);
});

test('buildD10ApBootSequence and runSlirpNatSimulation produce valid Phase 2 boot output', () => {
  const seq = buildD10ApBootSequence({
    verboseBoot: true,
    hostWifiSlirp: true,
    dummyStubs: true,
    safeMode: true,
    hasKernelCacheRaw: true,
  });
  assert.equal(seq.length, 7);
  assert.ok(seq[0].line.includes('macho-raw'));
  assert.ok(seq[3].line.includes('-v -x'));
  assert.ok(seq[5].line.includes('10.0.2.15'));

  const slirpOn = runSlirpNatSimulation(true);
  assert.equal(slirpOn.ok, true);
  assert.ok(slirpOn.summary.includes('10.0.2.15'));

  const slirpOff = runSlirpNatSimulation(false);
  assert.equal(slirpOff.ok, false);
});

test('Phase 3 Metal2GLES blur stubbing, shader cache lookup, and VSync toggle behave deterministically', () => {
  const stubbed = translateMetalBlurStub('SpringBoard_CABackdropLayer_GaussianBlur', true);
  assert.equal(stubbed.ok, true);
  assert.equal(stubbed.blurStubbed, true);
  assert.equal(stubbed.glslVersion, '310 es');

  const unstubbed = translateMetalBlurStub('SpringBoard_CABackdropLayer_GaussianBlur', false);
  assert.equal(unstubbed.blurStubbed, false);

  const miss = lookupShaderCacheBin('blit_es310', {});
  assert.equal(miss.hit, false);
  assert.equal(miss.cacheEntriesCount, 1);

  const hit = lookupShaderCacheBin('blit_es310', { blit_es310: 'binary' });
  assert.equal(hit.hit, true);
  assert.ok(hit.compileTimeMs < miss.compileTimeMs);

  const vsyncOn = computeVsyncFrameBudget(true);
  assert.equal(vsyncOn.swapInterval, 1);
  assert.ok(vsyncOn.frameBudgetMs > 16);

  const vsyncOff = computeVsyncFrameBudget(false);
  assert.equal(vsyncOff.swapInterval, 0);
  assert.equal(vsyncOff.frameBudgetMs, 0);
});

test('Phase 4 sparse snapshot metadata, log zip name, and 2-way clipboard work within 3s & 1.5GB limits', () => {
  const snap = createSnapshotMetadata({
    bootProgress: 1.0,
    springBoardReady: true,
    insnCount: 25000,
    hasKernelCacheRaw: true,
  });
  assert.equal(snap.magic, 'SNP1');
  assert.equal(snap.blockSizeBytes, 65536);
  assert.ok(snap.fileBytes < VM_CONSTANTS.MAX_RAM_MIB * 1024 * 1024);
  assert.ok(snap.restoreTimeMs < 3000);

  const zipName = formatLogZipFilename(new Date(2026, 11, 9, 8, 5, 3));
  assert.equal(zipName, 'ios11_vm_logs_20261209_080503.zip');

  const toIos = computeClipboardPayloadMeta('android_to_ios', 'Xin chào iOS 11');
  assert.equal(toIos.aicIrq, 44);
  assert.ok(toIos.byteLength > 15);
  assert.ok(toIos.summaryVi.includes('IRQ 44'));

  const huge = 'a'.repeat(70000);
  const clipped = computeClipboardPayloadMeta('ios_to_android', huge);
  assert.equal(clipped.clippedText.length, 65536);
});

test('planSplitArchiveImport naturally sorts .7z.part & .part volumes and blocks traversal paths', () => {
  const plan = planSplitArchiveImport([
    'ios11_sandbox_pack.7z.part10',
    'ios11_sandbox_pack.7z.part2',
    'ios11_sandbox_pack.7z.part1',
  ]);
  assert.equal(plan.format, '7z.part');
  assert.equal(plan.missingLeadingPart, false);
  assert.deepEqual(plan.orderedFiles, [
    'ios11_sandbox_pack.7z.part1',
    'ios11_sandbox_pack.7z.part2',
    'ios11_sandbox_pack.7z.part10',
  ]);

  const missingFirst = planSplitArchiveImport(['ios11_sandbox_pack.7z.part02']);
  assert.equal(missingFirst.missingLeadingPart, true);

  assert.equal(
    normalizeSandboxArchiveEntryPath('ios11_sandbox/firmware/kernelcache.raw'),
    'firmware/kernelcache.raw'
  );
  assert.throws(() => normalizeSandboxArchiveEntryPath('../etc/passwd'));
});
