import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeCenteredGuestViewport,
  evaluateWatchdogTick,
  mapTouchToGuest,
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
