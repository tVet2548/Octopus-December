# iOS 11.4.1 Userspace VM cho HTC U11+ (100% Non-Root / Locked Bootloader)

Ứng dụng giả lập hệ điều hành **iOS 11.4.1 (Build `15G77`, `iPhone9,1`, Bo mạch `D10AP`, SoC Apple A10 Fusion `t8010`)** chạy **100% trong Userspace Android 9 (API 28)** trên **HTC U11+ (`msm8998` Snapdragon 835, Adreno 540, `arm64-v8a`)** mà **không cần Root hay mở khóa Bootloader**.

---

## Tổng quan Kiến trúc & Thông số An toàn
- **Giới hạn RAM Guest:** Khóa cứng **1536 MiB (`0x60000000` bytes)** bằng `mmap` cấp phát lười (lazy anonymous mapping) để tránh bị trình quản lý bộ nhớ **LMKD** của Android 9 giết tiến trình nền.
- **Đồ họa Early Boot & `Metal2GLES`:**
  - Bộ đệm khung hình tuyến tính **`750×1334` (`@2x`, `RGBA_8888`)** nối thẳng vào `AHardwareBuffer` (Zero-Copy `eglCreateImageKHR`) và hiển thị giữa màn hình `1440×2880` (18:9) của HTC U11+ với `GL_LINEAR`.
  - Dịch shader Apple Metal -> **GLSL ES 3.10** qua **Khronos `SPIRV-Cross`**, lưu cache nhị phân (`glGetProgramBinary`) xuống `ios11_sandbox/shader_cache.bin`, tự động đơn giản hóa các lớp mờ Gaussian nặng của SpringBoard để giữ nhịp **30–60 FPS** trên Adreno 540.
- **Mạng Userspace `libslirp`:** NAT toàn phần qua POSIX Socket Android (`10.0.2.15`, Gateway `10.0.2.2`, DNS `10.0.2.3`) không cần quyền `VPNService` hay `TUN/TAP` root.
- **Cơ chế an toàn Sandbox & Watchdog:**
  - Cách ly 100% tệp trong `Android/data/com.iosvm.u11plus/files/ios11_sandbox/` qua thư viện Rust `core-sandbox`.
  - **Watchdog 15s / 30s / 20s:** Tự động cảnh báo nghẽn I/O (>15s im lặng UART), ngắt VM an toàn (>30s treo Kernel hoặc >20s đứng khung hình GPU), và tự bật `Safe Mode` nếu phát hiện chuỗi `panic(cpu`.

---

## Hướng dẫn Cài đặt & Sử dụng Chi tiết (3 Bước)

### Bước 1: Build tệp APK qua GitHub Actions
Không cần cài bộ NDK/Rust nặng trên máy tính cá nhân nếu bạn dùng GitHub Actions:

1. Đẩy toàn bộ mã nguồn dự án này lên kho lưu trữ GitHub (nhánh `main` hoặc `master`).
2. Truy cập tab **Actions** trên GitHub -> chọn workflow **`Build iOS11 Userspace VM APK (arm64-v8a)`**.
3. Workflow sẽ tự động thực hiện các công đoạn sau (có `ccache` + Cargo/SPIRV-Cross cache):
   - Kiểm tra Python (`tools/prepare_ipsw.py --self-test`) và chạy unit test Rust (`core-sandbox`).
   - Biên dịch chéo Rust -> `libcore_sandbox.so` (`aarch64-linux-android`).
   - Tải & biên dịch tĩnh `SPIRV-Cross`, C++17 NDK API 28 (`libcore_vm.so` gồm `D10AP` MTTCG, `xnu_loader`, `slirp_android`, `metal2gles`).
   - Đóng gói và xuất artifact **`ios11-userspace-vm-debug-apk`**.
4. Tải gói `app-debug.apk` về điện thoại **HTC U11+** và cài đặt bình thường.

---

### Bước 2: Chuẩn bị gói IPSW iOS 11.4.1 (`15G77`) trên Cloud (GitHub) hoặc Máy tính
Gói cài đặt gốc `iPhone_4.7_P3_11.0_11.4.1_15G77_Restore.ipsw` (~2.7 GB) cần được giải nén (`kernelcache.raw`, `devicetree.raw`, `ios11_rootfs.img`), vá hook `KTRR/AMFI` và chèn các **Dummy Mach-O Stubs** (~300 MB RAM tiết kiệm được từ daemon không cần thiết) trước khi chép sang điện thoại.

- **Cách 1 — Chạy hoàn toàn trên Cloud GitHub Actions & Nhập thẳng trong App (Khuyên dùng):**
  1. Vào tab **Actions** trên GitHub → chọn workflow **`Cloud Prepare IPSW Sandbox Pack (D10AP 15G77)`** (tệp `.github/workflows/prepare-ipsw-cloud.yml`).
  2. Bấm **`Run workflow`** (kích hoạt thủ công `workflow_dispatch`). Runner Ubuntu sẽ tự tải IPSW từ CDN Apple, kiểm tra SHA-256 (`898bf7b3a96abe2631a5ea1832fc279286761e031c432f992081e3d5b7bae116`), giải mã `kernelcache.raw`, `devicetree.raw`, đóng gói `ios11_rootfs.img`, nén 7-Zip chia thành các phần **`.7z.part01`, `.7z.part02`** (`< 1.9 GB`) và tạo sẵn **Draft Release** gắn tag **`ipsw-sandbox-pack`**.
  3. Vào mục **Releases** → mở bản nháp `ipsw-sandbox-pack` → tải toàn bộ các tệp `.7z.part*` về bộ nhớ HTC U11+ (**KHÔNG cần app giải nén ngoài**).

- **Cách 2 — Tự chạy trên PC bằng Python 3 (nếu muốn xử lý cục bộ):**
  ```bash
  # Tự động tải IPSW chính chủ Apple (15G77), kiểm tra SHA-256 và xuất ./ios11_sandbox:
  python3 tools/prepare_ipsw.py --download --sha256 898bf7b3a96abe2631a5ea1832fc279286761e031c432f992081e3d5b7bae116 --out ./ios11_sandbox

  # Hoặc nếu bạn đã có sẵn tệp .ipsw trên máy:
  python3 tools/prepare_ipsw.py --ipsw /duong/dan/iPhone_4.7_P3_11.0_11.4.1_15G77_Restore.ipsw --out ./ios11_sandbox
  ```

Sau khi hoàn tất, thư mục `ios11_sandbox/` sẽ chứa đầy đủ:
- `firmware/kernelcache.raw` (Mach-O ARM64 đã giải mã & vá KTRR/AMFI)
- `firmware/devicetree.raw` & `firmware/devicetree.d10ap.raw`
- `firmware/ramdisk.d10ap.raw`
- `ios11_rootfs.img`
- `rootfs/` (4 Dummy ARM64 Mach-O Stubs cho `CommCenter`, `locationd`, `biometrickitd`, `cloudd`)
- `sandbox_manifest.json`

---

### Bước 3: Nhập gói IPSW vào App & Khởi chạy iOS 11

1. Mở ứng dụng **iOS 11 VM** trên HTC U11+ → nhấn nút **`Nhập Gói IPSW (.7z.part / .part / .zip)`** trong mục **Kho chứa Sandbox iOS 11**.
2. Chọn **tất cả các tệp `.7z.part01`, `.7z.part02`** (hoặc `.part` / `.7z` / `.zip`) cùng lúc. App sẽ tự động sắp xếp phần theo thứ tự số, ghép luồng trên bộ nhớ đĩa (không tràn RAM) và giải nén thẳng vào:
   ```text
   Internal Storage/Android/data/com.iosvm.u11plus/files/ios11_sandbox/
   ```
   *(Ngoài ra vẫn hỗ trợ chép thủ công qua ADB nếu muốn)*:
   ```bash
   adb push ./ios11_sandbox/. /sdcard/Android/data/com.iosvm.u11plus/files/ios11_sandbox/
   ```
3. **Kiểm tra phần cứng trước khi Boot:**
   - Nhấn **`Chạy Kiểm Tra Phần Cứng Ảo`** -> xác nhận toàn bộ các mục (`1.5GB mmap`, `AHardwareBuffer`, `EGLImage`, `GLES 3.1 Adreno 540`, `Shader Cache`, `libslirp`, `Rust VFS Sandbox`) đều báo **`ĐẠT`**.
4. **Khởi động Nhân XNU (`D10AP`):**
   - **Xem Logo Apple Boot:** Tắt công tắc *"Hiện dòng chữ khi khởi động (Verbose Boot -v)"*, nhấn **`Khởi Động Nhân XNU (D10AP)`** -> nhấn **`Mở Khung Hình 750×1334 & 3D Touch`** để xem Logo Táo trắng và chuyển giao vào SpringBoard iOS 11.4.1.
   - **Xem log nhân chi tiết:** Bật *"Verbose Boot -v"* để theo dõi từng dòng UART trực tiếp trong Console hoặc trên màn hình ảo.

---

## Tính năng Thanh trượt MIUI Game Turbo & Snapshot 3 Giây

Khi đang ở màn hình toàn màn hình (`VmDisplayActivity`), hãy **vuốt nhẹ từ mép trái màn hình** (thanh gạt màu xanh mờ) để mở **MIUI Game Turbo Sidebar**:

- **Snapshot Tức Thì (`snapshot.vm` — Lưu State / Nạp Nhanh 3s):**
  - Đóng băng toàn bộ thanh ghi CPU `ARM64`, ngắt AIC, vùng đệm `750×1334` và chỉ các trang nhớ RAM 64 KiB đã ghi (Sparse Dirty Blocks) xuống `ios11_sandbox/snapshot.vm` bằng thao tác ghi tạm nguyên tử (`.tmp` -> `rename`).
  - Lần mở sau chỉ cần nhấn **`Khôi Phục Nhanh (3s)`** để vào thẳng SpringBoard iOS 11 mà không phải chờ quy trình XNU cold boot lại từ đầu.
- **Đồng bộ Clipboard 2 chiều:**
  - *Dán từ Android sang iOS*: Đẩy văn bản từ Android `ClipboardManager` sang `clipboard/pasteboard.txt` kèm ngắt `AIC IRQ 44` cho guest.
  - *Chép từ iOS sang Android*: Đọc nội dung `UIPasteboard` trong Sandbox chép thẳng về Clipboard Android.
- **Send Input & Chụp màn hình:**
  - Phím cứng nhanh: **Nút Home**, **Nguồn (Khóa)**, **Âm +**, **Âm -**, **Chụp FB** (lưu PNG `750×1334` chuẩn gốc vào `ios11_sandbox/screenshots/`), và ô **Gõ nhanh gửi vào VM** (kích hoạt `AIC IRQ 41`).
- **Cửa sổ Log nổi (Mini-Console) & Xuất `.zip`:**
  - Bật công tắc **Cửa sổ Log nổi** để theo dõi `uart_kernel.log` / `metal2gles.log` đè gọn ở góc màn hình.
  - Nhấn **Xuất gói Log (.zip)** để đóng gói toàn bộ log, manifest và clipboard thành tệp `ios11_sandbox/exports/ios11_vm_logs_*.zip`.
- **HTC U11+ Edge Sense Trigger:**
  - Khi bật, thao tác bóp cạnh viền HTC U11+ / phím trợ lý (`KEYCODE_ASSIST` / `CAMERA` / `HEADSETHOOK`) được ánh xạ trực tiếp thành **Nút Home iOS 11**.
- **Chuyển nhanh VSync ở thanh đáy:**
  - Bấm nút **`VSync: BẬT / TẮT`** ở thanh bezel dưới cùng để chuyển trực tiếp giữa **60Hz VSync (`eglSwapInterval(1)`)** và **Unlocked FPS (`eglSwapInterval(0)`)**.

---

## Xử lý sự cố thường gặp
- **App báo treo sau 30 giây (`Kernel Hang`):** Watchdog đã tự ngắt VM để bảo vệ máy; nhấn **Xuất gói Log (.zip)** trong Game Turbo hoặc kiểm tra `logs/uart_kernel.log` để xem dòng UART cuối cùng trước khi treo.
- **Tụt FPS trên SpringBoard:** Đảm bảo tùy chọn **Giảm tải GPU Adreno (Stub làm mờ SpringBoard)** đang **BẬT** để thay thế shader Gaussian Blur đa lớp bằng bản nhẹ GLSL ES 3.10.
- **Android 9 không cấp quyền phủ (`Draw over other apps`):** Không cần cấp quyền này — thanh trượt Game Turbo và Mini-Console đã được nhúng nội bộ trong `ConstraintLayout` của màn hình VM để tuân thủ 100% chính sách non-root của Android 9.
