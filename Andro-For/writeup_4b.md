### b) Vòng xoay nhân phẩm (`vongquaynhanpham.apk`)

#### 1. Thông tin bài toán, mục tiêu và công cụ

| Hạng mục | Chi tiết |
|---|---|
| **Tên bài** | 4b — Vòng xoay nhân phẩm (Medium, 1.5 điểm) |
| **Mô tả đề bài** | *"Vòng Quay Nhân Phẩm" là một app quay số ba ô. Muốn nhận flag, người chơi phải quay ra 7-7-7 mười lần liên tiếp. Chơi thật thì gần như không thể. Hãy tìm cách lấy flag mà không cần may mắn.* |
| **Tệp dữ liệu** | `Andro-For/vongquaynhanpham.apk` *(lưu ý: đề bài ghi nhầm tên tệp là `vongxoaynhanpham.apk`, tệp thực tế đính kèm là `vongquaynhanpham.apk`)* |
| **Kích thước APK** | `21,092` byte |
| **SHA-256 APK** | `57029f59d803441e9a4fe8aec0678fbcac638ee6d87d936b4b90fc24d0652ad3` |
| **Tên gói / Phiên bản** | `vn.uit.vongquay` (`versionCode=3`, `versionName="1.0.3"`, `minSdkVersion=24`, `targetSdkVersion=30`) |
| **SHA-256 flag kỳ vọng** | `f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80` |
| **Mục tiêu** | Phân tích tĩnh cả tầng Java/Resources lẫn thư viện native (`libspin.so`), nhận diện và loại bỏ các flag giả, khôi phục thuật toán mã hóa/khóa/IV để giải mã flag thật mà không cần quay trúng 10 lần 7-7-7 liên tiếp. |

> **Tại sao không thể "chơi thật"?** Mỗi lượt quay gọi `SecureRandom.nextInt(10)` độc lập cho 3 ô số. Xác suất ra `7-7-7` trong 1 lượt là $(1/10)^3 = 10^{-3}$, do đó xác suất ra `7-7-7` đúng **10 lần liên tiếp** là $(10^{-3})^{10} = 10^{-30}$ — bất khả thi về mặt thực tiễn.

**Công cụ sử dụng:**

- **Python `3.14.3`** (kèm `pycryptodome 3.23.0`) — kiểm tra cấu trúc ZIP/APK, phân tích `AndroidManifest.xml` (AXML), `resources.arsc`, `classes.dex` và thực thi script giải mã AES-128-CBC / kiểm chứng SHA-256.
- **GNU Binutils (`readelf`, `objdump`)** — phân tích header/section/symbol ELF và disassemble `lib/x86_64/libspin.so` (có thể thay thế hoặc đối chiếu trực quan bằng **JADX / APKTool** cho tầng Java và **Ghidra / IDA / Cutter** cho tầng native khi chụp ảnh minh họa).

> **Cấu trúc tệp APK thực tế (`vongquaynhanpham.apk`):**
>
> | Tệp bên trong APK | Kích thước giải nén | Kích thước nén | Phương thức | CRC32 | SHA-256 |
> |---|---:|---:|---:|---|---|
> | `AndroidManifest.xml` | `2,012` B | `763` B | Deflate (8) | `0x89c9b001` | `4d1bfc24db934cfd005a9b7953b3a4f4ed5b015461e32131d91ab5fe2adbbb25` |
> | `resources.arsc` | `1,040` B | `1,040` B | Store (0) | `0x0868133c` | `5e7bbf1a9951a80da05982ae9ed529fb60d8c897232df457c477b9e7f876469b` |
> | `classes.dex` | `8,256` B | `4,299` B | Deflate (8) | `0xaffa4a7a` | `4f39a492a2ae17a2d324b6168323ba27d2e0188c61b0af1ab2a354426962471a` |
> | `lib/arm64-v8a/libspin.so` | `4,912` B | `2,742` B | Deflate (8) | `0xa2e650e6` | `135e5366ad37970e829e3f5708e545657c20819ddf9a8cab4b810e48094a1057` |
> | `lib/x86_64/libspin.so` | `5,208` B | `2,889` B | Deflate (8) | `0x9499b5ca` | `c89a8d88a0aab5f5b9035812aeb3d03fde4a5889d34fe60e0db832b18f2a7751` |
> | `META-INF/ANDROIDD.SF` | `601` B | `402` B | Deflate (8) | `0x2b1b273a` | `e1bb6b0199d6b5ef8b150451ebe455846d76ca2ec3cdf145e7a9d667549325b1` |
> | `META-INF/ANDROIDD.RSA` | `1,328` B | `1,068` B | Deflate (8) | `0x23062bc0` | `3fb871b4df90fae35adb2e2236b64c47b9c8869315f2826e7221edfeb65bd645` |
> | `META-INF/MANIFEST.MF` | `474` B | `318` B | Deflate (8) | `0xd5c4b06c` | `ba06e8fa4418fc41898faebc80ab88e3fd7e0037b276bce3ef0c112a6369fab9` |

---

#### 2. Quy trình thực hiện chi tiết

##### Bước 1: Kiểm tra `AndroidManifest.xml` và tài nguyên `resources.arsc` (phát hiện Flag giả #1)

Phân tích `AndroidManifest.xml` (định dạng nhị phân AXML) cho thấy ứng dụng chỉ có duy nhất một Activity là `vn.uit.vongquay.MainActivity` (`exported=true`, `allowBackup=false`, `extractNativeLibs=true`, `screenOrientation=1`, action `MAIN` / category `LAUNCHER`).

Tiếp theo, trích xuất toàn bộ bảng chuỗi trong `resources.arsc` (gói `vn.uit.vongquay`, package ID `0x7f`, 7 tài nguyên kiểu `string`):

| Resource ID | Tên tài nguyên | File offset (entry) | Giá trị | Vai trò |
|---|---|---|---|---|
| `0x7f010000` | `@string/app_name` | `0x3a0` | `Vòng Quay Nhân Phẩm` | Tên ứng dụng |
| `0x7f010001` | `@string/btn_hint` | `0x3b0` | `Xem flag` | Nhãn nút gợi ý (gọi flag giả #2) |
| `0x7f010002` | `@string/btn_spin` | `0x3c0` | `QUAY!` | Nhãn nút quay số |
| `0x7f010003` | `@string/flag` | `0x3d0` | `inseclab{d0_y0u_r34lly_th1nk_s0}` | **Flag giả #1 (decoy)** — không được tham chiếu trong logic nhận thưởng |
| `0x7f010004` | `@string/msg_status` | `0x3e0` | `Đã quay: %1$d lần · Chuỗi 7-7-7: %2$d/%3$d` | Chuỗi trạng thái lượt quay và chuỗi 7-7-7 |
| `0x7f010005` | `@string/payload` | `0x3f0` | `Jv/mDCNwMj6OFRX+oN58OKS+QetHlYesRYs7ifn7jZ8=` | **Ciphertext Base64 thật** (dài 44 ký tự, giải mã ra `32` byte) |
| `0x7f010006` | `@string/rule` | `0x400` | `Quay ra 7-7-7 %1$d lần liên tiếp để nhận flag!` | Luật chơi hiển thị trên màn hình |

**Loại bỏ Flag giả #1:** Chuỗi `@string/flag` = `inseclab{d0_y0u_r34lly_th1nk_s0}` có mã băm SHA-256 là `4864d4fc67309c02b16837a6e334c62f904d6be6f70102f38e0c2bb94e9400ce`, **không khớp** với mã băm đề bài cung cấp (`f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80`). Trong khi đó `@string/payload` giải mã Base64 cho đúng `32` byte (bội số của 16 byte — kích thước 2 khối AES):

```text
26ffe60c2370323e8e1515fea0de7c38 a4be41eb479587ac458b3b89f9fb8d9f
```

> **[CHỤP ẢNH #4b-1]:** Chụp cửa sổ terminal hoặc JADX (`Resources → resources.arsc → res/values/strings.xml`) hiển thị rõ chuỗi giả `@string/flag = inseclab{d0_y0u_r34lly_th1nk_s0}` và chuỗi thật `@string/payload = Jv/mDCNwMj6OFRX+oN58OKS+QetHlYesRYs7ifn7jZ8=`.

---

##### Bước 2: Phân tích `classes.dex` — Lớp bảo vệ chống phân tích động `Guard`

Tệp `classes.dex` (magic `dex\n037\x00`, `8,256` byte, `adler32=0x476aced2`, SHA-1 `8be94e86495850b7125da0534aa65313f3db3d8f`, `171` chuỗi) chỉ gồm các lớp ứng dụng: `Guard`, `MainActivity` (kèm 3 anonymous listener `$1`, `$2`, `$3`), `Native`, `R` và `R$string`.

Trong `MainActivity.onCreate(Bundle)` (`code_off=0x1160`), ngay sau khi dựng giao diện (`buildUi()`), ứng dụng gọi `Guard.check(this)`. Nếu hàm trả về chuỗi khác `null`, ứng dụng hiển thị hộp thoại `AlertDialog` không thể hủy (`setCancelable(false)`) với tiêu đề `"Security Alert"`, nội dung `<lý_do>\nỨng dụng sẽ thoát.`, và nút `"Đóng"` gọi `MainActivity$1.onClick` (`finishAndRemoveTask()` + `System.exit(0)`).

Chi tiết 3 kiểm tra trong `vn.uit.vongquay.Guard` (theo đúng thứ tự gọi trong `Guard.check`, `code_off=0xa7c`):

| Phương thức | Offset (`code_off`) | Điều kiện kiểm tra thực tế từ bytecode DEX | Thông báo trả về |
|---|---|---|---|
| `isRooted()` | `0xbb4` | Kiểm tra `new File(path).exists()` với 8 đường dẫn trong `SU_PATHS` (`<clinit>`, `code_off=0x9f4`): `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/su/bin/su`, `/data/local/bin/su`, `/data/local/xbin/su`, `/system/app/Superuser.apk`, `/data/adb/magisk`; sau đó kiểm tra `Build.TAGS != null && Build.TAGS.contains("test-keys")`. | `"Thiết bị đã root."` |
| `isEmulator()` | `0xaf4` | Kiểm tra `Build.FINGERPRINT` (`startsWith("generic")`, `contains("emulator")`, `contains("sdk_gphone")`), `Build.MODEL` (`contains("Emulator")`, `contains("Android SDK built for")`), `Build.HARDWARE` (`contains("goldfish")`, `contains("ranchu")`). | `"Phát hiện máy ảo."` |
| `isDebuggable(Context)` | `0xac8` | Kiểm tra `(context.getApplicationInfo().flags & 2) != 0` (`ApplicationInfo.FLAG_DEBUGGABLE = 0x2`). | `"Ứng dụng đang ở chế độ debug."` |

> **Nhận xét:** Cơ chế `Guard` chỉ gây trở ngại nếu chạy ứng dụng trực tiếp trên máy ảo Android, thiết bị đã root hoặc bản build bật debug. Khi phân tích tĩnh (đọc mã Java/DEX và disassemble thư viện `.so`), toàn bộ lớp bảo vệ này hoàn toàn không cản trở việc khôi phục flag.

> **[CHỤP ẢNH #4b-2]:** Chụp mã nguồn `vn.uit.vongquay.Guard` (trong JADX hoặc kết quả dump DEX) hiển thị rõ mảng `SU_PATHS` gồm 8 đường dẫn và 3 hàm `isRooted()`, `isEmulator()`, `isDebuggable(Context)`.

---

##### Bước 3: Phân tích tầng Java — `MainActivity` và `Native`

Lớp `vn.uit.vongquay.Native` nạp thư viện native `libspin.so` thông qua `System.loadLibrary("spin")` trong khối `<clinit>` (`code_off=0x11f4`) và khai báo hai hàm `native`:

```java
public final class Native {
    static {
        System.loadLibrary("spin");
    }
    public static native String decrypt(String payload, byte[] iv);
    public static native String getFlag();
}
```

Lớp `vn.uit.vongquay.MainActivity` (hằng số tĩnh `TARGET = 10`, xác nhận qua `static_values` của lớp là `int:10 (0xa)`):

1. **Nút `"Xem flag"` (`btn_hint`, `0x7f010001` → `MainActivity$3.onClick`, `code_off=0xca8`):** gọi trực tiếp `Native.getFlag()` và gán kết quả lên `TextView status`. Ở bước phân tích native bên dưới, hàm này chỉ trả về **flag giả #2**.
2. **Nút `"QUAY!"` (`btn_spin`, `0x7f010002` → `MainActivity.onSpin()`, `code_off=0xf38`):**
   - Sinh 3 số nguyên `v0, v1, v2 = rng.nextInt(10)` từ `java.security.SecureRandom`.
   - Hiển thị lên `reels[0..2]` và tăng biến đếm `spins`.
   - Nếu `v0 == 7 && v1 == 7 && v2 == 7` thì tăng `streak`, ngược lại đặt lại `streak = 0`.
   - Cập nhật `status` theo định dạng `@string/msg_status`.
   - Khi `streak >= 10` (`if-lt v3, v7` tại `pc 0072`, với `v7 = 10`), ghép chuỗi `"" + v0 + v1 + v2` (tức `"777"`) rồi gọi `showReward("777")`.
3. **Hàm trao thưởng `MainActivity.showReward(String combo)` (`code_off=0x1074`):**
   - Xây dựng chuỗi đầu vào: `combo + "#" + this.streak` → khi thắng thật, giá trị là **`"777#10"`**.
   - Băm chuỗi UTF-8 đó bằng **MD5** (`MessageDigest.getInstance("MD5").digest(...)`) để tạo mảng byte `iv` dài `16` byte.
   - Đọc chuỗi Base64 `@string/payload` (`0x7f010005`).
   - Gọi `Native.decrypt(payload, iv)` và hiển thị chuỗi trả về trong `AlertDialog` tiêu đề `"JACKPOT!"` (nút `"OK"`). Nếu phát sinh ngoại lệ sẽ hiển thị `"Error: " + e.getMessage()`.

Giá trị IV được tính trực tiếp từ tầng Java:

```text
IV = MD5("777#10") = 7b8834245bb66c64a0b08ec9313af538  (16 byte)
```

> **[CHỤP ẢNH #4b-3]:** Chụp mã nguồn `vn.uit.vongquay.MainActivity` (phương thức `onSpin()` và `showReward(String)`) cùng `vn.uit.vongquay.Native` (trong JADX hoặc kết quả dump DEX), làm nổi bật `TARGET = 10`, chuỗi `"777#" + streak`, thuật toán `MD5`, và lời gọi `Native.decrypt(getString(0x7f010005), iv)`.

---

##### Bước 4: Phân tích tầng Native — `lib/x86_64/libspin.so`

Trích xuất `lib/x86_64/libspin.so` (`5,208` byte, ELF64 shared object cho x86-64, Build ID `5332f6fecf3fac67`, biên dịch bởi `Ubuntu clang version 18.1.3` / `Ubuntu LLD 18.1.3`) ra tệp tạm rồi phân tích bằng `readelf` và `objdump`. *(Kiểm tra chéo trên `lib/arm64-v8a/libspin.so` cũng xác nhận cùng chứa flag giả #2 tại `0x332` và cùng 16 byte khóa đã làm rối tại `0x354`.)*

**Các symbol export trong `.dynsym`:**

| Địa chỉ | Kích thước | Tên hàm |
|---|---|---|
| `0x44d0` | `2,711` B | `Java_vn_uit_vongquay_Native_decrypt` |
| `0x4fa0` | `19` B | `Java_vn_uit_vongquay_Native_getFlag` |

**Nội dung quan trọng trong section `.rodata` (`0x330..0x47a`, chạy `objdump -s -j .rodata`):**

```text
 0330 3f00696e 7365636c 61627b71 7534795f  ?.inseclab{qu4y_
 0340 74313370 5f64315f 62346e5f 30695f6c  t13p_d1_b4n_0i_l
 0350 306c7d00 00000000 00000000 00000000  0l}.............
 0360 91ed8fa7 c5215e57 65f295cd e9897451  .....!^We.....tQ
 0370 637c777b f26b6fc5 3001672b fed7ab76  c|w{.ko.0.g+...v
 ...  (256 byte AES forward S-box chuẩn FIPS-197 tại 0x370..0x46f)
 0470 8d010204 08102040 801b36             ...... @..6
```

- **`.rodata:0x330`:** `"?"` — chuỗi lỗi mặc định mà `Native.decrypt` trả về qua `NewStringUTF` khi dữ liệu/IV/padding không hợp lệ hoặc ký tự không in được.
- **`.rodata:0x332`:** **`"inseclab{qu4y_t13p_d1_b4n_0i_l0l}"`** — **Flag giả #2 (decoy)** được trả về bởi `Java_vn_uit_vongquay_Native_getFlag`.
- **`.rodata:0x360`:** `91ed8fa7c5215e5765f295cde9897451` — 16 byte **khóa AES-128 đã bị làm rối**.
- **`.rodata:0x370` (256 byte):** bảng **AES forward S-box** (đã kiểm chứng khớp tuyệt đối từng byte với chuẩn FIPS-197).
- **`.rodata:0x470` (11 byte):** bảng **AES Rcon** (`8d 01 02 04 08 10 20 40 80 1b 36`, dùng từ chỉ số `1..10`).

###### 4.1. Loại bỏ Flag giả #2 — `Java_vn_uit_vongquay_Native_getFlag` (`0x4fa0`)

```asm
0000000000004fa0 <Java_vn_uit_vongquay_Native_getFlag>:
    4fa0: mov    rax, QWORD PTR [rdi]          ; rax = *env (JNINativeInterface*)
    4fa3: mov    rax, QWORD PTR [rax+0x538]    ; NewStringUTF (slot 167)
    4faa: lea    rsi, [rip-0x4c7f]             ; # 0x332: "inseclab{qu4y_t13p_d1_b4n_0i_l0l}"
    4fb1: jmp    rax                           ; return env->NewStringUTF(...)
```

Hàm chỉ gọi `env->NewStringUTF("inseclab{qu4y_t13p_d1_b4n_0i_l0l}")`. Mã băm SHA-256 của chuỗi này là `141e794eac483d894e8f719caa2d5434dbc78e04683ee9a271cbe4d81aa9a4c0`, **không khớp** mã băm đề bài.

###### 4.2. Hàm giải mã khóa `0x4f70`

Hàm nội bộ tại `0x4f70` nhận con trỏ buffer đầu ra qua `rdi`, đọc 16 byte tại `.rodata:0x360` và thực hiện phép biến đổi XOR theo chỉ số `i` (`rdx = 0..15`, thanh ghi `al` tăng thêm `0x1d` sau mỗi vòng lặp):

```asm
    4f70: xor    eax, eax                      ; al = 0 (sẽ = (i * 0x1d) & 0xff)
    4f72: lea    rcx, [rip-0x4c19]             ; # 0x360: 91 ed 8f a7 c5 21 5e 57 65 f2 95 cd e9 89 74 51
    4f79: xor    edx, edx                      ; i = 0
    4f80: movzx  esi, BYTE PTR [rdx+rcx*1]     ; sil = raw_key[i]
    4f84: xor    sil, al                       ; sil ^= (i * 0x1d) & 0xff
    4f87: xor    sil, 0xc3                     ; sil ^= 0xc3
    4f8b: mov    BYTE PTR [rdi+rdx*1], sil     ; out[i] = sil
    4f8f: inc    rdx                           ; i++
    4f92: add    al, 0x1d                      ; al = (al + 0x1d) & 0xff
    4f94: cmp    rdx, 0x10                     ; i < 16?
    4f98: jne    4f80
    4f9a: ret
```

Công thức tương đương: `key[i] = raw_key[i] ^ ((i * 0x1d) & 0xff) ^ 0xc3`.

Tính từng byte cho thấy khóa giải mã AES-128 là chuỗi ASCII **`R3v3rs3_N4t1v3!!`** (`523376337273335f4e34743176332121`):

| `i` | `raw_key[i]` | `(i * 0x1d) & 0xff` | Hằng số | `key[i]` | Ký tự |
|---:|---|---|---|---|---|
| `0..3` | `91 ed 8f a7` | `00 1d 3a 57` | `c3` | `52 33 76 33` | `R 3 v 3` |
| `4..7` | `c5 21 5e 57` | `74 91 ae cb` | `c3` | `72 73 33 5f` | `r s 3 _` |
| `8..11` | `65 f2 95 cd` | `e8 05 22 3f` | `c3` | `4e 34 74 31` | `N 4 t 1` |
| `12..15` | `e9 89 74 51` | `5c 79 96 b3` | `c3` | `76 33 21 21` | `v 3 ! !` |

###### 4.3. Thuật toán giải mã trong `Java_vn_uit_vongquay_Native_decrypt` (`0x44d0`)

Đọc toàn bộ luồng thực thi từ `0x44d0` đến `0x4f62`, hàm triển khai tự viết **AES-128-CBC** hoàn chỉnh kèm **Base64 decode** và **PKCS#7 unpadding**:

1. **Kiểm tra tham số đầu vào (`0x44d0..0x4512`):** kiểm tra `payload != NULL`, `iv != NULL`, gọi `GetArrayLength(env, iv)` (`[rax+0x558]`) bắt buộc bằng **`0x10` (16 byte)**.
2. **Giải mã Base64 (`0x451a..0x467b`):** lấy chuỗi UTF-8 qua `GetStringUTFChars` (`[rax+0x548]`), giải mã theo bảng chữ cái Base64 chuẩn (`A-Z`, `a-z`, `0-9`, `+`, `/`; bỏ qua ký tự ngoài bảng như `=`) vào buffer BSS tại `0xd060` (giới hạn ghi tối đa `511` byte), gọi `ReleaseStringUTFChars` (`[rcx+0x550]`). Kiểm tra độ dài sau giải mã `> 0` và là bội số của 16 (`and ecx, 0xf; jne`).
3. **Sao chép IV và sinh khóa (`0x4681..0x46a8`):** gọi `GetByteArrayRegion(env, iv, 0, 16, rsp+0x80)` (`[rax+0x640]`), sau đó gọi hàm `0x4f70(rsp+0x60)` để khôi phục khóa 16 byte **`R3v3rs3_N4t1v3!!`**.
4. **Khởi tạo bảng nghịch đảo và mở rộng khóa (`0x46ad..0x47b7`):** dựng bảng `inv_sbox` 256 byte tại `0xd260` từ `sbox` tại `.rodata:0x370`, sau đó chạy AES-128 KeyExpansion sinh `44` từ (11 round key = `176` byte) tại `0xd360` với bảng `rcon` tại `.rodata:0x470`.
5. **Giải mã AES-128-CBC (`0x47bd..0x4df8`):** khởi tạo `prev = IV` tại `[rsp+0x10]`. Với từng khối 16 byte trong `0xd060`:
   - Lưu khối ciphertext hiện tại vào `[rsp+0x70]`.
   - Thực hiện `AddRoundKey` với round key 10 (`0xd400`), lặp 10 vòng nghịch đảo (`rdi = 9` về `0`): `InvShiftRows` (`0x4860`) → `InvSubBytes` (`0x48f0`) → `AddRoundKey` (`0x4910`) → `InvMixColumns` trên $GF(2^8)$ với đa thức `0x1b` và hệ số `0x0e, 0x0b, 0x0d, 0x09` cho 9 vòng đầu (`0x4930..0x4d92`).
   - XOR khối kết quả với `prev` (`[rsp+0x10]`), rồi cập nhật `prev` bằng khối ciphertext vừa lưu (`0x4dd0..0x4ded`).
6. **Gỡ đệm PKCS#7, xóa khóa trên stack và kiểm tra ASCII in được (`0x4dfe..0x4f62`):**
   - Kiểm tra byte đệm cuối `pad` thuộc `[1..16]` và toàn bộ `pad` byte cuối cùng đều bằng `pad`; ngược lại trả về `"?"`.
   - Cắt chuỗi tại `len - pad` (ghi byte `\x00`) và xóa sạch 16 byte khóa trên stack `[rsp+0x60..0x6f]` (`0x4ee0..0x4eec`).
   - Xác thực mọi byte bản rõ đều là ký tự ASCII in được trong khoảng `0x20..0x7e` (`(c + 0x81) & 0xff >= 0xa1`, tại `0x4efc..0x4f2f`); nếu hợp lệ thì trả về qua `NewStringUTF`.

> **[CHỤP ẢNH #4b-4]:** Chụp cửa sổ Ghidra (hoặc terminal chạy `objdump`) hiển thị `Java_vn_uit_vongquay_Native_getFlag` (`0x4fa0`), dữ liệu `.rodata` tại `0x330..0x370` (thấy cả flag giả #2 và 16 byte khóa `91ed8fa7...`), và hàm tạo khóa `0x4f70` với phép `xor sil, al` / `xor sil, 0xc3` / `add al, 0x1d`.

> **[CHỤP ẢNH #4b-5]:** Chụp cửa sổ Ghidra (decompile `Java_vn_uit_vongquay_Native_decrypt`) hoặc `objdump` thể hiện các bước kiểm tra `GetArrayLength == 16`, dùng S-box/Rcon (`.rodata:0x370`, `0x470`), vòng lặp giải mã AES-128-CBC và bước gỡ đệm PKCS#7.

---

##### Bước 5: Script Python giải mã và kiểm chứng SHA-256

Lưu và chạy script giải mã (`Andro-For/caub.py`, sử dụng `Python 3.14.3` và `pycryptodome 3.23.0`):

```python
import base64
import hashlib
from Crypto.Cipher import AES

# 1. 16 byte khoa lam roi lay tu .rodata:0x360 cua lib/x86_64/libspin.so
raw_key = bytes.fromhex("91ed8fa7c5215e5765f295cde9897451")

# 2. Giai ma khoa theo dung ham tai 0x4f70: b[i] ^ ((i * 0x1d) & 0xff) ^ 0xc3
key = bytes(b ^ ((i * 0x1d) & 0xFF) ^ 0xC3 for i, b in enumerate(raw_key))

# 3. IV tinh trong MainActivity.showReward: MD5("777#10")
iv = hashlib.md5(b"777#10").digest()

# 4. Ciphertext Base64 lay tu @string/payload trong resources.arsc
ct = base64.b64decode("Jv/mDCNwMj6OFRX+oN58OKS+QetHlYesRYs7ifn7jZ8=")

# 5. Giai ma AES-128-CBC va go dem PKCS#7
pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
pad = pt[-1]
assert 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad, "PKCS#7 padding khong hop le"
flag = pt[:-pad].decode("ascii")

expected_sha256 = "f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80"
actual_sha256 = hashlib.sha256(flag.encode("ascii")).hexdigest()

print("Key hex :", key.hex())
print("Key     :", key.decode("ascii"))
print("IV  hex :", iv.hex())
print("Raw PT  :", pt)
print("Pad     :", pad)
print("Flag    :", flag)
print("SHA-256 :", actual_sha256)
print("Match   :", actual_sha256 == expected_sha256)
```

**Kết quả thực tế khi chạy kiểm chứng (exit code `0`):**

```text
Key hex : 523376337273335f4e34743176332121
Key     : R3v3rs3_N4t1v3!!
IV  hex : 7b8834245bb66c64a0b08ec9313af538
Raw PT  : b'inseclab{n0_luck_ju5t_gh1dr4}\x03\x03\x03'
Pad     : 3
Flag    : inseclab{n0_luck_ju5t_gh1dr4}
SHA-256 : f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80
Match   : True
```

*(Kiểm chứng lại trực tiếp tệp `caub.py` có sẵn trong thư mục `Andro-For/` cũng trả về exit code `0` với cùng kết quả `Key : R3v3rs3_N4t1v3!!`, `Flag: inseclab{n0_luck_ju5t_gh1dr4}`, `SHA-256: f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80`.)*

> **[CHỤP ẢNH #4b-6]:** Chụp cửa sổ terminal chạy script giải mã Python (`python caub.py`) cùng lệnh đối chiếu mã băm (`echo -n "inseclab{n0_luck_ju5t_gh1dr4}" | sha256sum`), thấy rõ `Key : R3v3rs3_N4t1v3!!`, `Flag: inseclab{n0_luck_ju5t_gh1dr4}` và SHA-256 trùng khớp `f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80`.

---

#### 3. Tổng hợp đối chiếu 3 chuỗi flag và kết luận

| Nguồn tìm thấy | Giá trị | SHA-256 | Kết luận |
|---|---|---|---|
| `resources.arsc` (`@string/flag`, `0x7f010003`) | `inseclab{d0_y0u_r34lly_th1nk_s0}` | `4864d4fc67309c02b16837a6e334c62f904d6be6f70102f38e0c2bb94e9400ce` | **Flag giả #1** |
| `libspin.so` (`Native.getFlag`, `.rodata:0x332`) | `inseclab{qu4y_t13p_d1_b4n_0i_l0l}` | `141e794eac483d894e8f719caa2d5434dbc78e04683ee9a271cbe4d81aa9a4c0` | **Flag giả #2** |
| Giải mã AES-128-CBC (`@string/payload` + `key` + `MD5("777#10")`) | **`inseclab{n0_luck_ju5t_gh1dr4}`** | **`f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80`** | **Flag thật (trùng khớp 100%)** |

- **Khóa AES-128 (sau giải mã hàm `0x4f70`):** `R3v3rs3_N4t1v3!!`
- **IV (`MD5("777#10")`):** `7b8834245bb66c64a0b08ec9313af538`
- **Flag (4b):** **`inseclab{n0_luck_ju5t_gh1dr4}`**

---

#### 4. Checklist ảnh chụp cho bài 4b

| Mã ảnh | Bắt buộc | Nội dung cần thấy rõ trong ảnh |
|---|:---:|---|
| **#4b-1** | Có | `resources.arsc` / `strings.xml` hiển thị `@string/flag` (flag giả #1 `inseclab{d0_y0u_r34lly_th1nk_s0}`) và `@string/payload` (`Jv/mDCNwMj6OFRX+oN58OKS+QetHlYesRYs7ifn7jZ8=`). |
| **#4b-2** | Có | Mã lớp `vn.uit.vongquay.Guard` thể hiện `SU_PATHS` (8 đường dẫn) và 3 kiểm tra `isRooted()`, `isEmulator()`, `isDebuggable(Context)`. |
| **#4b-3** | Có | Mã lớp `MainActivity` (`onSpin`, `showReward`, `TARGET = 10`, `MD5("777#" + streak)`) và `Native` (`loadLibrary("spin")`, `decrypt`, `getFlag`). |
| **#4b-4** | Có | Disassembly/decompile `libspin.so`: `Native_getFlag` trả về flag giả #2 (`.rodata:0x332`), bảng `.rodata:0x360` (`91ed8fa7...`), và hàm `0x4f70` (`xor` với `(i * 0x1d) & 0xff` và `0xc3`). |
| **#4b-5** | Khuyến nghị | Disassembly/decompile `Native_decrypt` (`0x44d0`): kiểm tra độ dài IV = 16, S-box/Rcon (`.rodata:0x370`, `0x470`), AES-128-CBC và gỡ đệm PKCS#7. |
| **#4b-6** | Có | Kết quả chạy script Python giải mã (`caub.py`) và kiểm chứng `sha256sum` trùng khớp `f96568326dc7772b56b215ed20f278d0e72535b2344e44c07ca7daabc3a02b80` → `inseclab{n0_luck_ju5t_gh1dr4}`. |
