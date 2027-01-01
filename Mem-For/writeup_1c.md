# c) `DESKTOP-EU7F662-20240323-042734.dmp.zst`

## 1. Đề bài, mục tiêu & công cụ

- **File đính kèm:** `DESKTOP-EU7F662-20240323-042734.dmp.zst` (`886.563.871` bytes ≈ `845 MiB`, nén Zstandard)
- **Mức độ / Điểm:** Hard — `1đ`
- **Mô tả:** *"Một người bạn đã thử viết chương trình mã hóa dữ liệu đầu tiên của mình. Đáng tiếc, mọi thứ không diễn ra như kế hoạch và một số tệp quan trọng đã bị mã hóa. Liệu bạn có thể phân tích những gì còn sót lại và khôi phục lại dữ liệu gốc?"*
- **Format flag:** `flag{...}`
- **Hint:** *"Hãy chú ý đến các tiến trình đang chạy trong hệ thống."*
- **Flag đã xác minh:** `flag{b1_m4t_c0n_l0c_b0cch1_th3_r0ck!}`

### Công cụ sử dụng

| Công cụ | Phiên bản / Đường dẫn | Mục đích |
|---|---|---|
| `zstd` | `C:\msys64\mingw64\bin\zstd.exe` | Kiểm tra metadata và giải nén file `.dmp.zst` |
| `Volatility 3` (`vol3`) | `2.28.2` (`C:\Python314\Scripts\vol3.exe`) | Phân tích RAM Windows, liệt kê tiến trình, quét & dump file/process |
| `objdump` | `C:\msys64\mingw64\bin\objdump.exe` | Kiểm tra PE header, section table, import table và disassembly x64 (`-M intel`) |
| `Python` | `3.14.3` (`C:\Python314\python.exe`) | Trích xuất khóa/S-box từ `.bss`, giải mã RC4 và kiểm chứng chéo `srand(time)` |

---

## 2. Tóm tắt chuỗi tấn công & nguyên lý khôi phục

Khi phân tích dump bộ nhớ `DESKTOP-EU7F662-20240323-042734.dmp` (Windows 10 build `19041`, x64), ta phát hiện tiến trình khả nghi **`bocchi.exe`** (PID **`5772`**, con của `explorer.exe` PID `3452`) vẫn đang chạy tại thời điểm `DumpIt.exe` (PID `4372`) chụp RAM.

Dịch ngược `bocchi.exe` cho thấy chương trình là một mã độc mã hóa tệp đơn giản sử dụng **RC4** với khóa ngẫu nhiên **16 bytes** được sinh bằng `srand((unsigned int)_time64(NULL))` và `rand() % 95`. Sau khi mã hóa xong các tệp không phải `.exe` trong thư mục hiện tại (bao gồm `C:\Users\hitori1403\Desktop\flag.txt`), `bocchi.exe` in thông báo trêu đùa rồi dừng lại ở lệnh `getchar()`, nhờ đó cả **khóa RC4 16 bytes** (`.bss:0x7ff716198050`) lẫn **bảng trạng thái S-box 256 bytes** (`.bss:0x7ff7161980a0`) vẫn còn nguyên vẹn trong RAM.

---

## 3. Các bước thực hiện chi tiết

### Bước 1: Kiểm tra và giải nén file `.dmp.zst`

Đầu tiên kiểm tra thông tin file nén bằng `zstd -l` và giải nén thành file raw memory dump `.dmp`:

```powershell
zstd -l .\DESKTOP-EU7F662-20240323-042734.dmp.zst
zstd -d .\DESKTOP-EU7F662-20240323-042734.dmp.zst
```

Kết quả `zstd -l` thực tế:

```text
Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename
     1      0     845 MiB      2.00 GiB  2.422  XXH64  C:\HK5\NT334\Lab6-CTF\Mem-For\DESKTOP-EU7F662-20240323-042734.dmp.zst
```

Kích thước chính xác sau giải nén:
- `DESKTOP-EU7F662-20240323-042734.dmp.zst`: `886,563,871` bytes
- `DESKTOP-EU7F662-20240323-042734.dmp`: `2,146,934,784` bytes (`2.00 GiB`)

<img width="881" height="143" alt="image" src="https://github.com/user-attachments/assets/e39bfaba-ca44-4ecd-af8d-35f7374c1bca" />

---

### Bước 2: Khảo sát hệ điều hành và cây tiến trình bằng Volatility 3

Chạy `windows.info` để xác định thông tin bản chụp RAM:

```powershell
vol3 -f .\DESKTOP-EU7F662-20240323-042734.dmp windows.info
```
<img width="1225" height="542" alt="image" src="https://github.com/user-attachments/assets/fdcbfe29-ae75-4768-b9f5-62f56b5c6184" />

Kết quả chính (đã kiểm chứng với `--offline` và symbol cache cục bộ):

```text
Volatility 3 Framework 2.28.2

Variable                        Value
Kernel Base                     0xf80573205000
DTB                             0x1aa000
Symbols                         file:///C:/Python314/Lib/site-packages/volatility3/symbols/windows/ntkrnlmp.pdb/CA8E2F01B822EDE6357898BFBF862997-1.json.xz
Is64Bit                         True
Major/Minor                     15.19041
MachineType                     34404
KeNumberProcessors              4
SystemTime                      2024-03-23 04:27:39+00:00
NtSystemRoot                    C:\Windows
NtMajorVersion                  10
NtMinorVersion                  0
```

Tiếp theo liệt kê cây tiến trình (kèm `Cmd` và `Path`) để kiểm tra Hint *"chú ý đến các tiến trình đang chạy trong hệ thống"*:

```powershell
vol3 -f .\DESKTOP-EU7F662-20240323-042734.dmp windows.pstree
```
<img width="1919" height="745" alt="image" src="https://github.com/user-attachments/assets/4a427dfd-e96b-4348-a8b8-a0f526c9695b" />

Trích đoạn nhánh người dùng đáng chú ý trong kết quả `windows.pstree`:

```text
PID   PPID  ImageFileName    Offset(V)        Threads  SessionId  Wow64  CreateTime                   ExitTime                     Cmd                                              Path
* 3420  644  userinit.exe    0xe6073f9f7340   0        1          False  2024-03-23 04:20:19.000000 UTC  2024-03-23 04:20:43.000000 UTC  -                                            -
** 3452 3420 explorer.exe    0xe6073f9fc340   57       1          False  2024-03-23 04:20:19.000000 UTC  N/A                          C:\Windows\Explorer.EXE                          C:\Windows\Explorer.EXE
*** 5772 3452 bocchi.exe     0xe6073f714340   2        1          False  2024-03-23 04:27:23.000000 UTC  N/A                          "C:\Users\hitori1403\Desktop\bocchi.exe"         C:\Users\hitori1403\Desktop\bocchi.exe
**** 972 5772 conhost.exe    0xe60738d30340   7        1          False  2024-03-23 04:27:23.000000 UTC  N/A                          \??\C:\Windows\system32\conhost.exe 0x4          C:\Windows\system32\conhost.exe
*** 5964 3452 SecurityHealth 0xe607373b62c0   1        1          False  2024-03-23 04:20:32.000000 UTC  N/A                          "C:\Windows\System32\SecurityHealthSystray.exe"  C:\Windows\System32\SecurityHealthSystray.exe
*** 4372 3452 DumpIt.exe     0xe6074014f2c0   7        1          False  2024-03-23 04:27:34.000000 UTC  N/A                          "C:\Users\hitori1403\Desktop\DumpIt.exe"         C:\Users\hitori1403\Desktop\DumpIt.exe
**** 3224 4372 conhost.exe   0xe607464082c0   7        1          False  2024-03-23 04:27:34.000000 UTC  N/A                          \??\C:\Windows\system32\conhost.exe 0x4          C:\Windows\system32\conhost.exe
```

**Dòng thời gian sự kiện:**
1. `04:20:19 UTC`: `explorer.exe` (PID `3452`) khởi động.
2. `04:27:23 UTC`: Người dùng chạy **`bocchi.exe`** (PID **`5772`**) từ `C:\Users\hitori1403\Desktop\bocchi.exe`, mở kèm `conhost.exe` (PID `972`). Tiến trình **chưa kết thúc** (`ExitTime = N/A`).
3. `04:27:34 UTC`: **`DumpIt.exe`** (PID `4372`) được chạy để chụp RAM.
4. `04:27:39 UTC`: Thời điểm `SystemTime` ghi nhận trong memory dump (`16 giây` sau khi `bocchi.exe` khởi chạy).



---

### Bước 3: Quét tệp tin & dump `bocchi.exe` cùng `flag.txt`

Quét danh sách `FILE_OBJECT` trong RAM và lưu ra `filescan_1c.txt` (`5,963` dòng, header `Volatility 3 Framework 2.28.2`):

```powershell
vol3 -f .\DESKTOP-EU7F662-20240323-042734.dmp windows.filescan > .\filescan_1c.txt
Select-String -Path .\filescan_1c.txt -Pattern "hitori1403\\Desktop"
```
<img width="1114" height="293" alt="image" src="https://github.com/user-attachments/assets/fdf1ebcf-8f39-41a7-9d1b-4356ffb2046b" />

Các file quan trọng trên Desktop của user `hitori1403`:

```text
0xe60737d9aa80	\Users\hitori1403\Desktop\flag.txt
0xe60737d9e5e0	\Users\hitori1403\Desktop\DumpIt.exe
0xe60737da1970	\Users\hitori1403\Desktop\DumpIt.exe
0xe60737da1c90	\Users\hitori1403\Desktop\bocchi.exe
0xe60737dacb90	\Users\hitori1403\Desktop\DESKTOP-EU7F662-20240323-042734.dmp
0xe60738c9f0f0	\Users\hitori1403\Desktop\desktop.ini
0xe6073c0613a0	\Users\hitori1403\Desktop\bocchi.exe
```

Tiến hành dump ảnh bộ nhớ của tiến trình `bocchi.exe` (PID `5772`) và tệp `flag.txt` (`0xe60737d9aa80`) vào thư mục `out_1c`:

```powershell
mkdir .\out_1c -Force
vol3 -f .\DESKTOP-EU7F662-20240323-042734.dmp -o .\out_1c windows.pslist --pid 5772 --dump
vol3 -f .\DESKTOP-EU7F662-20240323-042734.dmp -o .\out_1c windows.dumpfiles --virtaddr 0xe60737d9aa80
```
<img width="1458" height="485" alt="image" src="https://github.com/user-attachments/assets/628a36d0-7571-45f6-9aad-eb3ce75a30ac" />

*(Lưu ý: với `windows.filescan`, địa chỉ `0xe60737d9aa80` là **virtual address** của `FILE_OBJECT`, vì vậy dùng `--virtaddr`. Kết quả dump thực tế trong `out_1c\` gồm 2 file:)*
- `5772.bocchi.exe.0x7ff716190000.dmp` — `53,248` bytes (`0xd000`)
- `file.0xe60737d9aa80.0xe6074026b050.DataSectionObject.flag.txt.dat` — `4,096` bytes (1 trang bộ nhớ `0x1000`, được đệm `0x00` ở cuối)

Kiểm tra nhanh nội dung `flag.txt.dat`: có đúng **`38` bytes đầu khác `0x00`** (index `0..37`):

```text
90b26a9d301255f2eb24c1ebea23c41431a6e01027a3fb72024778177c0e649035aa8b9ebd03
```

*(Các byte từ offset `38` đến `4095` đều bằng `0x00` do căn trang `DataSectionObject`.)*
<img width="1324" height="276" alt="image" src="https://github.com/user-attachments/assets/600e5ed0-879e-4472-8341-17857ec503f6" />


---

### Bước 4: Phân tích cấu trúc PE của `5772.bocchi.exe.0x7ff716190000.dmp`

Dùng `objdump -h` và `objdump -x` kiểm tra header, section table và import table:

```powershell
objdump -h .\out_1c\5772.bocchi.exe.0x7ff716190000.dmp
objdump -x .\out_1c\5772.bocchi.exe.0x7ff716190000.dmp
```

Thông số PE32+ (x86-64) đã xác minh:
- `ImageBase`: `0x00007ff716190000`
- `AddressOfEntryPoint` (RVA): `0x13f0` (`0x7ff7161913f0`)
- `SizeOfImage`: `0xd000` (`53,248` bytes)
- `SizeOfHeaders`: `0x400`
- `TimeDateStamp`: `Sat Mar 23 11:15:00 2024` (`0x65fe5744`, tức `04:15:00 UTC` — giờ biên dịch file ngay trước khi chạy)
- `Subsystem`: `Windows CUI` (Console)

Bảng section (`objdump -h`):

| Section | Size | VMA | File off | Thuộc tính |
|---|---:|---|---|---|
| `.text` | `0x3000` | `0x7ff716191000` | `0x1000` | `CONTENTS, ALLOC, LOAD, READONLY, CODE, DATA` |
| `.data` | `0x1000` | `0x7ff716194000` | `0x4000` | `CONTENTS, ALLOC, LOAD, DATA` |
| `.rdata` | `0x1000` | `0x7ff716195000` | `0x5000` | `CONTENTS, ALLOC, LOAD, READONLY, DATA` |
| `.pdata` | `0x1000` | `0x7ff716196000` | `0x6000` | `CONTENTS, ALLOC, LOAD, READONLY, DATA` |
| `.xdata` | `0x1000` | `0x7ff716197000` | `0x7000` | `CONTENTS, ALLOC, LOAD, READONLY, DATA` |
| `.bss` | `0x1000` | `0x7ff716198000` | `0x8000` | `CONTENTS, ALLOC` |
| `.idata` | `0x1000` | `0x7ff716199000` | `0x9000` | `CONTENTS, ALLOC, LOAD, DATA` |
| `.CRT` | `0x1000` | `0x7ff71619a000` | `0xa000` | `CONTENTS, ALLOC, LOAD, DATA` |
| `.tls` | `0x1000` | `0x7ff71619b000` | `0xb000` | `CONTENTS, ALLOC, LOAD, DATA` |
| `.reloc` | `0x1000` | `0x7ff71619c000` | `0xc000` | `CONTENTS, LOAD, READONLY, DATA` |

**Lưu ý quan trọng về offset:** Vì Volatility 3 dump ảnh tiến trình đã được ánh xạ theo `VirtualAddress` (`VMA - ImageBase == File off` trên mọi section, kể cả `.bss` có `RVA = File off = 0x8000`), mọi địa chỉ ảo trong disassembly đều chuyển thẳng sang file offset bằng công thức:

```text
File Offset = Virtual Address - 0x7ff716190000
```

Các chuỗi đáng chú ý trong `.rdata` (`0x7ff716195000`) và `.data` (`0x7ff716194000`):
- `0x7ff716194000` (`.data`, 95 ký tự):
  `0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~ `
- `0x7ff716195000` (`.rdata`): `".exe"`
- `0x7ff716195005` (`.rdata`): `"."`
- `0x7ff716195008` (`.rdata`): `"Your files had been encrypted by Bocchi! The only way to get your files back is to cry :))"`

Các API/CRT quan trọng trong `.idata`:
- `api-ms-win-crt-time-l1-1-0.dll`: `_time64` (`0x7ff7161995d0`)
- `api-ms-win-crt-utility-l1-1-0.dll`: `srand` (`0x7ff7161995f0`), `rand` (`0x7ff7161995e8`)
- `api-ms-win-crt-filesystem-l1-1-0.dll`: `_findfirst64`, `_findnext64`, `_findclose`, `_stat64` (`0x7ff716199410`)
- `api-ms-win-crt-stdio-l1-1-0.dll`: `fopen`, `fseek`, `ftell`, `rewind`, `fread`, `fwrite`, `fclose`, `puts`, `getchar`
- `api-ms-win-crt-string-l1-1-0.dll`: `strcmp` (`0x7ff716199588`)
- `api-ms-win-crt-private-l1-1-0.dll`: `strrchr` (`0x7ff716199468`)
- `api-ms-win-crt-heap-l1-1-0.dll`: `malloc` (`0x7ff716199438`), `free` (`0x7ff716199430`)

> **[CHỤP ẢNH #1c-4]:** Cửa sổ PowerShell hiển thị output `objdump -h` (thấy rõ bảng section với `.bss` tại `VMA 00007ff716198000`, `File off 00008000`) và các import `_time64`, `srand`, `rand`, `fopen`, `fread`, `fwrite`, `getchar`.

---

### Bước 5: Dịch ngược logic chương trình `bocchi.exe`

*(Lưu ý: theo báo cáo mẫu `Mau_bao_cao.docx`, các hàm RC4 KSA `0x7ff716191460`, PRGA `0x7ff7161915a0`, `encrypt_file` `0x7ff716191600` đã được nhận diện sơ bộ; dưới đây bổ sung và kiểm chứng đầy đủ cả hàm `main` tại `0x7ff716193210` cùng toàn bộ thunk IAT và kiểm chứng chéo S-box/seed.)*

#### 5.1. Hàm `main()` — `0x7ff716193210`

Dùng `objdump`:

```powershell
objdump -d -M intel --start-address=0x7ff716193210 --stop-address=0x7ff716193314 .\out_1c\5772.bocchi.exe.0x7ff716190000.dmp
```

Luồng thực thi chính:
1. Gọi `srand((unsigned int)_time64(NULL))` (`0x7ff716193231` → `0x7ff716193239`).
2. Vòng lặp `0x7ff716193240..0x7ff716193274`: sinh **16 bytes khóa ngẫu nhiên** lưu vào **`.bss:0x7ff716198050`** bằng `charset[rand() % 95]` (phép chia lấy dư cho `0x5f = 95` được GCC tối ưu bằng nhân nghịch đảo `0xffffffffac769185`), với `charset` ở `.data:0x7ff716194000`.
3. Mở thư mục hiện tại `"."` (`0x7ff716195005`) bằng `opendir` (`0x7ff7161927f0`), duyệt từng entry bằng `readdir` (`0x7ff716192960`).
4. Với mỗi entry:
   - Gọi `_stat64` (`0x7ff716199410`), kiểm tra `(st_mode & 0xf000) == 0x8000` (chỉ xử lý regular file).
   - Gọi hàm kiểm tra phần mở rộng `0x7ff7161916f0` (`strrchr(name, '.')`, sau đó `strcmp(ext, ".exe") != 0`) để bỏ qua file không có đuôi hoặc file `.exe`.
   - Gọi `encrypt_file(name)` (`0x7ff716191600`).
5. Đóng thư mục (`0x7ff716192b40`), in thông báo `"Your files had been encrypted by Bocchi! The only way to get your files back is to cry :))"` bằng `puts` (`0x7ff716193090`), sau đó **chờ người dùng bấm phím qua `getchar()` (`0x7ff716193088`)**.

Chính lệnh `getchar()` này giữ cho tiến trình `bocchi.exe` (PID `5772`) vẫn nằm trong bộ nhớ khi `DumpIt.exe` chụp RAM.

#### 5.2. Hàm RC4 KSA (`rc4_ksa`) — `0x7ff716191460`

```powershell
objdump -d -M intel --start-address=0x7ff716191460 --stop-address=0x7ff716191594 .\out_1c\5772.bocchi.exe.0x7ff716190000.dmp
```

- `0x7ff716191479..0x7ff716191531`: GCC vector hóa (SSE2) vòng lặp khởi tạo mảng `S[i] = i` với `i = 0..255` tại **`.bss:0x7ff7161980a0`** (`0x100` bytes).
- `0x7ff716191533..0x7ff716191578`:
  - `r11 = 0x7ff716198050` (con trỏ tới **key 16 bytes**).
  - `and eax, 0xf` tương đương `i % 16`.
  - Vòng lặp `rdx` từ `0` đến `0x100`: tính `j = (j + S[i] + key[i % 16]) & 0xff`, hoán đổi `S[i]` ↔ `S[j]`. Đây chính là thuật toán **RC4 KSA** chuẩn với độ dài khóa `16`.

#### 5.3. Hàm RC4 PRGA & XOR (`rc4_prga_xor`) — `0x7ff7161915a0`

```powershell
objdump -d -M intel --start-address=0x7ff7161915a0 --stop-address=0x7ff7161915fb .\out_1c\5772.bocchi.exe.0x7ff716190000.dmp
```

Vòng lặp `0x7ff7161915b8..0x7ff7161915f6` thao tác trực tiếp trên mảng `S` tại `.bss:0x7ff7161980a0` (`r8`):
- `i = (i + 1) & 0xff` (`dl = r11 + 1`)
- `j = (j + S[i]) & 0xff` (`movzx ebx, r9b` — dù `movsx` sign-extend `S[i]` ở `0x7ff7161915c3`, chỉ 8 bit thấp được giữ lại nên hoàn toàn tương đương phép cộng modulo `256` chuẩn)
- Hoán đổi `S[i]` ↔ `S[j]`
- `keystream = S[(S[i] + S[j]) & 0xff]`
- `data[k] ^= keystream` (`xor BYTE PTR [rcx], al` tại `0x7ff7161915ed`)
- Dừng khi gặp byte `0x00` (`cmp BYTE PTR [rcx], 0x0; jne 0x7ff7161915b8` — xem như chuỗi C).

#### 5.4. Hàm mã hóa tệp (`encrypt_file`) — `0x7ff716191600`

```powershell
objdump -d -M intel --start-address=0x7ff716191600 --stop-address=0x7ff7161916ee .\out_1c\5772.bocchi.exe.0x7ff716190000.dmp
```

Các lệnh gọi chính (đã ánh xạ chính xác qua thunk `0x7ff716193058..0x7ff716193168`):
1. `0x7ff71619160b`: gọi `rc4_ksa()` (`0x7ff716191460`) khởi tạo lại bảng `S`.
2. `0x7ff716191610..0x7ff71619162d`: ghi `"rb"` vào `.bss:0x7ff716198043`, gọi `fopen(path, "rb")` (`0x7ff716193060`).
3. `0x7ff716191649..0x7ff71619165b`: `fseek(fp, 0, SEEK_END)`, `size = ftell(fp)`, `rewind(fp)`.
4. `0x7ff716191666..0x7ff716191687`: `buf = malloc(size + 1)`, `n = fread(buf, 1, size, fp)`, `fclose(fp)`.
5. `0x7ff71619168f`: gọi `rc4_prga_xor(buf)` (`0x7ff7161915a0`) để mã hóa tại chỗ.
6. `0x7ff716191694..0x7ff7161916df`: ghi `"wb"` vào `.bss:0x7ff716198040`, gọi `fopen(path, "wb")`, `fwrite(buf, 1, n, fp)`, `fclose(fp)`, `free(buf)`.

> **[CHỤP ẢNH #1c-5]:** Cửa sổ PowerShell hiển thị disassembly của `rc4_ksa` (`0x7ff716191533..0x7ff716191578`), `rc4_prga_xor` (`0x7ff7161915a0..0x7ff7161915f8`) và `encrypt_file` (`0x7ff716191600..0x7ff7161916e4`), thấy rõ địa chỉ khóa `0x7ff716198050`, S-box `0x7ff7161980a0` và lệnh `xor BYTE PTR [rcx], al`.

> **[CHỤP ẢNH #1c-6]:** Cửa sổ PowerShell hiển thị disassembly hàm `main()` (`0x7ff716193210..0x7ff716193313`), thấy rõ lời gọi `_time64`/`srand`/`rand`, hằng `0x5f` (95), chuỗi `"."`, lời gọi `encrypt_file` (`0x7ff716191600`), `puts` và `getchar()`.

---

### Bước 6: Phục hồi khóa RC4 từ `.bss` và kiểm chứng chéo

Đọc `16` bytes tại `.bss:0x7ff716198050` (file offset `0x7ff716198050 - 0x7ff716190000 = 0x8050`) trong `5772.bocchi.exe.0x7ff716190000.dmp`:

- **Key (hex):** `26615b31754d665131797b733e6a5167`
- **Key (ASCII):** `&a[1uMfQ1y{s>jQg`

Ngoài ra, ngay bên cạnh khóa trong `.bss` ta còn quan sát được đúng 2 chuỗi mode mở file `"wb\x00rb\x00"` tại offset `0x8040..0x8045` và mảng `S-box` 256 bytes tại offset `0x80a0..0x819f` (khớp đúng với `encrypt_file`).

**Kiểm chứng chéo độc lập với `srand(time)`:**
Theo `windows.pstree`, `bocchi.exe` (PID `5772`) khởi chạy lúc **`2024-03-23T04:27:23+00:00`** (Unix timestamp **`1711168043`**). Gọi `ucrtbase.srand(1711168043)` và lấy 16 ký tự `charset[ucrtbase.rand() % 95]` cho ra **trùng khớp tuyệt đối** khóa `&a[1uMfQ1y{s>jQg` (`delta = 0` giây).

*(Lưu ý: ngay cả khi người làm bài không lấy khóa trực tiếp từ `.bss`, việc duyệt `srand(ts)` quanh `CreateTime` của tiến trình cũng khôi phục được chính xác 100% cùng một khóa.)*

> **[CHỤP ẢNH #1c-7]:** Cửa sổ PowerShell hiển thị lệnh đọc 16 bytes tại offset `0x8050` của `5772.bocchi.exe.0x7ff716190000.dmp` ra `26615b31754d665131797b733e6a5167` (`&a[1uMfQ1y{s>jQg`).

---

### Bước 7: Script Python giải mã `flag.txt` và xác minh kết quả

Do RC4 là thuật toán mã hóa dòng đối xứng (`plaintext = ciphertext ^ keystream`), ta chạy lại đúng `rc4_ksa(key)` và `rc4_prga_xor(S, ciphertext)` trên 38 bytes khác `0x00` của `flag.txt.dat`, đồng thời đối chiếu mảng `S` sau khi giải mã 38 bytes với 256 bytes `S-box` đang nằm tại `.bss:0x80a0..0x81a0`.

#### Script `decrypt_1c.py` (đã kiểm chứng chạy thực tế)

```python
import pathlib


def rc4_ksa(key: bytes) -> list[int]:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    return s


def rc4_prga_xor(s: list[int], data: bytes) -> tuple[bytes, list[int]]:
    s = list(s)
    i = 0
    j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        keystream_byte = s[(s[i] + s[j]) & 0xFF]
        out.append(byte ^ keystream_byte)
    return bytes(out), s


def main() -> None:
    bin_path = pathlib.Path(r"Mem-For\out_1c\5772.bocchi.exe.0x7ff716190000.dmp")
    flag_path = pathlib.Path(
        r"Mem-For\out_1c\file.0xe60737d9aa80.0xe6074026b050.DataSectionObject.flag.txt.dat"
    )

    pe_dump = bin_path.read_bytes()
    flag_page = flag_path.read_bytes()

    # PE dump is mapped by Virtual Address (ImageBase = 0x7ff716190000, .bss VA = Raw = 0x8000)
    # Key at .bss:0x7ff716198050 -> file offset 0x8050 (16 bytes)
    # S-box at .bss:0x7ff7161980a0 -> file offset 0x80a0 (256 bytes)
    key = pe_dump[0x8050:0x8060]
    sbox_dump = list(pe_dump[0x80A0:0x81A0])

    # DataSectionObject page is padded to 4096 bytes with trailing 0x00
    ciphertext = flag_page.rstrip(b"\x00")

    s_init = rc4_ksa(key)
    plaintext, s_after = rc4_prga_xor(s_init, ciphertext)

    print(f"Key (hex)        : {key.hex()}")
    print(f"Key (ASCII)      : {key.decode('ascii')}")
    print(f"Ciphertext len   : {len(ciphertext)} bytes")
    print(f"Ciphertext (hex) : {ciphertext.hex()}")
    matches = sum(a == b for a, b in zip(s_after, sbox_dump))
    print(f"S-box match      : {s_after == sbox_dump} ({matches}/256)")
    print(f"Plaintext (repr) : {plaintext!r}")
    print(f"Flag             : {plaintext.decode('utf-8').strip()}")


if __name__ == "__main__":
    main()
```

#### Kết quả chạy thực tế

```text
Key (hex)        : 26615b31754d665131797b733e6a5167
Key (ASCII)      : &a[1uMfQ1y{s>jQg
Ciphertext len   : 38 bytes
Ciphertext (hex) : 90b26a9d301255f2eb24c1ebea23c41431a6e01027a3fb72024778177c0e649035aa8b9ebd03
S-box match      : True (256/256)
Plaintext (repr) : b'flag{b1_m4t_c0n_l0c_b0cch1_th3_r0ck!}\n'
Flag             : flag{b1_m4t_c0n_l0c_b0cch1_th3_r0ck!}
```

Mảng trạng thái `S-box` sau khi chạy PRGA đúng `38` bước trùng khớp **`256/256`** bytes với vùng nhớ `.bss:0x7ff7161980a0` của tiến trình `bocchi.exe` — xác nhận chắc chắn không có bất kỳ biến thể RC4 nào khác, khóa hoàn toàn chính xác, và `flag.txt` chính là tệp 38 bytes cuối cùng được `encrypt_file()` xử lý.

> **[CHỤP ẢNH #1c-8]:** Cửa sổ PowerShell hiển thị lệnh chạy `python decrypt_1c.py` và toàn bộ output gồm `Key`, `Ciphertext`, `S-box match : True (256/256)` và `Flag : flag{b1_m4t_c0n_l0c_b0cch1_th3_r0ck!}`.

---

## 4. Kết luận

- **Tiến trình mã hóa:** `bocchi.exe` (PID `5772`, `C:\Users\hitori1403\Desktop\bocchi.exe`, chạy lúc `2024-03-23 04:27:23 UTC`)
- **Thuật toán:** RC4 chuẩn (KSA `0x7ff716191460`, PRGA+XOR `0x7ff7161915a0`, dừng tại byte `0x00`)
- **Khóa RC4 (16 bytes):** `&a[1uMfQ1y{s>jQg` (`26615b31754d665131797b733e6a5167`), nằm tại `.bss:0x7ff716198050` (file offset `0x8050`), đồng thời tái tạo chính xác bằng `ucrtbase.srand(1711168043)` + `rand() % 95`
- **Tệp bị mã hóa:** `C:\Users\hitori1403\Desktop\flag.txt` (`FILE_OBJECT` `0xe60737d9aa80`, `38` bytes dữ liệu)
- **Kiểm chứng S-box:** Trùng `256/256` bytes với `.bss:0x7ff7161980a0`
- **Flag:** **`flag{b1_m4t_c0n_l0c_b0cch1_th3_r0ck!}`**

---

## 5. Checklist ảnh chụp màn hình cho báo cáo

- [ ] **#1c-1:** `zstd -l` / `zstd -d` và kích thước `DESKTOP-EU7F662-20240323-042734.dmp` (`2,146,934,784` bytes)
- [ ] **#1c-2:** `vol3 ... windows.pstree` thấy `bocchi.exe` (PID `5772`) và `DumpIt.exe` (PID `4372`)
- [ ] **#1c-3:** `windows.pslist --pid 5772 --dump`, kết quả lọc `filescan_1c.txt` (`0xe60737d9aa80`) và thư mục `out_1c\`
- [ ] **#1c-4:** `objdump -h` (section table, `.bss` tại `0x8000`) và các import của `bocchi.exe`
- [ ] **#1c-5:** Disassembly `rc4_ksa`, `rc4_prga_xor`, `encrypt_file` (`0x7ff716191460..0x7ff7161916e4`)
- [ ] **#1c-6:** Disassembly `main()` (`0x7ff716193210..0x7ff716193313`)
- [ ] **#1c-7:** Đọc 16 bytes khóa tại offset `0x8050` (`&a[1uMfQ1y{s>jQg`)
- [ ] **#1c-8:** Chạy `decrypt_1c.py` hiển thị `S-box match : True (256/256)` và `flag{b1_m4t_c0n_l0c_b0cch1_th3_r0ck!}`
