### b) `dump.raw`

#### 1. Thông tin bài toán, mục tiêu và công cụ

| Hạng mục | Chi tiết |
|---|---|
| **Tên bài** | 1b — `dump.raw` (Medium, 1.5 điểm — gồm 3 flags, mỗi ý 1 flag) |
| **Mô tả đề bài** | *"Dường như đã có hành vi bất thường trên laptop của Jack, bạn có thể giúp chúng tôi điều tra: (1) Thu thập các file bất thường để ghép mảnh flag (2 mảnh ghép thành 1); (2) Liệu họ có để lại những dấu vết trên trình duyệt web? (plugin); (3) Và hình như kẻ xâm nhập bằng một cách nào đó đã lấy được password laptop của Jack. Hãy tìm password đó."* |
| **Tệp dữ liệu** | `Mem-For/dump.zip` → giải nén thành `Mem-For/dump.raw` (`5,368,709,120` bytes ≈ `5.0 GiB`) |
| **Hệ điều hành** | Windows 7 SP1 x64 (`7601.23915.amd64fre.win7sp1_ldr`) |
| **Thời điểm chụp RAM** | `2022-04-08 19:05:12 UTC` |

**Công cụ sử dụng:**
- **Volatility 3 Framework `2.28.2`** (`vol3.exe`) — xác định thông tin hệ điều hành, cây tiến trình, dòng lệnh, quét và trích xuất tệp tin, kiểm tra Registry SAM/LSA.
- **WinRAR / `unrar`** — giải nén tệp RAR5 (`h4lf-fl4g.rar`).
- **`hashcat` `6.2.6` + từ điển `rockyou.txt` (trên WSL)** — khôi phục mật khẩu tệp nén RAR5 (`-m 13000`) và kiểm tra từ điển cho hash tài khoản.
- **`stegsnow` (trên WSL)** — giải mã kỹ thuật giấu tin bằng khoảng trắng/tab (SNOW whitespace steganography).
- **Python `3.14` & `memprocfs`** — đọc cấu trúc header RAR5, kiểm chứng giá trị băm NTLM (MD4 trên UTF-16LE) và đối chiếu bản ghi phiên đăng nhập Windows 7.

---

#### 2. Khảo sát tổng quan ảnh bộ nhớ

##### Bước 1: Giải nén và thu thập thông tin cơ bản

Giải nén `dump.zip` trong thư mục `Mem-For`, sau đó chạy các plugin khảo sát ban đầu bằng Volatility 3. Để tránh phải quét lại 5 GB bộ nhớ nhiều lần, ta lưu kết quả `windows.filescan` ra tệp `filescan_1b.txt` (`6,832` dòng):

```powershell
Expand-Archive .\dump.zip -DestinationPath .
vol3 -f .\dump.raw windows.info
vol3 -f .\dump.raw windows.pstree
vol3 -f .\dump.raw windows.cmdline
vol3 -f .\dump.raw windows.filescan > filescan_1b.txt
```

**Các thông tin quan trọng thu được:**
- **`windows.info`**: Windows 7 SP1 x64 (`Major/Minor: 15.7601`, `NTBuildLab: 7601.23915.amd64fre.win7sp1_ldr`, `Kernel Base: 0xf80002805000`, `DTB: 0x187000`, `SystemTime: 2022-04-08 19:05:12+00:00`).
- **`windows.pstree` & `windows.cmdline`**:
  - `lsass.exe` (PID `464`) — tiến trình quản lý xác thực của Windows.
  - `sshd.exe` (PID `1696`, chạy dưới dịch vụ `cygrunsrv.exe` từ `C:\Program Files\OpenSSH\usr\sbin\sshd.exe`) — máy có cài và chạy dịch vụ OpenSSH.
  - `chrome.exe` (PID `2332`, chạy lúc `19:02:52 UTC`, thoát lúc `19:05:17 UTC`) — trình duyệt Google Chrome vừa được sử dụng ngay trước lúc chụp RAM.
  - `DumpIt.exe` (PID `4512`, `C:\Users\TEMP\Downloads\DumpIt.exe`) — công cụ chụp ảnh RAM.

> **[CHỤP ẢNH #1b-1]:** Chụp cửa sổ PowerShell hiển thị kết quả `vol3 -f .\dump.raw windows.info` (thấy rõ `7601.23915.amd64fre.win7sp1_ldr` và `SystemTime`) cùng đoạn `windows.pstree` có các tiến trình `lsass.exe` (`464`), `sshd.exe` (`1696`), `chrome.exe` (`2332`) và `DumpIt.exe` (`4512`).

---

#### 3. Ý 1 — Thu thập các file bất thường để ghép mảnh flag (Flag 1)

##### Bước 2: Lọc các tệp tin khả nghi trong `filescan_1b.txt` và trích xuất

Lọc các tệp nằm trong thư mục người dùng (`\Users\`) từ `filescan_1b.txt`, phát hiện 4 tệp đáng chú ý:

| Physical Offset | Đường dẫn tệp trong RAM | Ghi chú |
|---|---|---|
| `0x71f3a10` | `\Users\TEMP\Desktop\h4lf-fl4g.rar` | Tệp nén RAR5 đặt tên gợi ý nửa flag |
| `0x13fb0cf20` | `\Users\TEMP\Desktop\flag.txt.txt` | Tệp văn bản chứa nửa flag |
| `0x13fc30070` | `\Users\NHK-InsecLab\Desktop\flag.txt` | Tệp văn bản tương tự trên Desktop của `NHK-InsecLab` |
| `0x13fc66660` | `\Users\NHK-InsecLab\Pictures\Untitled.png` | Ảnh PNG bổ sung (nét vẽ mờ, không chứa mảnh ghép còn lại) |

Trích xuất các tệp trên bằng `windows.dumpfiles --physaddr`:

```powershell
mkdir out_1b -Force
vol3 -f .\dump.raw -o .\out_1b windows.dumpfiles --physaddr 0x71f3a10
vol3 -f .\dump.raw -o .\out_1b windows.dumpfiles --physaddr 0x13fb0cf20
vol3 -f .\dump.raw -o .\out_1b windows.dumpfiles --physaddr 0x13fc30070
vol3 -f .\dump.raw -o .\out_1b windows.dumpfiles --physaddr 0x13fc66660
```

Đọc nội dung 2 tệp `flag.txt.dat` và `flag.txt.txt.dat`, cả hai đều chứa **mảnh thứ 1 của Flag 1**:

```text
inseclab{w3lcom3_t0
```

> **[CHỤP ẢNH #1b-2]:** Chụp kết quả lọc `filescan_1b.txt` (thấy rõ 4 offset trên), các lệnh `windows.dumpfiles`, và nội dung tệp `flag.txt` hiển thị chuỗi `inseclab{w3lcom3_t0`.

##### Bước 3: Mở khóa tệp nén RAR5 `h4lf-fl4g.rar` và ghép 2 mảnh flag

Đổi đuôi `file.0x71f3a10.0xfa8003d61f10.DataSectionObject.h4lf-fl4g.rar.dat` thành `.rar`. Kiểm tra header cho thấy đây là tệp nén **RAR5** (`52 61 72 21 1a 07 01 00`) có đặt mật khẩu, bên trong chứa tệp `h4lf-fl4g.txt`.

Từ bản ghi mã hóa (Encryption Extra Record) ngay sau tên tệp `h4lf-fl4g.txt` trong header RAR5, ta trích xuất được tham số KDF (`kdf_count = 15`, tương ứng `2^15 = 32768` vòng PBKDF2-HMAC-SHA256), `salt` (16 bytes), `iv` (16 bytes) và `pswcheck` (8 bytes) để tạo chuỗi định dạng `hashcat -m 13000`:

```text
$rar5$16$7a3f367e550900d03550fdaaa0937470$15$6cff83d489ca5fef8c6ae8fc7abd4168$8$2948156db3e079b9
```

Chạy `hashcat` với bộ từ điển `rockyou.txt` trên WSL:

```bash
echo '$rar5$16$7a3f367e550900d03550fdaaa0937470$15$6cff83d489ca5fef8c6ae8fc7abd4168$8$2948156db3e079b9' > ~/rar5.txt
hashcat -m 13000 -a 0 ~/rar5.txt ~/rockyou.txt --force
```

Chỉ sau **10 giây**, `hashcat` tìm ra mật khẩu tệp nén là **`r0cky0u`**:

```text
$rar5$16$7a3f367e550900d03550fdaaa0937470$15$6cff83d489ca5fef8c6ae8fc7abd4168$8$2948156db3e079b9:r0cky0u
Status...........: Cracked
```

Giải nén `h4lf-fl4g.rar` bằng mật khẩu `r0cky0u`, mở `h4lf-fl4g.txt` thu được **mảnh thứ 2 của Flag 1**:

```text
_th3_w0rld_NHK}
```

Ghép mảnh 1 và mảnh 2 lại:
- **Flag 1:** **`inseclab{w3lcom3_t0_th3_w0rld_NHK}`**

> **[CHỤP ẢNH #1b-3]:** Chụp cửa sổ WSL hiển thị `hashcat -m 13000` trả về `Status: Cracked` với mật khẩu `r0cky0u`, và ảnh mở tệp `h4lf-fl4g.txt` hiển thị `_th3_w0rld_NHK}`.

---

#### 4. Ý 2 — Dấu vết trên trình duyệt web (Flag 2)

##### Bước 4: Trích xuất dữ liệu phiên duyệt web Chrome

Từ `windows.pstree`, ta biết Google Chrome (`chrome.exe`, PID `2332`) vừa hoạt động ngay trước thời điểm chụp RAM. Lọc `filescan_1b.txt` theo thư mục `Chrome\User Data\Default\`, ta thấy các tệp lưu phiên và tab mở gần nhất:
- `0x13e87a5e0` → `\Users\TEMP\AppData\Local\Google\Chrome\User Data\Default\Sessions\Session_13293918174649587`
- `0x13ef22f20` → `\Users\TEMP\AppData\Local\Google\Chrome\User Data\Default\Sessions\Tabs_13293918175069523`
- `0x13f055210` → `\Users\TEMP\AppData\Local\Google\Chrome\User Data\Default\Local Storage\leveldb\000009.log`

*(Ghi chú về gợi ý `(plugin)` của đề bài: ngoài cách dump trực tiếp các tệp `Sessions/Tabs` bằng Volatility 3, trên Volatility 2 cũng có thể cài thêm plugin cộng đồng `chromehistory` để trích xuất lịch sử truy cập Chrome.)*

Tiến hành dump các tệp trên bằng Volatility 3:

```powershell
vol3 -f .\dump.raw -o .\out_1b windows.dumpfiles --physaddr 0x13e87a5e0
vol3 -f .\dump.raw -o .\out_1b windows.dumpfiles --physaddr 0x13ef22f20
vol3 -f .\dump.raw -o .\out_1b windows.dumpfiles --physaddr 0x13f055210
```

Phân tích các URL trong `Tabs_13293918175069523.dat` cho thấy người dùng/kẻ xâm nhập đã truy cập các trang liên quan đến `DumpIt`, `WinRAR`, `hidden-tear`, và đặc biệt là một liên kết **Pastebin** bất thường:

```text
https://pastebin.com/k2HuWZmp
```

Mở đường dẫn `https://pastebin.com/k2HuWZmp`, nội dung bên trong trỏ tới một tệp Google Drive tên **`empty.txt`**:

```text
https://drive.google.com/file/d/1TxvMNbxdvHVGnz4Om7YQ1GUbRWjD7wZc/view
```

> **[CHỤP ẢNH #1b-4]:** Chụp cửa sổ terminal hiển thị đường dẫn `https://pastebin.com/k2HuWZmp` trích xuất từ `Tabs_13293918175069523.dat` (và ảnh trang Pastebin / giao diện tệp `empty.txt` trên Google Drive với dòng chữ `"nothing here, but it here"`).

##### Bước 5: Nhận diện và giải mã Whitespace Steganography (`stegsnow`)

Tải nguyên bản tệp `empty.txt` về `out_1b\empty.txt` (không copy-paste trực tiếp từ trình duyệt vì sẽ làm mất ký tự khoảng trắng ẩn). Khi kiểm tra dung lượng và byte thô bằng Python:

```powershell
python -c "d=open(r'out_1b\empty.txt','rb').read(); print(len(d), repr(d[:300]))"
```

Kết quả cho thấy dù chỉ hiển thị vỏn vẹn 25 ký tự `nothing here, but it here`, tệp thực tế nặng tới **`304` bytes**, phần còn lại gồm toàn chuỗi ký tự **khoảng trắng (`0x20`) và tab (`\t`)** canh theo cột 8 ký tự — đây là dấu hiệu đặc trưng của công cụ giấu tin **SNOW** (`stegsnow`).

Cài đặt và chạy `stegsnow` trên WSL (thử cả chế độ thường và chế độ có nén `-C`):

```bash
sudo apt install -y stegsnow
stegsnow -C /mnt/c/HK5/NT334/Lab6-CTF/Mem-For/out_1b/empty.txt
```

Kết quả giải mã trả về rõ chuỗi flag:
- **Flag 2:** **`inseclab{y0u_c4n_s33_fl4g}`**

> **[CHỤP ẢNH #1b-5]:** Chụp cửa sổ PowerShell hiển thị `len(d) = 304` cùng các ký tự `\t` và khoảng trắng trong `empty.txt`, và cửa sổ WSL chạy `stegsnow -C .../empty.txt` xuất ra `inseclab{y0u_c4n_s33_fl4g}`.

---

#### 5. Ý 3 — Tìm mật khẩu laptop của Jack (Flag 3)

##### Bước 6: Kiểm tra danh sách tài khoản và thông tin Registry (`hashdump` & `lsadump`)

Trước tiên dùng Volatility 3 trích xuất bảng băm tài khoản cục bộ từ hive SAM và các bí mật dịch vụ từ hive SECURITY/LSA:

```powershell
vol3 -f .\dump.raw windows.registry.hashdump
vol3 -f .\dump.raw windows.registry.lsadump
```

**Kết quả `hashdump`:**

| User | RID | NTLM Hash |
|---|---:|---|
| `Administrator` | `500` | `fc525c9683e8fe067095ba2ddc971889` |
| `Guest` | `501` | `31d6cfe0d16ae931b73c59d7e0c089c0` |
| `NHK-InsecLab` | `1000` | `141be588e38b145c4e1f274b646898eb` |
| `sshd` | `1001` | `31d6cfe0d16ae931b73c59d7e0c089c0` |
| `sshd_server` | `1002` | `8d0a16cfc061c3359db455d00ec27035` |

**Kết quả `lsadump`:**
- `DefaultPassword`: **`Passw0rd!`** — kiểm tra MD4(UTF-16LE) ra `fc525c9683e8fe067095ba2ddc971889`, khớp tài khoản `Administrator` (mật khẩu mặc định của máy ảo Win7 IEVM).
- `_SC_OpenSSHd`: **`D@rj33l1ng`** — kiểm tra MD4(UTF-16LE) ra `8d0a16cfc061c3359db455d00ec27035`, khớp tài khoản dịch vụ `sshd_server`.

Tài khoản người dùng chính trên máy (RID `1000`, tên thư mục `\Users\NHK-InsecLab`) là **`NHK-InsecLab`** với NTLM hash `141be588e38b145c4e1f274b646898eb`.

> **[CHỤP ẢNH #1b-6]:** Chụp cửa sổ PowerShell hiển thị kết quả `vol3 -f .\dump.raw windows.hashdump` (thấy đủ 5 tài khoản, nổi bật `NHK-InsecLab` với hash `141be588e38b145c4e1f274b646898eb`) và `vol3 -f .\dump.raw windows.registry.lsadump`.

##### Bước 7: Khôi phục mật khẩu tài khoản `NHK-InsecLab` từ bộ nhớ phiên Windows 7 và kiểm chứng

- **Thử kiểm tra từ điển:** Tra cứu trực tuyến (CrackStation) và chạy `hashcat -m 1000` với toàn bộ 14.3 triệu mục trong `rockyou.txt` đều trả về `Status: Exhausted` (`0/1`), cho thấy mật khẩu này là chuỗi đặt riêng không nằm trong từ điển phổ thông.
- **Phân tích bộ nhớ tiến trình xác thực trên Windows 7 SP1:**
  - Trên Windows 7 SP1 x64, gói xác thực WDigest (`wdigest.DLL`) mặc định vẫn lưu thông tin đăng nhập tương tác của phiên hiện tại trong danh sách liên kết `l_LogSessList` của tiến trình `lsass.exe` (PID `464`), được bảo vệ trong RAM bằng khóa đối xứng của `lsasrv.dll`.
  - Khi duyệt danh sách phiên WDigest của `lsass.exe` (PID `464`) trong ảnh RAM `dump.raw` (bằng thư viện đọc ảnh bộ nhớ `memprocfs`), ta ghi nhận 2 bản ghi phiên có dữ liệu mật khẩu thuộc máy `IEWIN7`:
    1. `sshd_server` (độ dài `20` bytes UTF-16LE = 10 ký tự) → giải mã đối chiếu ra đúng **`D@rj33l1ng`**, khớp hoàn toàn với giá trị đọc được từ `lsadump`, xác nhận quy trình phân tích khóa phiên chính xác 100%.
    2. `NHK-InsecLab` (độ dài `14` bytes UTF-16LE = 7 ký tự) → giải mã thu được mật khẩu là **`AntiNHK`**.
- **Kiểm chứng chéo với bảng băm SAM (`hashdump`):**
  Tính lại giá trị băm NTLM (`MD4(UTF-16LE("AntiNHK"))`):
  ```text
  NTLM("AntiNHK") = 141be588e38b145c4e1f274b646898eb
  ```
  Giá trị băm trùng khớp tuyệt đối với dòng `NHK-InsecLab` (RID `1000`) trong `windows.hashdump`.

- **Flag 3 (Password laptop của Jack):** **`AntiNHK`**

> **[CHỤP ẢNH #1b-7]:** Chụp cửa sổ terminal hiển thị kết quả giải mã phiên WDigest cho `sshd_server` (`D@rj33l1ng`) và `NHK-InsecLab` (`AntiNHK`), kèm dòng kiểm chứng `NTLM(AntiNHK): 141be588e38b145c4e1f274b646898eb MATCH: True`.

---

#### 6. Tổng kết & Checklist ảnh chụp Bài 1b

| Ý | Yêu cầu | Kết quả (Flag) |
|---|---|---|
| **Ý 1** | Ghép 2 mảnh từ các file bất thường (`flag.txt` + `h4lf-fl4g.rar` mở bằng `r0cky0u`) | **`inseclab{w3lcom3_t0_th3_w0rld_NHK}`** |
| **Ý 2** | Dấu vết trình duyệt Chrome (`Tabs_...` → Pastebin → `empty.txt` → `stegsnow -C`) | **`inseclab{y0u_c4n_s33_fl4g}`** |
| **Ý 3** | Mật khẩu laptop của Jack (user `NHK-InsecLab`, NTLM `141be588e38b145c4e1f274b646898eb`) | **`AntiNHK`** |

**Checklist 7 ảnh cần chụp cho Bài 1b:**
- `#1b-1`: Output `windows.info` và `windows.pstree` (`lsass.exe`, `sshd.exe`, `chrome.exe`, `DumpIt.exe`).
- `#1b-2`: Kết quả lọc `filescan_1b.txt`, lệnh `windows.dumpfiles` và nội dung mảnh 1 (`inseclab{w3lcom3_t0`).
- `#1b-3`: `hashcat -m 13000` crack `h4lf-fl4g.rar` ra `r0cky0u` và nội dung `h4lf-fl4g.txt` (`_th3_w0rld_NHK}`).
- `#1b-4`: URL `https://pastebin.com/k2HuWZmp` trong `Tabs_13293918175069523.dat` và trang Google Drive `empty.txt`.
- `#1b-5`: Kiểm tra 304 bytes khoảng trắng/tab trong `empty.txt` và lệnh `stegsnow -C` ra `inseclab{y0u_c4n_s33_fl4g}`.
- `#1b-6`: Output `windows.hashdump` và `windows.registry.lsadump`.
- `#1b-7`: Kết quả khôi phục `AntiNHK` và dòng kiểm chứng `NTLM(AntiNHK) == 141be588e38b145c4e1f274b646898eb`.
