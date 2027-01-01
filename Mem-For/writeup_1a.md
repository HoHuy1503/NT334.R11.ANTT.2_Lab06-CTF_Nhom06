### a) `memory.dmp`

#### 1. Thông tin bài toán, mục tiêu và công cụ

| Hạng mục | Chi tiết |
|---|---|
| **Tên bài** | 1a — `memory.dmp` (Medium, 0.5 điểm) |
| **Mô tả đề bài** | *"Có một command chứa thông báo lạ trong bash history, liệu bạn có thể khôi phục thông báo đó? Bạn phải xây dựng volatility và tìm profile."* (Tham khảo: `https://illuad.fr/2020/11/26/writeup-dga-ctf-bwing.html`) |
| **Tệp dữ liệu** | `Mem-For/memory.dmp` |
| **Kích thước** | `2,146,947,166` byte (`0x7ff7d05e`) |
| **SHA-256** | `484f3db868e045ca506340df8d85722855622791c8d234017a79a2a6cf41a8db` |
| **Định dạng ảnh nhớ** | LiME (Linux Memory Extractor, magic `EMiL`, phiên bản `1`) |
| **Mục tiêu** | Dựng symbol table (ISF) đúng với kernel Linux trong ảnh nhớ, trích xuất lịch sử lệnh bash từ RAM và giải mã thông báo ẩn để thu hồi flag. |

**Công cụ sử dụng:**

- **Volatility 3 Framework `2.28.2`** (`vol3.exe`) — phân tích ảnh bộ nhớ Linux (yêu cầu Intermediate Symbol Format / ISF JSON tương ứng đúng bản build kernel).
- **Linux/WSL** (`dpkg-deb`, `xz`) — giải nén gói debug symbol `.ddeb` của Ubuntu và nén tệp JSON ISF.
- **`dwarf2json` phiên bản `0.9.0`** — công cụ chính thức của Volatility Foundation chuyển đổi thông tin gỡ lỗi DWARF và symbol table từ tệp ELF `vmlinux` sang định dạng ISF `6.2.0`.
- **Python `3.14.3`** — kiểm tra cấu trúc LiME, kiểm tra metadata của ISF và giải mã chuỗi Base64.

> **Lưu ý về cấu trúc ảnh nhớ `memory.dmp`:** Tệp được thu thập theo định dạng LiME gồm 3 phân vùng (header 32 byte bắt đầu bằng magic `EMiL`, version `1`):
>
> | Phân vùng | Offset trong tệp | Địa chỉ vật lý (start..end) | Độ dài |
> |---|---|---|---|
> | Segment 0 | `0x0` | `0x1000..0x9dfff` | `0x9d000` |
> | Segment 1 | `0x9d020` | `0x100000..0x7fedfffe` | `0x7fddffff` |
> | Segment 2 | `0x7fe7d03f` | `0x7ff00000..0x7ffffffe` | `0xfffff` |
>
> Kết thúc đúng tại offset `0x7ff7d05e` (`remaining = 0` byte), cho thấy ảnh nhớ nguyên vẹn và không bị cắt cụt.

---

#### 2. Quy trình thực hiện chi tiết

##### Bước 1: Xác định phiên bản kernel bằng `banners.Banners`

Khác với ảnh Windows (Volatility 3 tự tìm GUID của `ntkrnlmp.pdb` trong bộ nhớ rồi khớp/tải symbol), ảnh Linux yêu cầu đúng **kernel banner** để tìm đúng bộ symbol kernel tương ứng. Trước tiên, chạy plugin `banners.Banners` trên `memory.dmp` (plugin này quét lớp vật lý tìm chuỗi bắt đầu bằng `Linux version ` nên chưa cần symbol Linux):

```powershell
vol3 -f .\memory.dmp banners.Banners
```

*(Khi chạy offline với cache chỉ định sẵn, bổ sung `--cache-path <thư_mục_cache> --offline --parallelism off`.)*

**Kết quả thực tế (exit code `0`, `Volatility 3 Framework 2.28.2`):**

```text
Offset	Banner

0x3a52bc88	Linux version 5.13.0-39-generic (buildd@lcy02-amd64-080) (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34) #44~20.04.1-Ubuntu SMP Thu Mar 24 16:43:35 UTC 2022 (Ubuntu 5.13.0-39.44~20.04.1-generic 5.13.19)
0x3d6001e0	Linux version 5.13.0-39-generic (buildd@lcy02-amd64-080) (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34) #44~20.04.1-Ubuntu SMP Thu Mar 24 16:43:35 UTC 2022 (Ubuntu 5.13.0-39.44~20.04.1-generic 5.13.19)
0x3e8e5ad8	Linux version 5.13.0-39-generic (buildd@lcy02-amd64-080) (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34) #44~20.04.1-Ubuntu SMP Thu Mar 24 16:43:35 UTC 2022 (Ubuntu 5.13.0-39.44~20.04.1-generic 5.13.19)9)
0x5a25eb18	Linux version 5.13.0-39-generic (buildd@lcy02-amd64-080) (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34) #44~20.04.1-Ubuntu SMP Thu Mar 24 16:43:35 UTC 2022 (Ubuntu 5.13.0-39.44~20.04.1-generic 5.13.19)9)
0x6e955b58	Linux version 5.13.0-39-generic (buildd@lcy02-amd64-080) (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34) #44~20.04.1-Ubuntu SMP Thu Mar 24 16:43:35 UTC 2022 (Ubuntu 5.13.0-39.44~20.04.1-generic 5.13.19)9)
0x79584b98	Linux version 5.13.0-39-generic (buildd@lcy02-amd64-080) (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34) #44~20.04.1-Ubuntu SMP Thu Mar 24 16:43:35 UTC 2022 (Ubuntu 5.13.0-39.44~20.04.1-generic 5.13.19)9)
0x79d00008	Linux version 5.13.0-39-generic (buildd@lcy02-amd64-080) (gcc (Ubuntu 9.4.0-1ubuntu1~20.04.1) 9.4.0, GNU ld (GNU Binutils for Ubuntu) 2.34) #44~20.04.1-Ubuntu SMP Thu Mar 24 16:43:35 UTC 2022 (Ubuntu 5.13.0-39.44~20.04.1-generic 5.13.19)
```

**Phân tích thông số kernel thu được:**

- Hệ điều hành: **Ubuntu 20.04 LTS** (`#44~20.04.1-Ubuntu`), sử dụng nhánh kernel **HWE 5.13** (`linux-hwe-5.13`).
- Chuỗi phiên bản kernel: `5.13.0-39-generic`.
- Số hiệu build chính xác: **`5.13.0-39.44~20.04.1`** (`SMP Thu Mar 24 16:43:35 UTC 2022`, kiến trúc `amd64`, trình biên dịch `gcc 9.4.0-1ubuntu1~20.04.1`).
- Bản sao ở file offset `0x3a4c8cc8` có tiền tố `MESSAGE=Linux version ...` (nhật ký systemd/journal), còn các bản sao như `0x3e882b18` nằm trực tiếp trong vùng dữ liệu kernel; sự xuất hiện đồng nhất tại cả 7 vị trí khẳng định chắc chắn bản kernel đích là `5.13.0-39.44~20.04.1`.

<img width="1003" height="197" alt="image" src="https://github.com/user-attachments/assets/ef2d3a6b-cf27-4b5a-aaee-ad97e28e0f0c" />


---

##### Bước 2: Tải gói debug symbol (`.ddeb`) và dựng tệp ISF cho Volatility 3

**Vấn đề thực tế với kho `ddebs.ubuntu.com`:** Do kernel HWE 5.13 trên Ubuntu 20.04 đã cũ và hết vòng đời hỗ trợ, kho lưu trữ trực tiếp `ddebs.ubuntu.com` đã gỡ bỏ gói debug symbol tương ứng (trả về lỗi **HTTP 404**). Do đó cần tải gói `.ddeb` của phiên bản `linux-image-unsigned-5.13.0-39-generic-dbgsym` (kiến trúc `amd64`) từ trang lưu trữ bản dựng gốc trên **Launchpad**:

```text
https://launchpad.net/ubuntu/+source/linux-hwe-5.13/5.13.0-39.44~20.04.1
```
<img width="1003" height="178" alt="image" src="https://github.com/user-attachments/assets/0d95dae6-bb5d-40f3-b5e8-39e4e3f76bd4" />

**Cơ chế dựng symbol table (trên Linux/WSL):**

1. Giải nén gói `.ddeb` bằng `dpkg-deb -x` để lấy tệp nhân kernel có thông tin gỡ lỗi DWARF (`usr/lib/debug/boot/vmlinux-5.13.0-39-generic`).
2. Dùng `dwarf2json` đọc cả bảng DWARF (kiểu dữ liệu struct, offset từng trường như `task_struct`, `mm_struct`, `vm_area_struct`) lẫn `symtab` (địa chỉ tương đối của các ký hiệu nhân như `init_task`) từ `vmlinux-5.13.0-39-generic`, xuất ra tệp ISF JSON và nén bằng `xz`:

```bash
# 1. Giải nén gói .ddeb vừa tải từ Launchpad
dpkg-deb -x linux-image-unsigned-5.13.0-39-generic-dbgsym_5.13.0-39.44~20.04.1_amd64.ddeb ./ddeb_ext

# 2. Chuyển đổi ELF vmlinux (DWARF + symtab) sang ISF JSON nén .xz
dwarf2json linux --elf ./ddeb_ext/usr/lib/debug/boot/vmlinux-5.13.0-39-generic | xz -c > ubuntu-5.13.0-39-generic.json.xz
```
<img width="1003" height="398" alt="image" src="https://github.com/user-attachments/assets/081fb2ac-0ae1-48aa-84fa-aa0137b4dcf0" />

*(Lưu ý: tên tệp `.ddeb` tải về trên Launchpad theo mẫu gói `linux-image-unsigned-5.13.0-39-generic-dbgsym` ứng với build `5.13.0-39.44~20.04.1` cho `amd64`; trong phiên làm việc này tệp ISF thành phẩm đã có sẵn để xác minh.)*

3. Sao chép tệp ISF vào thư mục Linux symbols của Volatility 3:

```powershell
Copy-Item .\ubuntu-5.13.0-39-generic.json.xz C:\Python314\Lib\site-packages\volatility3\symbols\linux\
```
<img width="1003" height="131" alt="image" src="https://github.com/user-attachments/assets/d419d3f4-f795-479f-b9f4-b2395e111182" />

**Kiểm chứng tệp ISF thực tế đã cài đặt trên máy:**

| Thuộc tính | Giá trị đã xác minh |
|---|---|
| Đường dẫn | `C:\Python314\Lib\site-packages\volatility3\symbols\linux\ubuntu-5.13.0-39-generic.json.xz` |
| Kích thước | `2,397,488` byte |
| SHA-256 (tệp `.json.xz`) | `a49644e9fbc226e0b132e2db5de7bd518f2901ee2234964b0491db349b6a1495` |
| Định dạng ISF (`format`) | `6.2.0` |
| Trình sinh (`producer`) | `dwarf2json` phiên bản `0.9.0` |
| Tệp ELF nguồn trong metadata | `vmlinux-5.13.0-39-generic` (`dwarf` + `symtab`) |
| SHA-256 của `vmlinux` nguồn | `cef9821bf17af85fb719a37caef001ecdb7bf93b89cf36f86bbe13e4d775d094` |
| Thống kê nội dung | `192,721` symbols · `11,836` user types · `19` base types |



---

##### Bước 3: Khôi phục lịch sử lệnh bash từ RAM bằng `linux.bash.Bash`

**Cơ chế kỹ thuật:** Khi người dùng thực thi lệnh `rm ~/.bash_history`, chỉ tệp lịch sử trên ổ đĩa bị xóa. Bản sao các mục lịch sử lệnh trong phiên shell đang chạy vẫn nằm trong vùng bộ nhớ **heap** của tiến trình `bash` dưới dạng các cấu trúc `HIST_ENTRY` (`line`, `timestamp`, `data`) do thư viện GNU Readline quản lý. Plugin `linux.bash.Bash` của Volatility 3 duyệt qua danh sách tiến trình từ kernel (`init_task`), lọc các tiến trình `bash`, quét các vùng VMA của từng tiến trình đó để định vị bảng con trỏ lịch sử `HIST_ENTRY` hợp lệ, rồi trích xuất lại lệnh và thời gian thực thi (UTC).

Chạy lệnh:

```powershell
vol3 -f .\memory.dmp linux.bash.Bash
```

**Kết quả thực tế (exit code `0`, thời gian chạy `11s` khi đã có cache):**

```text
Volatility 3 Framework 2.28.2

PID	Process	CommandTime	Command

109633	bash	2022-04-10 05:49:10.000000 UTC	sudo rm ~/.bash_history
109633	bash	2022-04-10 05:49:10.000000 UTC	chmod 755 avml 
109633	bash	2022-04-10 05:49:10.000000 UTC	echo "aW5zZWNsYWJ7dzNsYzBtM190MF9tM20wcllfZjByM25zMWM1fQ==" > Un33dt0r3@dth1s.txt
109633	bash	2022-04-10 05:49:18.000000 UTC	sudo ./avml memory.dmp
```

**Phân tích dòng thời gian thao tác trên máy nạn nhân/thực hành:**

1. `05:49:10 UTC`: `sudo rm ~/.bash_history` — xóa lịch sử bash trên đĩa nhằm che dấu vết, nhưng dữ liệu vẫn còn lưu trên RAM của tiến trình `bash` PID `109633`.
2. `05:49:10 UTC`: `chmod 755 avml` — cấp quyền thực thi cho công cụ thu thập bộ nhớ `avml` (Acquire Volatile Memory for Linux).
3. `05:49:10 UTC`: `echo "aW5zZWNsYWJ7dzNsYzBtM190MF9tM20wcllfZjByM25zMWM1fQ==" > Un33dt0r3@dth1s.txt` — ghi một chuỗi đã mã hóa Base64 vào tệp `Un33dt0r3@dth1s.txt`. Đây chính là **command chứa thông báo lạ** mà đề bài yêu cầu khôi phục.
4. `05:49:18 UTC`: `sudo ./avml memory.dmp` — tạo chính ảnh bộ nhớ `memory.dmp` đang phân tích (thời điểm hoàn tất tệp trên đĩa là `4/10/2022 12:49:58 PM` theo giờ máy địa phương).

<img width="1003" height="241" alt="image" src="https://github.com/user-attachments/assets/51c36164-7821-4bf3-829e-606f4247fcfe" />

---

##### Bước 4: Giải mã chuỗi Base64 và kiểm chứng flag

Chuỗi `aW5zZWNsYWJ7dzNsYzBtM190MF9tM20wcllfZjByM25zMWM1fQ==` dài 52 ký tự, chỉ gồm bảng chữ cái Base64 chuẩn (`A-Z`, `a-z`, `0-9`, `=`) và kết thúc bằng 2 ký tự đệm `==` — dấu hiệu đặc trưng của mã hóa **Base64**. Giải mã bằng Python (hoặc `echo "..." | base64 -d` trên Linux):

```powershell
python -c "import base64
b64 = 'aW5zZWNsYWJ7dzNsYzBtM190MF9tM20wcllfZjByM25zMWM1fQ=='
raw = base64.b64decode(b64)
print('b64 len:', len(b64))
print('decoded bytes:', raw)
print('decoded utf-8:', raw.decode('utf-8'))
print('re-encoded match:', base64.b64encode(raw).decode() == b64)
"
```

**Kết quả thực tế (exit code `0`):**

```text
b64 len: 52
decoded bytes: b'inseclab{w3lc0m3_t0_m3m0rY_f0r3ns1c5}'
decoded utf-8: inseclab{w3lc0m3_t0_m3m0rY_f0r3ns1c5}
re-encoded match: True
```

> **Lưu ý kiểm tra chính tả flag:** Chữ `Y` trong `m3m0rY` là **chữ hoa** và cuối chuỗi `f0r3ns1c5` là **số `5`**. Phép mã hóa ngược lại (`base64.b64encode`) cho ra đúng chuỗi gốc (`re-encoded match: True`).

<img width="667" height="291" alt="image" src="https://github.com/user-attachments/assets/17a45e06-5791-41a7-9f5f-9135adf7c7fd" />

---

#### 3. Kết luận

- **Kernel đã xác định:** Ubuntu 20.04 LTS — `5.13.0-39-generic` (`5.13.0-39.44~20.04.1`), dựng ISF `ubuntu-5.13.0-39-generic.json.xz` thành công bằng `dwarf2json 0.9.0`.
- **Command chứa thông báo lạ (PID `109633` — `bash`, `2022-04-10 05:49:10 UTC`):**
  ```bash
  echo "aW5zZWNsYWJ7dzNsYzBtM190MF9tM20wcllfZjByM25zMWM1fQ==" > Un33dt0r3@dth1s.txt
  ```
- **Flag (1a):** **`inseclab{w3lc0m3_t0_m3m0rY_f0r3ns1c5}`**
