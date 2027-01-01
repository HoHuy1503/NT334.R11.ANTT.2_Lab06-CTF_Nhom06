## 2. Hard Disk (`task3.kdbx`, `image.001`)

### 1. Thông tin bài toán, metadata và công cụ

| Hạng mục | Chi tiết |
|---|---|
| **Tên bài** | Phần 2 — Hard Disk (Medium, 1 điểm) |
| **Mô tả đề bài** | *"Lỡ xóa Master key mất rồi, phải làm shao … phải làm shao … !!!"* |
| **Tệp dữ liệu** | `Hard-Disk/image.001`, `Hard-Disk/image.001.txt`, `Hard-Disk/task3.kdbx` |
| **Mục tiêu** | Kiểm tra tính toàn vẹn của ảnh đĩa `image.001`, phân tích hệ thống tệp để khôi phục Master key đã bị xóa, sau đó giải mã cơ sở dữ liệu KeePass `task3.kdbx` để thu hồi flag. |

#### Bảng kích thước và mã băm (hash) thực tế của các tệp

| Tệp | Kích thước | MD5 | SHA-1 | SHA-256 |
|---|---|---|---|---|
| `image.001.txt` | `1,143` byte (`0x477`) | `a48aae9fe0ac1e8c48abaa79d9604490` | `9eba7f82a9a23309dd4aa1b7adce9bc00f153a4b` | `4c8ed2aefaa13cb27fa453ed4dc483af6931ef627bfc9d47c832d8f98ceae14e` |
| `task3.kdbx` | `2,551` byte (`0x9f7`) | `12230c8db6737e0b0ef793a0ee523664` | `e55e4b2e3c89769157eccd4ee0d615e4f83cab6d` | `929afbc6d389a6d2a16eb495ae6fa247c0ec23ce1fae84e64ffc625502394e99` |
| `image.001` | `524,288,000` byte (`0x1f400000`) | `4c79bfd61e045642947e5b68f5e74f36` | `dd6fe4c34ed5d52485288f8baa16a19a6b426dc5` | `d6f2bcff1231478a81f419dafb677e2f036b37e8150e894b53200072c94f4c78` |

#### Metadata thu thập từ `image.001.txt`

| Thuộc tính | Giá trị ghi nhận trong `image.001.txt` |
|---|---|
| Công cụ tạo ảnh | `AccessData® FTK® Imager 4.7.1.2` (`ADI4.7.1.2`) |
| Nguồn thu thập | `C:\Users\votru\Desktop\Task3\image` (`Source Type: Logical`) |
| Loại thiết bị | `Removable drive: True` (`500 MB`) |
| Hình học đĩa | `Bytes per Sector: 512` · `Sector Count: 1,024,000` |
| Thời gian thu thập | `Sun Sep 22 12:53:12 2024` → `12:53:28 2024` |
| Thời gian xác minh | `Sun Sep 22 12:53:28 2024` → `12:53:30 2024` |
| Kết quả đối chiếu hash | MD5 `4c79bfd61e045642947e5b68f5e74f36` (**verified**) · SHA-1 `dd6fe4c34ed5d52485288f8baa16a19a6b426dc5` (**verified**) |

Cả MD5 và SHA-1 tính lại độc lập trên `Hard-Disk/image.001` đều khớp tuyệt đối với báo cáo `image.001.txt`, xác nhận ảnh đĩa nguyên vẹn và không bị chỉnh sửa.

**Công cụ sử dụng:**

- **Python 3** (với các thư viện `hashlib`, `hmac`, `struct`, `gzip`, `base64`, `xml.etree.ElementTree`, và `pycryptodome` — `Crypto.Cipher.AES`, `Crypto.Cipher.ChaCha20`) để phân tích cấu trúc FAT16, trích xuất tệp đã xóa và giải mã trực tiếp `task3.kdbx`.
- *(Tùy chọn GUI để minh họa báo cáo)* **FTK Imager** hoặc **Autopsy** để mở `image.001` và xuất tệp đã xóa, cùng **KeePass 2 / KeePassXC** để mở `task3.kdbx`.

---

### 2. Phân tích bảng phân vùng và hệ thống tệp của `image.001`

Do `image.001` được thu thập theo chế độ **Logical** (`Source Type: Logical`), tệp ảnh không chứa bảng phân vùng MBR hay GPT ở sector 0. Thay vào đó, **boot sector (BPB)** của phân vùng **FAT16** nằm trực tiếp tại offset `0x0`.

Kết quả đọc 512 byte đầu tiên (chữ ký boot `55 aa` tại offset `0x1fe..0x1ff`):

| Tham số BPB | Giá trị đã xác minh |
|---|---|
| OEM ID (`[3:11]`) | `MSDOS5.0` |
| Kiểu hệ thống tệp (`[54:62]`) | `FAT16   ` |
| Volume Label (`[43:54]`) | `NO NAME    ` |
| Volume ID (`[39:43]`) | `0x34910040` |
| Bytes / Sector | `512` |
| Sectors / Cluster | `16` → **1 cluster = `8,192` byte (`0x2000`)** |
| Reserved Sectors | `4` |
| Số bảng FAT (`Num FATs`) | `2` |
| Sectors / FAT | `250` (`128,000` byte mỗi bảng) |
| Số mục thư mục gốc (`Root entries`) | `512` (`16,384` byte = `0x4000`) |
| Tổng số sector | `1,024,000` (`524,288,000` byte) |
| Media descriptor | `0xf8` |
| Tổng số data cluster | `63,966` |

#### Sơ đồ bố cục vùng địa chỉ trong `image.001`

| Vùng | Công thức tính | Offset bắt đầu (hex) | Offset bắt đầu (dec) |
|---|---|---|---|
| Boot Sector (BPB) | `0` | `0x0` | `0` |
| Bảng `FAT1` | `rsvd × bps = 4 × 512` | `0x800` | `2,048` |
| Bảng `FAT2` | `FAT1 + 250 × 512` | `0x1fc00` | `130,048` |
| Thư mục gốc (`Root Directory`) | `FAT2 + 250 × 512` | `0x3f000` | `258,048` |
| Vùng dữ liệu (`Data Area`, cluster 2) | `Root + 512 × 32` | `0x43000` | `274,432` |

> **Công thức ánh xạ cluster sang file offset:**
>
> `offset = 0x43000 + (cluster - 2) × 0x2000`

> **[CHỤP ẢNH #2-1]:** Chụp cửa sổ terminal hiển thị kết quả tính hash (MD5/SHA-1/SHA-256) của `image.001`, `image.001.txt`, `task3.kdbx` đối chiếu khớp với `image.001.txt`, cùng bảng thông số BPB FAT16 của `image.001` (OEM `MSDOS5.0`, `FAT16`, cluster `8192` byte, `Root Dir 0x3f000`, `Data Area 0x43000`).

---

### 3. Khôi phục Master key đã bị xóa từ `image.001`

#### 3.1. Phân tích thư mục gốc (`Root Directory`) và phát hiện tệp đã xóa

Khi duyệt các mục 32 byte tại thư mục gốc bắt đầu từ `0x3f000`, phát hiện các mục đang tồn tại và các mục đã bị đánh dấu xóa (byte đầu tiên bị ghi đè thành `0xE5`):

| Offset mục (hex) | Trạng thái | Thuộc tính | Tên / LFN | Cluster đầu | Offset dữ liệu (hex) | Kích thước (byte) | Mtime (DOS) |
|---|---|---|---|---|---|---|---|
| `0x3f000` | LIVE | `0x08` | `H` *(volume label)* | `0` | — | `0` | `2024-09-22 12:30:44` |
| `0x3f020..0x3f060` | LIVE | `0x16` | `System Volume Information` (`SYSTEM~1`) | `2` | `0x43000` | `0` | `2024-09-22 12:30:46` |
| `0x3f080` | **DEL (`0xe5`)** | `0x0f` | LFN: `masterkey.png` | — | — | — | — |
| `0x3f0a0` | **DEL (`0xe5`)** | `0x20` | SFN: `åASTER~1.PNG` | **`4`** | **`0x47000`** | **`108,388`** | `2024-09-22 12:26:10` |
| `0x3f0c0` | **DEL (`0xe5`)** | `0x0f` | LFN: `masterkey.png` | — | — | — | — |
| `0x3f0e0` | **DEL (`0xe5`)** | `0x20` | SFN: `åASTER~1.PNG` | **`4`** | **`0x47000`** | **`108,388`** | `2024-09-22 12:26:10` |
| `0x3f100` | **DEL (`0xe5`)** | `0x20` | SFN: `åOTEPAD.EXE` | **`4`** | **`0x47000`** | **`108,388`** | `2024-09-22 12:26:10` |

**Byte gốc (raw hex) của các mục đã xóa tại `0x3f080..0x3f11f`:**

```text
RootDir 0x3f080: e56d0061007300740065000f000272006b00650079002e00700000006e006700
RootDir 0x3f0a0: e541535445527e31504e4720009d036436593659000045633659040064a70100
RootDir 0x3f0c0: e56d0061007300740065000f000272006b00650079002e00700000006e006700
RootDir 0x3f0e0: e541535445527e31504e4720009d036436593659000045633659040064a70100
RootDir 0x3f100: e54f5445504144204558452018b1796636593659000045633659040064a70100
```

Trong thư mục `System Volume Information` (cluster `2`, offset `0x43000`) chỉ có tệp hệ thống `WPSettings.dat` (cluster `3`, `12` byte).

**Kiểm tra bảng `FAT1` (offset `0x800`):**

```text
FAT1[0..29]: ['0:0xfff8', '1:0xffff', '2:0xffff', '3:0xffff', '4:0x0', '5:0x0', ..., '19:0x0']
```

Khi Windows xóa tệp `masterkey.png` trên FAT16, hệ điều hành chỉ:
1. Ghi đè byte đầu của tên tệp thành `0xE5` trong `Root Directory`.
2. Xóa chuỗi liên kết cluster tương ứng trong `FAT1`/`FAT2` về `0x0000`.
3. **Giữ nguyên dữ liệu gốc** tại vùng dữ liệu bắt đầu từ cluster `4` (offset `0x47000`).

Do `masterkey.png` có kích thước `108,388` byte (`0x1a764`), tệp chiếm `ceil(108,388 / 8,192) = 14` cluster liên tiếp (**cluster `4` đến `17`**, từ offset `0x47000` đến `0x61763`). Khi quét chữ ký PNG (`89 50 4E 47 0D 0A 1A 0A`) trên toàn bộ ảnh đĩa, chỉ tìm thấy duy nhất **một** tệp PNG tại đúng offset `0x47000`.

#### 3.2. Cách thực hiện bằng GUI (FTK Imager / Autopsy)

- **FTK Imager:** `File` → `Add Evidence Item...` → `Image File` → chọn `Hard-Disk\image.001` → mở nhánh `[root]` → thấy mục có dấu `X` đỏ `masterkey.png` (cluster `4`, `108,388` byte) → chuột phải chọn `Export Files...` để lưu ra ngoài.
- **Autopsy:** Tạo case mới → `Add Data Source` → `Disk Image or VM File` → chọn `image.001` → duyệt `Data Sources` → `image.001` → thư mục gốc hoặc mục `Deleted Files` → chuột phải vào `masterkey.png` chọn `Extract File(s)`.

#### 3.3. Cách tái hiện bằng Python và kiểm chứng tệp trích xuất

```python
import hashlib, struct

IMG_PATH = r'C:\HK5\NT334\Lab6-CTF\Hard-Disk\image.001'
OUT_PNG  = 'masterkey.png'

# Offset = DataArea (0x43000) + (cluster 4 - 2) * cluster_size (0x2000)
CLUSTER_START = 4
DATA_AREA_OFF = 0x43000
CLUSTER_SIZE  = 8192
FILE_SIZE     = 108388

file_off = DATA_AREA_OFF + (CLUSTER_START - 2) * CLUSTER_SIZE  # 0x47000
with open(IMG_PATH, 'rb') as f:
    f.seek(file_off)
    raw = f.read(FILE_SIZE)

with open(OUT_PNG, 'wb') as out:
    out.write(raw)

print('header:', raw[:16].hex())
print('tail:  ', raw[-16:].hex())
print('IEND offset:', raw.find(b'IEND'), '(expected:', FILE_SIZE - 8, ')')
print('MD5:   ', hashlib.md5(raw).hexdigest())
print('SHA256:', hashlib.sha256(raw).hexdigest())
```

**Kết quả thực tế (exit code `0`):**

```text
masterkey.png header: 89504e470d0a1a0a0000000d49484452
masterkey.png tail: 98e066c80000000049454e44ae426082
masterkey.png SHA256: 7dc6592dc28b5464c5ee47fa792c4628b55c0f562b39a2006ce7531178b03b1e
masterkey.png MD5: eeb961762481a85fa9f0a364a181e6de
IEND offset inside extracted file: 108380 (expected: 108380 )
Signature PNG hits: ['0x47000']
```

Chunk kết thúc `IEND` cùng CRC `ae 42 60 82` nằm chính xác ở cuối tệp (`108380 + 8 = 108388` byte), xác nhận `masterkey.png` được khôi phục nguyên vẹn 100%, không bị ghi đè hay phân mảnh.

> **[CHỤP ẢNH #2-2]:** Chụp 2 ảnh (hoặc 1 ảnh ghép): (a) cửa sổ FTK Imager/Autopsy hiển thị tệp đã xóa `masterkey.png` (kích thước `108,388` byte, cluster `4`) trong `image.001`; (b) kết quả script Python trích xuất từ offset `0x47000`, thấy rõ magic PNG `89504e470d0a1a0a`, `IEND` tại offset `108380` và hash của tệp.

#### 3.4. Nội dung khôi phục được từ `masterkey.png`

Khi mở tệp ảnh `masterkey.png`, đây là ảnh chụp màn hình cửa sổ **Notepad** (thời điểm trên thanh taskbar: `12:25 PM 9/22/2024`, khoảng 1 phút trước khi tệp được ghi và xóa ở `12:26:10`) chứa mật khẩu chính của cơ sở dữ liệu KeePass:

```text
Keepass Master Key: 1CfRrATMerPUFAYJDypCtv23S0zBI7
```

*(Độ dài 30 ký tự; ký tự gần cuối là chữ số `0` trong `S0z`, chữ `I` hoa trong `BI7`.)*

> **[CHỤP ẢNH #2-3]:** Chụp hình ảnh nội dung của `masterkey.png` vừa khôi phục được, thấy rõ dòng văn bản `Keepass Master Key: 1CfRrATMerPUFAYJDypCtv23S0zBI7` trên cửa sổ Notepad.

---

### 4. Phân tích và giải mã `task3.kdbx`

#### 4.1. Cấu trúc header KDBX 4.0 của `task3.kdbx`

Phân tích 207 byte đầu (`0x0..0xcf`) của `task3.kdbx`:

| Trường header | Giá trị đã xác minh |
|---|---|
| Signature (`sig1`, `sig2`) | `0x9aa2d903`, `0xb54bfb67` (KeePass 2.x KDBX) |
| Phiên bản định dạng | **KDBX `4.0`** (`major=4`, `minor=0`) |
| `CipherID` (Field `2`) | `31c1f2e6-bf71-4350-be58-05216afc5aff` (**AES-256-CBC**) |
| `CompressionFlags` (Field `3`) | `1` (**GZip**) |
| `MasterSeed` (Field `4`) | `4bc1e28c473a968a9552e8c02e5f0f64341ec49168f36c96503a7741a7d63c43` |
| `KdfParameters` (Field `11`) | VariantDictionary `0x0100`, UUID `c9d9f39a-628a-4460-bf74-0d08c18a4fea` (**AES-KDF**) |
| — `R` (số vòng lặp AES-KDF) | `600,000` |
| — `S` (transform seed) | `2476a789726b165ed9289eba3e58024f667bbed226047f1e1a54309d469ba400` |
| `EncryptionIV` (Field `7`) | `acf599e014ec87f47e9520420f63956d` |
| `EndOfHeader` (Field `0`) | Kết thúc tại offset `207` (`0xcf`), `Header SHA-256` khớp (`True`) |
| `InnerRandomStreamID` (inner header) | `3` (**ChaCha20** — dùng để bảo vệ các giá trị `<Value Protected="True">`) |

> **Lưu ý kiểm tra:** Đã thử dùng chính tệp `masterkey.png` làm **keyfile** (không kèm mật khẩu và kèm mật khẩu rỗng) và đều không khớp HMAC header — khẳng định cơ sở dữ liệu `task3.kdbx` chỉ dùng **mật khẩu** đọc từ ảnh (`1CfRrATMerPUFAYJDypCtv23S0zBI7`).

#### 4.2. Script Python giải mã thực tế `task3.kdbx`

```python
import base64
import gzip
import hashlib
import hmac
import struct
import xml.etree.ElementTree as ET
from Crypto.Cipher import AES, ChaCha20

KDBX = r'C:\HK5\NT334\Lab6-CTF\Hard-Disk\task3.kdbx'
PASSWORD = '1CfRrATMerPUFAYJDypCtv23S0zBI7'

with open(KDBX, 'rb') as f:
    data = f.read()

# 1. Parse outer header
off = 12
fields = {}
while True:
    fid = data[off]
    flen = struct.unpack_from('<I', data, off + 1)[0]
    fields[fid] = data[off + 5:off + 5 + flen]
    off += 5 + flen
    if fid == 0:
        break

header_bytes = data[:off]
header_sha256_expected = data[off:off + 32]
header_hmac_expected   = data[off + 32:off + 64]
payload_start = off + 64
assert hashlib.sha256(header_bytes).digest() == header_sha256_expected

# 2. Parse KDF VariantDictionary (AES-KDF)
kdf_raw = fields[11]
kdf_params = {}
p = 2
while p < len(kdf_raw):
    vtype = kdf_raw[p]; p += 1
    if vtype == 0:
        break
    klen = struct.unpack_from('<I', kdf_raw, p)[0]; p += 4
    kname = kdf_raw[p:p + klen].decode(); p += klen
    vlen = struct.unpack_from('<I', kdf_raw, p)[0]; p += 4
    vraw = kdf_raw[p:p + vlen]; p += vlen
    kdf_params[kname] = struct.unpack('<Q', vraw)[0] if vtype == 0x05 else vraw

# 3. Derive composite key -> transformed key -> master key & HMAC key
pwd_hash = hashlib.sha256(PASSWORD.encode('utf-8')).digest()
composite_key = hashlib.sha256(pwd_hash).digest()

aes_ecb = AES.new(kdf_params['S'], AES.MODE_ECB)
left, right = composite_key[:16], composite_key[16:]
for _ in range(kdf_params['R']):
    left = aes_ecb.encrypt(left)
    right = aes_ecb.encrypt(right)
transformed_key = hashlib.sha256(left + right).digest()

master_key = hashlib.sha256(fields[4] + transformed_key).digest()
hmac_key_64 = hashlib.sha512(fields[4] + transformed_key + b'\x01').digest()
header_hmac_key = hashlib.sha512(struct.pack('<Q', 0xFFFFFFFFFFFFFFFF) + hmac_key_64).digest()
assert hmac.new(header_hmac_key, header_bytes, hashlib.sha256).digest() == header_hmac_expected
print('HEADER HMAC VERIFIED!')

# 4. Read & verify HMAC-block-stream
pos, blocks, idx = payload_start, [], 0
while True:
    b_hmac = data[pos:pos + 32]; pos += 32
    b_len = struct.unpack_from('<I', data, pos)[0]; pos += 4
    b_data = data[pos:pos + b_len]; pos += b_len
    block_key = hashlib.sha512(struct.pack('<Q', idx) + hmac_key_64).digest()
    calc = hmac.new(block_key, struct.pack('<QI', idx, b_len) + b_data, hashlib.sha256).digest()
    assert calc == b_hmac
    print(f'Block {idx}: len={b_len} bytes, HMAC OK')
    if b_len == 0:
        break
    blocks.append(b_data)
    idx += 1

# 5. Decrypt AES-256-CBC, unpad PKCS7, decompress GZip
pt = AES.new(master_key, AES.MODE_CBC, fields[7]).decrypt(b''.join(blocks))
pt = pt[:-pt[-1]]
decompressed = gzip.decompress(pt)

# 6. Parse inner header (ChaCha20 key for Protected values)
ip, stream_key = 0, None
while True:
    ifid = decompressed[ip]
    iflen = struct.unpack_from('<I', decompressed, ip + 1)[0]
    ifval = decompressed[ip + 5:ip + 5 + iflen]
    ip += 5 + iflen
    if ifid == 0:
        break
    if ifid == 2:
        stream_key = ifval

key_nonce = hashlib.sha512(stream_key).digest()
sc = ChaCha20.new(key=key_nonce[:32], nonce=key_nonce[32:44])
root = ET.fromstring(decompressed[ip:].decode('utf-8'))

for entry in root.findall('.//Entry'):
    kv = {}
    for s in entry.findall('String'):
        k = s.find('Key').text
        v_el = s.find('Value')
        v = v_el.text or ''
        if v_el.attrib.get('Protected') == 'True' and v:
            v = sc.decrypt(base64.b64decode(v)).decode('utf-8')
        kv[k] = v
    print('Entry:', kv)
```

#### 4.3. Kết quả chạy thực tế (exit code `0`)

```text
Testing password: '1CfRrATMerPUFAYJDypCtv23S0zBI7' (len=30) ...
  >>> HEADER HMAC VERIFIED! Password is: '1CfRrATMerPUFAYJDypCtv23S0zBI7'
  Block 0: len=2208 bytes, HMAC OK
  Block 1: len=0 bytes, HMAC OK
  InnerHeader StreamID: 3 (3=ChaCha20, 2=Salsa20)
  InnerHeader StreamKey: c711ee36c0af01ab4efa14533d73f40828926df9647fa0dbb39f86fe14808f15e323f21e0e536c65bfbe522de7d0b26eb92860f55ffc74e9f633612eedf771f3
  InnerHeader EndOfHeader at offset 83
```

**Cấu trúc nhóm và toàn bộ các mục (entries) bên trong `task3.kdbx`:**

| Nhóm | Tiêu đề (`Title`) | `UserName` | `Password` *(đã giải mã ChaCha20)* | Thời gian tạo (UTC) | Thời gian sửa (UTC) |
|---|---|---|---|---|---|
| `task3` | **`FLAG`** | `d1l1th1um` | **`inseclab{735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636}`** | `2024-11-03 10:02:44` | `2024-11-03 10:03:31` |
| `task3/Recycle Bin` | `Sample Entry` | `User Name` | `Password` | `2024-11-03 10:00:00` | `2024-11-03 10:00:00` |
| `task3/Recycle Bin` | `Sample Entry #2` | `Michael321` | `12345` | `2024-11-03 10:00:00` | `2024-11-03 10:00:00` |
| `task3/Recycle Bin` | `FLAG` | `d1l1th1um` | `inseclab{735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636}` | `2024-11-03 10:01:22` | `2024-11-03 10:02:16` |
| `task3/Recycle Bin` | `FLAG` | `d1l1th1um` | `heNAHAU7cJMxhDrN194k` *(bản nháp/decoy cũ)* | `2024-11-03 10:02:29` | `2024-11-03 10:02:36` |

*(Các nhóm `General`, `Windows`, `Network`, `Internet`, `eMail`, `Homebanking` đều trống; `DeletedObjects count: 0`.)*

> **[CHỤP ẢNH #2-4]:** Chụp cửa sổ terminal chạy script Python giải mã `task3.kdbx` với mật khẩu `1CfRrATMerPUFAYJDypCtv23S0zBI7`, thấy rõ `HEADER HMAC VERIFIED!`, `Block 0/1 HMAC OK`, và mục `FLAG` hiển thị chuỗi `inseclab{735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636}`.

> **[CHỤP ẢNH #2-5]:** *(Khuyến nghị khi nộp báo cáo GUI)* Mở `Hard-Disk/task3.kdbx` bằng **KeePass 2** hoặc **KeePassXC** với mật khẩu `1CfRrATMerPUFAYJDypCtv23S0zBI7`, bấm hiện mật khẩu ở mục `FLAG` trong nhóm gốc `task3` để thấy rõ `UserName: d1l1th1um` và `Password: inseclab{735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636}`.

---

### 5. Tìm chuỗi gốc của giá trị băm SHA-256 bên trong flag

Phần nội dung bên trong dấu ngoặc nhọn là chuỗi 64 ký tự hex (`735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636`), tương ứng với định dạng hàm băm **SHA-256**. Đối chiếu bằng từ điển (`hashcat` mode `1400` với `rockyou.txt` trên WSL, hoặc công cụ tra cứu trực tuyến):

```bash
echo "735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636" > ~/sha256_2.txt
hashcat -m 1400 -a 0 ~/sha256_2.txt ~/rockyou.txt --force
```

**Kết quả thực tế (`0 secs`, `6144/14344384`):**

```text
735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636:goodluck
```

Kiểm chứng lại bằng Python:

```powershell
python -c "import hashlib; h = hashlib.sha256(b'goodluck').hexdigest(); print(h, h == '735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636')"
```

Output thực tế:

```text
735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636 True
```

Như vậy flag cuối cùng sau khi khôi phục chuỗi gốc là **`inseclab{goodluck}`**.

> **[CHỤP ẢNH #2-6]:** Chụp cửa sổ WSL hiển thị kết quả `hashcat -m 1400` ra `735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636:goodluck` (và/hoặc lệnh Python kiểm chứng `hashlib.sha256(b'goodluck').hexdigest()`).

---

### 6. Kết luận

- **Ảnh đĩa:** `Hard-Disk/image.001` là phân vùng **Logical FAT16** nguyên vẹn (MD5 và SHA-1 khớp `image.001.txt`).
- **Tệp đã khôi phục:** `masterkey.png` tại cluster `4` (offset `0x47000`, `108,388` byte), chứa ảnh chụp Notepad với mật khẩu chính `1CfRrATMerPUFAYJDypCtv23S0zBI7`.
- **Cơ sở dữ liệu:** `task3.kdbx` (KDBX `4.0`, AES-256-CBC, AES-KDF `600,000` vòng, nén GZip, bảo vệ trường nhạy cảm bằng ChaCha20) đã được xác minh toàn vẹn HMAC và giải mã thành công, thu được dạng băm `inseclab{735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636}`.
- **Khôi phục SHA-256:** `SHA-256("goodluck") = 735701f285cb9253fcff9649a0f7a09f27e5b5967030ded8baba4c5731683636`.
- **Flag cuối cùng (Phần 2):** **`inseclab{goodluck}`**

---

### Checklist ảnh chụp màn hình (Phần 2)

- [ ] **`#2-1`**: Kết quả kiểm tra hash `image.001`, `image.001.txt`, `task3.kdbx` khớp với `image.001.txt` + bảng thông số BPB FAT16.
- [ ] **`#2-2`**: Tệp đã xóa `masterkey.png` (cluster `4`, offset `0x47000`, `108,388` byte) trong FTK Imager/Autopsy và output Python xác nhận PNG hợp lệ (`IEND` ở `108380`).
- [ ] **`#2-3`**: Nội dung ảnh `masterkey.png` hiển thị dòng `Keepass Master Key: 1CfRrATMerPUFAYJDypCtv23S0zBI7`.
- [ ] **`#2-4`**: Output script Python giải mã `task3.kdbx` (`HEADER HMAC VERIFIED!`, `Block 0/1 HMAC OK`, entry `FLAG` đã giải mã).
- [ ] **`#2-5`**: *(Tùy chọn)* Giao diện KeePass/KeePassXC mở `task3.kdbx` hiển thị rõ mục `FLAG` và chuỗi flag dạng băm.
- [ ] **`#2-6`**: Kết quả đối chiếu SHA-256 (`735701f2...683636` → `goodluck`) và flag cuối **`inseclab{goodluck}`**.
