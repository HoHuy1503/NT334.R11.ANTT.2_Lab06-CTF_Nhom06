### b) `res.docx`

#### 1. Thông tin bài toán, mục tiêu và công cụ

| Hạng mục | Chi tiết |
|---|---|
| **Tên bài** | 5b — `res.docx` (Steganography, 1 điểm) |
| **Mô tả đề bài** | *"Bạn được cung cấp một file Word có vẻ như là một tài liệu bình thường. Tuy nhiên, bên trong tài liệu này đang ẩn chứa một flag đã được mã hóa. Nhiệm vụ của bạn là phân tích cấu trúc thực sự của file Word, tìm kiếm các dữ liệu và đoạn mã ẩn bên trong, từ đó khôi phục khóa giải mã. Sau khi thu thập đủ thông tin, hãy giải mã nội dung được bảo vệ để lấy được flag cuối cùng."* |
| **Tệp dữ liệu** | `Stego/res.docx` |
| **Kích thước** | `1,369,261` byte |
| **SHA-256** | `8664b745f5aea0451193ac7ea8162c5bc3d4e036923a8e212ac88bcbc9d89e5a` |
| **Định dạng thực tế** | OOXML (gói ZIP chứa XML + `word/vbaProject.bin` định dạng OLE/CFBF — thực chất là tài liệu có chứa macro) |
| **Mục tiêu** | Khảo sát cấu trúc bên trong `res.docx`, trích xuất bản mã trong `word/flag.xml`, khôi phục mã nguồn macro VBA trong `word/vbaProject.bin` và chuỗi khóa ẩn trong `word/settings.xml`, dựng lại khóa AES-128 và giải mã flag. |

**Công cụ sử dụng:**

- **Python `3.14.3`** (`zipfile`, `struct`, `base64`, `re`, `hashlib`) — kiểm tra cấu trúc gói ZIP/OOXML, tự phân tích container OLE/CFBF và giải nén luồng MS-OVBA.
- **PyCryptodome (`Crypto.Cipher.AES`, `Crypto.Util.Padding`)** — giải mã AES-128-ECB và kiểm chứng mã hóa ngược lại. (Cũng đã đối chiếu độc lập bằng thư viện `cryptography`.)

---

#### 2. Quy trình thực hiện chi tiết

##### Bước 1: Kiểm tra cấu trúc gói OOXML (ZIP) của `res.docx`

Các tệp `.docx` hiện đại thực chất là gói nén **ZIP** tuân theo chuẩn Office Open XML (OOXML). Dùng Python liệt kê toàn bộ các mục bên trong `Stego/res.docx` và kiểm tra xem có dữ liệu thừa sau EOCD (End of Central Directory) hay không:

```powershell
python -c "import hashlib, zipfile; p=r'C:\HK5\NT334\Lab6-CTF\Stego\res.docx'; d=open(p,'rb').read(); print('Size:', len(d)); print('SHA256:', hashlib.sha256(d).hexdigest()); z=zipfile.ZipFile(p); [print(f'{i.filename} | size={i.file_size} | comp={i.compress_size} | type={i.compress_type}') for i in z.infolist()]; eocd=d.rfind(b'PK\x05\x06'); print('EOCD offset:', eocd, 'end:', eocd+22, 'total:', len(d), 'trailing:', len(d)-(eocd+22))"
```

**Kết quả thực tế (exit code `0`):**

```text
Size: 1369261
SHA256: 8664b745f5aea0451193ac7ea8162c5bc3d4e036923a8e212ac88bcbc9d89e5a
[Content_Types].xml | size=2113 | comp=430 | type=8
_rels/ | size=0 | comp=0 | type=0
_rels/.rels | size=590 | comp=233 | type=8
word/ | size=0 | comp=0 | type=0
word/endnotes.xml | size=3050 | comp=687 | type=8
word/flag.xml | size=85 | comp=84 | type=8
word/_rels/ | size=0 | comp=0 | type=0
word/_rels/settings.xml.rels | size=483 | comp=334 | type=8
word/_rels/document.xml.rels | size=1856 | comp=358 | type=8
word/fontTable.xml | size=2307 | comp=591 | type=8
word/styles.xml | size=37656 | comp=3832 | type=8
word/document.xml | size=43286 | comp=11392 | type=8
word/settings.xml | size=4586 | comp=1424 | type=8
word/header1.xml | size=9769 | comp=3674 | type=8
word/footnotes.xml | size=3056 | comp=688 | type=8
word/footer2.xml | size=3101 | comp=763 | type=8
word/webSettings.xml | size=1069 | comp=358 | type=8
word/media/ | size=0 | comp=0 | type=0
word/media/image1.jpeg | size=1314540 | comp=1312337 | type=8
word/media/image2.png | size=25467 | comp=17461 | type=8
word/theme/ | size=0 | comp=0 | type=0
word/theme/theme1.xml | size=8723 | comp=1798 | type=8
word/vbaProject.bin | size=17920 | comp=6583 | type=8
word/footer1.xml | size=3960 | comp=946 | type=8
docProps/ | size=0 | comp=0 | type=0
docProps/core.xml | size=757 | comp=393 | type=8
docProps/app.xml | size=1153 | comp=541 | type=8
EOCD offset: 1369239 end: 1369261 total: 1369261 trailing: 0
```

**Phát hiện bất thường ngay từ danh sách tệp:**

1. **`trailing: 0`** — không có dữ liệu ẩn nối thêm sau cấu trúc ZIP.
2. **`word/flag.xml`** (`85` byte, SHA-256: `603c6ff78b41fe4fe07216def14fc09f778ccccf51211efe51f025db0f0b7864`) — tệp XML không thuộc chuẩn OOXML thông thường.
3. **`word/vbaProject.bin`** (`17,920` byte, SHA-256: `cf1af387448f4e834b43749bb5e879532e7a54d9c8b288c95967030373cb466d`) — dự án macro VBA được nhúng trong tệp có phần mở rộng `.docx` (trong khi `[Content_Types].xml` lại khai báo `word/document.xml` với `ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"` — đặc trưng của tệp `.docm` được đổi đuôi thành `.docx`).
4. Trong **`word/_rels/document.xml.rels`** (`1,856` byte, SHA-256: `26454e44b620646d6409c68dea58f03ba91dda447a1300626fa48f89b7fcb2cb`), `rId1` liên kết tới `vbaProject.bin`, nhưng `word/flag.xml` không được tham chiếu trong quan hệ tài liệu nên người dùng bình thường khi mở Word sẽ không thấy nội dung này.
5. Trong **`docProps/core.xml`** (`757` byte, SHA-256: `3ae0d5a67e042b49dcb3f367726bd3e141666bddeb15a5e1fea8f92d8c0f797b`), phần văn bản hiển thị trong `word/document.xml` chỉ là mẫu tài liệu thông thường (`PROPOSAL AND MARKETING PLAN`, `subtitle text here`, `Company Name`, `Street AddressCity, ST ZIP Code`, `PhoneEmail`).

> **[CHỤP ẢNH #5b-1]:** Chụp cửa sổ terminal liệt kê cấu trúc ZIP bên trong `Stego/res.docx`, làm nổi bật hai tệp bất thường `word/flag.xml` (`85` byte) và `word/vbaProject.bin` (`17,920` byte) cùng dòng `trailing: 0`.

---

##### Bước 2: Trích xuất và giải mã lớp Base64 trong `word/flag.xml`

Đọc trực tiếp nội dung `word/flag.xml`:

```xml
<flag>R0dXK21rRXBVbm12RlV4Rm1yNjFkT0JuK2F4ZlNBMytvSEpQeXhEWUpiTT0gLSBhZXMgZWNi</flag>
```

Chuỗi bên trong thẻ `<flag>` dài `72` ký tự, thuộc bảng chữ cái Base64. Giải mã Base64 lớp ngoài:

```text
GGW+mkEpUnmvFUxFmr61dOBn+axfSA3+oHJPyxDYJbM= - aes ecb
```

Tách phần bản mã và gợi ý thuật toán:

- **Bản mã (Base64):** `GGW+mkEpUnmvFUxFmr61dOBn+axfSA3+oHJPyxDYJbM=`
- **Bản mã (nhị phân, `32` byte = 2 khối AES 16 byte, dạng hex):**
  `1865be9a41295279af154c459abeb574e067f9ac5f480dfea0724fcb10d825b3`
- **Thuật toán mã hóa:** **AES-ECB** (theo gợi ý `- aes ecb`).

> **[CHỤP ẢNH #5b-2]:** Chụp nội dung `word/flag.xml` hiển thị chuỗi `<flag>R0dXK21rRXBVbm12RlV4Rm1yNjFkT0JuK2F4ZlNBMytvSEpQeXhEWUpiTT0gLSBhZXMgZWNi</flag>` và kết quả giải mã Base64 ra `GGW+mkEpUnmvFUxFmr61dOBn+axfSA3+oHJPyxDYJbM= - aes ecb`.

---

##### Bước 3: Phân tích `word/vbaProject.bin` và trích xuất mã nguồn macro VBA

Tệp `word/vbaProject.bin` có magic bytes `d0 cf 11 e0 a1 b1 1a e1` — định dạng container **OLE/CFBF** (Compound File Binary Format). Khi duyệt cây thư mục OLE thu được các luồng (stream):

```text
['ThisDocument', '__SRP_2', '__SRP_3', '_VBA_PROJECT', 'dir', '__SRP_0', '__SRP_1', 'PROJECTwm', 'PROJECT']
```

Mã nguồn VBA nằm ở luồng **`ThisDocument`** và được nén theo thuật toán nén đặc trưng **MS-OVBA** (bắt đầu tại offset `3426` bên trong luồng `ThisDocument`). Sau khi giải nén, thu được nguyên văn đoạn mã macro sau:

```vb
Attribute VB_Name = "ThisDocument"
Attribute VB_Base = "1TemplateProject.ThisDocument"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = True
Attribute VB_TemplateDerived = True
Attribute VB_Customizable = True
Function ExtractKey() As String
    Dim oFSO As Object
    Dim oFile As Object
    Dim sContent As String
    Dim startPos As Integer, endPos As Integer
    Dim keyContent As String, extractedKey As String
    Set oFSO = CreateObject("Scripting.FileSystemObject")
    Set oFile = oFSO.OpenTextFile(ActiveDocument.Path & "\res\word\settings.xml", 1)
    sContent = oFile.ReadAll
    oFile.Close
    startPos = InStr(sContent, "<key>") + 5
    endPos = InStr(sContent, "</key>")
    Dim hiddenStr As String
    Dim key As String
    Dim positions As Variant
    Dim i As Integer
    hiddenStr = Mid(sContent, startPos, endPos - startPos)
    positions = Array(4, 6, 8, 12, 13, 16, 18, 20, 21, 25, 26, 28, 29, 31, 33, 35)
    For i = LBound(positions) To UBound(positions)
        key = key & Mid(hiddenStr, positions(i), 1)
    Next i
    ExtractKey = key
End Function
```

**Phân tích logic của hàm `ExtractKey()`:**

1. Mở tệp `word\settings.xml` (tính từ thư mục giải nén `\res\word\settings.xml`).
2. Tìm cặp thẻ `<key>...</key>` và lấy toàn bộ chuỗi nằm giữa hai thẻ vào biến `hiddenStr`.
3. Duyệt qua mảng chỉ số **đánh số từ 1** (vì hàm `Mid()` trong VBA dùng 1-based indexing):
   ```text
   positions = (4, 6, 8, 12, 13, 16, 18, 20, 21, 25, 26, 28, 29, 31, 33, 35)
   ```
4. Nối lần lượt `16` ký tự tương ứng tại các vị trí trên để tạo thành khóa `key` dài **16 byte** (tức khóa **AES-128**).

> **[CHỤP ẢNH #5b-3]:** Chụp cửa sổ terminal hiển thị mã nguồn VBA đã giải nén từ luồng `ThisDocument` trong `word/vbaProject.bin`, làm rõ đường dẫn `\res\word\settings.xml`, thẻ `<key>...</key>` và mảng `positions = Array(4, 6, 8, 12, 13, 16, 18, 20, 21, 25, 26, 28, 29, 31, 33, 35)`.

---

##### Bước 4: Tìm chuỗi ẩn trong `word/settings.xml` và khôi phục khóa AES-128

Kiểm tra comment XML trên toàn bộ các tệp `.xml` và `.rels` trong gói `res.docx` phát hiện đúng **1** XML comment ở cuối tệp **`word/settings.xml`** (`4,586` byte, SHA-256: `779eeaa22c7a0e94815eb662e69be1259ab5c4615b397bb2a870987a786b012f`):

```xml
<!-- <key>Xj3mLy9rTqEeaA2lKk0eyfGzfo4rf5l6a7g</key>  -->
```

Chuỗi ẩn `hiddenStr` thu được dài đúng **35 ký tự**:

```text
Xj3mLy9rTqEeaA2lKk0eyfGzfo4rf5l6a7g
```

Áp dụng mảng chỉ số 1-based `positions` (tương ứng chỉ số `p - 1` trong Python 0-based):

| Vị trí (VBA 1-based) | 4 | 6 | 8 | 12 | 13 | 16 | 18 | 20 | 21 | 25 | 26 | 28 | 29 | 31 | 33 | 35 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Chỉ số (Python 0-based) | 3 | 5 | 7 | 11 | 12 | 15 | 17 | 19 | 20 | 24 | 25 | 27 | 28 | 30 | 32 | 34 |
| Ký tự trích xuất | `m` | `y` | `r` | `e` | `a` | `l` | `k` | `e` | `y` | `f` | `o` | `r` | `f` | `l` | `a` | `g` |

Ghép lại thu được khóa giải mã **AES-128** (16 byte):

```text
myrealkeyforflag
```

> **[CHỤP ẢNH #5b-4]:** Chụp phần cuối tệp `word/settings.xml` (hoặc output terminal tìm XML comment) làm nổi bật đoạn `<!-- <key>Xj3mLy9rTqEeaA2lKk0eyfGzfo4rf5l6a7g</key>  -->`.

---

##### Bước 5: Script Python đầy đủ tự động trích xuất, khôi phục khóa và giải mã flag

Dưới đây là script Python hoàn chỉnh (`solve_5b.py`) có thể chạy độc lập mà không cần cài `oletools` — tự đọc `res.docx`, phân tích `vbaProject.bin` (OLE/CFBF + MS-OVBA), đọc `word/settings.xml`, đọc `word/flag.xml`, giải mã AES-128-ECB (gỡ đệm PKCS#7) và kiểm chứng bằng cách mã hóa ngược lại:

```python
import base64
import re
import struct
import zipfile
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


def parse_ole_streams(data: bytes) -> dict[str, bytes]:
    if data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError("Invalid OLE/CFBF signature")
    sector_size = 1 << struct.unpack_from("<H", data, 30)[0]
    mini_sector_size = 1 << struct.unpack_from("<H", data, 32)[0]
    num_fat_sectors = struct.unpack_from("<I", data, 44)[0]
    first_dir_sector = struct.unpack_from("<I", data, 48)[0]
    mini_stream_cutoff = struct.unpack_from("<I", data, 56)[0]
    first_minifat_sector = struct.unpack_from("<I", data, 60)[0]
    num_minifat_sectors = struct.unpack_from("<I", data, 64)[0]
    difat = struct.unpack_from("<109I", data, 76)

    def read_sector(sec: int) -> bytes:
        off = (sec + 1) * sector_size
        return data[off : off + sector_size]

    fat: list[int] = []
    for s in difat[:num_fat_sectors]:
        if s >= 0xFFFFFFFC:
            break
        fat.extend(struct.unpack(f"<{sector_size // 4}I", read_sector(s)))

    def read_chain(start: int) -> bytes:
        out = bytearray()
        cur = start
        seen = set()
        while cur < 0xFFFFFFFA and cur not in seen:
            seen.add(cur)
            out.extend(read_sector(cur))
            cur = fat[cur]
        return bytes(out)

    dir_data = read_chain(first_dir_sector)
    entries = []
    for off in range(0, len(dir_data), 128):
        e = dir_data[off : off + 128]
        name_len = struct.unpack_from("<H", e, 64)[0]
        if name_len == 0:
            continue
        name = e[: name_len - 2].decode("utf-16le", errors="replace")
        obj_type = e[66]
        start_sec = struct.unpack_from("<I", e, 116)[0]
        size = struct.unpack_from("<Q", e, 120)[0] & 0xFFFFFFFF
        entries.append((name, obj_type, start_sec, size))

    root = entries[0]
    mini_stream = read_chain(root[2])[: root[3]]
    minifat: list[int] = []
    if first_minifat_sector < 0xFFFFFFFA and num_minifat_sectors > 0:
        mf_data = read_chain(first_minifat_sector)
        minifat = list(struct.unpack(f"<{len(mf_data) // 4}I", mf_data))

    def read_mini_chain(start: int, size: int) -> bytes:
        out = bytearray()
        cur = start
        seen = set()
        while cur < 0xFFFFFFFA and cur not in seen:
            seen.add(cur)
            off = cur * mini_sector_size
            out.extend(mini_stream[off : off + mini_sector_size])
            cur = minifat[cur]
        return bytes(out[:size])

    streams: dict[str, bytes] = {}
    for name, obj_type, start_sec, size in entries:
        if obj_type == 2:
            if size < mini_stream_cutoff:
                streams[name] = read_mini_chain(start_sec, size)
            else:
                streams[name] = read_chain(start_sec)[:size]
    return streams


def ovba_decompress(data: bytes) -> bytes:
    if not data or data[0] != 1:
        raise ValueError("Invalid MS-OVBA signature byte")
    pos = 1
    out = bytearray()
    while pos < len(data):
        header = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        chunk_size = (header & 0x0FFF) + 3
        compressed = bool(header & 0x8000)
        chunk_end = pos + chunk_size - 2
        if not compressed:
            out.extend(data[pos:chunk_end])
            pos = chunk_end
            continue
        decompressed_start = len(out)
        while pos < chunk_end and pos < len(data):
            flag_byte = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunk_end or pos >= len(data):
                    break
                if (flag_byte >> bit) & 1 == 0:
                    out.append(data[pos])
                    pos += 1
                else:
                    token = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                    diff = len(out) - decompressed_start
                    bit_count = max(4, (diff - 1).bit_length())
                    len_mask = (1 << (16 - bit_count)) - 1
                    off_mask = ~len_mask & 0xFFFF
                    length = (token & len_mask) + 3
                    offset = ((token & off_mask) >> (16 - bit_count)) + 1
                    for _ in range(length):
                        out.append(out[-offset])
    return bytes(out)


def extract_vba_source(vba_bin: bytes) -> str:
    streams = parse_ole_streams(vba_bin)
    raw = streams["ThisDocument"]
    for i in range(len(raw) - 10):
        if raw[i] == 1:
            try:
                dec = ovba_decompress(raw[i:])
                if b"Attribute VB_Name" in dec:
                    return dec.decode("latin-1")
            except Exception:
                continue
    raise RuntimeError("Could not decompress VBA module ThisDocument")


def solve(docx_path: str) -> None:
    with zipfile.ZipFile(docx_path) as z:
        flag_xml = z.read("word/flag.xml").decode("utf-8")
        settings_xml = z.read("word/settings.xml").decode("utf-8")
        vba_bin = z.read("word/vbaProject.bin")

    vba_src = extract_vba_source(vba_bin)
    pos_match = re.search(r"Array\(([\d,\s]+)\)", vba_src)
    if not pos_match:
        raise RuntimeError("positions array not found in VBA macro")
    positions = [int(x.strip()) for x in pos_match.group(1).split(",")]

    key_match = re.search(r"<key>(.*?)</key>", settings_xml)
    if not key_match:
        raise RuntimeError("<key> tag not found in word/settings.xml")
    hidden_str = key_match.group(1)

    key = "".join(hidden_str[p - 1] for p in positions)

    flag_match = re.search(r"<flag>(.*?)</flag>", flag_xml)
    if not flag_match:
        raise RuntimeError("<flag> tag not found in word/flag.xml")
    outer_b64 = flag_match.group(1).strip()
    outer_decoded = base64.b64decode(outer_b64).decode("utf-8")
    ct_b64, algo_hint = [part.strip() for part in outer_decoded.split(" - ", 1)]
    ct = base64.b64decode(ct_b64)

    cipher = AES.new(key.encode("utf-8"), AES.MODE_ECB)
    pt_raw = cipher.decrypt(ct)
    flag = unpad(pt_raw, AES.block_size).decode("utf-8")
    re_ct = cipher.encrypt(pad(flag.encode("utf-8"), AES.block_size))

    print(f"[+] Hidden string ({len(hidden_str)} chars): {hidden_str}")
    print(f"[+] Positions (1-indexed): {positions}")
    print(f"[+] Recovered key ({len(key)} bytes): {key}")
    print(f"[+] flag.xml decoded: {outer_decoded}")
    print(f"[+] Ciphertext ({len(ct)} bytes): {ct.hex()}")
    print(f"[+] Algorithm hint: {algo_hint}")
    print(f"[+] Plaintext (raw): {pt_raw}")
    print(f"[+] Flag: {flag}")
    print(f"[+] Round-trip encrypt match: {re_ct == ct}")


if __name__ == "__main__":
    solve(r"C:\HK5\NT334\Lab6-CTF\Stego\res.docx")
```

**Kết quả thực thi thực tế (exit code `0`):**

```text
[+] Hidden string (35 chars): Xj3mLy9rTqEeaA2lKk0eyfGzfo4rf5l6a7g
[+] Positions (1-indexed): [4, 6, 8, 12, 13, 16, 18, 20, 21, 25, 26, 28, 29, 31, 33, 35]
[+] Recovered key (16 bytes): myrealkeyforflag
[+] flag.xml decoded: GGW+mkEpUnmvFUxFmr61dOBn+axfSA3+oHJPyxDYJbM= - aes ecb
[+] Ciphertext (32 bytes): 1865be9a41295279af154c459abeb574e067f9ac5f480dfea0724fcb10d825b3
[+] Algorithm hint: aes ecb
[+] Plaintext (raw): b'inseclab{secret_of_word}\x08\x08\x08\x08\x08\x08\x08\x08'
[+] Flag: inseclab{secret_of_word}
[+] Round-trip encrypt match: True
```

> **Kiểm chứng chéo:** Bản rõ thô dài `32` byte gồm `24` byte ASCII `inseclab{secret_of_word}` và `8` byte đệm PKCS#7 (`0x08` lặp 8 lần). Giải mã lại bằng thư viện `cryptography` cho kết quả trùng khớp hoàn toàn, và phép mã hóa ngược lại (`re_ct == ct`) trả về **`True`**.

> **[CHỤP ẢNH #5b-5]:** Chụp cửa sổ terminal chạy script `solve_5b.py`, thấy rõ khóa khôi phục `myrealkeyforflag`, bản rõ thô `b'inseclab{secret_of_word}\x08\x08\x08\x08\x08\x08\x08\x08'`, dòng `Flag: inseclab{secret_of_word}` và `Round-trip encrypt match: True`.

---

#### 3. Kết luận

- **Cấu trúc ẩn phát hiện trong `Stego/res.docx`:**
  - `word/flag.xml`: chứa Base64 của bản mã AES-ECB và gợi ý thuật toán (`GGW+mkEpUnmvFUxFmr61dOBn+axfSA3+oHJPyxDYJbM= - aes ecb`).
  - `word/vbaProject.bin` (luồng `ThisDocument`): chứa hàm macro `ExtractKey()` chỉ định cách lấy `16` ký tự theo vị trí 1-based từ thẻ `<key>...</key>` trong `word/settings.xml`.
  - `word/settings.xml`: chứa comment XML `<!-- <key>Xj3mLy9rTqEeaA2lKk0eyfGzfo4rf5l6a7g</key>  -->`.
- **Khóa AES-128 khôi phục được:** `myrealkeyforflag`
- **Flag (5b):** **`inseclab{secret_of_word}`**

---

#### 4. Checklist ảnh chụp màn hình

- [ ] **#5b-1:** Kết quả liệt kê cấu trúc ZIP của `Stego/res.docx`, thấy rõ `word/flag.xml`, `word/vbaProject.bin` và `trailing: 0`.
- [ ] **#5b-2:** Nội dung `word/flag.xml` và kết quả giải mã Base64 lớp ngoài ra `GGW+mkEpUnmvFUxFmr61dOBn+axfSA3+oHJPyxDYJbM= - aes ecb`.
- [ ] **#5b-3:** Mã nguồn VBA giải nén từ `ThisDocument` trong `word/vbaProject.bin`, làm rõ hàm `ExtractKey()` và mảng chỉ số `positions`.
- [ ] **#5b-4:** Comment XML ẩn ở cuối `word/settings.xml`: `<!-- <key>Xj3mLy9rTqEeaA2lKk0eyfGzfo4rf5l6a7g</key>  -->`.
- [ ] **#5b-5:** Terminal chạy script `solve_5b.py` in ra khóa `myrealkeyforflag`, flag `inseclab{secret_of_word}` và `Round-trip encrypt match: True`.
