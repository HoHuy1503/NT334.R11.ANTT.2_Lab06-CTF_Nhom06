### a) `not_what_it_seems.zip`

#### 1. Thông tin bài toán, mục tiêu và công cụ

| Hạng mục | Chi tiết |
|---|---|
| **Tên bài** | 5a — `not_what_it_seems.zip` (1 điểm) |
| **Mô tả đề bài** | *"Đôi khi thông tin không được giấu đi bằng những kỹ thuật phức tạp, mà chỉ đơn giản là được đặt ở nơi ít ai ngờ tới. Phân tích các tệp được cung cấp, khám phá những gì đang bị che khuất và tìm ra flag."* |
| **Tệp dữ liệu** | `Stego/not_what_it_seems.zip` |
| **Kích thước** | `69,868` byte (`0x110ec`) |
| **SHA-256** | `c2c323c1dee54d53c2507f76af819b555fd445813719867ca2eb3aa14778ea5f` |
| **Nội dung bên trong** | 2 tệp: `chal.png` (`38,156` byte) và `flag` (`106,089` byte) |
| **Mục tiêu** | Kiểm tra toàn diện cấu trúc tệp nén và từng tệp bên trong (magic bytes, metadata, dữ liệu ẩn, cấu trúc định dạng ảnh) để khôi phục thông tin bị che khuất và thu hồi flag. |

**Công cụ sử dụng:**

- **Python `3.14`** (`zipfile`, `struct`, `hashlib`, `re`, `datetime`) — kiểm tra cấu trúc ZIP, đọc header/magic bytes, phân tích cây đối tượng PDF và cấu trúc nhị phân tệp XCF.
- **Pillow (`PIL`)** — tái tạo điểm ảnh từ dữ liệu tile nén RLE của layer chính và layer mask trong tệp GIMP XCF.
- **PyCryptodome (`Crypto.Cipher.AES`)** — kiểm chứng thuật toán kiểm tra mật khẩu PDF 1.7 Revision 6 (ISO 32000-2 Algorithm 2.B) trên `chal.png`.
- *(Tùy chọn GUI để chụp ảnh minh họa)* **GIMP** — mở trực tiếp tệp XCF sau khi sửa 8 byte magic header và bật/tắt layer mask.

---

#### 2. Quy trình thực hiện chi tiết

##### Bước 1: Kiểm tra toàn diện cấu trúc tệp nén `not_what_it_seems.zip`

Trước khi giải nén, cần kiểm tra toàn bộ cấu trúc ZIP (Local File Header, Central Directory Header, End of Central Directory, comment, extra field và phần dữ liệu dư sau EOCD) để đảm bảo không bỏ sót dữ liệu ẩn ở tầng archive.

```powershell
python -c "
import zipfile, hashlib, struct, datetime

p = r'Stego/not_what_it_seems.zip'
data = open(p, 'rb').read()
print('ZIP size:', len(data), hex(len(data)))
print('ZIP SHA-256:', hashlib.sha256(data).hexdigest())

def ntfs_to_iso(raw_bytes):
    mtime_ft = struct.unpack_from('<Q', raw_bytes, 12)[0]
    epoch = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
    return (epoch + datetime.timedelta(microseconds=mtime_ft // 10)).isoformat()

with zipfile.ZipFile(p, 'r') as z:
    print('Archive comment:', repr(z.comment))
    for info in z.infolist():
        raw = z.read(info.filename)
        print(f'\nEntry: {info.filename}')
        print(f'  compressed={info.compress_size}, uncompressed={info.file_size}, method={info.compress_type}, CRC=0x{info.CRC:08x}')
        print(f'  date_time (ZIP): {info.date_time}, NTFS mtime (UTC): {ntfs_to_iso(info.extra)}')
        print(f'  SHA-256: {hashlib.sha256(raw).hexdigest()}')
        print(f'  magic (16B): {raw[:16].hex()} | {raw[:16]!r}')
"
```

**Kết quả thực tế (exit code `0`):**

```text
ZIP size: 69868 0x110ec
ZIP SHA-256: c2c323c1dee54d53c2507f76af819b555fd445813719867ca2eb3aa14778ea5f
Archive comment: b''

Entry: chal.png
  compressed=37499, uncompressed=38156, method=8, CRC=0x8bf4ce81
  date_time (ZIP): (2025, 3, 16, 6, 16, 10), NTFS mtime (UTC): 2025-03-16T10:16:08.216989+00:00
  SHA-256: 8de6d51d278091fd3374b9c7e8aba17b99768f77d8ef29f3cec9be9ecef46288
  magic (16B): 255044462d312e370a25e2e3cfd30a31 | b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1'

Entry: flag
  compressed=32099, uncompressed=106089, method=8, CRC=0x5c626f18
  date_time (ZIP): (2025, 3, 16, 9, 28, 42), NTFS mtime (UTC): 2025-03-16T13:28:41.275972+00:00
  SHA-256: 1b9ae40a015f35d1512d5caefd30c1e0ff2e469142fef0c54ab0bce624d703e2
  magic (16B): 7265706c616365732076303131000000 | b'replaces v011\x00\x00\x00'
```

**Kiểm tra tuần tự từng header trong tệp ZIP:**

| Cấu trúc | Offset | Chi tiết |
|---|---|---|
| Local File Header `chal.png` | `0` | `csize=37,499`, `usize=38,156`, `exlen=0` |
| Local File Header `flag` | `37,537` | `csize=32,099`, `usize=106,089`, `exlen=0` |
| Central Directory `chal.png` | `69,670` | `cmlen=0`, NTFS extra `0x000a` (36 byte) |
| Central Directory `flag` | `69,760` | `cmlen=0`, NTFS extra `0x000a` (36 byte) |
| End of Central Directory | `69,846` | `entries=2`, `cd_off=69,670`, `cd_size=176`, `cmlen=0` |
| Offset kết thúc | `69,868` | **`unparsed = 0` byte** — không có dữ liệu thừa/ẩn ở cấp ZIP |

Ngay từ 16 byte đầu tiên, cả hai tệp đều **đúng với tên gọi của bài (`not_what_it_seems`)**:

- `chal.png` mang phần mở rộng `.png` nhưng magic bytes thực tế là `25 50 44 46 2d 31 2e 37` (**`%PDF-1.7`**).
- `flag` không có phần mở rộng và mở đầu bằng chuỗi lạ **`replaces v011\x00`**.

> **[CHỤP ẢNH #5a-1]:** Chụp cửa sổ terminal hiển thị kết quả kiểm tra `not_what_it_seems.zip` (kích thước, SHA-256, danh sách 2 entry `chal.png` và `flag`), làm nổi bật magic bytes `255044462d312e37` (`%PDF-1.7`) của `chal.png` và `7265706c616365732076303131` (`replaces v011`) của `flag`.

---

##### Bước 2: Phân tích tệp `chal.png` (thực chất là PDF 1.7 mã hóa AES-256)

Kiểm tra nhanh cấu trúc `chal.png`:

```powershell
python -c "
import zipfile, re

with zipfile.ZipFile(r'Stego/not_what_it_seems.zip', 'r') as z:
    chal = z.read('chal.png')

print('Length:', len(chal), 'EOF count:', chal.count(b'%%EOF'), 'last EOF at:', chal.rfind(b'%%EOF'))
print('Tail:', chal[-60:])
m = re.search(rb'1 0 obj\s*<<.*?>>\s*endobj', chal, re.S)
if m:
    print('\nEncrypt dict:\n', m.group(0).decode('latin1'))
"
```

**Kết quả thực tế:**

- Chiều dài `38,156` byte, chỉ có duy nhất `1` dấu `%%EOF` tại offset `38,150` (`startxref = 37784`), kết thúc bằng `\n` tại byte cuối cùng — **không có dữ liệu nối thêm sau EOF**.
- `1 0 obj` là từ điển mã hóa PDF tiêu chuẩn:
  - `/Filter /Standard`, `/V 5`, `/R 6`, `/Length 256`
  - `/CFM /AESV3`, `/AuthEvent /DocOpen`, `/Length 32` (**AES-256**)
  - `/P -4`
- Thư mục metadata (`31 0 obj`, `1,408` byte) và các object stream (`10`, `21`, `24`, `30`, `32`) đều đã bị mã hóa bằng AES-256.
- Các chuỗi văn bản thô trong tệp PDF không chứa bất kỳ manh mối mật khẩu hay flag nào.
- Kiểm tra mật khẩu theo đúng đặc tả **ISO 32000-2 Algorithm 2.B** (Revision 6): mật khẩu rỗng `""`, chuỗi `inseclab{this_is_a_flag}` (thu được ở Bước 4) và 83 ứng viên ngữ cảnh/phổ biến khác (`this_is_a_flag`, `not_what_it_seems`, `flag`, `replaces v011`, `gimp xcf v011`, `Screenshot_2025-03-16_05_25_04.png`, `kali`, `nt334`, `password`, `123456`, v.v.) đều **không khớp** giá trị `U` hoặc `O`.

Vì vậy, trong phạm vi bài toán *"không được giấu đi bằng những kỹ thuật phức tạp"*, `chal.png` là một tệp PDF mã hóa AES-256 đánh lạc hướng (hoặc khóa bằng mật khẩu không có trong bộ dữ liệu cung cấp), và ta chuyển trọng tâm sang tệp còn lại là **`flag`**.

> **[CHỤP ẢNH #5a-2]:** Chụp cửa sổ terminal hiển thị từ điển `/Encrypt` (`1 0 obj`) của `chal.png` với các trường `/V 5`, `/R 6`, `/CFM /AESV3`, `/Length 256` và kết quả xác nhận chỉ có 1 `%%EOF` ở cuối tệp.

---

##### Bước 3: Nhận diện và khôi phục magic header của tệp `flag` (GIMP XCF v011)

Đọc 128 byte đầu tiên của `flag`:

```text
0000: 7265706c616365732076303131000000  replaces v011...
0010: 0780000003b100000000000000960000  ................
0020: 00110000000101000000130000000842  ...............B
0030: 90000042900000000000140000000400  ...B............
0040: 00000300000016000000040000000100  ................
0050: 000015000003870000001067696d702d  ...........gimp-
0060: 696d6167652d67726964000000000100  image-grid......
0070: 000119287374796c6520736f6c696429  ...(style solid)
```

Quan sát thấy các dấu hiệu đặc trưng của định dạng ảnh **GIMP XCF phiên bản `v011`**:

1. Chuỗi kết thúc magic header là ` v011\x00` (tổng độ dài header = `14` byte, khớp chính xác độ dài chuẩn `gimp xcf v011\x00`).
2. Ngay sau 14 byte magic là các trường big-endian 32-bit hợp lệ:
   - `width = 0x00000780 = 1920`
   - `height = 0x000003b1 = 945`
   - `base_type = 0` (`RGB`)
   - `precision = 150` (`XCF_PRECISION_U8_GAMMA`, RGB 8-bit mỗi kênh)
3. Trong vùng Image Properties có parasite `gimp-image-grid` và `gimp-image-metadata` ghi nhận kích thước ảnh `1920x945`, 8-8-8 bit.

**Bảng đối chiếu 8 byte đầu tiên bị thay đổi:**

| Offset | Byte gốc trong `flag` | Ký tự | Byte chuẩn XCF v011 | Ký tự |
|---|---|---|---|---|
| `0x00` | `0x72` | `r` | `0x67` | `g` |
| `0x01` | `0x65` | `e` | `0x69` | `i` |
| `0x02` | `0x70` | `p` | `0x6d` | `m` |
| `0x03` | `0x6c` | `l` | `0x70` | `p` |
| `0x04` | `0x61` | `a` | `0x20` | *(space)* |
| `0x05` | `0x63` | `c` | `0x78` | `x` |
| `0x06` | `0x65` | `e` | `0x63` | `c` |
| `0x07` | `0x73` | `s` | `0x66` | `f` |

Khi thay `replaces v011\x00` bằng `gimp xcf v011\x00`, tệp `flag` trở thành tệp XCF hoàn chỉnh (SHA-256 sau khi sửa: `cf6cd53f3f32841a2822e9afe8e34aa0217310b1ca35c763a3b784e68578b8e2`).

> **[CHỤP ẢNH #5a-3]:** Chụp cửa sổ hex dump (hoặc HxD/ImHex/terminal) của `flag` tại offset `0x00..0x7f` thể hiện rõ chuỗi giả `replaces v011` và parasite `gimp-image-grid` ở offset `0x5b`, kèm ảnh sau khi sửa 8 byte đầu thành `gimp xcf v011`.

---

##### Bước 4: Phân tích layer, layer mask và giải mã ảnh để lộ flag bị che khuất

Khi duyệt bảng con trỏ 64-bit của tệp XCF v011 (`prop_type=17` có giá trị `0x01`, tức nén **RLE** theo từng kênh trên các tile `64×64`), ta phát hiện:

- **1 Layer duy nhất** tại offset `0x3fe`:
  - Tên: `Screenshot_2025-03-16_05_25_04.png`
  - Kích thước: `1920 × 945`, `type = 0` (`RGB`, 3 byte/pixel)
  - Con trỏ hierarchy: `0x529` (`450` tile `64×64`)
- **1 Layer Mask** gắn vào layer trên tại offset `0x18268`:
  - Tên: `Screenshot_2025-03-16_05_25_04.png mask`
  - Kích thước: `1920 × 945`, `1` byte/pixel (grayscale alpha)
  - Con trỏ hierarchy: `0x18337` (`450` tile `64×64`)

**Cơ chế che giấu:** Khi mở tệp XCF trong GIMP, layer mask có một nét vẽ **màu đen** (giá trị `0` = trong suốt, vùng bounding box `(0, 109) → (277, 167)`, gồm `14,161` pixel khác `255`) che đúng vùng góc trên bên trái của cửa sổ trình soạn thảo **Mousepad** — chính là nơi chứa flag. Khi tắt/xóa layer mask (hoặc giải mã trực tiếp dữ liệu điểm ảnh của layer gốc mà không áp mask), toàn bộ dòng chữ bị che sẽ hiện ra.

**Script Python tái hiện (sửa magic bytes, giải mã RLE cho cả layer gốc và layer mask, xuất ra thư mục tạm để xem):**

```python
import zipfile, struct, os, tempfile
from PIL import Image

with zipfile.ZipFile(r'Stego/not_what_it_seems.zip', 'r') as z:
    raw = z.read('flag')

# Khôi phục magic bytes XCF v011
data = b'gimp xcf v011\x00' + raw[14:]

def read_rle_channel(buf, off, count):
    out = bytearray()
    while len(out) < count:
        n = buf[off]
        off += 1
        if n <= 126:
            val = buf[off]; off += 1
            out.extend([val] * (n + 1))
        elif n == 127:
            cnt = (buf[off] << 8) | buf[off + 1]; val = buf[off + 2]; off += 3
            out.extend([val] * cnt)
        elif n == 128:
            cnt = (buf[off] << 8) | buf[off + 1]; off += 2
            out.extend(buf[off:off + cnt]); off += cnt
        else:
            cnt = 256 - n
            out.extend(buf[off:off + cnt]); off += cnt
    return out[:count], off

def decode_hierarchy(buf, hptr, mode):
    w, h, bpp, lptr = struct.unpack_from('>IIIQ', buf, hptr)
    lw, lh = struct.unpack_from('>II', buf, lptr)
    off = lptr + 8
    tiles = []
    while True:
        tp = struct.unpack_from('>Q', buf, off)[0]
        off += 8
        if tp == 0:
            break
        tiles.append(tp)
    cols = (lw + 63) // 64
    img = Image.new(mode, (lw, lh))
    pix = img.load()
    for idx, tp in enumerate(tiles):
        r, c = divmod(idx, cols)
        tw = min(64, lw - c * 64)
        th = min(64, lh - r * 64)
        cur = tp
        channels = []
        for _ in range(bpp):
            ch, cur = read_rle_channel(buf, cur, tw * th)
            channels.append(ch)
        for y in range(th):
            for x in range(tw):
                i = y * tw + x
                pix[c * 64 + x, r * 64 + y] = channels[0][i] if bpp == 1 else tuple(ch[i] for ch in channels)
    return img

outdir = os.path.join(tempfile.gettempdir(), 'lab6_5a_out')
os.makedirs(outdir, exist_ok=True)
layer_img = decode_hierarchy(data, 0x529, 'RGB')
mask_img = decode_hierarchy(data, 0x18337, 'L')
layer_img.save(os.path.join(outdir, 'layer.png'))
mask_img.save(os.path.join(outdir, 'mask.png'))
rgba = layer_img.convert('RGBA')
rgba.putalpha(mask_img)
rgba.save(os.path.join(outdir, 'composite.png'))
print('Saved to:', outdir)
```

*(Hoặc trực tiếp trong GUI GIMP: đổi tên tệp thành `flag_fixed.xcf` sau khi sửa 8 byte magic → mở bằng GIMP → chuột phải vào thumbnail Layer Mask ở bảng Layers → chọn **Disable Layer Mask** hoặc **Delete Layer Mask**.)*

**Kiểm tra tính toàn vẹn của tệp XCF:**

- Tile cuối cùng của layer gốc kết thúc tại `0x1822c` (`98,860`), cách điểm bắt đầu mask (`0x18268`) đúng `60` byte — đây là 5 mipmap level rỗng chuẩn của GIMP (`960×472`, `480×236`, `240×118`, `120×59`, `60×29`, mỗi level 12 byte).
- Tile cuối cùng của mask kết thúc tại `0x19e2d` (`106,029`), cách cuối tệp (`0x19e69` = `106,089`) đúng `60` byte — cũng là 5 mipmap level rỗng tương tự.
- Vùng nền cửa sổ Mousepad (ví dụ dòng `y = 500`) chỉ gồm đúng 3 màu RGB đồng nhất `(35, 37, 46)`, `(17, 18, 23)`, `(13, 14, 17)` — **không có dữ liệu LSB hay dữ liệu thừa nối thêm**.

**Kết quả hiển thị:**

- Khi áp layer mask (`composite.png`): góc trên bên trái cửa sổ `*Untitled 1 - Mousepad` bị che kín bởi một vệt trong suốt màu trắng/đen tại tọa độ `(0, 109) → (277, 167)`.
- Khi bỏ layer mask (`layer.png`): dòng 1 của cửa sổ `*Untitled 1 - Mousepad` hiện rõ chuỗi flag:

```text
inseclab{this_is_a_flag}
```

> **[CHỤP ẢNH #5a-4]:** Chụp ảnh so sánh **trước và sau khi tắt/bỏ layer mask** (trong GIMP hoặc mở song song `composite.png` và `layer.png`), làm nổi bật vùng tọa độ `(0, 109) → (277, 167)` bị che khuất.

> **[CHỤP ẢNH #5a-5]:** Chụp ảnh phóng to dòng 1 trong cửa sổ `*Untitled 1 - Mousepad` của `layer.png`, thấy rõ từng ký tự của flag **`inseclab{this_is_a_flag}`**.

---

#### 3. Kết luận

- **Cơ chế che giấu được sử dụng:**
  1. **Đánh lạc hướng bằng phần mở rộng giả (`chal.png`):** thực chất là tệp `%PDF-1.7` mã hóa AES-256 (`/V 5`, `/R 6`, `AESV3`), không có dữ liệu thừa sau `%%EOF` và không mở được bằng mật khẩu rỗng, flag hay các từ khóa ngữ cảnh thông dụng.
  2. **Đổi magic header (`flag`):** tệp ảnh GIMP XCF `v011` bị thay 8 byte đầu từ `gimp xcf` thành `replaces` (tổng thể `replaces v011\x00`), khiến các công cụ xem ảnh thông thường không nhận diện được định dạng.
  3. **Che nội dung bằng Layer Mask:** trong tệp XCF có 1 layer (`Screenshot_2025-03-16_05_25_04.png`, `1920×945`) kèm 1 layer mask tô đen vùng `(0, 109) → (277, 167)` nhằm che dòng chữ ở dòng 1 của trình soạn thảo Mousepad.
- **Lưu ý xác minh:** Đã kiểm chứng toàn bộ cấu trúc ZIP (0 byte thừa), toàn bộ ranh giới tile XCF (0 byte thừa ngoài 5 mipmap level rỗng chuẩn mỗi hierarchy) và kiểm tra dòng pixel nền không chứa LSB stego.
- **Flag (5a):** **`inseclab{this_is_a_flag}`**

---

#### 4. Checklist ảnh chụp màn hình

- [ ] **#5a-1:** Terminal kiểm tra `not_what_it_seems.zip` (kích thước, SHA-256, 2 tệp con, magic bytes `%PDF-1.7` và `replaces v011`).
- [ ] **#5a-2:** Terminal hiển thị từ điển `/Encrypt` (`1 0 obj`, `/V 5`, `/R 6`, `/CFM /AESV3`) và `%%EOF` của `chal.png`.
- [ ] **#5a-3:** Hex dump của `flag` thể hiện `replaces v011` → sửa thành `gimp xcf v011` và chuỗi parasite `gimp-image-grid`.
- [ ] **#5a-4:** Ảnh trước/sau khi tắt hoặc bỏ layer mask (`composite.png` vs `layer.png`, hoặc giao diện GIMP).
- [ ] **#5a-5:** Ảnh phóng to dòng 1 cửa sổ `*Untitled 1 - Mousepad` hiển thị rõ **`inseclab{this_is_a_flag}`**.
