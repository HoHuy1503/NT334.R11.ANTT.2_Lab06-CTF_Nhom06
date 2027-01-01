### a) Bypass Login (`bypass_login.apk`)

#### 1. Thông tin bài toán, mục tiêu và công cụ

| Hạng mục | Chi tiết |
|---|---|
| **Tên bài** | 4a — Bypass Login (Easy, 0.5 điểm) |
| **Mô tả đề bài** | *"Như tên file, để tìm được flag hãy dịch ngược ứng dụng này và tìm cách bypass login. Đồng thời, cho biết dev đã mắc lỗi gì khi lập trình dẫn đến dễ dàng để lộ thông tin nhạy cảm như vậy. Đề xuất biện pháp khắc phục."* |
| **Tệp dữ liệu** | `Andro-For/bypass_login.apk` |
| **Kích thước** | `3,638,053` byte |
| **SHA-256** | `d0d2608c50e18772a2ed7d8a21057f26f4012d25f7e2c511ca9df7bd62eea0b7` |
| **MD5** | `c2dec80e56b898c8bc4553a7788818e8` |
| **Package name** | `com.example.trungquyenapp` (`versionCode="1"`, `versionName="1.0"`) |
| **Tên hiển thị (`app_name`)** | `TrungQuyenApp` |
| **Cấu trúc APK** | `629` mục ZIP · `4` tệp DEX (`classes.dex`–`classes4.dex`) · `0` thư viện native (`.so`) · Android Gradle Plugin `7.1.2` |
| **Chữ ký APK** | Chỉ có **APK Signature Scheme v2** (không có chữ ký v1 `META-INF/*.SF`/`*.RSA`) |
| **Mục tiêu** | Dịch ngược ứng dụng để tìm cách vượt qua màn hình đăng nhập và thu hồi flag; chỉ ra các lỗi lập trình của developer kèm dẫn chứng cụ thể trong APK và đề xuất biện pháp khắc phục. |

**Thành phần chính bên trong `bypass_login.apk` (đã kiểm chứng):**

| Tệp trong APK | Kích thước (giải nén) | SHA-256 / Ghi chú |
|---|---:|---|
| `AndroidManifest.xml` | `3,388` byte | `2bd7ab3cfc0ef1a8729840f47bc94bf70f2a72b7c610e881c04be02205f0c553` (binary AXML) |
| `resources.arsc` | `846,500` byte | `ddd4372e4e6ed808fad30450749cf13ceaf870db1a5562abe2b24c57565d7f15` (bảng tài nguyên, chứa flag) |
| `classes.dex` | `4,986,064` byte | `3,315` class thư viện (AndroidX/Material/Kotlin…), `0` class ứng dụng |
| `classes2.dex` | `535,932` byte | `308` class, chứa `10` class tài nguyên `com.example.trungquyenapp.R` và `R$*` |
| `classes3.dex` | `3,300` byte | `24e05c59520a04170140e8675a47549d74e9beb9b7587da426fd0c3cfed3d888` (`dex\n037\0`), chứa **4 class logic chính** của app |
| `classes4.dex` | `5,432` byte | `5` class ViewBinding tự sinh (`com.example.trungquyenapp.databinding.*`) |
| `META-INF/com/android/build/gradle/app-metadata.properties` | `56` byte | `appMetadataVersion=1.1`, `androidGradlePluginVersion=7.1.2` |

**Công cụ sử dụng và tham khảo:**

- **Python `3.14.3`** — phân tích tĩnh trực tiếp tệp ZIP, giải mã binary XML (`AndroidManifest.xml`, `res/layout/*.xml`), bảng tài nguyên `resources.arsc` và tháo mã bytecode Dalvik từ `classes3.dex` để xác minh chính xác từng hằng số, địa chỉ và thuộc tính.
- **JADX-GUI** *(khuyến nghị khi thao tác trực quan / chụp ảnh báo cáo)* — mở trực tiếp `bypass_login.apk` để xem mã nguồn Java và tài nguyên `res/values/strings.xml` đã dịch ngược.
- **APKTool** *(khuyến nghị khi giải nén Smali/XML và đóng gói lại APK đã vá)* — `apktool d` để tách mã Smali, `apktool b` để build lại sau khi sửa.
- **ADB** (`adb.exe` có sẵn trên máy) + **Java (`keytool`, `apksigner` / `zipalign`)** — cài đặt và kiểm thử APK trên máy ảo/thiết bị Android (lưu ý dùng `adb install -t` vì APK bật cờ `testOnly`).

> **Ghi chú phạm vi kiểm chứng:** Toàn bộ số liệu, thuộc tính Manifest, tài nguyên chuỗi và chỉ thị bytecode Dalvik trong bài viết được trích xuất trực tiếp từ tệp `Andro-For/bypass_login.apk` bằng phân tích tĩnh (Python). Phiên làm việc này **không** cài đặt hay chạy thử APK trên máy ảo/thiết bị Android; các lệnh `jadx`, `apktool`, `apksigner` và `adb` được trình bày kèm đầy đủ cú pháp để tái lập và chụp ảnh minh chứng trực tiếp.

---

#### 2. Quy trình phân tích chi tiết

##### Bước 1: Kiểm tra thông tin tệp và cấu trúc gói APK

Một tệp `.apk` thực chất là kho lưu trữ ZIP tuân theo cấu trúc ứng dụng Android (Manifest nhị phân, bytecode Dalvik `.dex`, bảng tài nguyên biên dịch `resources.arsc`, các layout XML nhị phân và khối chữ ký). Kiểm tra kích thước, mã băm và phân bố tệp cho thấy toàn bộ APK không có thư viện native (`.so`), cũng không bị nén/đóng gói lạ.

```powershell
# Kiểm tra mã băm SHA-256 và dung lượng
Get-FileHash .\bypass_login.apk -Algorithm SHA256
(Get-Item .\bypass_login.apk).Length

# Mở bằng JADX-GUI để duyệt trực quan (hoặc giải nén bằng APKTool)
jadx-gui .\bypass_login.apk
apktool d .\bypass_login.apk -o .\bypass_login_dec
```

Kết quả giải mã phần cuối tệp (APK Signing Block ngay trước Central Directory tại offset `0x36a3e9`, kích thước block `4,088` byte) xác nhận APK chỉ chứa chữ ký **APK Signature Scheme v2** (`ID=0x7109871a`, `len=1394`) kèm padding (`ID=0x42726577`, `len=2654`), hoàn toàn không có tệp chữ ký v1 trong `META-INF/`.

> **[CHỤP ẢNH #4a-1]:** Chụp cửa sổ terminal hiển thị dung lượng `3638053` byte và mã băm SHA-256 `d0d2608c50e18772a2ed7d8a21057f26f4012d25f7e2c511ca9df7bd62eea0b7` của `bypass_login.apk`, cùng giao diện **JADX-GUI** mở cây thư mục gói `com.example.trungquyenapp` (thấy `BuildConfig`, `MainActivity`, `User`, `R`).

---

##### Bước 2: Phân tích `AndroidManifest.xml`

Giải mã tệp nhị phân `AndroidManifest.xml` (AXML) thu được cấu trúc thực tế như sau:

```xml
<manifest android:versionCode="1"
          android:versionName="1.0"
          android:compileSdkVersion="32"
          android:compileSdkVersionCodename="12"
          package="com.example.trungquyenapp"
          platformBuildVersionCode="32"
          platformBuildVersionName="12">

    <uses-sdk android:minSdkVersion="21"
              android:targetSdkVersion="32" />

    <application
        android:theme="@style/Theme.TrungQuyenApp"
        android:label="@string/app_name"
        android:icon="@mipmap/ic_launcher"
        android:debuggable="true"
        android:testOnly="true"
        android:allowBackup="true"
        android:supportsRtl="true"
        android:roundIcon="@mipmap/ic_launcher_round"
        android:appComponentFactory="androidx.core.app.CoreComponentFactory">

        <activity
            android:theme="@style/Theme.TrungQuyenApp.NoActionBar"
            android:label="@string/title_activity_user"
            android:name="com.example.trungquyenapp.User"
            android:exported="false" />

        <activity
            android:name="com.example.trungquyenapp.MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <provider
            android:name="androidx.startup.InitializationProvider"
            android:exported="false"
            android:authorities="com.example.trungquyenapp.androidx-startup">
            <meta-data android:name="androidx.emoji2.text.EmojiCompatInitializer"
                       android:value="androidx.startup" />
            <meta-data android:name="androidx.lifecycle.ProcessLifecycleInitializer"
                       android:value="androidx.startup" />
        </provider>
    </application>
</manifest>
```

**Các cờ và thành phần quan trọng rút ra từ Manifest:**

| Thuộc tính / Component | Giá trị thực tế | Ý nghĩa bảo mật & kỹ thuật |
|---|---|---|
| `MainActivity` | `android:exported="true"` (`MAIN` / `LAUNCHER`) | Activity khởi chạy mặc định (màn hình đăng nhập). |
| `User` | **`android:exported="false"`** | Activity đích hiển thị flag; **không** cho phép ứng dụng khác hoặc `adb shell am start` không có quyền root khởi chạy trực tiếp. |
| `android:testOnly` | **`true`** | Bản build đánh dấu chỉ dùng thử nghiệm (thường do Android Studio Run tạo ra). Cài bằng `adb install` thường sẽ lỗi `INSTALL_FAILED_TEST_ONLY`, **bắt buộc dùng cờ `-t`**: `adb install -t bypass_login.apk`. |
| `android:debuggable` | **`true`** | Cho phép gắn debugger (JDWP / Android Studio), truy cập thư mục dữ liệu app qua `run-as` và hỗ trợ phân tích động dễ dàng hơn. |
| `android:allowBackup` | **`true`** | Cho phép sao lưu dữ liệu ứng dụng qua cơ chế backup Android (rủi ro rò rỉ dữ liệu nếu app có lưu thông tin nhạy cảm vào `SharedPreferences`/SQLite). |
| `minSdkVersion` / `targetSdkVersion` | `21` / `32` | Hỗ trợ từ Android 5.0 (API 21), nhắm tới Android 12L (API 32). |
| Quyền (`uses-permission`) | Không có | Ứng dụng **không xin quyền `INTERNET`** — chỉ riêng chi tiết này đã gợi ý mạnh mẽ rằng việc kiểm tra đăng nhập diễn ra hoàn toàn cục bộ trên thiết bị (client-side). |

> **[CHỤP ẢNH #4a-2]:** Chụp `AndroidManifest.xml` trong JADX-GUI (hoặc `bypass_login_dec/AndroidManifest.xml`), làm nổi bật 3 cờ `android:debuggable="true"`, `android:testOnly="true"`, `android:allowBackup="true"` cùng `android:exported="false"` ở Activity `com.example.trungquyenapp.User`.

---

##### Bước 3: Phân tích `classes3.dex` (`BuildConfig`, `MainActivity`, `User`)

Quét toàn bộ 4 tệp DEX cho thấy mã nguồn nghiệp vụ nằm gọn trong **`classes3.dex`** với đúng 4 class:

1. `Lcom/example/trungquyenapp/BuildConfig;` (`source=BuildConfig.java`)
2. `Lcom/example/trungquyenapp/MainActivity;` (`source=MainActivity.java`)
3. `Lcom/example/trungquyenapp/MainActivity$$ExternalSyntheticLambda0;` (`source=D8$$SyntheticClass`)
4. `Lcom/example/trungquyenapp/User;` (`source=User.java`)

###### 3.1. `BuildConfig`

Các trường tĩnh đã xác minh:

| Trường | Kiểu | Giá trị |
|---|---|---|
| `APPLICATION_ID` | `String` | `"com.example.trungquyenapp"` |
| `BUILD_TYPE` | `String` | `"debug"` |
| `DEBUG` | `boolean` | `true` (được gán trong `<clinit>` bằng `Boolean.parseBoolean("true")`) |
| `VERSION_CODE` | `int` | `1` |
| `VERSION_NAME` | `String` | `"1.0"` |

Điều này khẳng định đây là **bản build debug**, không trải qua bước đóng gói phát hành (release) hay rút gọn/làm rối mã nguồn.

###### 3.2. `MainActivity` và lambda xử lý nút đăng nhập

Tháo mã Dalvik của phương thức `MainActivity.onCreate(Bundle)` (`code_off=0x538`, `45` đơn vị lệnh):

```text
0000: invoke-super {v4, v5}, Landroidx/appcompat/app/AppCompatActivity;->onCreate(Landroid/os/Bundle;)V
0003: const v0, #2131427356 (0x7f0b001c)          // R.layout.activity_main
0006: invoke-virtual {v4, v0}, Lcom/example/trungquyenapp/MainActivity;->setContentView(I)V
0009: const v0, #2131231157 (0x7f0801b5)          // R.id.username (EditText ép kiểu về TextView)
000c: invoke-virtual {v4, v0}, Lcom/example/trungquyenapp/MainActivity;->findViewById(I)Landroid/view/View;
000f: move-result-object v0
0010: check-cast v0, Landroid/widget/TextView;
0012: const v1, #2131231021 (0x7f08012d)          // R.id.password (EditText ép kiểu về TextView)
0015: invoke-virtual {v4, v1}, Lcom/example/trungquyenapp/MainActivity;->findViewById(I)Landroid/view/View;
0018: move-result-object v1
0019: check-cast v1, Landroid/widget/TextView;
001b: const v2, #2131230938 (0x7f0800da)          // R.id.loginbtn (MaterialButton)
001e: invoke-virtual {v4, v2}, Lcom/example/trungquyenapp/MainActivity;->findViewById(I)Landroid/view/View;
0021: move-result-object v2
0022: check-cast v2, Lcom/google/android/material/button/MaterialButton;
0024: new-instance v3, Lcom/example/trungquyenapp/MainActivity$$ExternalSyntheticLambda0;
0026: invoke-direct {v3, v4, v0, v1}, Lcom/example/trungquyenapp/MainActivity$$ExternalSyntheticLambda0;-><init>(Lcom/example/trungquyenapp/MainActivity;Landroid/widget/TextView;Landroid/widget/TextView;)V
0029: invoke-virtual {v2, v3}, Lcom/google/android/material/button/MaterialButton;->setOnClickListener(Landroid/view/View$OnClickListener;)V
002c: return-void
```

Trình biên dịch **D8** tách biểu thức lambda của `loginbtn.setOnClickListener(...)` thành class tổng hợp `MainActivity$$ExternalSyntheticLambda0`. Khi người dùng bấm nút `LOGIN`, `onClick(View)` gọi thẳng tới phương thức `MainActivity.lambda$onCreate$0$com-example-trungquyenapp-MainActivity(TextView, TextView, View)` (`code_off=0x4ac`, `61` đơn vị lệnh, `regs=7, ins=4, outs=3`):

```text
0000: invoke-virtual {v4}, Landroid/widget/TextView;->getText()Ljava/lang/CharSequence;
0003: move-result-object v0
0004: invoke-interface {v0}, Ljava/lang/CharSequence;->toString()Ljava/lang/String;
0007: move-result-object v0
0008: const-string v1, 'admin' (str@43)           // dùng chung cho cả username và password
000a: invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
000d: move-result v0
000e: const/4 v2, #0                              // Toast.LENGTH_SHORT = 0
000f: if-eqz v0, 0033                             // nếu username != "admin" -> nhảy báo lỗi
0011: invoke-virtual {v5}, Landroid/widget/TextView;->getText()Ljava/lang/CharSequence;
0014: move-result-object v0
0015: invoke-interface {v0}, Ljava/lang/CharSequence;->toString()Ljava/lang/String;
0018: move-result-object v0
0019: invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
001c: move-result v0
001d: if-eqz v0, 0033                             // nếu password != "admin" -> nhảy báo lỗi
001f: const-string v0, 'LOGIN SUCCESSFUL' (str@13)
0021: invoke-static {v3, v0, v2}, Landroid/widget/Toast;->makeText(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;
0024: move-result-object v0
0025: invoke-virtual {v0}, Landroid/widget/Toast;->show()V
0028: new-instance v0, Landroid/content/Intent;
002a: const-class v1, Lcom/example/trungquyenapp/User;
002c: invoke-direct {v0, v3, v1}, Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V
002f: invoke-virtual {v3, v0}, Lcom/example/trungquyenapp/MainActivity;->startActivity(Landroid/content/Intent;)V
0032: goto 003c
0033: const-string v0, 'LOGIN FAILED !!!' (str@12)
0035: invoke-static {v3, v0, v2}, Landroid/widget/Toast;->makeText(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;
0038: move-result-object v0
0039: invoke-virtual {v0}, Landroid/widget/Toast;->show()V
003c: return-void
```

**Mã Java tương đương (tái tạo trực tiếp từ bytecode trên):**

```java
package com.example.trungquyenapp;

public class MainActivity extends AppCompatActivity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        TextView username = (TextView) findViewById(R.id.username);
        TextView password = (TextView) findViewById(R.id.password);
        MaterialButton loginbtn = (MaterialButton) findViewById(R.id.loginbtn);

        loginbtn.setOnClickListener(view -> {
            if (username.getText().toString().equals("admin")
                    && password.getText().toString().equals("admin")) {
                Toast.makeText(this, "LOGIN SUCCESSFUL", Toast.LENGTH_SHORT).show();
                startActivity(new Intent(this, User.class));
            } else {
                Toast.makeText(this, "LOGIN FAILED !!!", Toast.LENGTH_SHORT).show();
            }
        });
    }
}
```

**Các chi tiết kỹ thuật đáng chú ý:**

- Thanh ghi `v1` chỉ được nạp chuỗi `"admin"` (`str@43`) **một lần duy nhất**, sau đó dùng để so sánh với cả `username` (`v4`) lẫn `password` (`v5`).
- Thông báo khi đúng là `"LOGIN SUCCESSFUL"` (`str@13`), khi sai là `"LOGIN FAILED !!!"` (`str@12`), đều hiển thị với thời lượng `Toast.LENGTH_SHORT` (`0`).
- Ô `password` (`R.id.password`) trong `res/layout/activity_main.xml` có `android:inputType="0x81"` (`TYPE_CLASS_TEXT | TYPE_TEXT_VARIATION_PASSWORD`) để che ký tự trên giao diện, nhưng khi kiểm tra vẫn đọc chuỗi thuần qua `.getText().toString()`.
- Dòng `Forgot password?` (`R.id.forgotpass`) có trong layout nhưng `MainActivity.onCreate` **không hề gán listener** xử lý cho nó.

###### 3.3. `User`

Tháo mã Dalvik của `User.onCreate(Bundle)` (`code_off=0x5bc`, `10` đơn vị lệnh):

```text
0000: invoke-super {v1, v2}, Landroidx/appcompat/app/AppCompatActivity;->onCreate(Landroid/os/Bundle;)V
0003: const v0, #2131427357 (0x7f0b001d)          // R.layout.activity_user
0006: invoke-virtual {v1, v0}, Lcom/example/trungquyenapp/User;->setContentView(I)V
0009: return-void
```

Activity `User` **không kiểm tra lại** bất kỳ cờ xác thực, `Intent` extra hay phiên đăng nhập nào — hễ được mở là gọi ngay `setContentView(R.layout.activity_user)` và hiển thị trực tiếp nội dung từ tài nguyên chuỗi.

> **[CHỤP ẢNH #4a-3]:** Chụp mã nguồn Java đã dịch ngược của `MainActivity` (và `User`) trong JADX-GUI, làm nổi bật điều kiện so sánh cứng `"admin"` / `"admin"`, chuỗi Toast `"LOGIN SUCCESSFUL"` / `"LOGIN FAILED !!!"` và lệnh `startActivity(new Intent(this, User.class))`.

---

##### Bước 4: Phân tích layout `activity_user.xml` và bảng tài nguyên `resources.arsc` (`strings.xml`)

Kiểm tra tệp `res/layout/activity_user.xml` (được `User.onCreate` nạp qua `0x7f0b001d`):

```xml
<RelativeLayout android:layout_width="match_parent"
                android:layout_height="match_parent">
    <TextView
        android:id="@id/textview1"
        android:text="@string/here_your_flag" ... />     <!-- @0x7f10002d -->
    <TextView
        android:id="@id/textview2"
        android:text="@string/inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3" ... /> <!-- @0x7f100030 -->
</RelativeLayout>
```

*(Các tệp `content_user.xml`, `fragment_first.xml`, `fragment_second.xml` và các lớp `FragmentFirstBinding`, `FragmentSecondBinding`, `ContentUserBinding` trong `classes4.dex` là tài nguyên template thừa của Android Studio Basic Activity, không được `User.onCreate` sử dụng.)*

Tra cứu các mã tài nguyên tương ứng trong `resources.arsc` (và đối chiếu `R$string` trong `classes2.dex`):

| Resource ID (Hex / Dec) | Tên key (`strings.xml`) | Giá trị chuỗi thực tế |
|---|---|---|
| `0x7f10001c` (`2131755036`) | `app_name` | `"TrungQuyenApp"` |
| `0x7f10002a` (`2131755050`) | `forgot_password` | `"Forgot password?"` |
| `0x7f10002d` (`2131755053`) | `here_your_flag` | `"Here your flag:"` |
| `0x7f100030` (`2131755056`) | **`inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3`** | **`"inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}"`** |
| `0x7f100032` (`2131755058`) | `login` | `"LOGIN"` |
| `0x7f100087` (`2131755143`) | `password` | `"Password"` |
| `0x7f100090` (`2131755152`) | `sign_in` | `"Sign in"` |
| `0x7f100092` (`2131755154`) | `title_activity_user` | `"User"` |
| `0x7f100093` (`2131755155`) | `username` | `"Username"` |

Trong dữ liệu thô của `resources.arsc`, chuỗi `inseclab` xuất hiện **2 lần**: tại offset `0x6180` (giá trị flag trong string pool toàn cục) và tại offset `0x4f2a8` (tên key `inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3` trong bảng key strings). Ngoài ra trong `classes2.dex` cũng xuất hiện **1 lần** tại offset `0x56f76` dưới dạng tên trường tĩnh `R$string.inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3`. Nghĩa là **ngay cả tên resource key đã vô tình tiết lộ gần như toàn bộ flag** (chỉ bỏ ký tự đặc biệt `@`, `{`, `}`, `!`).

> **[CHỤP ẢNH #4a-4]:** Chụp `res/layout/activity_user.xml` và `res/values/strings.xml` trong JADX-GUI (hoặc kết quả tách từ `apktool`), thấy rõ dòng `here_your_flag` = `Here your flag:` và `inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3` = `inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}`.

---

#### 3. Các cách bypass login và lấy flag

##### Cách 1: Đăng nhập trực tiếp bằng thông tin cứng (`admin` / `admin`)

Sau khi dịch ngược `MainActivity`, cài đặt ứng dụng lên máy ảo/thiết bị Android (lưu ý **bắt buộc thêm `-t`** vì `android:testOnly="true"` trong `AndroidManifest.xml`):

```powershell
adb install -t .\bypass_login.apk
```

Nhập **`Username = admin`** và **`Password = admin`**, sau đó nhấn **`LOGIN`**. Ứng dụng hiển thị Toast `LOGIN SUCCESSFUL` và chuyển sang màn hình `User` có nội dung:

```text
Here your flag:
inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}
```

> **[CHỤP ẢNH #4a-5]:** *(Khi kiểm thử trên máy ảo/thiết bị Android)* Chụp màn hình cài đặt thành công bằng `adb install -t .\bypass_login.apk`, màn hình đăng nhập nhập `admin` / `admin` và màn hình `User` hiển thị dòng `Here your flag:` kèm `inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}`.

##### Cách 2: Đọc trực tiếp tài nguyên tĩnh (`resources.arsc` / `strings.xml`)

Vì flag được nhúng thẳng dạng văn bản rõ trong `resources.arsc` (và không bị mã hóa hay tải từ máy chủ), người phân tích thậm chí **không cần chạy hay bypass đăng nhập** vẫn lấy được flag bằng cách mở `res/values/strings.xml` trong JADX-GUI, chạy `apktool d`, hoặc tìm chuỗi trực tiếp trong `resources.arsc` bằng Python.

##### Cách 3: Có khởi chạy thẳng Activity `User` bằng `adb` được không?

**Không thể gọi trực tiếp từ shell thường (non-root).** Đã kiểm chứng trong `AndroidManifest.xml` rằng `com.example.trungquyenapp.User` đặt thuộc tính **`android:exported="false"`**. Do đó nếu chạy:

```powershell
adb shell am start -n com.example.trungquyenapp/.User
```

trên thiết bị/máy ảo chưa root, hệ thống `ActivityManager` sẽ từ chối với lỗi `SecurityException` (`Permission Denial`, không được phép gọi Activity không exported từ UID khác). Việc mở thẳng `User` chỉ khả thi trong 2 trường hợp:

1. Chạy từ môi trường có **quyền root** (`adb shell su -c "am start -n com.example.trungquyenapp/.User"`).
2. Sửa `android:exported="false"` thành **`android:exported="true"`** trong `AndroidManifest.xml` (sau khi giải nén bằng `apktool d`), build lại, ký lại và cài bằng `adb install -t`.

##### Cách 4: Vá bytecode Smali (loại bỏ kiểm tra đăng nhập), ký lại và cài đặt

Nếu muốn ép ứng dụng **bỏ qua điều kiện kiểm tra** và chấp nhận mọi username/password bất kỳ (đúng nghĩa kỹ thuật *client-side login bypass*):

1. Giải nén APK bằng `apktool`:
   ```powershell
   apktool d .\bypass_login.apk -o .\bypass_login_dec
   ```
2. Mở tệp Smali của `MainActivity` (trong thư mục `smali_classes3/com/example/trungquyenapp/MainActivity.smali`), tìm phương thức `lambda$onCreate$0$com-example-trungquyenapp-MainActivity` và vô hiệu hóa (hoặc xóa) **2 lệnh rẽ nhánh `if-eqz`**:
   ```smali
   const-string v1, "admin"
   invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
   move-result v0
   const/4 v2, 0x0
   # if-eqz v0, :cond_0    <-- vô hiệu hóa lệnh rẽ nhánh 1 (kiểm tra username)
   invoke-virtual {p2}, Landroid/widget/TextView;->getText()Ljava/lang/CharSequence;
   move-result-object v0
   invoke-interface {v0}, Ljava/lang/CharSequence;->toString()Ljava/lang/String;
   move-result-object v0
   invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
   move-result v0
   # if-eqz v0, :cond_0    <-- vô hiệu hóa lệnh rẽ nhánh 2 (kiểm tra password)
   const-string v0, "LOGIN SUCCESSFUL"
   ```
   *(Cũng có thể đảo `if-eqz` thành `if-nez` để chỉ chặn đúng `admin`/`admin` và cho mọi input khác đi qua; cách xóa hẳn 2 lệnh `if-eqz` đảm bảo 100% input đều chuyển sang `User`.)*
   **Lưu ý bổ sung:** có thể đồng thời đổi `android:testOnly="true"` thành `"false"` trong `AndroidManifest.xml` nếu muốn cài không cần `-t`, nhưng nếu giữ nguyên APK gốc thì bắt buộc dùng `adb install -t`.
3. Đóng gói lại, căn chỉnh (`zipalign`), tạo khóa debug tạm và ký lại bằng `apksigner` (APK gốc dùng `targetSdkVersion="32"` nên Android bắt buộc phải ký tối thiểu v2):
   ```powershell
   apktool b .\bypass_login_dec -o .\bypass_login_patched.apk
   zipalign -p -f 4 .\bypass_login_patched.apk .\bypass_login_aligned.apk
   keytool -genkey -v -keystore .\debug.jks -alias mykey -keyalg RSA -keysize 2048 -validity 10000
   apksigner sign --ks .\debug.jks --ks-key-alias mykey --out .\bypass_login_signed.apk .\bypass_login_aligned.apk
   adb install -t .\bypass_login_signed.apk
   ```
   *(Lưu ý: cần gỡ bản `com.example.trungquyenapp` cũ trước nếu đã cài, vì khác chữ ký sẽ gây lỗi `INSTALL_FAILED_UPDATE_INCOMPATIBLE`.)*

*(Hướng bổ sung với phân tích động: vì APK có `android:debuggable="true"`, người kiểm thử cũng có thể dùng JDWP debugger hoặc Frida hook `String.equals` / gọi trực tiếp `startActivity` mà không cần sửa APK trên đĩa.)*

> **[CHỤP ẢNH #4a-6]:** *(Tùy chọn nâng cao)* Chụp đoạn code Smali đã bỏ 2 dòng `if-eqz` trong `MainActivity.smali` cùng đầu ra lệnh `apktool b`, `apksigner sign` và `adb install -t`, kèm màn hình đăng nhập thành công với tài khoản bất kỳ (ví dụ `abc` / `123`).

---

#### 4. Phân tích lý thuyết: Lỗi lập trình của dev và Biện pháp khắc phục

##### 4.1. Các lỗi lập trình và cấu hình bảo mật của developer (kèm dẫn chứng thực tế từ `bypass_login.apk`)

1. **Hardcode thông tin đăng nhập dạng rõ trong mã nguồn client:**
   - *Dẫn chứng:* Trong `classes3.dex` (`MainActivity.lambda$onCreate$0$com-example-trungquyenapp-MainActivity`), chuỗi `"admin"` (`str@43`) được ghi thẳng bằng lệnh `const-string v1, 'admin'` và dùng làm cả tài khoản lẫn mật khẩu. Bất kỳ ai dịch ngược APK đều đọc được ngay trong vài giây.
2. **Xác thực hoàn toàn phía client (Client-side Authentication) và không kiểm soát truy cập ở màn hình đích:**
   - *Dẫn chứng:* Ứng dụng không có quyền `INTERNET`, không gửi yêu cầu xác thực hay kiểm tra session token từ máy chủ. Toàn bộ quyết định truy cập nằm trong 2 lệnh `if-eqz` có thể bị sửa/hook dễ dàng. Bản thân `User.onCreate()` cũng không xác minh lại trạng thái đăng nhập mà hiển thị ngay layout chứa flag.
3. **Lưu dữ liệu nhạy cảm (flag) dạng văn bản rõ trong tài nguyên ứng dụng (`resources.arsc`):**
   - *Dẫn chứng:* Giá trị `inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}` nằm trực tiếp tại resource ID `0x7f100030` trong `resources.arsc` (`res/values/strings.xml`). Tệ hơn nữa, **chính tên key tài nguyên** (`inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3`) còn lộ rõ gần như nguyên văn flag và cũng lọt vào `classes2.dex` (`R$string`).
4. **Phát hành nhầm bản build Debug / Test với cấu hình không an toàn:**
   - *Dẫn chứng:* `AndroidManifest.xml` bật `android:debuggable="true"` (cho phép gắn debugger và `run-as`), `android:testOnly="true"` (chỉ dành cho môi trường test), đồng thời `BuildConfig` ghi rõ `BUILD_TYPE = "debug"` và `DEBUG = true`.
5. **Bật sao lưu dữ liệu ứng dụng (`android:allowBackup="true"`):**
   - *Dẫn chứng:* Trong `AndroidManifest.xml`, `android:allowBackup="true"` được giữ mặc định. Nếu ứng dụng thực tế lưu token, cache hoặc dữ liệu nhạy cảm cục bộ, chúng có thể bị trích xuất qua cơ chế backup (đặc biệt trên Android cũ hoặc khi kết hợp `debuggable="true"`).
6. **Không bật thu gọn và làm rối mã nguồn/tài nguyên (R8/ProGuard):**
   - *Dẫn chứng:* Toàn bộ tên lớp và phương thức (`MainActivity`, `User`, `lambda$onCreate$0$com-example-trungquyenapp-MainActivity`), tên tệp nguồn gốc (`MainActivity.java`, `User.java`, `BuildConfig.java`) và cả tài nguyên template không dùng tới (`content_user.xml`, `fragment_first.xml`, `fragment_second.xml`) đều còn nguyên vẹn trong APK.
7. **Không có cơ chế kiểm tra toàn vẹn APK / chống chỉnh sửa (repackaging):**
   - *Dẫn chứng:* Kẻ tấn công có thể giải nén, xóa nhánh `if-eqz`, ký lại bằng khóa bất kỳ và cài chạy mà ứng dụng không phát hiện bị sửa đổi.
8. **Chức năng UI dở dang (lỗi chất lượng mã):**
   - *Dẫn chứng:* Layout `activity_main.xml` có nút/nhãn `Forgot password?` (`R.id.forgotpass`) nhưng không có sự kiện xử lý tương ứng trong `MainActivity.onCreate()`.

##### 4.2. Biện pháp khắc phục đề xuất

| Nhóm biện pháp | Hành động cụ thể |
|---|---|
| **1. Chuyển xác thực sang phía máy chủ (Server-side)** | Tuyệt đối không hardcode username/password hay logic kiểm tra quyền trong APK. Gửi thông tin đăng nhập qua **HTTPS (TLS)** tới backend API, máy chủ lưu mật khẩu dưới dạng băm an toàn (Argon2/bcrypt/scrypt kèm salt) và trả về token phiên ngắn hạn (JWT/opaque token) có phạm vi quyền rõ ràng. |
| **2. Không lưu bí mật / dữ liệu nhạy cảm trong APK** | Các bí mật, flag hoặc dữ liệu sau đăng nhập phải nằm trên máy chủ và chỉ trả về sau khi backend xác minh token hợp lệ. Không đưa bí mật vào `strings.xml`, `BuildConfig`, biến tĩnh hoặc đặt tên resource key mang nội dung nhạy cảm. Nếu bắt buộc phải lưu token/khóa cục bộ, dùng **Android Keystore** kết hợp `EncryptedSharedPreferences`. |
| **3. Bảo vệ cấu hình `AndroidManifest.xml` và bản Release** | Tắt `android:debuggable="false"` và bỏ `android:testOnly` ở bản release; đặt `android:allowBackup="false"` (hoặc cấu hình `fullBackupContent` / `dataExtractionRules` chặt chẽ); giữ **`android:exported="false"`** cho mọi Activity/Service/Provider nội bộ như `User` (đã làm đúng ở đây, cần tiếp tục duy trì và kiểm tra lại quyền/session ngay trong `User.onCreate()`). |
| **4. Rút gọn, làm rối mã nguồn và loại bỏ tài nguyên thừa** | Bật `minifyEnabled true` và `shrinkResources true` với **R8/ProGuard** trong build type `release` để làm rối tên lớp/phương thức, loại bỏ `FragmentFirst`/`FragmentSecond`/`content_user.xml` không sử dụng và xóa thông tin gỡ lỗi không cần thiết. |
| **5. Kiểm tra toàn vẹn ứng dụng & phòng thủ nhiều lớp** | Tích hợp kiểm tra chữ ký ứng dụng hoặc **Play Integrity API** phía backend để phát hiện APK đã bị repackage/vá Smali; dùng Network Security Config / certificate pinning phù hợp để hạn chế chặn bắt lưu lượng. *(Lưu ý: làm rối mã và kiểm tra phía client chỉ nâng cao chi phí dịch ngược, **không** thể thay thế xác thực và kiểm soát truy cập phía máy chủ.)* |
| **6. Kiểm thử bảo mật trước khi phát hành** | Bổ sung bước rà soát tự động (MobSF / lint / secret scanner) trong CI/CD để phát hiện sớm chuỗi nhạy cảm hardcode, cờ `debuggable`/`testOnly`/`allowBackup` sai lệch và hoàn thiện các chức năng UI còn bỏ ngỏ (như `forgotpass`). |

---

#### 5. Kết luận

- **Thông tin đăng nhập bị hardcode trong `MainActivity` (`classes3.dex`):** `username = admin`, `password = admin` (dùng chung một hằng chuỗi `"admin"` tại `str@43`).
- **Flag nằm dạng văn bản rõ tại:** `resources.arsc` (`res/values/strings.xml`), resource ID `0x7f100030` (`inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3`).
- **Lưu ý cài đặt & Manifest:** `android:testOnly="true"` (cần `adb install -t`), `android:debuggable="true"`, `android:allowBackup="true"`, Activity `User` có `android:exported="false"` (không gọi thẳng được từ shell thường).
- **Flag (4a):** **`inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}`** (độ dài `41` byte, SHA-256: `8064eec17e589aac6278ebd481d2ec33ef253a3daf17a5ac682ed478f095ccf3`).

---

#### 6. Checklist ảnh chụp cần chèn vào báo cáo

| Mã ảnh | Bắt buộc? | Nội dung cần chụp |
|---|---|---|
| **`#4a-1`** | Có | Terminal hiển thị kích thước (`3638053` byte) + SHA-256 của `bypass_login.apk`, kèm giao diện JADX-GUI mở package `com.example.trungquyenapp`. |
| **`#4a-2`** | Có | `AndroidManifest.xml` làm nổi bật `debuggable="true"`, `testOnly="true"`, `allowBackup="true"` và `User` với `exported="false"`. |
| **`#4a-3`** | Có | Mã nguồn `MainActivity` (và `User`) trong JADX-GUI thấy rõ so sánh cứng `"admin"`/`"admin"`, Toast `"LOGIN SUCCESSFUL"` / `"LOGIN FAILED !!!"` và `Intent` tới `User.class`. |
| **`#4a-4`** | Có | `res/layout/activity_user.xml` và `res/values/strings.xml` hiển thị `here_your_flag` và `inseclab_w3lc0m3_t0_ndr01d_ch_ll3ng3` = `inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}`. |
| **`#4a-5`** | Có | Cài đặt bằng `adb install -t .\bypass_login.apk`, nhập `admin` / `admin` trên emulator/thiết bị và màn hình `User` hiện flag. |
| **`#4a-6`** | Tùy chọn | Đoạn Smali đã vá bỏ 2 dòng `if-eqz`, quá trình `apktool b` + `apksigner sign` + `adb install -t`, và đăng nhập thành công bằng tài khoản bất kỳ. |
