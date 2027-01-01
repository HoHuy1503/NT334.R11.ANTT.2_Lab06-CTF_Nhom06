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


---

#### 2. Quy trình phân tích chi tiết

##### Bước 1: Kiểm tra thông tin tệp và cấu trúc gói APK

Một tệp `.apk` thực chất là kho lưu trữ ZIP tuân theo cấu trúc ứng dụng Android (Manifest nhị phân, bytecode Dalvik `.dex`, bảng tài nguyên biên dịch `resources.arsc`, các layout XML nhị phân và khối chữ ký). Kiểm tra kích thước, mã băm và phân bố tệp cho thấy toàn bộ APK không có thư viện native (`.so`), cũng không bị nén/đóng gói lạ.

```powershell
# Kiểm tra mã băm SHA-256 và dung lượng
Get-FileHash .\bypass_login.apk -Algorithm SHA256
(Get-Item .\bypass_login.apk).Length
```
<img width="1115" height="204" alt="image" src="https://github.com/user-attachments/assets/370fbb03-33b5-468e-bfd7-46092904e55f" />

```powershell
# Mở bằng JADX-GUI để duyệt trực quan (hoặc giải nén bằng APKTool)
jadx-gui .\bypass_login.apk
apktool d .\bypass_login.apk -o .\bypass_login_dec
```
<img width="1919" height="708" alt="image" src="https://github.com/user-attachments/assets/4c214e22-18b0-4521-8970-50271ef12ee7" />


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
<img width="1919" height="1199" alt="image" src="https://github.com/user-attachments/assets/0f138ea3-9eb8-4099-878a-ab3b3c01514e" />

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
<img width="1919" height="755" alt="image" src="https://github.com/user-attachments/assets/e7e472f2-8a77-4f5c-90fe-89d30c8de5a2" />

###### 3.2. `MainActivity` và lambda xử lý nút đăng nhập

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
<img width="1919" height="1199" alt="image" src="https://github.com/user-attachments/assets/0a059dd6-67c1-44fd-bd50-cea3c0fe1748" />

**Các chi tiết kỹ thuật đáng chú ý:**

- Thanh ghi `v1` chỉ được nạp chuỗi `"admin"` (`str@43`) **một lần duy nhất**, sau đó dùng để so sánh với cả `username` (`v4`) lẫn `password` (`v5`).
- Thông báo khi đúng là `"LOGIN SUCCESSFUL"` (`str@13`), khi sai là `"LOGIN FAILED !!!"` (`str@12`), đều hiển thị với thời lượng `Toast.LENGTH_SHORT` (`0`).
- Ô `password` (`R.id.password`) trong `res/layout/activity_main.xml` có `android:inputType="0x81"` (`TYPE_CLASS_TEXT | TYPE_TEXT_VARIATION_PASSWORD`) để che ký tự trên giao diện, nhưng khi kiểm tra vẫn đọc chuỗi thuần qua `.getText().toString()`.
- Dòng `Forgot password?` (`R.id.forgotpass`) có trong layout nhưng `MainActivity.onCreate` **không hề gán listener** xử lý cho nó.

###### 3.3. `User`

<img width="1919" height="779" alt="image" src="https://github.com/user-attachments/assets/688e9ad2-3e69-47ca-86dd-4c8b1a79bbbf" />


Activity `User` **không kiểm tra lại** bất kỳ cờ xác thực, `Intent` extra hay phiên đăng nhập nào — hễ được mở là gọi ngay `setContentView(R.layout.activity_user)` và hiển thị trực tiếp nội dung từ tài nguyên chuỗi.


---

#### 3. Bypass login và lấy flag

##### Đăng nhập trực tiếp bằng thông tin cứng (`admin` / `admin`)

Sau khi dịch ngược `MainActivity`, cài đặt ứng dụng lên máy ảo/thiết bị Android (lưu ý **bắt buộc thêm `-t`** vì `android:testOnly="true"` trong `AndroidManifest.xml`):

```powershell
adb install -t .\bypass_login.apk
```

Nhập **`Username = admin`** và **`Password = admin`**, sau đó nhấn **`LOGIN`**. Ứng dụng hiển thị Toast `LOGIN SUCCESSFUL` và chuyển sang màn hình `User` có nội dung:

```text
Here your flag:
inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}
```

<img width="403" height="481" alt="Screenshot 2026-12-30 133733" src="https://github.com/user-attachments/assets/ca929e61-3e9e-4260-8617-db202d089e3b" />

---


#### 4. Kết luận

- **Thông tin đăng nhập bị hardcode trong `MainActivity` (`classes3.dex`):** `username = admin`, `password = admin` (dùng chung một hằng chuỗi `"admin"` tại `str@43`).
- **Lưu ý cài đặt & Manifest:** `android:testOnly="true"` (cần `adb install -t`), `android:debuggable="true"`, `android:allowBackup="true"`, Activity `User` có `android:exported="false"` (không gọi thẳng được từ shell thường).
- **Flag (4a):** **`inseclab{w3lc0m3_t0_@ndr01d_Ch@ll3ng3!!!}`**

---

