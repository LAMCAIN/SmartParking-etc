# SmartParking ETC + MySQL + Arduino

## Các bước chạy nhanh trên máy tính
0. Download file ZIP là đủ hết rồi.
1. Cài **XAMPP** (bật **MySQL**) và **Node.js (LTS)**.
2. Mở **phpMyAdmin** (`http://localhost/phpmyadmin`) → chọn tab **Import** → chọn file `smart_parking.sql` → nhấn **Go**.
3. Mở thư mục `SmartParking_MySQL` bằng **VS Code**, đổi tên `.env.example` thành `.env` (chỉnh `DB_PASSWORD` nếu MySQL của bạn có mật khẩu).
4. Mở Terminal trong VS Code, chạy:
   ```bash
   npm install
   npm start
   ```
5. Mở Chrome / Edge truy cập **`http://localhost:3000`** (vẫn dùng được Web Serial API kết nối Arduino RC522 + Servo SG90).

## Tài khoản kiểm thử (mật khẩu mặc định: `123`)
- Sinh viên: `20220001` hoặc `20220002`
- Nhân viên: `staff01` hoặc `staff02`
- Quản trị viên: `admin`
