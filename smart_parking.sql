-- =====================================================================
-- SmartParking ETC - Cơ sở dữ liệu MySQL / MariaDB (XAMPP compatible)
-- Hỗ trợ: Thu phí không dừng ETC (eTag / RFID UID), Bảo mật 2FA,
--         Chống SQL Injection, Băm mật khẩu bcrypt, Quản lý phiên.
-- Tương thích: MySQL 8.x (Workbench) & MariaDB 10.4+ (XAMPP phpMyAdmin)
-- =====================================================================

CREATE DATABASE IF NOT EXISTS smart_parking
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE smart_parking;

SET FOREIGN_KEY_CHECKS = 0;
DROP TABLE IF EXISTS user_sessions;
DROP TABLE IF EXISTS otp_codes;
DROP TABLE IF EXISTS unlock_logs;
DROP TABLE IF EXISTS reports;
DROP TABLE IF EXISTS salary_history;
DROP TABLE IF EXISTS topup_history;
DROP TABLE IF EXISTS history_logs;
DROP TABLE IF EXISTS guest_tickets;
DROP TABLE IF EXISTS vehicles;
DROP TABLE IF EXISTS garages;
DROP TABLE IF EXISTS users;
SET FOREIGN_KEY_CHECKS = 1;

-- 1. Bảng Nhà xe
CREATE TABLE garages (
  id VARCHAR(20) NOT NULL,
  name VARCHAR(100) NOT NULL,
  capacity INT NOT NULL DEFAULT 100,
  occupied INT NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  CHECK (occupied >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Bảng Người dùng (Sinh viên / Nhân viên / Quản trị viên)
-- Lưu ý: password_hash khi mới import chứa '123' để tiện demo;
-- server.js sẽ tự động băm sang chuẩn bcrypt ($2a$10$...) ngay khi khởi động lần đầu.
CREATE TABLE users (
  id VARCHAR(30) NOT NULL,
  role ENUM('student', 'staff', 'admin') NOT NULL DEFAULT 'student',
  name VARCHAR(100) NOT NULL,
  phone VARCHAR(15) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  wallet INT NOT NULL DEFAULT 0,
  free_passes INT NOT NULL DEFAULT 0,
  class_info VARCHAR(100) DEFAULT '',
  auto_etc_limit INT NOT NULL DEFAULT 10000,
  shift_info VARCHAR(120) DEFAULT '',
  salary_balance INT NOT NULL DEFAULT 0,
  bank_name VARCHAR(80) DEFAULT '',
  bank_account VARCHAR(40) DEFAULT '',
  bank_owner VARCHAR(100) DEFAULT '',
  department VARCHAR(120) DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_phone (phone),
  KEY idx_users_role (role)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Bảng Phiên đăng nhập (Bảo mật phía server, chống giả mạo vai trò)
CREATE TABLE user_sessions (
  token VARCHAR(64) NOT NULL,
  user_id VARCHAR(30) NOT NULL,
  expires_at DATETIME NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (token),
  KEY idx_sessions_user (user_id),
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id)
    REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Bảng Mã OTP khôi phục mật khẩu (Lưu phía server, có hạn 5 phút)
CREATE TABLE otp_codes (
  phone VARCHAR(15) NOT NULL,
  code VARCHAR(10) NOT NULL,
  expires_at DATETIME NOT NULL,
  PRIMARY KEY (phone)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Bảng Phương tiện & Thẻ ETC (eTag / RFID UID thật từ Arduino)
-- UNIQUE INDEX trên etc_tag giúp tra cứu tại cổng ETC đạt tốc độ mili-giây.
CREATE TABLE vehicles (
  plate VARCHAR(20) NOT NULL,
  model VARCHAR(100) NOT NULL,
  owner_id VARCHAR(30) NOT NULL,
  inside TINYINT(1) NOT NULL DEFAULT 0,
  garage_id VARCHAR(20) DEFAULT NULL,
  entry_time DATETIME DEFAULT NULL,
  locked_2fa TINYINT(1) NOT NULL DEFAULT 0,
  hard_lock TINYINT(1) NOT NULL DEFAULT 0,
  etc_enabled TINYINT(1) NOT NULL DEFAULT 1,
  etc_tag VARCHAR(64) NOT NULL,
  pre_unlock_until DATETIME DEFAULT NULL,
  session_token VARCHAR(32) DEFAULT '',
  fined_double TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (plate),
  UNIQUE KEY uq_vehicles_etc_tag (etc_tag),
  KEY idx_vehicles_owner (owner_id),
  KEY idx_vehicles_inside (inside),
  CONSTRAINT fk_vehicles_owner FOREIGN KEY (owner_id)
    REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_vehicles_garage FOREIGN KEY (garage_id)
    REFERENCES garages(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Bảng Vé thẻ từ (Xe khách vãng lai)
CREATE TABLE guest_tickets (
  ticket_id VARCHAR(30) NOT NULL,
  plate VARCHAR(20) NOT NULL,
  garage_id VARCHAR(20) NOT NULL,
  entry_time DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  exit_time DATETIME DEFAULT NULL,
  status ENUM('IN', 'OUT') NOT NULL DEFAULT 'IN',
  fee_paid INT NOT NULL DEFAULT 0,
  mode VARCHAR(40) NOT NULL DEFAULT 'Thẻ từ',
  PRIMARY KEY (ticket_id),
  KEY idx_guest_plate_status (plate, status),
  CONSTRAINT fk_guest_garage FOREIGN KEY (garage_id)
    REFERENCES garages(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Bảng Lịch sử ra/vào cổng & Nhật ký bảo mật
CREATE TABLE history_logs (
  id VARCHAR(30) NOT NULL,
  plate VARCHAR(20) NOT NULL,
  owner_id VARCHAR(30) DEFAULT NULL,
  garage_id VARCHAR(20) NOT NULL,
  action VARCHAR(60) NOT NULL,
  log_time VARCHAR(20) NOT NULL,
  duration VARCHAR(30) NOT NULL DEFAULT '-',
  fee INT NOT NULL DEFAULT 0,
  method VARCHAR(80) NOT NULL,
  latency VARCHAR(20) NOT NULL DEFAULT '-',
  security_note VARCHAR(160) NOT NULL DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_history_owner (owner_id),
  KEY idx_history_plate (plate),
  KEY idx_history_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Bảng Lịch sử nạp tiền ví sinh viên
CREATE TABLE topup_history (
  id VARCHAR(30) NOT NULL,
  user_id VARCHAR(30) NOT NULL,
  amount INT NOT NULL,
  method VARCHAR(100) NOT NULL,
  log_time VARCHAR(40) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_topup_user (user_id),
  CONSTRAINT fk_topup_user FOREIGN KEY (user_id)
    REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Bảng Lịch sử trả lương nhân viên (Chống trả trùng 2 lần cùng 1 tháng)
CREATE TABLE salary_history (
  id VARCHAR(30) NOT NULL,
  staff_id VARCHAR(30) NOT NULL,
  staff_name VARCHAR(100) NOT NULL,
  month VARCHAR(20) NOT NULL,
  amount INT NOT NULL,
  log_time VARCHAR(40) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_salary_staff_month (staff_id, month),
  CONSTRAINT fk_salary_staff FOREIGN KEY (staff_id)
    REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. Bảng Nhật ký nhân viên hỗ trợ mở khóa xe
CREATE TABLE unlock_logs (
  id VARCHAR(30) NOT NULL,
  plate VARCHAR(20) NOT NULL,
  owner_name VARCHAR(100) NOT NULL,
  staff_name VARCHAR(100) NOT NULL,
  reason VARCHAR(255) NOT NULL,
  log_time VARCHAR(40) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_unlock_plate (plate)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. Bảng Báo cáo vi phạm & Khiếu nại (MEDIUMTEXT chứa ảnh Base64)
CREATE TABLE reports (
  id VARCHAR(30) NOT NULL,
  reporter_id VARCHAR(30) NOT NULL,
  reporter_name VARCHAR(100) NOT NULL,
  target_plate VARCHAR(20) NOT NULL,
  garage_id VARCHAR(20) NOT NULL,
  reason VARCHAR(255) NOT NULL,
  photo_url MEDIUMTEXT,
  status ENUM('PENDING', 'APPROVED', 'REJECTED', 'FALSE_REPORT', 'OVERTURNED') NOT NULL DEFAULT 'PENDING',
  appeal_reason VARCHAR(255) DEFAULT '',
  appeal_photo MEDIUMTEXT,
  appeal_status ENUM('NONE', 'PENDING', 'ACCEPTED', 'REJECTED') NOT NULL DEFAULT 'NONE',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_reports_target (target_plate),
  KEY idx_reports_status (status),
  CONSTRAINT fk_reports_reporter FOREIGN KEY (reporter_id)
    REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_reports_garage FOREIGN KEY (garage_id)
    REFERENCES garages(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================================
-- DỮ LIỆU MẪU BAN ĐẦU (Đồng bộ với giao diện SmartParking ETC)
-- =====================================================================

INSERT INTO garages (id, name, capacity, occupied) VALUES
  ('D3-5', 'Nhà xe D3-5', 120, 84),
  ('D7-9', 'Nhà xe D7-9', 100, 93),
  ('D2-4-6', 'Nhà xe D2-4-6', 150, 110),
  ('C7', 'Nhà xe C7', 80, 80);

INSERT INTO users (id, role, name, phone, password_hash, wallet, free_passes, class_info, auto_etc_limit, shift_info, salary_balance, bank_name, bank_account, bank_owner, department) VALUES
  ('20220001', 'student', 'Nguyễn Minh Khoa', '0912345678', '123', 85000, 2, 'K67 - CNTT', 10000, '', 0, '', '', '', ''),
  ('20220002', 'student', 'Trần Thu Hà', '0987654321', '123', 40000, 1, 'K67 - Kinh tế', 10000, '', 0, '', '', '', ''),
  ('staff01', 'staff', 'Nguyễn Bảo An', '0901112222', '123', 0, 0, '', 0, 'Trực cổng A (D3-5 / D7-9)', 4500000, 'Vietcombank', '1029384756', 'NGUYEN BAO AN', ''),
  ('staff02', 'staff', 'Lê Hoàng Nam', '0903334444', '123', 0, 0, '', 0, 'Trực cổng B (D2-4-6 / C7)', 0, '', '', '', ''),
  ('admin', 'admin', 'Phạm Quản Trị', '0909998888', '123', 0, 0, '', 0, '', 0, '', '', '', 'Ban Quản lý Cơ sở vật chất');

INSERT INTO vehicles (plate, model, owner_id, inside, garage_id, entry_time, locked_2fa, hard_lock, etc_enabled, etc_tag, pre_unlock_until, session_token, fined_double) VALUES
  ('29D1-88999', 'Honda Vision Đen', '20220001', 1, 'D3-5', DATE_SUB(NOW(), INTERVAL 15 SECOND), 1, 0, 1, 'ETAG-29D188999', NULL, 'TK-98A1F2', 0),
  ('29B1-45678', 'Yamaha Exciter Xanh', '20220001', 0, NULL, NULL, 0, 0, 1, 'ETAG-29B145678', NULL, '', 0),
  ('30G1-11223', 'Honda Lead Trắng', '20220002', 1, 'D7-9', DATE_SUB(NOW(), INTERVAL 4 SECOND), 1, 0, 0, 'ETAG-30G111223', NULL, 'TK-44C7E9', 0);

INSERT INTO guest_tickets (ticket_id, plate, garage_id, entry_time, status, fee_paid, mode) VALUES
  ('CARD-101', '29H1-77777', 'D3-5', DATE_SUB(NOW(), INTERVAL 18 SECOND), 'IN', 0, 'Thẻ từ');

INSERT INTO history_logs (id, plate, owner_id, garage_id, action, log_time, duration, fee, method, latency, security_note) VALUES
  ('LOG-01', '29D1-88999', '20220001', 'D3-5', 'VÀO BÃI (ETC)', '10:15:12', '-', 0, 'ETC eTag + ANPR', '0.26s', 'Xác thực 2FA + Token phiên');

INSERT INTO topup_history (id, user_id, amount, method, log_time) VALUES
  ('NAP-01', '20220001', 50000, 'Chuyển khoản VietQR', 'Hôm qua 14:20');

INSERT INTO salary_history (id, staff_id, staff_name, month, amount, log_time) VALUES
  ('SAL-01', 'staff01', 'Nguyễn Bảo An', '11/2026', 4500000, '01/12/2026');

INSERT INTO reports (id, reporter_id, reporter_name, target_plate, garage_id, reason, photo_url, status, appeal_reason, appeal_photo, appeal_status) VALUES
  ('RPT-01', '20220002', 'Trần Thu Hà', '29D1-88999', 'D3-5', 'Đỗ chắn lối ra vào khu B', '', 'PENDING', '', '', 'NONE');
