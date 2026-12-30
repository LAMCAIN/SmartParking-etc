require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const os = require('os');
const SERVER_BOOT_ID = Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json({ limit: '6mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Kết nối MySQL Pool (hỗ trợ đa luồng, giảm độ trễ qua cổng ETC)
const pool = mysql.createPool({
  host: process.env.DB_HOST || '127.0.0.1',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'smart_parking',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// ==================== TIỆN ÍCH CHUNG ====================
function makeId(prefix) {
  return `${prefix}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
}

function nowTimeStr() {
  return new Date().toLocaleTimeString('vi-VN');
}

function mapUser(u) {
  return {
    id: u.id,
    role: u.role,
    name: u.name,
    phone: u.phone,
    wallet: Number(u.wallet || 0),
    freePasses: Number(u.free_passes || 0),
    classInfo: u.class_info || '',
    autoEtcLimit: Number(u.auto_etc_limit || 10000),
    shift: u.shift_info || '',
    salaryBalance: Number(u.salary_balance || 0),
    bankName: u.bank_name || '',
    bankAccount: u.bank_account || '',
    bankOwner: u.bank_owner || '',
    department: u.department || ''
  };
}

function mapVehicle(v) {
  return {
    plate: v.plate,
    model: v.model,
    ownerId: v.owner_id,
    ownerName: v.owner_name || '',
    ownerPhone: v.owner_phone || '',
    inside: Boolean(v.inside),
    garageId: v.garage_id || '',
    entryTime: v.entry_time ? new Date(v.entry_time).getTime() : 0,
    locked2FA: Boolean(v.locked_2fa),
    hardLock: Boolean(v.hard_lock),
    etcEnabled: Boolean(v.etc_enabled),
    etcTag: v.etc_tag,
    preUnlockUntil: v.pre_unlock_until ? new Date(v.pre_unlock_until).getTime() : 0,
    sessionToken: v.session_token || '',
    finedDouble: Boolean(v.fined_double)
  };
}

// Tự động băm mật khẩu seed ('123') sang bcrypt ở lần chạy đầu tiên
async function ensureSeedPasswordsHashed() {
  const [rows] = await pool.execute("SELECT id, password_hash FROM users WHERE password_hash NOT LIKE '$2%'");
  for (const row of rows) {
    const hashed = await bcrypt.hash(String(row.password_hash), 10);
    await pool.execute('UPDATE users SET password_hash = ? WHERE id = ?', [hashed, row.id]);
  }
  if (rows.length > 0) {
    console.log(`[SECURITY] Đã tự động băm bcrypt cho ${rows.length} tài khoản mẫu trong MySQL.`);
  }
}

// Middleware xác thực token phiên từ bảng user_sessions
async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token) return res.status(401).json({ error: 'Vui lòng đăng nhập lại.' });

    const [rows] = await pool.execute(
      `SELECT u.* FROM user_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > NOW()`,
      [token]
    );
    if (!rows.length) return res.status(401).json({ error: 'Phiên đăng nhập đã hết hạn.' });

    req.user = mapUser(rows[0]);
    req.token = token;
    next();
  } catch (err) {
    console.error('Auth error:', err);
    res.status(500).json({ error: 'Lỗi xác thực hệ thống.' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Bạn không có quyền thực hiện thao tác này.' });
    }
    next();
  };
}

async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.execute(
    'INSERT INTO user_sessions (token, user_id, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))',
    [token, userId]
  );
  return token;
}

// ==================== XỬ LÝ LÕI CỔNG VÀO / RA (TRANSACTION) ====================
async function executeGateEntry({ plate, garageId, laneMode, matchedBy }) {
  const tStart = process.hrtime.bigint();
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    const [gRows] = await conn.execute('SELECT * FROM garages WHERE id = ? FOR UPDATE', [garageId]);
    if (!gRows.length) throw { status: 400, msg: 'Không tìm thấy nhà xe.' };
    const garage = gRows[0];

    const [vRows] = await conn.execute(
      `SELECT v.*, u.name AS owner_name, u.phone AS owner_phone
       FROM vehicles v JOIN users u ON u.id = v.owner_id
       WHERE v.plate = ? FOR UPDATE`,
      [plate]
    );
    const vehicle = vRows[0] || null;

    const [tRows] = await conn.execute(
      "SELECT * FROM guest_tickets WHERE plate = ? AND status = 'IN' FOR UPDATE",
      [plate]
    );
    const activeTicket = tRows[0] || null;

    if ((vehicle && vehicle.inside) || activeTicket) {
      await conn.rollback();
      return { ok: false, blocked: true, barrierCommand: 'DENY', message: `Xe ${plate} hiện đang ở trong bãi rồi!` };
    }

    if (garage.occupied >= garage.capacity) {
      await conn.rollback();
      return {
        ok: false, blocked: true, barrierCommand: 'DENY',
        message: `TỪ CHỐI: ${garage.name} ĐÃ ĐẦY (${garage.occupied}/${garage.capacity})!`
      };
    }

    if (vehicle && vehicle.hard_lock) {
      await conn.rollback();
      return {
        ok: false, blocked: true, barrierCommand: 'DENY',
        message: `CHẶN AN NINH: Xe ${plate} đang bật Khóa cứng khẩn cấp!`
      };
    }

    const isEtc = Boolean(vehicle && vehicle.etc_enabled && laneMode === 'ETC');
    const sessionToken = 'TK-' + crypto.randomBytes(3).toString('hex').toUpperCase();

    await conn.execute('UPDATE garages SET occupied = occupied + 1 WHERE id = ?', [garageId]);

    if (vehicle) {
      await conn.execute(
        `UPDATE vehicles
         SET inside = 1, garage_id = ?, entry_time = NOW(), locked_2fa = 1,
             pre_unlock_until = NULL, session_token = ?
         WHERE plate = ?`,
        [garageId, sessionToken, plate]
      );
      const elapsedMs = Number(process.hrtime.bigint() - tStart) / 1e6;
      const latencyStr = `${(elapsedMs / 1000).toFixed(3)}s`;
      const methodLabel = matchedBy === 'ARDUINO_UID'
        ? `ETC Arduino (${vehicle.etc_tag})`
        : (isEtc ? `ETC (${vehicle.etc_tag})` : 'App Sinh viên');

      await conn.execute(
        `INSERT INTO history_logs (id, plate, owner_id, garage_id, action, log_time, duration, fee, method, latency, security_note)
         VALUES (?, ?, ?, ?, ?, ?, '-', 0, ?, ?, ?)`,
        [
          makeId('LOG'), plate, vehicle.owner_id, garageId,
          isEtc ? 'VÀO BÃI (ETC)' : 'VÀO BÃI (APP)',
          nowTimeStr(), methodLabel, latencyStr,
          `Tự động Khóa 2FA + Token ${sessionToken}`
        ]
      );

      await conn.commit();
      return {
        ok: true, action: 'ENTRY', barrierCommand: 'OPEN', latency: latencyStr,
        message: isEtc
          ? `ETC KHÔNG DỪNG (${latencyStr}): Xe ${plate} VÀO ${garage.name}, tự bật Khóa 2FA!`
          : `VÀO BÃI (${latencyStr}): Xe ${plate} đã cấp Token & bật Khóa 2 lớp!`
      };
    } else {
      const ticketId = 'CARD-' + Math.floor(100 + Math.random() * 899) + '-' + crypto.randomBytes(1).toString('hex').toUpperCase();
      await conn.execute(
        `INSERT INTO guest_tickets (ticket_id, plate, garage_id, entry_time, status, fee_paid, mode)
         VALUES (?, ?, ?, NOW(), 'IN', 0, 'Thẻ từ')`,
        [ticketId, plate, garageId]
      );
      const elapsedMs = Number(process.hrtime.bigint() - tStart) / 1e6;
      const latencyStr = `${(elapsedMs / 1000).toFixed(3)}s`;
      await conn.commit();
      return {
        ok: true, action: 'ENTRY', barrierCommand: 'OPEN', latency: latencyStr,
        message: `CẤP THẺ TỪ ${ticketId}: Xe khách ${plate} VÀO ${garage.name}.`
      };
    }
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

async function executeGateExit({ plate, laneMode, matchedBy }) {
  const tStart = process.hrtime.bigint();
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    const [vRows] = await conn.execute(
      `SELECT v.*, u.name AS owner_name, u.wallet, u.free_passes,
              TIMESTAMPDIFF(SECOND, v.entry_time, NOW()) AS elapsed_sec,
              (v.pre_unlock_until IS NOT NULL AND v.pre_unlock_until > NOW()) AS pre_unlocked
       FROM vehicles v JOIN users u ON u.id = v.owner_id
       WHERE v.plate = ? FOR UPDATE`,
      [plate]
    );
    const vehicle = vRows[0] || null;

    const [tRows] = await conn.execute(
      `SELECT *, TIMESTAMPDIFF(SECOND, entry_time, NOW()) AS elapsed_sec
       FROM guest_tickets WHERE plate = ? AND status = 'IN' FOR UPDATE`,
      [plate]
    );
    const activeTicket = tRows[0] || null;

    if ((!vehicle || !vehicle.inside) && !activeTicket) {
      await conn.rollback();
      return { ok: false, blocked: true, barrierCommand: 'DENY', message: `Xe ${plate} đang ở ngoài bãi, không thể cho ra!` };
    }

    const garageId = vehicle && vehicle.inside ? vehicle.garage_id : activeTicket.garage_id;
    const isEtc = Boolean(vehicle && vehicle.etc_enabled && laneMode === 'ETC');

    if (vehicle && vehicle.inside) {
      const canFastEtc = isEtc && !vehicle.hard_lock;
      if (vehicle.hard_lock || (vehicle.locked_2fa && !vehicle.pre_unlocked && !canFastEtc)) {
        await conn.rollback();
        return {
          ok: false, blocked: true, barrierCommand: 'DENY',
          message: vehicle.hard_lock
            ? `CHẶN KHÓA CỨNG: Xe ${plate} đang báo mất / khóa khẩn cấp!`
            : `CHẶN KHÓA 2 LỚP: Sinh viên chưa mở khóa trên App (hoặc chưa bật ETC)!`
        };
      }

      const elapsedSec = Math.max(0, Number(vehicle.elapsed_sec || 0));
      const isFreeGrace = elapsedSec <= 10; // Quy ước: 10 giây = 5 phút
      let baseFee = isFreeGrace ? 0 : 5000;
      if (vehicle.fined_double && !isFreeGrace) baseFee *= 2;

      let paymentNote = '';
      if (isFreeGrace) {
        paymentNote = `Miễn phí 0đ (${elapsedSec}s <= 5 phút)`;
      } else if (vehicle.free_passes > 0 && !vehicle.fined_double) {
        await conn.execute('UPDATE users SET free_passes = free_passes - 1 WHERE id = ?', [vehicle.owner_id]);
        paymentNote = `Trừ 1 lượt miễn phí (Còn ${vehicle.free_passes - 1} lượt)`;
        baseFee = 0;
      } else if (vehicle.wallet >= baseFee) {
        await conn.execute('UPDATE users SET wallet = wallet - ? WHERE id = ?', [baseFee, vehicle.owner_id]);
        const remain = vehicle.wallet - baseFee;
        paymentNote = isEtc
          ? `ETC trừ tự động ${baseFee.toLocaleString('vi-VN')} đ (Ví còn ${remain.toLocaleString('vi-VN')} đ)`
          : `Trừ ví App ${baseFee.toLocaleString('vi-VN')} đ (Ví còn ${remain.toLocaleString('vi-VN')} đ)`;
      } else {
        await conn.rollback();
        return {
          ok: false, blocked: true, barrierCommand: 'DENY',
          message: `VÍ KHÔNG ĐỦ TIỀN: Cần ${baseFee.toLocaleString('vi-VN')} đ!`
        };
      }

      await conn.execute(
        `UPDATE vehicles
         SET inside = 0, garage_id = NULL, entry_time = NULL, locked_2fa = 0,
             pre_unlock_until = NULL, session_token = '', fined_double = 0
         WHERE plate = ?`,
        [plate]
      );
      await conn.execute('UPDATE garages SET occupied = GREATEST(0, occupied - 1) WHERE id = ?', [garageId]);

      const elapsedMs = Number(process.hrtime.bigint() - tStart) / 1e6;
      const latencyStr = `${(elapsedMs / 1000).toFixed(3)}s`;
      await conn.execute(
        `INSERT INTO history_logs (id, plate, owner_id, garage_id, action, log_time, duration, fee, method, latency, security_note)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          makeId('LOG'), plate, vehicle.owner_id, garageId,
          isEtc ? 'RA BÃI (ETC)' : 'RA BÃI (APP)',
          nowTimeStr(), `${elapsedSec}s`, baseFee,
          matchedBy === 'ARDUINO_UID' ? 'ETC Arduino + MySQL' : (isEtc ? 'ETC Không dừng' : 'Ví điện tử App'),
          latencyStr, 'Khớp eTag + Đóng barie chống nối đuôi'
        ]
      );

      await conn.commit();
      return {
        ok: true, action: 'EXIT', barrierCommand: 'OPEN', latency: latencyStr,
        message: `${isEtc ? 'ETC QUA TRẠM' : 'XE RA CỔNG'} (${latencyStr}): ${paymentNote}`
      };
    } else {
      const elapsedSec = Math.max(0, Number(activeTicket.elapsed_sec || 0));
      const isFreeGrace = elapsedSec <= 10;
      const fee = isFreeGrace ? 0 : 5000;
      await conn.execute(
        "UPDATE guest_tickets SET status = 'OUT', exit_time = NOW(), fee_paid = ? WHERE ticket_id = ?",
        [fee, activeTicket.ticket_id]
      );
      await conn.execute('UPDATE garages SET occupied = GREATEST(0, occupied - 1) WHERE id = ?', [garageId]);
      const elapsedMs = Number(process.hrtime.bigint() - tStart) / 1e6;
      const latencyStr = `${(elapsedMs / 1000).toFixed(3)}s`;
      await conn.commit();
      return {
        ok: true, action: 'EXIT', barrierCommand: 'OPEN', latency: latencyStr,
        message: isFreeGrace
          ? `Thẻ từ ${activeTicket.ticket_id}: Miễn phí 0đ (${elapsedSec}s <= 5 phút)`
          : `THU TIỀN MẶT: +${fee.toLocaleString('vi-VN')} đ & Thu hồi thẻ ${activeTicket.ticket_id}`
      };
    }
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

// ==================== API XÁC THỰC ====================
app.post('/api/auth/login', async (req, res) => {
  try {
    const id = String(req.body.id || '').trim();
    const password = String(req.body.password || '');
    if (!id || !password) return res.status(400).json({ error: 'Nhập đầy đủ tài khoản và mật khẩu.' });

    const [rows] = await pool.execute('SELECT * FROM users WHERE id = ? OR phone = ? LIMIT 1', [id, id]);
    if (!rows.length) return res.status(401).json({ error: 'Sai tài khoản/SĐT hoặc mật khẩu!' });

    const userRow = rows[0];
    const match = await bcrypt.compare(password, userRow.password_hash);
    if (!match) return res.status(401).json({ error: 'Sai tài khoản/SĐT hoặc mật khẩu!' });

    const token = await createSession(userRow.id);
    res.json({ token, user: mapUser(userRow) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi máy chủ khi đăng nhập.' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const id = String(req.body.id || '').trim();
    const name = String(req.body.name || '').trim();
    const phone = String(req.body.phone || '').trim();
    const password = String(req.body.password || '');
    if (!id || !name || !phone || !password) {
      return res.status(400).json({ error: 'Vui lòng nhập đầy đủ thông tin.' });
    }
    if (!/^0\d{9}$/.test(phone)) {
      return res.status(400).json({ error: 'Số điện thoại phải gồm đúng 10 chữ số bắt đầu bằng 0.' });
    }

    const [exists] = await pool.execute('SELECT id FROM users WHERE id = ? OR phone = ?', [id, phone]);
    if (exists.length) return res.status(409).json({ error: 'MSSV hoặc Số điện thoại đã tồn tại!' });

    const hash = await bcrypt.hash(password, 10);
    await pool.execute(
      `INSERT INTO users (id, role, name, phone, password_hash, wallet, free_passes, class_info, auto_etc_limit)
       VALUES (?, 'student', ?, ?, ?, 20000, 1, 'Sinh viên mới', 10000)`,
      [id, name, phone, hash]
    );
    const token = await createSession(id);
    const [rows] = await pool.execute('SELECT * FROM users WHERE id = ?', [id]);
    res.status(201).json({ token, user: mapUser(rows[0]) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi khi đăng ký tài khoản.' });
  }
});

app.post('/api/auth/forgot/send-otp', async (req, res) => {
  try {
    const phone = String(req.body.phone || '').trim();
    if (!/^0\d{9}$/.test(phone)) {
      return res.status(400).json({ error: 'Vui lòng nhập đúng Số điện thoại 10 chữ số (không dùng MSSV)!' });
    }
    const [rows] = await pool.execute('SELECT id FROM users WHERE phone = ?', [phone]);
    if (!rows.length) return res.status(404).json({ error: 'Số điện thoại chưa được đăng ký!' });

    const code = String(crypto.randomInt(100000, 1000000));
    await pool.execute(
      `INSERT INTO otp_codes (phone, code, expires_at)
       VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 5 MINUTE))
       ON DUPLICATE KEY UPDATE code = VALUES(code), expires_at = VALUES(expires_at)`,
      [phone, code]
    );
    // Demo trả mã để hiển thị banner thông báo; thực tế sẽ gửi qua SMS Gateway.
    res.json({ message: `Đã gửi OTP về ${phone}`, demoOtp: code });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi tạo mã OTP.' });
  }
});

app.post('/api/auth/forgot/reset', async (req, res) => {
  try {
    const phone = String(req.body.phone || '').trim();
    const otp = String(req.body.otp || '').trim();
    const newPassword = String(req.body.newPassword || '');
    if (!phone || !otp || !newPassword) return res.status(400).json({ error: 'Nhập đủ thông tin đổi mật khẩu.' });

    const [rows] = await pool.execute(
      'SELECT * FROM otp_codes WHERE phone = ? AND code = ? AND expires_at > NOW()',
      [phone, otp]
    );
    if (!rows.length) return res.status(400).json({ error: 'Mã OTP sai hoặc đã hết hạn!' });

    const hash = await bcrypt.hash(newPassword, 10);
    await pool.execute('UPDATE users SET password_hash = ? WHERE phone = ?', [hash, phone]);
    await pool.execute('DELETE FROM otp_codes WHERE phone = ?', [phone]);
    res.json({ message: 'Đổi mật khẩu thành công!' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi đổi mật khẩu.' });
  }
});

app.post('/api/auth/logout', requireAuth, async (req, res) => {
  await pool.execute('DELETE FROM user_sessions WHERE token = ?', [req.token]);
  res.json({ ok: true });
});

// ==================== TẢI DỮ LIỆU ĐỒNG BỘ TỪ MYSQL (PHÂN QUYỀN) ====================
app.get('/api/state', requireAuth, async (req, res) => {
  try {
    const u = req.user;
    const [garages] = await pool.execute('SELECT * FROM garages ORDER BY id');

    let vehicles = [];
    let guestTickets = [];
    let historyLogs = [];
    let topupHistory = [];
    let salaryHistory = [];
    let unlockLogs = [];
    let reports = [];
    let staffList = [];

    if (u.role === 'student') {
      const [vRows] = await pool.execute(
        `SELECT v.*, u.name AS owner_name, u.phone AS owner_phone
         FROM vehicles v JOIN users u ON u.id = v.owner_id
         WHERE v.owner_id = ? ORDER BY v.created_at DESC`,
        [u.id]
      );
      vehicles = vRows.map(mapVehicle);

      const [hRows] = await pool.execute(
        'SELECT * FROM history_logs WHERE owner_id = ? ORDER BY created_at DESC LIMIT 100',
        [u.id]
      );
      historyLogs = hRows.map(h => ({
        id: h.id, plate: h.plate, ownerId: h.owner_id, garageId: h.garage_id,
        action: h.action, time: h.log_time, duration: h.duration, fee: Number(h.fee),
        method: h.method, latency: h.latency, security: h.security_note
      }));

      const [topRows] = await pool.execute(
        'SELECT * FROM topup_history WHERE user_id = ? ORDER BY created_at DESC LIMIT 50',
        [u.id]
      );
      topupHistory = topRows.map(t => ({
        id: t.id, userId: t.user_id, amount: Number(t.amount), method: t.method, time: t.log_time
      }));

      const myPlates = vehicles.map(v => v.plate);
      let rRows;
      if (myPlates.length > 0) {
        const placeholders = myPlates.map(() => '?').join(',');
        [rRows] = await pool.execute(
          `SELECT * FROM reports WHERE reporter_id = ? OR target_plate IN (${placeholders}) ORDER BY created_at DESC`,
          [u.id, ...myPlates]
        );
      } else {
        [rRows] = await pool.execute('SELECT * FROM reports WHERE reporter_id = ? ORDER BY created_at DESC', [u.id]);
      }
      reports = rRows.map(r => ({
        id: r.id, reporterId: r.reporter_id, reporterName: r.reporter_name, targetPlate: r.target_plate,
        garageId: r.garage_id, reason: r.reason, photoUrl: r.photo_url || '', status: r.status,
        appealReason: r.appeal_reason || '', appealPhoto: r.appeal_photo || '', appealStatus: r.appeal_status
      }));
    } else if (u.role === 'staff') {
      const [vRows] = await pool.execute(
        `SELECT v.*, u.name AS owner_name, u.phone AS owner_phone
         FROM vehicles v JOIN users u ON u.id = v.owner_id ORDER BY v.plate`
      );
      vehicles = vRows.map(mapVehicle);

      const [gRows] = await pool.execute('SELECT * FROM guest_tickets ORDER BY entry_time DESC LIMIT 100');
      guestTickets = gRows.map(t => ({
        ticketId: t.ticket_id, plate: t.plate, garageId: t.garage_id,
        entryTime: t.entry_time ? new Date(t.entry_time).getTime() : 0,
        status: t.status, feePaid: Number(t.fee_paid), mode: t.mode
      }));

      const [hRows] = await pool.execute('SELECT * FROM history_logs ORDER BY created_at DESC LIMIT 100');
      historyLogs = hRows.map(h => ({
        id: h.id, plate: h.plate, ownerId: h.owner_id, garageId: h.garage_id,
        action: h.action, time: h.log_time, duration: h.duration, fee: Number(h.fee),
        method: h.method, latency: h.latency, security: h.security_note
      }));

      const [rRows] = await pool.execute('SELECT * FROM reports ORDER BY created_at DESC');
      reports = rRows.map(r => ({
        id: r.id, reporterId: r.reporter_id, reporterName: r.reporter_name, targetPlate: r.target_plate,
        garageId: r.garage_id, reason: r.reason, photoUrl: r.photo_url || '', status: r.status,
        appealReason: r.appeal_reason || '', appealPhoto: r.appeal_photo || '', appealStatus: r.appeal_status
      }));

      const [ulRows] = await pool.execute('SELECT * FROM unlock_logs ORDER BY created_at DESC LIMIT 100');
      unlockLogs = ulRows.map(x => ({
        id: x.id, plate: x.plate, ownerName: x.owner_name, staffName: x.staff_name, reason: x.reason, time: x.log_time
      }));

      const [sRows] = await pool.execute(
        'SELECT * FROM salary_history WHERE staff_id = ? ORDER BY created_at DESC',
        [u.id]
      );
      salaryHistory = sRows.map(s => ({
        id: s.id, staffId: s.staff_id, staffName: s.staff_name, month: s.month, amount: Number(s.amount), time: s.log_time
      }));
    } else if (u.role === 'admin') {
      const [stRows] = await pool.execute("SELECT * FROM users WHERE role = 'staff' ORDER BY id");
      staffList = stRows.map(mapUser);

      const [hRows] = await pool.execute('SELECT * FROM history_logs ORDER BY created_at DESC LIMIT 200');
      historyLogs = hRows.map(h => ({
        id: h.id, plate: h.plate, ownerId: h.owner_id, garageId: h.garage_id,
        action: h.action, time: h.log_time, duration: h.duration, fee: Number(h.fee),
        method: h.method, latency: h.latency, security: h.security_note
      }));

      const [gRows] = await pool.execute('SELECT * FROM guest_tickets ORDER BY entry_time DESC LIMIT 200');
      guestTickets = gRows.map(t => ({
        ticketId: t.ticket_id, plate: t.plate, garageId: t.garage_id,
        entryTime: t.entry_time ? new Date(t.entry_time).getTime() : 0,
        status: t.status, feePaid: Number(t.fee_paid), mode: t.mode
      }));

      const [sRows] = await pool.execute('SELECT * FROM salary_history ORDER BY created_at DESC');
      salaryHistory = sRows.map(s => ({
        id: s.id, staffId: s.staff_id, staffName: s.staff_name, month: s.month, amount: Number(s.amount), time: s.log_time
      }));
    }

    res.json({
      user: u,
      garages,
      vehicles,
      guestTickets,
      historyLogs,
      topupHistory,
      salaryHistory,
      unlockLogs,
      reports,
      staffList
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Không tải được dữ liệu từ MySQL.' });
  }
});

// ==================== API SINH VIÊN ====================
app.post('/api/student/topup', requireAuth, requireRole('student'), async (req, res) => {
  const amount = Math.floor(Number(req.body.amount || 0));
  const method = String(req.body.method || 'Chuyển khoản VietQR').slice(0, 100);
  if (amount < 5000) return res.status(400).json({ error: 'Số tiền nạp tối thiểu 5.000 đ' });

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    await conn.execute('UPDATE users SET wallet = wallet + ? WHERE id = ?', [amount, req.user.id]);
    await conn.execute(
      'INSERT INTO topup_history (id, user_id, amount, method, log_time) VALUES (?, ?, ?, ?, ?)',
      [makeId('NAP'), req.user.id, amount, method, nowTimeStr()]
    );
    await conn.commit();
    res.json({ ok: true, message: `Nạp thành công ${amount.toLocaleString('vi-VN')} đ vào ví!` });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Lỗi nạp tiền.' });
  } finally {
    conn.release();
  }
});

app.post('/api/student/vehicles', requireAuth, requireRole('student'), async (req, res) => {
  try {
    const plate = String(req.body.plate || '').trim().toUpperCase();
    const model = String(req.body.model || '').trim();
    const etcEnabled = req.body.etcEnabled ? 1 : 0;
    const customTag = String(req.body.etcTag || '').trim().toUpperCase();
    if (!plate || !model) return res.status(400).json({ error: 'Nhập đủ biển số và dòng xe!' });

    const etcTag = customTag || ('ETAG-' + plate.replace(/[^A-Z0-9]/g, ''));
    const [exists] = await pool.execute('SELECT plate FROM vehicles WHERE plate = ? OR etc_tag = ?', [plate, etcTag]);
    if (exists.length) return res.status(409).json({ error: 'Biển số hoặc mã tem eTag này đã tồn tại!' });

    await pool.execute(
      `INSERT INTO vehicles (plate, model, owner_id, etc_enabled, etc_tag)
       VALUES (?, ?, ?, ?, ?)`,
      [plate, model, req.user.id, etcEnabled, etcTag]
    );
    res.status(201).json({ ok: true, message: `Đã đăng ký xe ${plate} (Mã tem: ${etcTag}).` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi đăng ký xe.' });
  }
});

app.patch('/api/vehicles/:plate/lock', requireAuth, requireRole('student'), async (req, res) => {
  const plate = req.params.plate.toUpperCase();
  const [rows] = await pool.execute('SELECT * FROM vehicles WHERE plate = ? AND owner_id = ?', [plate, req.user.id]);
  if (!rows.length) return res.status(404).json({ error: 'Không tìm thấy xe của bạn.' });
  if (!rows[0].inside) return res.status(400).json({ error: 'Chỉ được bật/tắt Khóa 2 lớp khi xe đang gửi trong bãi!' });

  const next = rows[0].locked_2fa ? 0 : 1;
  await pool.execute(
    'UPDATE vehicles SET locked_2fa = ?, pre_unlock_until = IF(? = 1, NULL, pre_unlock_until) WHERE plate = ?',
    [next, next, plate]
  );
  res.json({ ok: true, locked2FA: Boolean(next), message: `Xe ${plate}: Đã ${next ? 'BẬT' : 'TẮT'} Khóa 2 lớp.` });
});

app.patch('/api/vehicles/:plate/etc', requireAuth, requireRole('student'), async (req, res) => {
  const plate = req.params.plate.toUpperCase();
  const [rows] = await pool.execute('SELECT * FROM vehicles WHERE plate = ? AND owner_id = ?', [plate, req.user.id]);
  if (!rows.length) return res.status(404).json({ error: 'Không tìm thấy xe của bạn.' });

  const next = rows[0].etc_enabled ? 0 : 1;
  await pool.execute('UPDATE vehicles SET etc_enabled = ? WHERE plate = ?', [next, plate]);
  res.json({ ok: true, etcEnabled: Boolean(next), message: `Xe ${plate}: Đã ${next ? 'BẬT' : 'TẮT'} ETC Không dừng.` });
});

app.post('/api/vehicles/:plate/pre-unlock', requireAuth, requireRole('student'), async (req, res) => {
  const plate = req.params.plate.toUpperCase();
  const [rows] = await pool.execute('SELECT * FROM vehicles WHERE plate = ? AND owner_id = ?', [plate, req.user.id]);
  if (!rows.length) return res.status(404).json({ error: 'Không tìm thấy xe của bạn.' });
  if (!rows[0].inside) return res.status(400).json({ error: 'Xe phải đang ở trong bãi mới cần mở khóa chuẩn bị ra!' });

  await pool.execute(
    'UPDATE vehicles SET locked_2fa = 0, pre_unlock_until = DATE_ADD(NOW(), INTERVAL 60 SECOND) WHERE plate = ?',
    [plate]
  );
  res.json({ ok: true, message: `Xe ${plate}: Đã mở khóa nhanh ETC trong 60 giây!` });
});

app.patch('/api/vehicles/:plate/hard-lock', requireAuth, requireRole('student'), async (req, res) => {
  const plate = req.params.plate.toUpperCase();
  const [rows] = await pool.execute('SELECT * FROM vehicles WHERE plate = ? AND owner_id = ?', [plate, req.user.id]);
  if (!rows.length) return res.status(404).json({ error: 'Không tìm thấy xe của bạn.' });

  const next = rows[0].hard_lock ? 0 : 1;
  if (next && rows[0].inside) {
    await pool.execute('UPDATE vehicles SET hard_lock = 1, locked_2fa = 1, pre_unlock_until = NULL WHERE plate = ?', [plate]);
  } else {
    await pool.execute('UPDATE vehicles SET hard_lock = ? WHERE plate = ?', [next, plate]);
  }
  res.json({
    ok: true,
    hardLock: Boolean(next),
    message: next
      ? `CẢNH BÁO AN NINH: Đã kích hoạt KHÓA CỨNG cho ${plate} (Chặn cả làn ETC)!`
      : `Đã gỡ Khóa cứng khẩn cấp cho xe ${plate}.`
  });
});

// Gán mã UID thẻ/tem RFID thật từ Arduino cho biển số xe (Lưu trực tiếp vào MySQL)
app.patch('/api/vehicles/:plate/bind-tag', requireAuth, async (req, res) => {
  try {
    const plate = req.params.plate.toUpperCase();
    const etcTag = String(req.body.etcTag || '').trim().toUpperCase();
    if (!etcTag) return res.status(400).json({ error: 'Mã tem RFID không hợp lệ.' });

    const [rows] = await pool.execute('SELECT * FROM vehicles WHERE plate = ?', [plate]);
    if (!rows.length) return res.status(404).json({ error: 'Không tìm thấy biển số xe.' });

    if (req.user.role === 'student' && rows[0].owner_id !== req.user.id) {
      return res.status(403).json({ error: 'Bạn chỉ được gán tem cho xe của mình.' });
    }
    if (req.user.role === 'admin') {
      return res.status(403).json({ error: 'Vai trò quản trị viên không thực hiện gán tem trực tiếp.' });
    }

    const [dup] = await pool.execute('SELECT plate FROM vehicles WHERE etc_tag = ? AND plate <> ?', [etcTag, plate]);
    if (dup.length) return res.status(409).json({ error: `Tem ${etcTag} đã được gán cho xe ${dup[0].plate}!` });

    await pool.execute('UPDATE vehicles SET etc_tag = ?, etc_enabled = 1 WHERE plate = ?', [etcTag, plate]);
    res.json({ ok: true, message: `Đã lưu tem RFID thật [${etcTag}] cho xe ${plate} vào MySQL!` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi gán mã tem eTag.' });
  }
});

app.post('/api/reports', requireAuth, requireRole('student'), async (req, res) => {
  try {
    const targetPlate = String(req.body.targetPlate || '').trim().toUpperCase();
    const garageId = String(req.body.garageId || 'D3-5');
    const reason = String(req.body.reason || '').trim();
    const photoUrl = String(req.body.photoUrl || '');
    if (!targetPlate || !reason) return res.status(400).json({ error: 'Nhập đủ biển số và lý do vi phạm!' });

    await pool.execute(
      `INSERT INTO reports (id, reporter_id, reporter_name, target_plate, garage_id, reason, photo_url, status, appeal_status)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', 'NONE')`,
      [makeId('RPT'), req.user.id, req.user.name, targetPlate, garageId, reason, photoUrl]
    );
    res.status(201).json({ ok: true, message: 'Đã lưu báo cáo vi phạm kèm bằng chứng vào MySQL!' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi gửi báo cáo.' });
  }
});

app.post('/api/reports/:id/appeal', requireAuth, requireRole('student'), async (req, res) => {
  const reportId = req.params.id;
  const appealReason = String(req.body.appealReason || '').trim();
  const appealPhoto = String(req.body.appealPhoto || '');
  if (!appealReason) return res.status(400).json({ error: 'Vui lòng nhập nội dung khiếu nại!' });

  const [rRows] = await pool.execute('SELECT * FROM reports WHERE id = ?', [reportId]);
  if (!rRows.length) return res.status(404).json({ error: 'Không tìm thấy báo cáo.' });

  const [vRows] = await pool.execute(
    'SELECT plate FROM vehicles WHERE plate = ? AND owner_id = ?',
    [rRows[0].target_plate, req.user.id]
  );
  if (!vRows.length) return res.status(403).json({ error: 'Chỉ chủ xe bị báo cáo mới được khiếu nại.' });

  await pool.execute(
    "UPDATE reports SET appeal_reason = ?, appeal_photo = ?, appeal_status = 'PENDING' WHERE id = ?",
    [appealReason, appealPhoto, reportId]
  );
  res.json({ ok: true, message: 'Đã gửi đơn khiếu nại lên hệ thống!' });
});

// ==================== API CỔNG & NHÂN VIÊN ====================
app.post('/api/gate/entry', requireAuth, requireRole('staff'), async (req, res) => {
  try {
    const plate = String(req.body.plate || '').trim().toUpperCase();
    const garageId = String(req.body.garageId || 'D3-5');
    const laneMode = req.body.laneMode === 'STANDARD' ? 'STANDARD' : 'ETC';
    if (!plate) return res.status(400).json({ error: 'Vui lòng nhập biển số xe.' });

    const result = await executeGateEntry({ plate, garageId, laneMode, matchedBy: 'MANUAL' });
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(err.status || 500).json({ error: err.msg || 'Lỗi xử lý xe vào.' });
  }
});

app.post('/api/gate/exit', requireAuth, requireRole('staff'), async (req, res) => {
  try {
    const plate = String(req.body.plate || '').trim().toUpperCase();
    const laneMode = req.body.laneMode === 'STANDARD' ? 'STANDARD' : 'ETC';
    if (!plate) return res.status(400).json({ error: 'Vui lòng nhập biển số xe.' });

    const result = await executeGateExit({ plate, laneMode, matchedBy: 'MANUAL' });
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(err.status || 500).json({ error: err.msg || 'Lỗi xử lý xe ra.' });
  }
});

// Endpoint chuyên dụng cho Arduino RC522 quét mã tem thật (tra cứu UNIQUE INDEX etc_tag)
app.post('/api/gate/scan', requireAuth, requireRole('staff'), async (req, res) => {
  try {
    const tagUid = String(req.body.tagUid || '').trim().toUpperCase();
    const garageId = String(req.body.garageId || 'D3-5');
    const laneMode = req.body.laneMode === 'STANDARD' ? 'STANDARD' : 'ETC';
    if (!tagUid) return res.status(400).json({ error: 'Thiếu mã UID tem RFID.' });

    const [rows] = await pool.execute('SELECT * FROM vehicles WHERE etc_tag = ? LIMIT 1', [tagUid]);
    if (!rows.length) {
      return res.json({
        ok: false, blocked: true, barrierCommand: 'DENY', tagUid,
        message: `THẺ CHƯA ĐĂNG KÝ: Không tìm thấy mã tem [${tagUid}] trong MySQL!`
      });
    }

    const v = rows[0];
    const result = v.inside
      ? await executeGateExit({ plate: v.plate, laneMode, matchedBy: 'ARDUINO_UID' })
      : await executeGateEntry({ plate: v.plate, garageId, laneMode, matchedBy: 'ARDUINO_UID' });

    res.json({ ...result, plate: v.plate, tagUid });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi xử lý quét thẻ RFID.' });
  }
});

app.post('/api/staff/unlock', requireAuth, requireRole('staff'), async (req, res) => {
  const plate = String(req.body.plate || '').trim().toUpperCase();
  const reason = String(req.body.reason || '').trim();
  if (!plate || !reason) return res.status(400).json({ error: 'Nhập biển số và lý do xác minh!' });

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute(
      `SELECT v.*, u.name AS owner_name FROM vehicles v
       JOIN users u ON u.id = v.owner_id WHERE v.plate = ? FOR UPDATE`,
      [plate]
    );
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Không tìm thấy biển số đã đăng ký!' });
    }
    await conn.execute(
      'UPDATE vehicles SET locked_2fa = 0, hard_lock = 0, pre_unlock_until = DATE_ADD(NOW(), INTERVAL 60 SECOND) WHERE plate = ?',
      [plate]
    );
    await conn.execute(
      'INSERT INTO unlock_logs (id, plate, owner_name, staff_name, reason, log_time) VALUES (?, ?, ?, ?, ?, ?)',
      [makeId('UNL'), plate, rows[0].owner_name, req.user.name, reason, nowTimeStr()]
    );
    await conn.commit();
    res.json({ ok: true, message: `Đã mở khóa xe ${plate} và lưu nhật ký MySQL!` });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Lỗi mở khóa xe.' });
  } finally {
    conn.release();
  }
});

app.post('/api/staff/lost-card', requireAuth, requireRole('staff'), async (req, res) => {
  const plate = String(req.body.plate || '').trim().toUpperCase();
  const cccd = String(req.body.cccd || '').trim();
  if (!plate || !cccd) return res.status(400).json({ error: 'Nhập biển số và số CCCD đối chiếu!' });

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute(
      "SELECT * FROM guest_tickets WHERE plate = ? AND status = 'IN' FOR UPDATE",
      [plate]
    );
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Không tìm thấy xe khách đang gửi với biển số này!' });
    }
    const t = rows[0];
    await conn.execute(
      "UPDATE guest_tickets SET status = 'OUT', exit_time = NOW(), fee_paid = 25000 WHERE ticket_id = ?",
      [t.ticket_id]
    );
    await conn.execute('UPDATE garages SET occupied = GREATEST(0, occupied - 1) WHERE id = ?', [t.garage_id]);
    await conn.commit();
    res.json({ ok: true, message: `Đã xử lý mất thẻ xe ${plate} (Thu 25.000đ & xuất bãi).` });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Lỗi xử lý mất thẻ.' });
  } finally {
    conn.release();
  }
});

app.post('/api/staff/reports/:id/review', requireAuth, requireRole('staff'), async (req, res) => {
  const decision = String(req.body.decision || '');
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute('SELECT * FROM reports WHERE id = ? FOR UPDATE', [req.params.id]);
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Không tìm thấy báo cáo.' });
    }
    const r = rows[0];
    let msg = '';
    if (decision === 'APPROVE') {
      await conn.execute("UPDATE reports SET status = 'APPROVED' WHERE id = ?", [r.id]);
      await conn.execute('UPDATE users SET free_passes = free_passes + 1 WHERE id = ?', [r.reporter_id]);
      await conn.execute('UPDATE vehicles SET fined_double = 1 WHERE plate = ?', [r.target_plate]);
      msg = `Đã duyệt báo cáo: Phạt x2 xe ${r.target_plate} & +1 lượt gửi cho ${r.reporter_name}.`;
    } else if (decision === 'REJECT') {
      await conn.execute("UPDATE reports SET status = 'REJECTED' WHERE id = ?", [r.id]);
      msg = 'Đã bác bỏ báo cáo vi phạm.';
    } else if (decision === 'PENALIZE_REPORTER') {
      await conn.execute("UPDATE reports SET status = 'FALSE_REPORT' WHERE id = ?", [r.id]);
      const [uRows] = await conn.execute('SELECT free_passes, wallet FROM users WHERE id = ? FOR UPDATE', [r.reporter_id]);
      if (uRows.length && uRows[0].free_passes > 0) {
        await conn.execute('UPDATE users SET free_passes = free_passes - 1 WHERE id = ?', [r.reporter_id]);
      } else {
        await conn.execute('UPDATE users SET wallet = GREATEST(0, wallet - 10000) WHERE id = ?', [r.reporter_id]);
      }
      msg = `Đã phạt sinh viên ${r.reporter_name} do báo cáo sai sự thật!`;
    } else {
      await conn.rollback();
      return res.status(400).json({ error: 'Quyết định không hợp lệ.' });
    }
    await conn.commit();
    res.json({ ok: true, message: msg });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Lỗi duyệt báo cáo.' });
  } finally {
    conn.release();
  }
});

app.post('/api/staff/reports/:id/appeal-review', requireAuth, requireRole('staff'), async (req, res) => {
  const accept = Boolean(req.body.accept);
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute('SELECT * FROM reports WHERE id = ? FOR UPDATE', [req.params.id]);
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Không tìm thấy báo cáo.' });
    }
    const r = rows[0];
    if (accept) {
      await conn.execute("UPDATE reports SET appeal_status = 'ACCEPTED', status = 'OVERTURNED' WHERE id = ?", [r.id]);
      await conn.execute('UPDATE vehicles SET fined_double = 0 WHERE plate = ?', [r.target_plate]);
      await conn.execute('UPDATE users SET free_passes = GREATEST(0, free_passes - 1) WHERE id = ?', [r.reporter_id]);
    } else {
      await conn.execute("UPDATE reports SET appeal_status = 'REJECTED' WHERE id = ?", [r.id]);
    }
    await conn.commit();
    res.json({
      ok: true,
      message: accept ? `Đã chấp nhận khiếu nại & gỡ phạt xe ${r.target_plate}.` : 'Đã bác bỏ đơn khiếu nại.'
    });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Lỗi xử lý khiếu nại.' });
  } finally {
    conn.release();
  }
});

app.put('/api/staff/bank', requireAuth, requireRole('staff'), async (req, res) => {
  const bankName = String(req.body.bankName || '').trim();
  const bankAccount = String(req.body.bankAccount || '').trim();
  const bankOwner = String(req.body.bankOwner || '').trim().toUpperCase();
  if (!bankName || !bankAccount || !bankOwner) return res.status(400).json({ error: 'Nhập đủ thông tin ngân hàng!' });

  await pool.execute(
    'UPDATE users SET bank_name = ?, bank_account = ?, bank_owner = ? WHERE id = ?',
    [bankName, bankAccount, bankOwner, req.user.id]
  );
  res.json({ ok: true, message: 'Đã lưu tài khoản ngân hàng vào MySQL!' });
});

app.post('/api/staff/withdraw', requireAuth, requireRole('staff'), async (req, res) => {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute('SELECT salary_balance, bank_name, bank_account FROM users WHERE id = ? FOR UPDATE', [req.user.id]);
    const u = rows[0];
    if (!u.bank_account) {
      await conn.rollback();
      return res.status(400).json({ error: 'Vui lòng liên kết tài khoản ngân hàng trước khi rút!' });
    }
    if (u.salary_balance <= 0) {
      await conn.rollback();
      return res.status(400).json({ error: 'Số dư lương hiện bằng 0 đ!' });
    }
    const amt = Number(u.salary_balance);
    await conn.execute('UPDATE users SET salary_balance = 0 WHERE id = ?', [req.user.id]);
    await conn.commit();
    res.json({ ok: true, message: `Đã rút ${amt.toLocaleString('vi-VN')} đ về ${u.bank_name} (${u.bank_account})!` });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Lỗi rút lương.' });
  } finally {
    conn.release();
  }
});

// ==================== API QUẢN TRỊ VIÊN ====================
app.post('/api/admin/staff', requireAuth, requireRole('admin'), async (req, res) => {
  try {
    const id = String(req.body.id || '').trim();
    const name = String(req.body.name || '').trim();
    const phone = String(req.body.phone || '').trim();
    const shift = String(req.body.shift || 'Trực cổng tổng hợp').trim();
    if (!id || !name || !phone) return res.status(400).json({ error: 'Nhập đủ thông tin nhân viên!' });

    const [exists] = await pool.execute('SELECT id FROM users WHERE id = ? OR phone = ?', [id, phone]);
    if (exists.length) return res.status(409).json({ error: 'Mã tài khoản hoặc SĐT đã tồn tại!' });

    const hash = await bcrypt.hash('123', 10);
    await pool.execute(
      `INSERT INTO users (id, role, name, phone, password_hash, shift_info, salary_balance)
       VALUES (?, 'staff', ?, ?, ?, ?, 0)`,
      [id, name, phone, hash, shift]
    );
    res.status(201).json({ ok: true, message: `Đã tạo tài khoản ${name} (${id}), mật khẩu mặc định: 123.` });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Lỗi tạo tài khoản nhân viên.' });
  }
});

app.put('/api/admin/staff/:id', requireAuth, requireRole('admin'), async (req, res) => {
  const name = String(req.body.name || '').trim();
  const phone = String(req.body.phone || '').trim();
  const shift = String(req.body.shift || '').trim();
  await pool.execute(
    "UPDATE users SET name = ?, phone = ?, shift_info = ? WHERE id = ? AND role = 'staff'",
    [name, phone, shift, req.params.id]
  );
  res.json({ ok: true, message: 'Đã cập nhật thông tin nhân viên vào MySQL!' });
});

app.post('/api/admin/salary', requireAuth, requireRole('admin'), async (req, res) => {
  const staffId = String(req.body.staffId || '');
  const month = String(req.body.month || '').trim();
  const amount = Math.floor(Number(req.body.amount || 0));
  if (!staffId || !month || amount <= 0) return res.status(400).json({ error: 'Kiểm tra lại thông tin cấp lương!' });

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [stRows] = await conn.execute("SELECT id, name FROM users WHERE id = ? AND role = 'staff' FOR UPDATE", [staffId]);
    if (!stRows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Không tìm thấy nhân viên.' });
    }
    const [dup] = await conn.execute('SELECT id FROM salary_history WHERE staff_id = ? AND month = ?', [staffId, month]);
    if (dup.length) {
      await conn.rollback();
      return res.status(409).json({ error: `Nhân viên ${stRows[0].name} đã được trả lương tháng ${month} rồi!` });
    }

    await conn.execute('UPDATE users SET salary_balance = salary_balance + ? WHERE id = ?', [amount, staffId]);
    await conn.execute(
      'INSERT INTO salary_history (id, staff_id, staff_name, month, amount, log_time) VALUES (?, ?, ?, ?, ?, ?)',
      [makeId('SAL'), staffId, stRows[0].name, month, amount, nowTimeStr()]
    );
    await conn.commit();
    res.json({ ok: true, message: `Đã chuyển ${amount.toLocaleString('vi-VN')} đ lương tháng ${month} cho ${stRows[0].name}!` });
  } catch (err) {
    await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Lỗi cấp lương.' });
  } finally {
    conn.release();
  }
});

// ==================== API THÔNG TIN CÁ NHÂN ====================
app.put('/api/profile', requireAuth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const phone = String(req.body.phone || '').trim();
    const newPassword = String(req.body.newPassword || '');
    if (!name || !phone) return res.status(400).json({ error: 'Họ tên và SĐT không được để trống.' });

    if (newPassword) {
      const hash = await bcrypt.hash(newPassword, 10);
      await pool.execute('UPDATE users SET name = ?, phone = ?, password_hash = ? WHERE id = ?', [name, phone, hash, req.user.id]);
    } else {
      await pool.execute('UPDATE users SET name = ?, phone = ? WHERE id = ?', [name, phone, req.user.id]);
    }
    res.json({ ok: true, message: 'Đã cập nhật thông tin cá nhân vào MySQL!' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Số điện thoại này đã được tài khoản khác sử dụng!' });
    }
    console.error(err);
    res.status(500).json({ error: 'Lỗi cập nhật thông tin cá nhân.' });
  }
});

// ==================== TẠO BẢNG NHẬT KÝ CẤP LẠI MẬT KHẨU ====================
async function ensurePasswordResetLogsTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS password_reset_logs (
      id VARCHAR(40) PRIMARY KEY,
      student_id VARCHAR(50) NOT NULL,
      student_name VARCHAR(120) NOT NULL,
      staff_id VARCHAR(50) NOT NULL,
      staff_name VARCHAR(120) NOT NULL,
      reason VARCHAR(255) NOT NULL,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
  `);
}

// ==================== ADMIN: XÓA TÀI KHOẢN NHÂN VIÊN ====================
app.delete('/api/admin/staff/:id', requireAuth, requireRole('admin'), async (req, res) => {
  const staffId = String(req.params.id || '').trim();
  if (!staffId) {
    return res.status(400).json({ error: 'Thiếu mã tài khoản nhân viên.' });
  }
  if (staffId === req.user.id) {
    return res.status(400).json({ error: 'Không thể tự xóa tài khoản đang đăng nhập.' });
  }

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    const [rows] = await conn.query(
      'SELECT id, name, role FROM users WHERE id = ? LIMIT 1',
      [staffId]
    );
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Không tìm thấy tài khoản nhân viên.' });
    }
    if (rows[0].role !== 'staff') {
      await conn.rollback();
      return res.status(403).json({ error: 'Chỉ được phép xóa tài khoản có vai trò nhân viên (staff).' });
    }

    // Hủy toàn bộ phiên đăng nhập đang mở của nhân viên này (kiểm tra tên cột user_id)
    await conn.query('DELETE FROM user_sessions WHERE user_id = ?', [staffId]);

    await conn.query('DELETE FROM users WHERE id = ? AND role = ?', [staffId, 'staff']);

    await conn.commit();
    return res.json({
      ok: true,
      message: `Đã xóa tài khoản nhân viên ${rows[0].name} (${staffId}) khỏi MySQL.`
    });
  } catch (err) {
    await conn.rollback();
    if (err.code === 'ER_ROW_IS_REFERENCED_2' || err.errno === 1451) {
      return res.status(409).json({
        error: 'Không thể xóa vì nhân viên đã có dữ liệu liên kết (lịch sử lương hoặc mở khóa) trong MySQL. Hãy xóa các bản ghi liên quan trước nếu muốn xóa hẳn.'
      });
    }
    console.error('Lỗi xóa nhân viên:', err);
    return res.status(500).json({ error: 'Lỗi máy chủ khi xóa nhân viên.' });
  } finally {
    conn.release();
  }
});

// ==================== NHÂN VIÊN: HỖ TRỢ LẤY LẠI MẬT KHẨU SV ====================
app.get('/api/staff/students', requireAuth, requireRole('staff', 'admin'), async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    if (!q) {
      const [rows] = await pool.query(
        'SELECT id, name, phone FROM users WHERE role = ? ORDER BY id ASC LIMIT 20',
        ['student']
      );
      return res.json({ ok: true, students: rows });
    }

    const like = `%${q}%`;
    const [rows] = await pool.query(
      `SELECT id, name, phone
       FROM users
       WHERE role = ? AND (id LIKE ? OR name LIKE ? OR phone LIKE ?)
       ORDER BY id ASC
       LIMIT 20`,
      ['student', like, like, like]
    );
    return res.json({ ok: true, students: rows });
  } catch (err) {
    console.error('Lỗi tìm sinh viên:', err);
    return res.status(500).json({ error: 'Không thể tải danh sách sinh viên.' });
  }
});

app.get('/api/staff/password-resets', requireAuth, requireRole('staff', 'admin'), async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id,
              student_id AS studentId,
              student_name AS studentName,
              staff_id AS staffId,
              staff_name AS staffName,
              reason,
              DATE_FORMAT(created_at, '%d/%m/%Y %H:%i:%s') AS time
       FROM password_reset_logs
       ORDER BY created_at DESC
       LIMIT 30`
    );
    return res.json({ ok: true, logs: rows });
  } catch (err) {
    console.error('Lỗi tải nhật ký cấp lại mật khẩu:', err);
    return res.status(500).json({ error: 'Không thể tải nhật ký cấp lại mật khẩu.' });
  }
});

app.post('/api/staff/reset-student-password', requireAuth, requireRole('staff', 'admin'), async (req, res) => {
  const identifier = String(req.body.studentIdentifier || '').trim();
  const reason = String(req.body.reason || '').trim();
  const rawNewPassword = String(req.body.newPassword || '').trim();

  if (!identifier) {
    return res.status(400).json({ error: 'Vui lòng nhập MSSV hoặc số điện thoại sinh viên.' });
  }
  if (reason.length < 5) {
    return res.status(400).json({ error: 'Vui lòng ghi rõ thông tin đối chiếu (ít nhất 5 ký tự), VD: Đã kiểm tra thẻ SV & CCCD.' });
  }
  if (rawNewPassword && rawNewPassword.length < 6) {
    return res.status(400).json({ error: 'Mật khẩu tạm phải có ít nhất 6 ký tự (hoặc bỏ trống để tự sinh).' });
  }

  const tempPassword = rawNewPassword || ('Sp@' + crypto.randomBytes(3).toString('hex'));

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    // Chỉ cho phép đặt lại mật khẩu tài khoản sinh viên
    const [rows] = await conn.query(
      'SELECT id, name, phone, role FROM users WHERE role = ? AND (id = ? OR phone = ?) LIMIT 1',
      ['student', identifier, identifier]
    );
    if (!rows.length) {
      await conn.rollback();
      return res.status(404).json({ error: 'Không tìm thấy tài khoản sinh viên theo MSSV hoặc SĐT này.' });
    }

    const student = rows[0];
    const hashed = await bcrypt.hash(tempPassword, 10);

    // Nếu bảng users của bạn đặt tên cột mật khẩu là password_hash thì sửa chữ `password` bên dưới
    await conn.query(
      'UPDATE users SET password = ? WHERE id = ? AND role = ?',
      [hashed, student.id, 'student']
    );

    // Thu hồi phiên cũ để bảo vệ tài khoản sinh viên nếu bị lộ
    await conn.query('DELETE FROM user_sessions WHERE user_id = ?', [student.id]);

    // Ghi nhật ký xác minh
    const logId = 'RST-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
    await conn.query(
      `INSERT INTO password_reset_logs (id, student_id, student_name, staff_id, staff_name, reason)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [logId, student.id, student.name, req.user.id, req.user.name || req.user.id, reason]
    );

    await conn.commit();
    return res.json({
      ok: true,
      studentId: student.id,
      studentName: student.name,
      studentPhone: student.phone,
      tempPassword,
      message: `Đã cấp lại mật khẩu tạm cho ${student.name} (${student.id}).`
    });
  } catch (err) {
    await conn.rollback();
    console.error('Lỗi cấp lại mật khẩu SV:', err);
    return res.status(500).json({ error: 'Lỗi máy chủ khi cấp lại mật khẩu sinh viên.' });
  } finally {
    conn.release();
  }
});

// ==================== API KIỂM TRA TRẠNG THÁI SERVER ====================
app.get('/api/health', (req, res) => {
  res.json({ ok: true, bootId: SERVER_BOOT_ID });
});

// ==================== KHỞI ĐỘNG & TẮT SERVER AN TOÀN ====================
function getLanIPs() {
  const nets = os.networkInterfaces();
  const ips = [];
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      const isIPv4 = net.family === 'IPv4' || net.family === 4;
      if (isIPv4 && !net.internal) {
        ips.push(`http://${net.address}:${PORT} (${name})`);
      }
    }
  }
  return ips;
}

async function clearAllSessions(reason) {
  try {
    await pool.query('DELETE FROM user_sessions');
    console.log(`[SESSION] Đã xóa toàn bộ phiên đăng nhập (${reason}).`);
  } catch (err) {
    console.error('[SESSION] Lỗi khi xóa phiên đăng nhập:', err.message);
  }
}

let httpServer = null;
let isShuttingDown = false;

async function handleShutdown(signal) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  console.log(`\n[SERVER] Đang tắt (${signal}) — tự động đăng xuất tất cả tài khoản...`);
  await clearAllSessions(`tắt server ${signal}`);

  if (httpServer) {
    if (httpServer.closeAllConnections) httpServer.closeAllConnections();
    httpServer.close(() => {
      pool.end().finally(() => process.exit(0));
    });
    setTimeout(() => process.exit(0), 2000).unref();
  } else {
    pool.end().finally(() => process.exit(0));
  }
}

process.on('SIGINT', () => handleShutdown('SIGINT'));
process.on('SIGTERM', () => handleShutdown('SIGTERM'));

async function start() {
  try {
    await pool.query('SELECT 1');
    await ensureSeedPasswordsHashed();
    await ensurePasswordResetLogsTable();
    await clearAllSessions('khởi động server');

    // Lắng nghe trên '0.0.0.0' để thiết bị khác cùng mạng Wi-Fi truy cập được
    httpServer = app.listen(PORT, '0.0.0.0', () => {
      console.log(`SmartParking ETC + MySQL đang chạy trên máy này: http://localhost:${PORT}`);
      const lanUrls = getLanIPs();
      if (lanUrls.length > 0) {
        console.log('Truy cập từ thiết bị khác cùng mạng Wi-Fi:');
        lanUrls.forEach((u) => console.log('  -> ' + u));
      }
    });

    httpServer.on('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        console.error(`Cổng ${PORT} đang được sử dụng! Hãy tắt server cũ hoặc đổi PORT trong .env.`);
      } else {
        console.error('Lỗi khởi động HTTP server:', err.message);
      }
      process.exit(1);
    });
  } catch (err) {
    console.error('KHÔNG KẾT NỐI ĐƯỢC MYSQL! Hãy bật MySQL trong XAMPP Control Panel và kiểm tra file .env.');
    console.error('Chi tiết lỗi:', err.message);
    process.exit(1);
  }
}

start();
