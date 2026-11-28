<?php
session_start();
require 'db.php';

try {
    $pdo->exec("ALTER TABLE products ADD COLUMN IF NOT EXISTS description TEXT NULL");
} catch (Exception $e) {}

try {
    $pdo->exec("ALTER TABLE order_items ADD COLUMN IF NOT EXISTS status VARCHAR(20) DEFAULT 'pending'");
} catch (Exception $e) {}

try {
    $pdo->exec("ALTER TABLE orders ADD COLUMN IF NOT EXISTS paid_at DATETIME NULL");
} catch (Exception $e) {}

try {
    $pdo->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(100) NOT NULL UNIQUE,
            password VARCHAR(255) NOT NULL,
            full_name VARCHAR(150) NOT NULL,
            role VARCHAR(30) NOT NULL DEFAULT 'staff',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");
} catch (Exception $e) {}

// Bắt buộc đăng nhập trước khi vào trang quản trị / các tab, lưu lại đích đến
if (!isset($_SESSION['user_id'])) {
    $currentUri = $_SERVER['REQUEST_URI'] ?? 'admin.php';
    if (!empty($_GET['tab'])) {
        $_SESSION['redirect_to'] = 'admin.php?tab=' . urlencode($_GET['tab']);
    } elseif (strpos($currentUri, 'admin.php') !== false) {
        $_SESSION['redirect_to'] = $currentUri;
    } else {
        $_SESSION['redirect_to'] = 'admin.php';
    }
    header("Location: login.php");
    exit;
}

$role = strtolower(trim($_SESSION['role'] ?? 'staff'));
$is_owner = in_array($role, ['owner', 'admin'], true);
$is_kitchen = in_array($role, ['kitchen', 'chef'], true);
$is_staff = (!$is_owner && !$is_kitchen);

if (!isset($_SESSION['custom_users']) || !is_array($_SESSION['custom_users'])) {
    $_SESSION['custom_users'] = [];
}

if (isset($_GET['logout'])) {
    session_destroy();
    header("Location: login.php");
    exit;
}

$access_denied_msg = '';
$account_notice = '';
$account_error = '';

// Chặn mọi thao tác POST/GET liên quan đến Quản lý Menu hoặc Cấp tài khoản nếu không phải Chủ cửa hàng
$is_menu_post = ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && in_array($_POST['form_type'], ['category', 'product', 'create_staff_account'], true));
$is_menu_get = (isset($_GET['delete_product']) || isset($_GET['toggle_status']) || isset($_GET['delete_user']));
if (($is_menu_post || $is_menu_get) && !$is_owner) {
    http_response_code(403);
    die('Bạn không có quyền thực hiện thao tác này.');
}

// Chặn thao tác nấu xong món nếu không phải Bếp hoặc Chủ cửa hàng
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && $_POST['form_type'] === 'kitchen_cook_done' && !$is_owner && !$is_kitchen) {
    http_response_code(403);
    die('Chỉ tài khoản Bếp hoặc Chủ cửa hàng mới được thao tác tại Nhà Bếp.');
}

$allowed_tabs = ['admin_menu', 'admin_kitchen', 'admin_staff', 'admin_cashier', 'admin_reports'];
if ($is_owner) {
    $default_tab = 'admin_menu';
} elseif ($is_kitchen) {
    $default_tab = 'admin_kitchen';
} else {
    $default_tab = 'admin_staff';
}

$requested_tab = $_GET['tab'] ?? $default_tab;
if (!in_array($requested_tab, $allowed_tabs, true)) {
    $requested_tab = $default_tab;
}

if (($requested_tab === 'admin_menu' || $requested_tab === 'admin_reports') && !$is_owner) {
    $access_denied_msg = $requested_tab === 'admin_menu'
        ? 'Chỉ tài khoản Chủ cửa hàng mới được vào mục Quản lý Menu!'
        : 'Chỉ tài khoản Chủ cửa hàng mới được xem Báo cáo doanh thu!';
    $tab = $default_tab;
} elseif ($requested_tab === 'admin_kitchen' && $is_staff) {
    $access_denied_msg = 'Tài khoản Nhân viên không được vào mục Nhà Bếp!';
    $tab = 'admin_staff';
} else {
    $tab = $requested_tab;
}

// 0. Chủ cửa hàng cấp tài khoản mới cho Bếp hoặc Nhân viên
if ($is_owner && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && $_POST['form_type'] === 'create_staff_account') {
    $full_name = trim($_POST['staff_full_name'] ?? '');
    $username = trim($_POST['staff_username'] ?? '');
    $password = trim($_POST['staff_password'] ?? '');
    $staff_role = strtolower(trim($_POST['staff_role'] ?? 'staff'));

    if (!in_array($staff_role, ['kitchen', 'staff'], true)) {
        $staff_role = 'staff';
    }

    if ($full_name === '' || $username === '' || $password === '') {
        $account_error = 'Vui lòng nhập đầy đủ họ tên, tên đăng nhập và mật khẩu!';
    } elseif (!preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $username)) {
        $account_error = 'Tên đăng nhập chỉ dùng chữ cái, số, dấu gạch dưới (3-50 ký tự).';
    } elseif (strlen($password) < 4) {
        $account_error = 'Mật khẩu phải có ít nhất 4 ký tự!';
    } else {
        $exists = in_array($username, ['chu_osaka', 'bep_osaka', 'nv_osaka'], true) || isset($_SESSION['custom_users'][$username]);
        if (!$exists) {
            try {
                $chk = $pdo->prepare("SELECT id FROM users WHERE username = ? LIMIT 1");
                $chk->execute([$username]);
                if ($chk->fetch()) {
                    $exists = true;
                }
            } catch (Exception $e) {}
        }

        if ($exists) {
            $account_error = 'Tên đăng nhập "' . htmlspecialchars($username) . '" đã tồn tại!';
        } else {
            $hashed = password_hash($password, PASSWORD_DEFAULT);
            $savedDb = false;
            try {
                $ins = $pdo->prepare("INSERT INTO users (username, password, full_name, role) VALUES (?, ?, ?, ?)");
                $savedDb = $ins->execute([$username, $hashed, $full_name, $staff_role]);
            } catch (Exception $e) {
                $savedDb = false;
            }

            if (!$savedDb) {
                $_SESSION['custom_users'][$username] = [
                    'id' => time(),
                    'username' => $username,
                    'password' => $password,
                    'full_name' => $full_name,
                    'role' => $staff_role
                ];
            }

            $roleText = $staff_role === 'kitchen' ? 'Bếp' : 'Nhân viên';
            $account_notice = 'Đã cấp tài khoản ' . $roleText . ' "' . htmlspecialchars($username) . '" thành công!';
        }
    }
}

if ($is_owner && isset($_GET['delete_user'])) {
    $delUser = trim($_GET['delete_user']);
    if (!in_array($delUser, ['chu_osaka', 'bep_osaka', 'nv_osaka'], true)) {
        try {
            $stmt = $pdo->prepare("DELETE FROM users WHERE username = ? AND role IN ('kitchen', 'staff')");
            $stmt->execute([$delUser]);
        } catch (Exception $e) {}
        unset($_SESSION['custom_users'][$delUser]);
    }
    header("Location: admin.php?tab=admin_menu");
    exit;
}

// 1. Thêm danh mục (chỉ Chủ cửa hàng)
if ($is_owner && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && $_POST['form_type'] === 'category') {
    $cat_name = trim($_POST['cat_name']);
    if (!empty($cat_name)) {
        $stmt = $pdo->prepare("INSERT INTO categories (name) VALUES (?)");
        $stmt->execute([$cat_name]);
    }
    header("Location: admin.php?tab=admin_menu");
    exit;
}

// 2. Thêm / Sửa món ăn (chỉ Chủ cửa hàng)
if ($is_owner && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && $_POST['form_type'] === 'product') {
    $action = $_POST['action'] ?? '';
    $name = trim($_POST['name']);
    $price = intval($_POST['price']);
    $category_id = intval($_POST['category_id']);
    $status = $_POST['status'] ?? 'available';
    $description = trim($_POST['description'] ?? '');

    $imagePath = $_POST['old_image'] ?? '';

    if (isset($_FILES['image_file']) && $_FILES['image_file']['error'] === UPLOAD_ERR_OK) {
        $fileTmpPath = $_FILES['image_file']['tmp_name'];
        $fileName = $_FILES['image_file']['name'];
        $fileExtension = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));

        $allowedExtensions = ['jpg', 'jpeg', 'png', 'webp', 'gif'];
        if (in_array($fileExtension, $allowedExtensions, true)) {
            $newFileName = md5(time() . $fileName) . '.' . $fileExtension;
            $uploadFileDir = 'uploads/';
            if (!is_dir($uploadFileDir)) {
                mkdir($uploadFileDir, 0755, true);
            }
            $dest_path = $uploadFileDir . $newFileName;
            if (move_uploaded_file($fileTmpPath, $dest_path)) {
                $imagePath = $dest_path;
            }
        }
    }

    if ($action === 'add') {
        $stmt = $pdo->prepare("INSERT INTO products (name, price, image, category_id, status, description) VALUES (?, ?, ?, ?, ?, ?)");
        $stmt->execute([$name, $price, $imagePath, $category_id, $status, $description]);
    } elseif ($action === 'edit') {
        $id = intval($_POST['id']);
        $stmt = $pdo->prepare("UPDATE products SET name = ?, price = ?, image = ?, category_id = ?, status = ?, description = ? WHERE id = ?");
        $stmt->execute([$name, $price, $imagePath, $category_id, $status, $description, $id]);
    }
    header("Location: admin.php?tab=admin_menu");
    exit;
}

if ($is_owner && isset($_GET['delete_product'])) {
    $id = intval($_GET['delete_product']);
    $stmt = $pdo->prepare("DELETE FROM products WHERE id = ?");
    $stmt->execute([$id]);
    header("Location: admin.php?tab=admin_menu");
    exit;
}

if ($is_owner && isset($_GET['toggle_status'])) {
    $id = intval($_GET['toggle_status']);
    $current = ($_GET['current'] ?? 'available') === 'available' ? 'sold_out' : 'available';
    $stmt = $pdo->prepare("UPDATE products SET status = ? WHERE id = ?");
    $stmt->execute([$current, $id]);
    header("Location: admin.php?tab=admin_menu");
    exit;
}

// 3a. Bếp bấm xác nhận nấu xong món
if (($is_owner || $is_kitchen) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && $_POST['form_type'] === 'kitchen_cook_done') {
    $item_id = intval($_POST['item_id']);
    $stmt = $pdo->prepare("UPDATE order_items SET status = 'cooked' WHERE id = ? AND (status IS NULL OR status = 'pending')");
    $stmt->execute([$item_id]);

    header("Location: admin.php?tab=admin_kitchen");
    exit;
}

// 3b. Nhân viên bấm xác nhận đã ra món cho khách
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && $_POST['form_type'] === 'staff_serve_done') {
    $item_id = intval($_POST['item_id']);
    $stmt = $pdo->prepare("UPDATE order_items SET status = 'completed' WHERE id = ? AND status = 'cooked'");
    $stmt->execute([$item_id]);

    $order_id = intval($_POST['order_id']);
    $checkRemaining = $pdo->prepare("SELECT COUNT(*) FROM order_items WHERE order_id = ? AND status != 'completed'");
    $checkRemaining->execute([$order_id]);
    if ($checkRemaining->fetchColumn() == 0) {
        $pdo->prepare("UPDATE orders SET status = 'completed' WHERE id = ?")->execute([$order_id]);
    }

    header("Location: admin.php?tab=admin_staff");
    exit;
}

if (isset($_GET['resolve_call'])) {
    $call_id = intval($_GET['resolve_call']);
    $stmt = $pdo->prepare("UPDATE service_calls SET status = 'resolved' WHERE id = ?");
    $stmt->execute([$call_id]);
    header("Location: admin.php?tab=admin_staff");
    exit;
}

// 4. Thu ngân (thanh toán & đóng toàn bộ đơn chưa thanh toán của bàn thành 1 bill paid)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_type']) && $_POST['form_type'] === 'cashier_pay_table') {
    $tableNumber = $_POST['table_number'];

    $checkPending = $pdo->prepare("
        SELECT COUNT(*) FROM order_items oi 
        JOIN orders o ON oi.order_id = o.id 
        WHERE o.table_number = ? AND o.status != 'paid' AND (oi.status IS NULL OR oi.status != 'completed')
    ");
    $checkPending->execute([$tableNumber]);
    $pendingCount = $checkPending->fetchColumn();

    if ($pendingCount == 0) {
        try {
            $stmt = $pdo->prepare("UPDATE orders SET status = 'paid', paid_at = NOW() WHERE table_number = ? AND status != 'paid'");
            $stmt->execute([$tableNumber]);
        } catch (Exception $e) {
            $stmt = $pdo->prepare("UPDATE orders SET status = 'paid' WHERE table_number = ? AND status != 'paid'");
            $stmt->execute([$tableNumber]);
        }
    }

    header("Location: admin.php?tab=admin_cashier");
    exit;
}

$categories = $pdo->query("SELECT id, name FROM categories GROUP BY id, name ORDER BY id ASC")->fetchAll(PDO::FETCH_ASSOC);
$products = $pdo->query("SELECT p.*, c.name as cat_name FROM products p LEFT JOIN categories c ON p.category_id = c.id ORDER BY p.id DESC")->fetchAll(PDO::FETCH_ASSOC);

$staff_accounts = [
    ['username' => 'bep_osaka', 'full_name' => 'Bếp Trưởng OSAKA', 'role' => 'kitchen', 'builtin' => true],
    ['username' => 'nv_osaka', 'full_name' => 'Nhân Viên Phục Vụ OSAKA', 'role' => 'staff', 'builtin' => true]
];
try {
    $dbStaff = $pdo->query("SELECT username, full_name, role FROM users WHERE role IN ('kitchen', 'staff') ORDER BY id DESC")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($dbStaff as $u) {
        $staff_accounts[] = [
            'username' => $u['username'],
            'full_name' => $u['full_name'],
            'role' => strtolower($u['role']),
            'builtin' => false
        ];
    }
} catch (Exception $e) {}

foreach ($_SESSION['custom_users'] as $cu) {
    if (in_array($cu['role'] ?? '', ['kitchen', 'staff'], true)) {
        $staff_accounts[] = [
            'username' => $cu['username'],
            'full_name' => $cu['full_name'],
            'role' => $cu['role'],
            'builtin' => false
        ];
    }
}

$active_orders = $pdo->query("SELECT * FROM orders WHERE status != 'paid' ORDER BY created_at DESC")->fetchAll(PDO::FETCH_ASSOC);
$service_calls = $pdo->query("SELECT * FROM service_calls WHERE status = 'pending' ORDER BY created_at DESC")->fetchAll(PDO::FETCH_ASSOC);

$kitchen_cards = [];
$staff_cards = [];
$pending_cook_items_total = 0;
$pending_serve_items_total = 0;

foreach ($active_orders as $ord) {
    $stmt_items = $pdo->prepare("SELECT oi.*, p.name FROM order_items oi JOIN products p ON oi.product_id = p.id WHERE oi.order_id = ?");
    $stmt_items->execute([$ord['id']]);
    $items = $stmt_items->fetchAll(PDO::FETCH_ASSOC);

    $cook_list = [];
    $serve_list = [];

    foreach ($items as $it) {
        $st = $it['status'] ?? 'pending';
        if ($st === 'pending') {
            $cook_list[] = $it;
            $pending_cook_items_total++;
        } elseif ($st === 'cooked') {
            $serve_list[] = $it;
            $pending_serve_items_total++;
        }
    }

    if (!empty($cook_list)) {
        $copy = $ord;
        $copy['items'] = $cook_list;
        $kitchen_cards[] = $copy;
    }

    if (!empty($serve_list)) {
        $copy = $ord;
        $copy['items'] = $serve_list;
        $staff_cards[] = $copy;
    }
}

$staff_badge_count = $pending_serve_items_total + count($service_calls);

// Gom các lượt gọi chưa thanh toán theo từng bàn thành 1 bill chờ thanh toán
$raw_cashier_orders = $pdo->query("SELECT * FROM orders WHERE status != 'paid' ORDER BY created_at ASC")->fetchAll(PDO::FETCH_ASSOC);
$grouped_cashier_tables = [];
foreach ($raw_cashier_orders as $order) {
    $tableNo = $order['table_number'];
    if (!isset($grouped_cashier_tables[$tableNo])) {
        $grouped_cashier_tables[$tableNo] = [
            'table_number' => $tableNo,
            'orders' => [],
            'total_amount' => 0,
            'created_at' => $order['created_at'],
            'has_pending' => false
        ];
    }

    $stmt_items = $pdo->prepare("SELECT oi.*, p.name FROM order_items oi JOIN products p ON oi.product_id = p.id WHERE oi.order_id = ?");
    $stmt_items->execute([$order['id']]);
    $items = $stmt_items->fetchAll(PDO::FETCH_ASSOC);

    foreach ($items as $it) {
        if (($it['status'] ?? 'pending') !== 'completed') {
            $grouped_cashier_tables[$tableNo]['has_pending'] = true;
        }
    }

    $grouped_cashier_tables[$tableNo]['orders'][] = [
        'order_id' => $order['id'],
        'created_at' => $order['created_at'],
        'items' => $items
    ];
    $grouped_cashier_tables[$tableNo]['total_amount'] += $order['total_amount'];
}

// Gom các đơn đã thanh toán theo từng bàn thành 1 bill lưu trữ (chỉ Chủ cửa hàng xem)
$paid_date_filter = $_GET['paid_date'] ?? date('Y-m-d');
$paid_bills = [];
$paid_orders_total = 0;

if ($is_owner) {
    try {
        if ($paid_date_filter === 'all') {
            $stmt_paid = $pdo->query("SELECT * FROM orders WHERE status = 'paid' ORDER BY COALESCE(paid_at, created_at) ASC");
            $raw_paid = $stmt_paid->fetchAll(PDO::FETCH_ASSOC);
        } else {
            $stmt_paid = $pdo->prepare("SELECT * FROM orders WHERE status = 'paid' AND DATE(COALESCE(paid_at, created_at)) = ? ORDER BY COALESCE(paid_at, created_at) ASC");
            $stmt_paid->execute([$paid_date_filter]);
            $raw_paid = $stmt_paid->fetchAll(PDO::FETCH_ASSOC);
        }

        foreach ($raw_paid as $pOrd) {
            $tableKey = (string)$pOrd['table_number'];
            $timeVal = $pOrd['paid_at'] ?? $pOrd['created_at'];
            $amt = (int)($pOrd['total_amount'] ?? 0);

            if (!isset($paid_bills[$tableKey])) {
                $paid_bills[$tableKey] = [
                    'table_number' => $pOrd['table_number'],
                    'order_ids' => [(int)$pOrd['id']],
                    'first_time' => $timeVal,
                    'last_time' => $timeVal,
                    'total_amount' => 0,
                    'items' => []
                ];
            } else {
                $paid_bills[$tableKey]['order_ids'][] = (int)$pOrd['id'];
                $paid_bills[$tableKey]['last_time'] = $timeVal;
            }

            $stmt_pitems = $pdo->prepare("SELECT oi.*, p.name, p.price FROM order_items oi LEFT JOIN products p ON oi.product_id = p.id WHERE oi.order_id = ?");
            $stmt_pitems->execute([$pOrd['id']]);
            $pItems = $stmt_pitems->fetchAll(PDO::FETCH_ASSOC);

            foreach ($pItems as $it) {
                $q = (int)$it['quantity'];
                $pr = (int)($it['price'] ?? 0);
                $mName = $it['name'] ?? 'Món';
                $paid_bills[$tableKey]['items'][] = [
                    'name' => $mName,
                    'qty' => $q,
                    'price' => $pr,
                    'subtotal' => $pr * $q
                ];
            }

            $paid_bills[$tableKey]['total_amount'] += $amt;
            $paid_orders_total += $amt;
        }

        $paid_bills = array_reverse(array_values($paid_bills));
    } catch (Exception $e) {}
}

$total_revenue_today = $pdo->query("SELECT SUM(total_amount) FROM orders WHERE status = 'paid' AND DATE(created_at) = CURDATE()")->fetchColumn() ?: 0;
$total_orders_today = $pdo->query("SELECT COUNT(*) FROM orders WHERE DATE(created_at) = CURDATE()")->fetchColumn() ?: 0;
$best_sellers = $pdo->query("
    SELECT p.name, SUM(oi.quantity) as total_qty 
    FROM order_items oi 
    JOIN products p ON oi.product_id = p.id 
    GROUP BY oi.product_id 
    ORDER BY total_qty DESC LIMIT 5
")->fetchAll(PDO::FETCH_ASSOC);

$edit_product = null;
if ($is_owner && isset($_GET['edit_product'])) {
    $edit_id = intval($_GET['edit_product']);
    $stmt_edit = $pdo->prepare("SELECT * FROM products WHERE id = ?");
    $stmt_edit->execute([$edit_id]);
    $edit_product = $stmt_edit->fetch(PDO::FETCH_ASSOC);
}

$role_label = $is_owner ? 'Chủ Cửa Hàng' : ($is_kitchen ? 'Bếp' : 'Nhân Viên');
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Hệ Thống Quản Lý - Nhà Hàng OSAKA Vinh</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Plus Jakarta+Sans', sans-serif; }
        .bg-wine { background-color: #722F37; }
        .hover\:bg-wine-dark:hover { background-color: #58242B; }
        .text-wine { color: #722F37; }
        .border-wine { border-color: #722F37; }

        #osaka-receipt-modal { display: none; }
        #osaka-receipt-modal.open { display: flex; }
        @media print {
            body * { visibility: hidden !important; }
            #osaka-receipt-print-area, #osaka-receipt-print-area * { visibility: visible !important; }
            #osaka-receipt-print-area {
                position: fixed !important;
                left: 0 !important;
                top: 0 !important;
                width: 80mm !important;
                max-width: 100% !important;
                margin: 0 !important;
                padding: 8px !important;
                box-shadow: none !important;
                border: none !important;
                background: #fff !important;
                color: #000 !important;
            }
            .no-print { display: none !important; }
        }
    </style>
    <?php if (($tab === 'admin_kitchen' || $tab === 'admin_staff' || $tab === 'admin_cashier') && empty($access_denied_msg)): ?>
        <meta http-equiv="refresh" content="10">
    <?php endif; ?>
</head>
<body class="bg-slate-100 min-h-screen flex flex-col justify-between pb-20 text-slate-800">

    <div>
        <header class="bg-slate-900 text-white shadow-md sticky top-0 z-50">
            <div class="max-w-7xl mx-auto px-6 py-3 flex flex-col md:flex-row justify-between items-center gap-3">
                <div class="flex items-center gap-3">
                    <h1 class="text-xs font-extrabold text-rose-400 uppercase tracking-wider">OSAKA VINH (<?= htmlspecialchars($role_label) ?>)</h1>
                    <a href="index.php" target="_blank" class="bg-rose-600 hover:bg-rose-700 text-white px-3 py-1.5 rounded-xl text-xs font-bold transition">
                        Mở trang Khách ↗
                    </a>
                </div>
                <div class="flex flex-wrap items-center gap-2 text-xs font-bold">
                    <a href="admin.php?tab=admin_menu" class="px-3.5 py-2 rounded-xl transition <?= $tab === 'admin_menu' ? 'bg-wine text-white' : ($is_owner ? 'bg-slate-800 text-slate-300 hover:bg-slate-700' : 'bg-slate-800/70 text-slate-400 hover:bg-slate-700') ?>">
                        Quản lý Menu<?= !$is_owner ? ' 🔒' : '' ?>
                    </a>
                    <a href="admin.php?tab=admin_kitchen" class="px-3.5 py-2 rounded-xl transition <?= $tab === 'admin_kitchen' ? 'bg-wine text-white' : ($is_staff ? 'bg-slate-800/70 text-slate-400 hover:bg-slate-700' : 'bg-slate-800 text-slate-300 hover:bg-slate-700') ?>">
                        Nhà Bếp (<?= $pending_cook_items_total ?>)<?= $is_staff ? ' 🔒' : '' ?>
                    </a>
                    <a href="admin.php?tab=admin_staff" class="px-3.5 py-2 rounded-xl transition <?= $tab === 'admin_staff' ? 'bg-wine text-white' : 'bg-slate-800 text-slate-300 hover:bg-slate-700' ?>">
                        Nhân Viên & Gọi NV (<?= $staff_badge_count ?>)
                    </a>
                    <a href="admin.php?tab=admin_cashier" class="px-3.5 py-2 rounded-xl transition <?= $tab === 'admin_cashier' ? 'bg-wine text-white' : 'bg-slate-800 text-slate-300 hover:bg-slate-700' ?>">
                        Thu Ngân (<?= count($grouped_cashier_tables) ?>)
                    </a>
                    <a href="admin.php?tab=admin_reports" class="px-3.5 py-2 rounded-xl transition <?= $tab === 'admin_reports' ? 'bg-wine text-white' : ($is_owner ? 'bg-slate-800 text-slate-300 hover:bg-slate-700' : 'bg-slate-800/70 text-slate-400 hover:bg-slate-700') ?>">
                        Báo Cáo Doanh Thu<?= !$is_owner ? ' 🔒' : '' ?>
                    </a>

                    <a href="admin.php?logout=true" onclick="return confirm('Bạn có chắc muốn đăng xuất?');" class="bg-rose-900/50 hover:bg-rose-800 text-rose-200 px-3 py-2 rounded-xl transition ml-2">
                        Đăng xuất
                    </a>
                </div>
            </div>
        </header>

        <main class="max-w-7xl mx-auto p-4 md:p-6">
            <?php if (!empty($access_denied_msg)): ?>
                <div class="mb-6 bg-rose-50 border-2 border-rose-300 text-rose-800 px-5 py-4 rounded-3xl flex flex-col sm:flex-row justify-between items-center gap-3 shadow-sm">
                    <div class="text-xs font-extrabold">
                        ⛔ <?= htmlspecialchars($access_denied_msg) ?>
                    </div>
                    <a href="admin.php?logout=true" class="bg-rose-600 hover:bg-rose-700 text-white px-4 py-2 rounded-2xl text-xs font-bold transition whitespace-nowrap">
                        Đổi tài khoản đăng nhập
                    </a>
                </div>
            <?php endif; ?>

            <?php if ($tab === 'admin_menu' && $is_owner): ?>
                <?php if (!empty($account_notice)): ?>
                    <div class="mb-5 bg-emerald-50 border border-emerald-200 text-emerald-800 px-4 py-3 rounded-2xl text-xs font-bold">
                        ✅ <?= $account_notice ?>
                    </div>
                <?php endif; ?>
                <?php if (!empty($account_error)): ?>
                    <div class="mb-5 bg-rose-50 border border-rose-200 text-rose-800 px-4 py-3 rounded-2xl text-xs font-bold">
                        ⚠️ <?= $account_error ?>
                    </div>
                <?php endif; ?>

                <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
                    <div class="space-y-6">
                        <div class="bg-white p-5 rounded-3xl shadow-sm border border-slate-200">
                            <h2 class="font-bold text-base mb-3 text-wine">Thêm Danh Mục</h2>
                            <form action="admin.php?tab=admin_menu" method="POST" class="space-y-3">
                                <input type="hidden" name="form_type" value="category">
                                <input type="text" name="cat_name" required placeholder="Tên danh mục..." class="w-full border border-slate-200 rounded-2xl p-3 text-xs focus:outline-none focus:border-wine">
                                <button type="submit" class="w-full bg-slate-900 hover:bg-slate-800 text-white font-bold py-2.5 rounded-2xl text-xs transition">+ Thêm danh mục</button>
                            </form>
                        </div>

                        <div class="bg-white p-5 rounded-3xl shadow-sm border border-slate-200">
                            <h2 class="font-bold text-base mb-4 text-wine"><?= $edit_product ? 'Sửa món ăn' : 'Thêm món mới' ?></h2>
                            <form action="admin.php?tab=admin_menu" method="POST" enctype="multipart/form-data" class="space-y-4">
                                <input type="hidden" name="form_type" value="product">
                                <input type="hidden" name="action" value="<?= $edit_product ? 'edit' : 'add' ?>">
                                <?php if ($edit_product): ?>
                                    <input type="hidden" name="id" value="<?= $edit_product['id'] ?>">
                                    <input type="hidden" name="old_image" value="<?= htmlspecialchars($edit_product['image']) ?>">
                                <?php endif; ?>

                                <div>
                                    <label class="block text-[11px] font-bold text-slate-600 mb-1 uppercase">Danh mục</label>
                                    <select name="category_id" class="w-full border border-slate-200 rounded-2xl p-3 text-xs bg-white focus:outline-none focus:border-wine">
                                        <?php foreach ($categories as $cat): ?>
                                            <option value="<?= $cat['id'] ?>" <?= ($edit_product && $edit_product['category_id'] == $cat['id']) ? 'selected' : '' ?>><?= htmlspecialchars($cat['name']) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                </div>

                                <div>
                                    <label class="block text-[11px] font-bold text-slate-600 mb-1 uppercase">Tên món</label>
                                    <input type="text" name="name" required value="<?= $edit_product['name'] ?? '' ?>" class="w-full border border-slate-200 rounded-2xl p-3 text-xs focus:outline-none focus:border-wine">
                                </div>

                                <div>
                                    <label class="block text-[11px] font-bold text-slate-600 mb-1 uppercase">Giá tiền (VNĐ)</label>
                                    <input type="number" name="price" required value="<?= $edit_product['price'] ?? '' ?>" class="w-full border border-slate-200 rounded-2xl p-3 text-xs focus:outline-none focus:border-wine">
                                </div>

                                <div>
                                    <label class="block text-[11px] font-bold text-slate-600 mb-1 uppercase">Mô tả / Thành phần</label>
                                    <textarea name="description" rows="3" placeholder="Nhập thành phần nguyên liệu, hương vị..." class="w-full border border-slate-200 rounded-2xl p-3 text-xs focus:outline-none focus:border-wine"><?= $edit_product['description'] ?? '' ?></textarea>
                                </div>

                                <div>
                                    <label class="block text-[11px] font-bold text-slate-600 mb-1 uppercase">Trạng thái bán</label>
                                    <select name="status" class="w-full border border-slate-200 rounded-2xl p-3 text-xs bg-white focus:outline-none focus:border-wine">
                                        <option value="available" <?= ($edit_product && ($edit_product['status'] ?? '') === 'available') ? 'selected' : '' ?>>Còn hàng</option>
                                        <option value="sold_out" <?= ($edit_product && ($edit_product['status'] ?? '') === 'sold_out') ? 'selected' : '' ?>>Hết hàng</option>
                                    </select>
                                </div>

                                <div>
                                    <label class="block text-[11px] font-bold text-slate-600 mb-1 uppercase">Ảnh món ăn</label>
                                    <input type="file" name="image_file" accept="image/*" class="w-full border border-slate-200 rounded-2xl p-2 text-xs bg-slate-50">
                                </div>

                                <div class="flex gap-2">
                                    <button type="submit" class="flex-1 bg-wine hover:bg-wine-dark text-white font-bold py-3 rounded-2xl text-xs shadow-md transition"><?= $edit_product ? 'Lưu thay đổi' : 'Thêm món' ?></button>
                                    <?php if ($edit_product): ?>
                                        <a href="admin.php?tab=admin_menu" class="bg-slate-200 text-slate-700 font-bold py-3 px-4 rounded-2xl text-xs text-center flex items-center justify-center">Hủy</a>
                                    <?php endif; ?>
                                </div>
                            </form>
                        </div>

                        <div class="bg-white p-5 rounded-3xl shadow-sm border border-slate-200 space-y-4">
                            <h2 class="font-bold text-base text-wine">Cấp Tài Khoản Bếp & Nhân Viên</h2>
                            <form action="admin.php?tab=admin_menu" method="POST" class="space-y-3">
                                <input type="hidden" name="form_type" value="create_staff_account">
                                <input type="text" name="staff_full_name" required placeholder="Họ và tên nhân sự..." class="w-full border border-slate-200 rounded-2xl p-3 text-xs focus:outline-none focus:border-wine">
                                <input type="text" name="staff_username" required placeholder="Tên đăng nhập (vd: bep_02)..." class="w-full border border-slate-200 rounded-2xl p-3 text-xs focus:outline-none focus:border-wine">
                                <select name="staff_role" class="w-full border border-slate-200 rounded-2xl p-3 text-xs bg-white font-bold focus:outline-none focus:border-wine">
                                    <option value="kitchen">🍳 Bếp</option>
                                    <option value="staff">🙋‍♂️ Nhân viên</option>
                                </select>
                                <input type="password" name="staff_password" required placeholder="Mật khẩu (tối thiểu 4 ký tự)..." class="w-full border border-slate-200 rounded-2xl p-3 text-xs focus:outline-none focus:border-wine">
                                <button type="submit" class="w-full bg-wine hover:bg-wine-dark text-white font-bold py-2.5 rounded-2xl text-xs transition">+ Tạo tài khoản</button>
                            </form>

                            <div class="border-t border-slate-100 pt-3 space-y-2">
                                <p class="text-[11px] font-extrabold text-slate-400 uppercase">Danh sách tài khoản nhân sự</p>
                                <?php foreach ($staff_accounts as $sa): ?>
                                    <div class="flex justify-between items-center bg-slate-50 px-3 py-2 rounded-2xl text-xs">
                                        <div>
                                            <span class="font-bold text-slate-800"><?= htmlspecialchars($sa['username']) ?></span>
                                            <span class="text-[10px] px-2 py-0.5 rounded-full font-bold ml-1 <?= $sa['role'] === 'kitchen' ? 'bg-amber-100 text-amber-800' : 'bg-blue-100 text-blue-800' ?>">
                                                <?= $sa['role'] === 'kitchen' ? 'Bếp' : 'Nhân viên' ?>
                                            </span>
                                            <p class="text-[11px] text-slate-400"><?= htmlspecialchars($sa['full_name']) ?></p>
                                        </div>
                                        <?php if (!$sa['builtin']): ?>
                                            <a href="admin.php?tab=admin_menu&delete_user=<?= urlencode($sa['username']) ?>" onclick="return confirm('Xóa tài khoản này?')" class="text-rose-600 hover:underline font-bold text-[11px]">Xóa</a>
                                        <?php endif; ?>
                                    </div>
                                <?php endforeach; ?>
                            </div>
                        </div>
                    </div>

                    <div class="md:col-span-2 bg-white p-6 rounded-3xl shadow-sm border border-slate-200">
                        <h2 class="font-bold text-base mb-4 text-slate-900">Danh sách món ăn (<?= count($products) ?>)</h2>
                        <div class="overflow-x-auto">
                            <table class="w-full text-left border-collapse">
                                <thead>
                                    <tr class="border-b border-slate-100 text-[11px] text-slate-400 uppercase font-extrabold">
                                        <th class="pb-3">Hình</th>
                                        <th class="pb-3">Tên món & Mô tả</th>
                                        <th class="pb-3">Trạng thái</th>
                                        <th class="pb-3">Giá</th>
                                        <th class="pb-3 text-center">Hành động</th>
                                    </tr>
                                </thead>
                                <tbody class="divide-y divide-slate-100 text-xs">
                                    <?php foreach ($products as $p):
                                        $is_out = ($p['status'] ?? 'available') === 'sold_out';
                                    ?>
                                    <tr>
                                        <td class="py-3"><img src="<?= htmlspecialchars($p['image']) ?>" class="w-12 h-12 object-cover rounded-2xl shadow-sm" onerror="this.src='https://via.placeholder.com/150'"></td>
                                        <td class="py-3">
                                            <p class="font-bold text-slate-800"><?= htmlspecialchars($p['name']) ?></p>
                                            <p class="text-[11px] text-slate-400 truncate max-w-xs"><?= htmlspecialchars($p['description'] ?? 'Chưa có mô tả') ?></p>
                                        </td>
                                        <td class="py-3">
                                            <a href="admin.php?tab=admin_menu&toggle_status=<?= $p['id'] ?>&current=<?= $p['status'] ?? 'available' ?>" class="px-3 py-1 rounded-full text-[10px] font-extrabold inline-block <?= $is_out ? 'bg-rose-100 text-rose-600' : 'bg-emerald-100 text-emerald-600' ?>">
                                                <?= $is_out ? 'Hết hàng' : 'Còn hàng' ?>
                                            </a>
                                        </td>
                                        <td class="py-3 text-wine font-black"><?= number_format($p['price'], 0, ',', '.') ?>đ</td>
                                        <td class="py-3 text-center space-x-1">
                                            <a href="admin.php?tab=admin_menu&edit_product=<?= $p['id'] ?>" class="bg-blue-50 hover:bg-blue-100 text-blue-600 px-3 py-1.5 rounded-xl font-bold transition inline-block">Sửa</a>
                                            <a href="admin.php?tab=admin_menu&delete_product=<?= $p['id'] ?>" onclick="return confirm('Xóa món này?')" class="bg-rose-50 hover:bg-rose-100 text-rose-600 px-3 py-1.5 rounded-xl font-bold transition inline-block">Xóa</a>
                                        </td>
                                    </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>

            <?php elseif ($tab === 'admin_kitchen' && ($is_owner || $is_kitchen)): ?>
                <?php if (empty($kitchen_cards)): ?>
                    <div class="text-center py-24 bg-white rounded-3xl shadow-sm border border-slate-200">
                        <p class="text-base text-slate-400 font-medium">Không có món ăn nào đang chờ bếp nấu!</p>
                    </div>
                <?php else: ?>
                    <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
                        <?php foreach ($kitchen_cards as $order): ?>
                            <div class="bg-white border-2 border-wine/30 rounded-3xl p-5 shadow-sm flex flex-col justify-between">
                                <div>
                                    <div class="flex justify-between items-center mb-3 border-b border-slate-100 pb-2">
                                        <span class="bg-wine text-white font-black px-3 py-1 rounded-xl text-xs">Bàn: <?= htmlspecialchars($order['table_number']) ?></span>
                                        <span class="text-[11px] text-slate-400"><?= $order['created_at'] ?></span>
                                    </div>

                                    <ul class="space-y-2 mb-4">
                                        <?php foreach ($order['items'] as $item): ?>
                                            <li class="flex justify-between items-center text-xs bg-slate-50 px-3 py-2.5 rounded-2xl">
                                                <div>
                                                    <span class="font-bold text-slate-700 block"><?= htmlspecialchars($item['name']) ?> (x<?= $item['quantity'] ?>)</span>
                                                </div>
                                                <div>
                                                    <form method="POST">
                                                        <input type="hidden" name="form_type" value="kitchen_cook_done">
                                                        <input type="hidden" name="item_id" value="<?= $item['id'] ?>">
                                                        <button type="submit" class="bg-amber-500 hover:bg-amber-600 text-slate-950 font-bold px-3 py-1.5 rounded-xl text-[11px] transition">Nấu xong</button>
                                                    </form>
                                                </div>
                                            </li>
                                        <?php endforeach; ?>
                                    </ul>

                                    <?php if (!empty($order['note'])): ?>
                                        <div class="bg-rose-50 border border-rose-200 p-3 rounded-2xl text-xs mb-4 text-rose-800 font-medium"><b>Ghi chú:</b> <?= htmlspecialchars($order['note']) ?></div>
                                    <?php endif; ?>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

            <?php elseif ($tab === 'admin_staff'): ?>
                <?php if (!empty($service_calls)): ?>
                    <div class="mb-6 bg-rose-50 border-2 border-rose-300 p-5 rounded-3xl shadow-sm">
                        <h3 class="text-rose-800 font-black text-sm mb-3">CÓ YÊU CẦU HỖ TRỢ TỪ KHÁCH HÀNG</h3>
                        <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
                            <?php foreach ($service_calls as $call): ?>
                                <div class="bg-white p-4 rounded-2xl shadow-sm border border-rose-200 flex justify-between items-center">
                                    <div>
                                        <span class="bg-rose-600 text-white font-black px-2.5 py-1 rounded-xl text-[10px]">Bàn: <?= htmlspecialchars($call['table_number']) ?></span>
                                        <p class="font-bold text-slate-800 text-xs mt-1.5"><?= htmlspecialchars($call['request_type']) ?></p>
                                    </div>
                                    <a href="admin.php?tab=admin_staff&resolve_call=<?= $call['id'] ?>" class="bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-bold px-3 py-2 rounded-xl transition">Đã xong ✔</a>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endif; ?>

                <?php if (empty($staff_cards)): ?>
                    <div class="text-center py-24 bg-white rounded-3xl shadow-sm border border-slate-200">
                        <p class="text-base text-slate-400 font-medium">Không có món nào đã nấu xong đang chờ nhân viên ra món!</p>
                    </div>
                <?php else: ?>
                    <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
                        <?php foreach ($staff_cards as $order): ?>
                            <div class="bg-white border-2 border-amber-400/50 rounded-3xl p-5 shadow-sm flex flex-col justify-between">
                                <div>
                                    <div class="flex justify-between items-center mb-3 border-b border-slate-100 pb-2">
                                        <span class="bg-amber-500 text-slate-950 font-black px-3 py-1 rounded-xl text-xs">Bàn: <?= htmlspecialchars($order['table_number']) ?></span>
                                        <span class="text-[11px] text-slate-400"><?= $order['created_at'] ?></span>
                                    </div>

                                    <ul class="space-y-2 mb-4">
                                        <?php foreach ($order['items'] as $item): ?>
                                            <li class="flex justify-between items-center text-xs bg-slate-50 px-3 py-2.5 rounded-2xl">
                                                <div>
                                                    <span class="font-bold text-slate-700 block"><?= htmlspecialchars($item['name']) ?> (x<?= $item['quantity'] ?>)</span>
                                                    <span class="text-[10px] text-amber-700 font-bold">Bếp đã xong - Chờ ra món</span>
                                                </div>
                                                <div>
                                                    <form method="POST">
                                                        <input type="hidden" name="form_type" value="staff_serve_done">
                                                        <input type="hidden" name="item_id" value="<?= $item['id'] ?>">
                                                        <input type="hidden" name="order_id" value="<?= $order['id'] ?>">
                                                        <button type="submit" class="bg-emerald-600 hover:bg-emerald-700 text-white font-bold px-3 py-1.5 rounded-xl text-[11px] transition">Đã ra món</button>
                                                    </form>
                                                </div>
                                            </li>
                                        <?php endforeach; ?>
                                    </ul>

                                    <?php if (!empty($order['note'])): ?>
                                        <div class="bg-rose-50 border border-rose-200 p-3 rounded-2xl text-xs mb-4 text-rose-800 font-medium"><b>Ghi chú:</b> <?= htmlspecialchars($order['note']) ?></div>
                                    <?php endif; ?>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

            <?php elseif ($tab === 'admin_cashier'): ?>
                <?php if (empty($grouped_cashier_tables)): ?>
                    <div class="text-center py-24 bg-white rounded-3xl shadow-sm border border-slate-200">
                        <p class="text-base text-slate-400 font-medium">Không có bàn nào đang chờ thanh toán!</p>
                    </div>
                <?php else: ?>
                    <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
                        <?php foreach ($grouped_cashier_tables as $table):
                            $receipt_items = [];
                            foreach ($table['orders'] as $ord) {
                                foreach ($ord['items'] as $item) {
                                    $receipt_items[] = [
                                        'name' => $item['name'],
                                        'qty' => (int)$item['quantity'],
                                        'price' => (int)$item['price'],
                                        'subtotal' => (int)$item['price'] * (int)$item['quantity']
                                    ];
                                }
                            }
                            $receipt_payload = htmlspecialchars(json_encode([
                                'title' => 'HÓA ĐƠN GỘP TẠM TÍNH / THANH TOÁN',
                                'table' => $table['table_number'],
                                'time' => $table['created_at'],
                                'total' => (int)$table['total_amount'],
                                'items' => $receipt_items
                            ], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8');
                        ?>
                            <div class="bg-white border-2 border-emerald-500/40 rounded-3xl p-5 shadow-sm flex flex-col justify-between">
                                <div>
                                    <div class="flex justify-between items-center mb-3 border-b border-slate-100 pb-2">
                                        <span class="bg-emerald-600 text-white font-black px-3 py-1 rounded-xl text-xs">Bàn: <?= htmlspecialchars($table['table_number']) ?></span>
                                        <span class="text-[11px] text-slate-400"><?= $table['created_at'] ?></span>
                                    </div>

                                    <ul class="space-y-2 mb-4 max-h-48 overflow-y-auto pr-1">
                                        <?php
                                        foreach ($table['orders'] as $ord):
                                            foreach ($ord['items'] as $item):
                                                $st = $item['status'] ?? 'pending';
                                                if ($st === 'completed') {
                                                    $status_label = '<span class="text-[10px] text-emerald-600 font-bold">(Đã ra món)</span>';
                                                } elseif ($st === 'cooked') {
                                                    $status_label = '<span class="text-[10px] text-blue-600 font-bold">(Bếp xong - Chờ NV ra)</span>';
                                                } else {
                                                    $status_label = '<span class="text-[10px] text-amber-600 font-bold">(Đang làm)</span>';
                                                }
                                        ?>
                                            <li class="flex justify-between text-xs bg-slate-50 px-3 py-2 rounded-2xl items-center">
                                                <div>
                                                    <span class="font-bold text-slate-700"><?= htmlspecialchars($item['name']) ?> (<?= $item['quantity'] ?>)</span>
                                                    <?= $status_label ?>
                                                </div>
                                                <span class="font-black text-slate-900"><?= number_format($item['price'] * $item['quantity'], 0, ',', '.') ?>đ</span>
                                            </li>
                                        <?php
                                            endforeach;
                                        endforeach;
                                        ?>
                                    </ul>
                                </div>

                                <div class="border-t border-slate-100 pt-3">
                                    <div class="flex justify-between items-center mb-3 gap-2">
                                        <div>
                                            <span class="text-xs font-bold text-slate-500 uppercase block">Tổng tiền:</span>
                                            <span class="text-base font-black text-wine"><?= number_format($table['total_amount'], 0, ',', '.') ?>đ</span>
                                        </div>
                                        <button type="button" data-receipt="<?= $receipt_payload ?>" onclick="openReceiptFromBtn(this)" class="bg-slate-900 hover:bg-slate-800 text-white font-bold px-3.5 py-2 rounded-2xl text-xs transition">
                                            🖨 In hóa đơn
                                        </button>
                                    </div>

                                    <?php if ($table['has_pending']): ?>
                                        <div class="bg-amber-50 border border-amber-200 text-amber-800 text-center font-bold py-2.5 rounded-2xl text-[11px]">
                                            ⚠ Còn món chưa hoàn tất ra bàn, chưa thể đóng bàn!
                                        </div>
                                    <?php else: ?>
                                        <form method="POST" onsubmit="return confirm('Xác nhận thanh toán và đóng bàn <?= htmlspecialchars($table['table_number'], ENT_QUOTES); ?>?');">
                                            <input type="hidden" name="form_type" value="cashier_pay_table">
                                            <input type="hidden" name="table_number" value="<?= htmlspecialchars($table['table_number']) ?>">
                                            <button type="submit" class="w-full bg-blue-600 hover:bg-blue-700 text-white font-bold py-3 rounded-2xl shadow-md text-xs transition">Thanh toán & Đóng bàn</button>
                                        </form>
                                    <?php endif; ?>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <?php if ($is_owner): ?>
                    <!-- LỊCH SỬ BILL ĐÃ THANH TOÁN GỘP THEO BÀN (CHỈ CHỦ CỬA HÀNG) -->
                    <div class="mt-10 bg-white p-6 rounded-3xl shadow-sm border border-slate-200 space-y-4">
                        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-4">
                            <div>
                                <h3 class="font-bold text-base text-slate-900">Đơn Hàng Đã Thanh Toán (Gộp Theo Bàn)</h3>
                                <p class="text-xs text-slate-500 mt-0.5">
                                    Tổng tiền: <span class="font-black text-wine"><?= number_format($paid_orders_total, 0, ',', '.') ?>đ</span>
                                    (<?= count($paid_bills) ?> bàn)
                                </p>
                            </div>
                            <form method="GET" class="flex flex-wrap items-center gap-2 text-xs">
                                <input type="hidden" name="tab" value="admin_cashier">
                                <input type="date" name="paid_date" value="<?= htmlspecialchars($paid_date_filter === 'all' ? date('Y-m-d') : $paid_date_filter) ?>" class="border border-slate-200 rounded-xl px-3 py-2 font-bold text-slate-700">
                                <button type="submit" class="bg-slate-900 hover:bg-slate-800 text-white font-bold px-3.5 py-2 rounded-xl transition">Lọc ngày</button>
                                <a href="admin.php?tab=admin_cashier&paid_date=all" class="bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold px-3.5 py-2 rounded-xl transition">Xem tất cả</a>
                            </form>
                        </div>

                        <?php if (empty($paid_bills)): ?>
                            <p class="text-xs text-slate-400 font-medium py-6 text-center">Chưa có bill nào đã thanh toán trong mục này.</p>
                        <?php else: ?>
                            <div class="overflow-x-auto">
                                <table class="w-full text-left border-collapse">
                                    <thead>
                                        <tr class="border-b border-slate-100 text-[11px] text-slate-400 uppercase font-extrabold">
                                            <th class="pb-3">Mã đơn gộp</th>
                                            <th class="pb-3">Bàn</th>
                                            <th class="pb-3">Tất cả món đã đặt</th>
                                            <th class="pb-3">Thời gian</th>
                                            <th class="pb-3 text-right">Tổng tiền</th>
                                            <th class="pb-3 text-right">Hóa đơn</th>
                                        </tr>
                                    </thead>
                                    <tbody class="divide-y divide-slate-100 text-xs">
                                        <?php foreach ($paid_bills as $pb):
                                            $names = [];
                                            foreach ($pb['items'] as $it) {
                                                $names[] = htmlspecialchars($it['name']) . ' (x' . (int)$it['qty'] . ')';
                                            }
                                            $codesText = implode(', ', array_map(fn($id) => '#' . $id, $pb['order_ids']));
                                            $timeRange = ($pb['first_time'] === $pb['last_time'])
                                                ? $pb['last_time']
                                                : ($pb['first_time'] . ' → ' . $pb['last_time']);
                                            $bill_payload = htmlspecialchars(json_encode([
                                                'title' => 'HÓA ĐƠN TỔNG HỢP (' . $codesText . ')',
                                                'table' => $pb['table_number'],
                                                'time' => $timeRange,
                                                'total' => (int)$pb['total_amount'],
                                                'items' => $pb['items']
                                            ], JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8');
                                        ?>
                                            <tr>
                                                <td class="py-3 font-bold text-slate-600"><?= htmlspecialchars($codesText) ?></td>
                                                <td class="py-3 font-black text-slate-800"><?= htmlspecialchars($pb['table_number']) ?></td>
                                                <td class="py-3 text-slate-700"><?= implode(', ', $names) ?></td>
                                                <td class="py-3 text-slate-400 text-[11px]"><?= htmlspecialchars($timeRange) ?></td>
                                                <td class="py-3 text-right font-black text-wine"><?= number_format((int)$pb['total_amount'], 0, ',', '.') ?>đ</td>
                                                <td class="py-3 text-right">
                                                    <button type="button" data-receipt="<?= $bill_payload ?>" onclick="openReceiptFromBtn(this)" class="bg-slate-100 hover:bg-slate-200 text-slate-800 font-bold px-2.5 py-1 rounded-xl text-[11px] transition">
                                                        🖨 In bill
                                                    </button>
                                                </td>
                                            </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>
                    </div>
                <?php endif; ?>

            <?php elseif ($tab === 'admin_reports' && $is_owner): ?>
                <div class="space-y-6">
                    <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                        <div class="bg-white p-6 rounded-3xl shadow-sm border-l-8 border-wine border border-slate-200">
                            <p class="text-xs font-bold text-slate-400 uppercase">Tổng Doanh Thu Trong Ngày</p>
                            <h3 class="text-3xl font-black text-wine mt-2"><?= number_format($total_revenue_today, 0, ',', '.') ?>đ</h3>
                        </div>
                        <div class="bg-white p-6 rounded-3xl shadow-sm border-l-8 border-blue-600 border border-slate-200">
                            <p class="text-xs font-bold text-slate-400 uppercase">Tổng Đơn Hàng Hôm Nay</p>
                            <h3 class="text-3xl font-black text-blue-600 mt-2"><?= $total_orders_today ?> đơn</h3>
                        </div>
                    </div>

                    <div class="bg-white p-6 rounded-3xl shadow-sm border border-slate-200">
                        <h3 class="font-bold text-base text-slate-900 mb-4">Top Món Ăn Bán Chạy Nhất</h3>
                        <?php if (empty($best_sellers)): ?>
                            <p class="text-slate-400 text-xs font-medium">Chưa có dữ liệu bán hàng trong hệ thống.</p>
                        <?php else: ?>
                            <div class="overflow-x-auto">
                                <table class="w-full text-left border-collapse">
                                    <thead>
                                        <tr class="border-b border-slate-100 text-[11px] text-slate-400 uppercase font-extrabold">
                                            <th class="pb-3">Tên món ăn</th>
                                            <th class="pb-3 text-right">Tổng số lượng đã bán</th>
                                        </tr>
                                    </thead>
                                    <tbody class="divide-y divide-slate-100 text-xs">
                                        <?php foreach ($best_sellers as $bs): ?>
                                            <tr>
                                                <td class="py-3 font-bold text-slate-800"><?= htmlspecialchars($bs['name']) ?></td>
                                                <td class="py-3 text-right font-black text-wine"><?= $bs['total_qty'] ?> phần</td>
                                            </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            <?php endif; ?>
        </main>
    </div>

    <footer class="bg-slate-900 text-white pt-10 pb-6 mt-20 rounded-t-[2.5rem] shadow-inner">
        <div class="max-w-7xl mx-auto px-6 grid grid-cols-1 md:grid-cols-3 gap-8 text-xs">
            <div class="space-y-2">
                <h3 class="font-extrabold text-sm flex items-center gap-2">Quản Lý Nhà Hàng OSAKA Vinh</h3>
                <p class="text-slate-400 leading-relaxed">Hệ thống quản lý nội bộ dành cho nhân viên, nhà bếp, thu ngân và chủ nhà hàng.</p>
            </div>
            <div class="space-y-2">
                <h3 class="font-extrabold text-sm flex items-center gap-2">Hỗ Trợ Kỹ Thuật</h3>
                <p class="text-slate-400">Hotline: 0987.674.745</p>
                <p class="text-slate-400">Quản trị viên: Đoàn Anh Nhật</p>
            </div>
            <div class="space-y-2">
                <h3 class="font-extrabold text-sm flex items-center gap-2">Lối Tắt</h3>
                <ul class="space-y-1.5 text-slate-400">
                    <li><a href="admin.php?tab=admin_kitchen" class="hover:text-white transition">Màn hình nhà bếp</a></li>
                    <li><a href="admin.php?tab=admin_staff" class="hover:text-white transition">Màn hình nhân viên & gọi NV</a></li>
                    <li><a href="admin.php?tab=admin_cashier" class="hover:text-white transition">Quầy thu ngân</a></li>
                    <li><a href="index.php" target="_blank" class="hover:text-white transition">Mở trang khách gọi món ↗</a></li>
                </ul>
            </div>
        </div>
        <div class="max-w-7xl mx-auto px-6 border-t border-slate-800 mt-8 pt-6 text-center text-[11px] text-slate-500">
            © 2026 Nhà Hàng OSAKA Vinh. Bản quyền thuộc về Đoàn Anh Nhật.
        </div>

        <script>
        (function() {
            const currentTab = <?= json_encode($tab) ?>;
            if (currentTab !== 'admin_kitchen' && currentTab !== 'admin_staff') return;

            const totalNow = <?= (int)($tab === 'admin_kitchen' ? $pending_cook_items_total : $staff_badge_count) ?>;
            const storageKey = 'osaka_alert_total_' + currentTab;
            const prevTotal = sessionStorage.getItem(storageKey);

            function playAlertSound() {
                try {
                    const AudioCtx = window.AudioContext || window.webkitAudioContext;
                    const ctx = new AudioCtx();

                    const compressor = ctx.createDynamicsCompressor();
                    compressor.threshold.setValueAtTime(-12, ctx.currentTime);
                    compressor.knee.setValueAtTime(18, ctx.currentTime);
                    compressor.ratio.setValueAtTime(8, ctx.currentTime);
                    compressor.attack.setValueAtTime(0.003, ctx.currentTime);
                    compressor.release.setValueAtTime(0.2, ctx.currentTime);

                    const masterGain = ctx.createGain();
                    masterGain.gain.setValueAtTime(0.95, ctx.currentTime);

                    compressor.connect(masterGain);
                    masterGain.connect(ctx.destination);

                    const playTone = (freq, startTime, duration, type = 'sawtooth') => {
                        const osc = ctx.createOscillator();
                        const gain = ctx.createGain();
                        osc.type = type;
                        osc.frequency.setValueAtTime(freq, startTime);

                        gain.gain.setValueAtTime(0.001, startTime);
                        gain.gain.exponentialRampToValueAtTime(0.85, startTime + 0.015);
                        gain.gain.exponentialRampToValueAtTime(0.001, startTime + duration);

                        osc.connect(gain);
                        gain.connect(compressor);

                        osc.start(startTime);
                        osc.stop(startTime + duration);
                    };

                    const now = ctx.currentTime;
                    playTone(987.77, now, 0.22, 'sawtooth');
                    playTone(1318.51, now + 0.24, 0.22, 'sawtooth');
                    playTone(1567.98, now + 0.48, 0.42, 'square');
                } catch (e) {
                    console.log('Trình duyệt chặn phát âm thanh tự động cho đến khi tương tác với trang.');
                }
            }

            if (prevTotal !== null && totalNow > parseInt(prevTotal, 10)) {
                playAlertSound();
            }

            sessionStorage.setItem(storageKey, String(totalNow));

            const headerBar = document.querySelector('header .flex.flex-wrap');
            if (headerBar) {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.innerText = '🔔 Test chuông';
                btn.className = 'bg-amber-500 hover:bg-amber-600 text-slate-950 px-3 py-2 rounded-xl text-xs font-black transition';
                btn.onclick = () => {
                    sessionStorage.setItem(storageKey, String(totalNow));
                    playAlertSound();
                };
                headerBar.appendChild(btn);
            }
        })();
        </script>
    </footer>

    <div id="osaka-receipt-modal" class="fixed inset-0 z-[100] bg-slate-950/60 items-center justify-center p-4" onclick="if(event.target===this) closeReceiptModal();">
        <div id="osaka-receipt-print-area" class="bg-white w-full max-w-sm rounded-3xl shadow-2xl border border-slate-200 p-6 text-slate-900 space-y-4">
            <div class="text-center border-b border-dashed border-slate-300 pb-3 space-y-1">
                <p id="rc-title" class="text-[11px] font-extrabold uppercase tracking-wider text-slate-500">HÓA ĐƠN THANH TOÁN</p>
                <h2 class="text-base font-black uppercase">NHÀ HÀNG OSAKA VINH</h2>
                <p class="text-xs font-bold">Bàn: <span id="rc-table">-</span></p>
                <p id="rc-time" class="text-[11px] text-slate-500"></p>
            </div>

            <div id="rc-items" class="space-y-2 text-xs border-b border-dashed border-slate-300 pb-3"></div>

            <div class="flex justify-between items-center text-sm font-black pt-1">
                <span>TỔNG CỘNG</span>
                <span id="rc-total" class="text-base">0đ</span>
            </div>

            <p class="text-center text-[11px] text-slate-500 pt-1">Cảm ơn Quý khách & hẹn gặp lại!</p>

            <div class="no-print grid grid-cols-2 gap-2 pt-2">
                <button type="button" onclick="closeReceiptModal()" class="bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold py-2.5 rounded-2xl text-xs transition">
                    Đóng
                </button>
                <button type="button" onclick="window.print()" class="bg-wine hover:bg-wine-dark text-white font-extrabold py-2.5 rounded-2xl text-xs transition">
                    In ngay
                </button>
            </div>
        </div>
    </div>

    <script>
    function formatVND(num) {
        return Number(num || 0).toLocaleString('vi-VN') + 'đ';
    }

    function openReceiptFromBtn(btn) {
        try {
            const data = JSON.parse(btn.getAttribute('data-receipt') || '{}');
            document.getElementById('rc-title').innerText = data.title || 'HÓA ĐƠN THANH TOÁN';
            document.getElementById('rc-table').innerText = data.table || '-';
            document.getElementById('rc-time').innerText = 'Thời gian: ' + (data.time || '');
            document.getElementById('rc-total').innerText = formatVND(data.total);

            const listEl = document.getElementById('rc-items');
            listEl.innerHTML = '';

            if (!Array.isArray(data.items) || data.items.length === 0) {
                listEl.innerHTML = '<p class="text-slate-400 text-center py-2">Không có chi tiết món</p>';
            } else {
                data.items.forEach(it => {
                    const row = document.createElement('div');
                    row.className = 'flex justify-between items-start gap-2';
                    const lineTotal = it.subtotal > 0 ? formatVND(it.subtotal) : '-';
                    row.innerHTML = `
                        <div>
                            <p class="font-bold">${it.name}</p>
                            <p class="text-[11px] text-slate-500">SL: ${it.qty}${it.price > 0 ? ' × ' + formatVND(it.price) : ''}</p>
                        </div>
                        <span class="font-bold whitespace-nowrap">${lineTotal}</span>
                    `;
                    listEl.appendChild(row);
                });
            }

            document.getElementById('osaka-receipt-modal').classList.add('open');
        } catch (e) {
            alert('Không mở được dữ liệu hóa đơn.');
        }
    }

    function closeReceiptModal() {
        document.getElementById('osaka-receipt-modal').classList.remove('open');
    }
    </script>

</body>
</html>