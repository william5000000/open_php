<?php
// 强制确认管理员状态
session_start();
include 'config.php';
include 'auth.php';

// 谷歌验证码登录校验（复用 login 逻辑）
$loginError = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['ajax_login']) && $_POST['ajax_login'] === '1') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';
    $ga_code  = $_POST['ga_code'] ?? ''; // 谷歌验证码

    if (empty($username) || empty($password) || empty($ga_code)) {
        echo json_encode(['success' => false, 'message' => '请填写用户名、密码、6位谷歌验证码']);
        exit;
    }

    try {
        $stmt = $pdo->prepare("SELECT id, username, password, ga_secret FROM users WHERE (username = ? OR email = ?) LIMIT 1");
        $stmt->execute([$username, $username]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        if (!$user || !password_verify($password, $user['password'])) {
            echo json_encode(['success' => false, 'message' => '用户名或密码错误']);
            exit;
        }

        require_once 'PHPGangsta/GoogleAuthenticator.php';
        $ga = new PHPGangsta_GoogleAuthenticator();

        if (empty($user['ga_secret'])) {
            echo json_encode(['success' => false, 'message' => '该账号未绑定谷歌验证器']);
            exit;
        }

        if (!$ga->verifyCode($user['ga_secret'], $ga_code, 1)) {
            echo json_encode(['success' => false, 'message' => '谷歌验证码错误或已过期']);
            exit;
        }

        // 登录成功
        $_SESSION['user_id']  = $user['id'];
        $_SESSION['username'] = $user['username'];
        echo json_encode(['success' => true]);
        exit;
    } catch (Exception $e) {
        echo json_encode(['success' => false, 'message' => '系统异常：' . $e->getMessage()]);
        exit;
    }
}

// 【修复核心】：必须先获取 $wiki_code，否则后面会报错 "Undefined variable"
$wiki_code = $_GET['id'] ?? '';

// --- 获取知识库列表用于下拉切换 ---
$knowledge_bases = [];
$current_kb_title = "未知知识库"; 
$current_kb_subtitle = "";

try {
    $stmt = $pdo->prepare("SELECT random_code, title, subtitle FROM wikis ORDER BY title ASC");
    $stmt->execute();
    $all_kbs = $stmt->fetchAll(PDO::FETCH_ASSOC);
    
    foreach ($all_kbs as $kb) {
        $knowledge_bases[] = $kb;
        
        // 找出当前正在浏览的知识库标题
        if ($kb['random_code'] === $wiki_code) {
            $current_kb_title = $kb['title'];
            $current_kb_subtitle = $kb['subtitle'];
        }
    }
} catch (PDOException $e) {
    $knowledge_bases = [];
}
// ---------------------------------------

// 后续的用户状态检查...
$current_user = getCurrentUser();
$is_admin = isAdmin();
$is_logged_in = isLoggedIn();

// 处理分享设置保存
if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['action']) && $_POST['action'] == 'save_share_settings') {
    saveShareSettings($pdo, $current_user);
    exit;
}

// 处理权限检查请求
if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['check_permission'])) {
    checkDocumentPermission($pdo);
    exit;
}

// 验证密码
$passwordVerified = false;
$showPasswordForm = false;
$accessDenied = false;
$accessDeniedReason = '';
if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['password'])) {
    $submittedPassword = $_POST['password'];
    $docIdToVerify = $_POST['doc_id'];
    $wiki_code = $_POST['wiki_code'] ?? '';
    if ($is_admin || verifyPassword($pdo, $wiki_code, $docIdToVerify, $submittedPassword)) {
        $_SESSION['verified_docs'][$docIdToVerify] = true;
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    } else {
        if (!$is_admin) $showPasswordForm = true;
        $accessDenied = true;
        $accessDeniedReason = '密码错误，请重新输入';
    }
}

// 获取当前知识库 ID
$wiki_code = $_GET['id'] ?? '';
if (empty($wiki_code) || strlen($wiki_code) != 16) {
    die("无效的知识库 ID");
}

// 验证知识库
$stmt = $pdo->prepare("SELECT title, subtitle, user_id FROM wikis WHERE random_code = :code");
$stmt->bindParam(':code', $wiki_code);
$stmt->execute();
$wiki = $stmt->fetch(PDO::FETCH_ASSOC);
if (!$wiki) die("找不到该知识库");

// 更新当前标题（以防上面的循环没匹配到，比如权限过滤导致）
$current_kb_title = $wiki['title'];
$current_kb_subtitle = $wiki['subtitle'];

$is_owner = $is_logged_in && $wiki['user_id'] == $current_user['id'];
$current_doc_id = $_GET['doc_id'] ?? '';

function getDocuments($pdo, $wiki_code, $parent_id = 0) {
    $stmt = $pdo->prepare("SELECT *, access_type, access_password, access_valid_from, access_valid_to, inherit_permission 
                          FROM wiki_docs WHERE wiki_random_code = :wiki_code AND parent_id = :parent_id ORDER BY sort_order ASC");
    $stmt->bindParam(':wiki_code', $wiki_code);
    $stmt->bindParam(':parent_id', $parent_id);
    $stmt->execute();
    $docs = [];
    while ($doc = $stmt->fetch(PDO::FETCH_ASSOC)) {
        $doc['children'] = getDocuments($pdo, $wiki_code, $doc['id']);
        $docs[] = $doc;
    }
    return $docs;
}
$documents = getDocuments($pdo, $wiki_code);

function findDocumentByDocId($docs, $doc_id) {
    foreach ($docs as $doc) {
        if ($doc['doc_id'] == $doc_id) return $doc;
        if (!empty($doc['children'])) {
            $found = findDocumentByDocId($doc['children'], $doc_id);
            if ($found) return $found;
        }
    }
    return null;
}

$current_doc = null;
$default_url = '';
$requires_password = false;
if (!empty($documents)) {
    if ($current_doc_id) {
        $current_doc = findDocumentByDocId($documents, $current_doc_id);
        if (!$current_doc) { $current_doc_id = $documents[0]['doc_id']; $current_doc = $documents[0]; }
    } else {
        $current_doc_id = $documents[0]['doc_id'];
        $current_doc = $documents[0];
    }
    if ($is_admin) {
        $default_url = $current_doc['url'];
        $showPasswordForm = false;
    } else {
        $permission = getDocumentPermission($pdo, $wiki_code, $current_doc_id);
        if (!isPermissionValid($permission)) {
            $accessDenied = true;
            $accessDeniedReason = '该文档的访问权限已过期';
        } elseif ($permission['access_type'] == 'password' && (!isset($_SESSION['verified_docs'][$current_doc_id]) || !$_SESSION['verified_docs'][$current_doc_id])) {
            $requires_password = true;
            $showPasswordForm = true;
} else {
            $default_url = $current_doc['url'];
        }
    }
}

$current_page_url = (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? "https" : "http") . "://" . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'];
// --- 辅助函数 ---
function saveShareSettings($pdo, $current_user) {
    if (!$current_user) { echo json_encode(['status' => 'error', 'message' => '请先登录']); return; }
    $wiki_code = $_POST['wiki_code'] ?? ''; $doc_id = $_POST['doc_id'] ?? '';
    if (empty($wiki_code) || empty($doc_id)) { echo json_encode(['status' => 'error', 'message' => '参数不完整']); return; }
    $stmt = $pdo->prepare("SELECT user_id FROM wikis WHERE random_code = :code");
    $stmt->bindParam(':code', $wiki_code); $stmt->execute();
    $wiki = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$wiki || $wiki['user_id'] != $current_user['id']) { echo json_encode(['status' => 'error', 'message' => '没有权限']); return; }
    
    $access_type = $_POST['access_type'] ?? 'private';
    $access_password = $_POST['access_password'] ?? '';
    $validity_days = intval($_POST['validity_days'] ?? 0);
    $inherit_permission = isset($_POST['inherit_permission']) ? 1 : 0;
    $access_valid_from = date('Y-m-d H:i:s');
    $access_valid_to = null;
    if ($validity_days > 0 && !isset($_POST['validity_forever'])) $access_valid_to = date('Y-m-d H:i:s', strtotime("+{$validity_days} days"));
    if ($access_type == 'password' && !empty($access_password)) $access_password = password_hash($access_password, PASSWORD_DEFAULT);
    else $access_password = null;

    $stmt = $pdo->prepare("UPDATE wiki_docs SET access_type=:access_type, access_password=:access_password, access_valid_from=:access_valid_from, access_valid_to=:access_valid_to, inherit_permission=:inherit_permission WHERE wiki_random_code=:wiki_code AND doc_id=:doc_id");
    $stmt->bindParam(':access_type', $access_type); $stmt->bindParam(':access_password', $access_password);
    $stmt->bindParam(':access_valid_from', $access_valid_from); $stmt->bindParam(':access_valid_to', $access_valid_to);
    $stmt->bindParam(':inherit_permission', $inherit_permission); $stmt->bindParam(':wiki_code', $wiki_code); $stmt->bindParam(':doc_id', $doc_id);
    try {
        $stmt->execute();
        if ($inherit_permission == 1) {
            $docStmt = $pdo->prepare("SELECT id FROM wiki_docs WHERE wiki_random_code = :wiki_code AND doc_id = :doc_id");
            $docStmt->bindParam(':wiki_code', $wiki_code); $docStmt->bindParam(':doc_id', $doc_id); $docStmt->execute();
            $currentDoc = $docStmt->fetch(PDO::FETCH_ASSOC);
            if ($currentDoc) inheritPermissionsToChildren($pdo, $wiki_code, $currentDoc['id'], ['access_type'=>$access_type, 'access_password'=>$access_password, 'access_valid_from'=>$access_valid_from, 'access_valid_to'=>$access_valid_to, 'inherit_permission'=>$inherit_permission]);
        }
        echo json_encode(['status' => 'success', 'message' => '保存成功']);
    } catch (PDOException $e) { echo json_encode(['status' => 'error', 'message' => $e->getMessage()]); }
}
function inheritPermissionsToChildren($pdo, $wiki_code, $parent_id, $data) {
    $stmt = $pdo->prepare("SELECT id FROM wiki_docs WHERE wiki_random_code = :wiki_code AND parent_id = :parent_id");
    $stmt->bindParam(':wiki_code', $wiki_code); $stmt->bindParam(':parent_id', $parent_id);
    $stmt->execute();
    $children = $stmt->fetchAll(PDO::FETCH_ASSOC);
    if (empty($children)) return;
    $updateStmt = $pdo->prepare("UPDATE wiki_docs SET access_type=:access_type, access_password=:access_password, access_valid_from=:access_valid_from, access_valid_to=:access_valid_to, inherit_permission=:inherit_permission WHERE id=:id");
    foreach ($children as $child) {
        $updateStmt->bindParam(':access_type', $data['access_type']); $updateStmt->bindParam(':access_password', $data['access_password']);
        $updateStmt->bindParam(':access_valid_from', $data['access_valid_from']); $updateStmt->bindParam(':access_valid_to', $data['access_valid_to']);
        $updateStmt->bindParam(':inherit_permission', $data['inherit_permission']); $updateStmt->bindParam(':id', $child['id']);
        $updateStmt->execute();
        inheritPermissionsToChildren($pdo, $wiki_code, $child['id'], $data);
    }
}
function checkDocumentPermission($pdo) {
    $is_admin = false;
    if (isset($_SESSION['user_id'])) {
        $stmt = $pdo->prepare("SELECT is_admin FROM users WHERE id = :id");
        $stmt->bindParam(':id', $_SESSION['user_id'], PDO::PARAM_INT); $stmt->execute();
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        $is_admin = $user && $user['is_admin'] == 1;
    }
    if ($is_admin) { echo json_encode(['requires_password' => false, 'access_denied' => false]); return; }
    $wiki_code = $_POST['wiki_code'] ?? ''; $doc_id = $_POST['doc_id'] ?? '';
    if (empty($wiki_code) || empty($doc_id)) { echo json_encode(['requires_password' => false, 'access_denied' => true, 'reason' => '参数错误']); return; }
    $permission = getDocumentPermission($pdo, $wiki_code, $doc_id);
    if (!isPermissionValid($permission)) { echo json_encode(['requires_password' => false, 'access_denied' => true, 'reason' => '权限过期']); return; }
    if ($permission['access_type'] == 'password') {
        $verified = isset($_SESSION['verified_docs'][$doc_id]) && $_SESSION['verified_docs'][$doc_id];
        echo json_encode(['requires_password' => !$verified, 'access_denied' => false]); return;
    }
    echo json_encode(['requires_password' => false, 'access_denied' => false]);
}
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?php echo htmlspecialchars($wiki['title']); ?><?php if (!empty($wiki['subtitle'])): ?> ▪ <?php echo htmlspecialchars($wiki['subtitle']); ?><?php endif; ?></title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <style>
/* 全局重置 */
* { margin: 0; padding: 0; box-sizing: border-box; }
html, body.my-body { height: 100%; margin: 0 !important; padding: 0 !important; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; color: #333; overflow: auto; }

/* 头部样式 */
.header { background-color: #f8f9fa; padding: 0 20px; border-bottom: 1px solid #e9ecef; display: flex; justify-content: space-between; align-items: center; height: 40px; box-shadow: 0 1px 3px rgba(0,0,0,0.05); z-index: 9999; position: fixed; top: 0; left: 0; right: 0; }
.header h1 { margin: 0; font-size: 1.1em; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 60%; }
.btn-group { display: flex; gap: 10px; align-items: center; }

/* --- 完全美化的自定义下拉列表样式 --- */
.custom-dropdown { position: relative; display: inline-block; }
.dropdown-trigger {
    display: flex; align-items: center; justify-content: space-between;
    background: #fff; border: 1px solid #ced4da; border-radius: 6px;
    padding: 6px 12px; min-width: 180px; max-width: 240px; cursor: pointer;
    transition: all 0.2s ease; box-shadow: 0 1px 2px rgba(0,0,0,0.05);
    user-select: none; height: 32px;
}
.dropdown-trigger:hover { border-color: #adb5bd; background-color: #fcfcfc; }
.dropdown-trigger.active { border-color: #007bff; box-shadow: 0 0 0 3px rgba(0,123,255,0.25); }
.dropdown-trigger .trigger-text {
    flex: 1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    font-size: 0.85em; color: #495057; font-weight: 500; margin-left: 8px;
}
.dropdown-trigger .trigger-icon { color: #007bff; font-size: 14px; }
.dropdown-trigger .arrow-icon {
    color: #6c757d; font-size: 12px; margin-left: 8px; transition: transform 0.2s;
}
.dropdown-trigger.active .arrow-icon { transform: rotate(180deg); color: #007bff; }

.dropdown-menu {
    position: absolute; 
    top: 100%; 
    left: 0; 
    /* right: 0;  <-- 已移除，解除宽度锁定 */
    background: #fff; 
    border: 1px solid #e9ecef; 
    border-radius: 6px;
    box-shadow: 0 10px 25px rgba(0,0,0,0.15);
    margin-top: 6px; 
    z-index: 10000;
    
    /* 自定义尺寸 */
    max-height: 500px;   /* 高度增加 */
    min-width: 280px;    /* 宽度增加 (最小宽度) */
    width: max-content;  /* 允许宽度随内容撑开 */
    
    overflow-y: auto;
    opacity: 0; visibility: hidden; transform: translateY(-10px);
    transition: all 0.2s ease;
}
.dropdown-menu.show { opacity: 1; visibility: visible; transform: translateY(0); }
.dropdown-item {
    display: flex; align-items: center; padding: 8px 12px;
    cursor: pointer; transition: background 0.15s;
    font-size: 0.85em; color: #333; text-decoration: none;
    border-bottom: 1px solid #f8f9fa;
}
.dropdown-item:last-child { border-bottom: none; }
.dropdown-item:hover { background-color: #e9f1ff; color: #007bff; }
.dropdown-item.active { background-color: #cce5ff; color: #004085; font-weight: 600; }
.dropdown-item i { width: 20px; text-align: center; margin-right: 8px; color: #007bff; opacity: 0.8; }
.dropdown-item:hover i { opacity: 1; }
/* 滚动条美化 */
.dropdown-menu::-webkit-scrollbar { width: 6px; }
.dropdown-menu::-webkit-scrollbar-thumb { background-color: #ccc; border-radius: 3px; }
.dropdown-menu::-webkit-scrollbar-track { background-color: #f8f9fa; }
/* ---------------------------------- */

.btn { padding: 6px 12px; border: none; border-radius: 4px; cursor: pointer; text-decoration: none; font-size: 0.9em; transition: all 0.2s ease; display: inline-flex; align-items: center; gap: 5px; }
.btn-edit { background-color: #FFC107; color: #333; }
.btn-edit:hover { background-color: #e0a800; }
.btn-share { background-color: #28a745; color: white; }
.btn-share:hover { background-color: #218838; }
.btn-share:disabled { background-color: #6c757d; cursor: not-allowed; }
.share-tooltip { position: relative; }
.share-tooltip:hover::after { content: attr(data-tooltip); position: absolute; bottom: 100%; right: 0; background-color: #333; color: white; padding: 5px 10px; border-radius: 4px; font-size: 0.8em; white-space: nowrap; z-index: 100; pointer-events: none; }
.username { padding: 6px 12px; margin-right: 5px; color: #333; font-weight: 500; }
.btn-login { background-color: #007bff; color: white; }
.btn-login:hover { background-color: #0069d9; }
.btn-logout { background-color: #dc3545; color: white; margin-right: 10px; }
.btn-logout:hover { background-color: #c82333; }
.btn-home { background-color: #e9ecef; color: #333; margin-right: 5px; padding: 6px 12px !important; display: inline-flex !important; align-items: center; gap: 5px; }
.btn-home:hover { background-color: #dee2e6; color: #007bff; }

.main-content-container { display: none; margin-top: 40px; height: calc(100vh - 40px); flex-direction: column; }
.main-content-container.visible { display: flex; }
.container { display: flex; height: 100%; position: relative; overflow: hidden; }

/* 侧边栏与文档树 (保持原有样式) */
.sidebar-toggle { position: absolute; left: 10px; top: 0px; width: 26px; height: 26px; border-radius: 20%; background-color: rgba(0, 123, 255, 0.7); color: white; border: none; cursor: pointer; display: flex; align-items: center; justify-content: center; box-shadow: 0 2px 8px rgba(0,0,0,0.15); z-index: 10000; transition: all 0.3s ease; }
.sidebar-toggle:hover { background-color: rgba(0, 86, 179, 0.8); transform: scale(1.05); }
.sidebar-toggle i { transition: transform 0.3s ease; }
.sidebar-hidden .sidebar-toggle { left: 0; }
.sidebar-visible .sidebar-toggle i { transform: rotate(0deg); }
.sidebar-hidden .sidebar-toggle i { transform: rotate(180deg); }
.sidebar { width: 280px; background-color: #f8f9fa; border-right: 1px solid #e9ecef; overflow-y: auto; padding: 10px 0; height: 100%; box-sizing: border-box; transition: all 0.3s ease; z-index: 5; scrollbar-width: thin; scrollbar-color: #ccc #f8f9fa; }
.sidebar::-webkit-scrollbar { width: 4px; height: 4px; }
.sidebar::-webkit-scrollbar-thumb { background-color: #ccc; border-radius: 2px; }
.sidebar-hidden .sidebar { width: 0; padding: 0; border-right: none; }
.sidebar-visible .sidebar { width: 280px; padding: 10px 0; }
.sidebar-visible .sidebar-toggle { left: 300px; }
.sidebar-hidden .sidebar-toggle { left: 10px; }

.doc-tree { margin: 0; padding: 0 8px; list-style: none; }
.doc-branch { margin: 0; padding: 0; list-style: none; }
.doc-item { display: flex !important; justify-content: space-between; align-items: center; padding: 6px 12px; margin: 1px 0; border-radius: 4px; cursor: pointer; transition: all 0.2s ease; position: relative; color: #333; text-decoration: none; font-size: 14px; line-height: 1.4; }


.level-0 { padding-left: 8px; }
.level-1 { padding-left: 24px; }
.level-2 { padding-left: 40px; }
.level-3 { padding-left: 56px; }
.level-4 { padding-left: 72px; }


.has-children::before { content: ''; position: absolute; left: 5px; top: 50%; transform: translateY(-50%); width: 0; height: 0; border-top: 4px transparent; border-bottom: 4px transparent; border-left: 6px solid #666; transition: transform 0.2s ease; z-index: 1; }
.level-1.has-children::before { left: 48px; } .level-2.has-children::before { left: 88px; } .level-3.has-children::before { left: 128px; } .level-4.has-children::before { left: 168px; }
.collapsed.has-children::before { transform: translateY(-50%) rotate(90deg); }
.doc-item:hover { background-color: #e9f1ff; color: #0066cc; }
.doc-title { flex: 1; margin-right: 10px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.open-new-window { display: inline-flex; align-items: center; justify-content: center; width: 20px; height: 20px; border-radius: 3px; color: #888; text-decoration: none; opacity: 0.6; transition: all 0.2s ease; flex-shrink: 0; margin-left: auto; }
.open-new-window:hover { color: #007bff; opacity: 1; background-color: rgba(0, 123, 255, 0.1); }
.access-icon { margin-right: 6px; font-size: 0.75em; flex-shrink: 0; }

.doc-item.active {
    background-color: #cce5ff;
    color: #004085;
    font-weight: 500;
    /* 左边蓝色条，完全不占位置 */
    position: relative;
}
.doc-item.active::before {
    content: '';
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 3px;
    background-color: #007bff;
}


.access-public { color: #28a745; } .access-password { color: #ffc107; } .access-private { color: #dc3545; }
.doc-children { margin: 0; padding: 0; padding-left: 20px !important; list-style: none; overflow: hidden; transition: max-height 0.3s ease; }
.collapsed > .doc-children { max-height: 0; } 
.expanded > .doc-children { 
    max-height: 60vh;  /* 限制最大高度为视口高度的60% */
    overflow-y: auto;  /* 超出时显示滚动条 */
    scrollbar-width: thin;
    scrollbar-color: #ccc #f8f9fa;
}
.expanded > .doc-children::-webkit-scrollbar { width: 4px; }
.expanded > .doc-children::-webkit-scrollbar-thumb { background-color: #ccc; border-radius: 2px; }

.main-content { flex: 1; height: 100%; overflow: hidden; position: relative; }
iframe { width: 100%; height: 100%; border: none; display: block; }
.edit-hint { color: #666; font-size: 0.9em; margin-top: 10px; padding: 10px; background-color: #fff3cd; border-radius: 4px; }

/* 弹窗样式 (密码/分享/登录) */
.password-modal { display: none; position: fixed; top: 40px; left: 0; width: 100%; height: calc(100% - 40px); background-color: rgba(255, 255, 255, 0.95); z-index: 1000; align-items: center; justify-content: center; }
.password-modal.active { display: flex; }
.password-content { background-color: white; padding: 30px; border-radius: 8px; width: 90%; max-width: 400px; box-shadow: 0 5px 25px rgba(0,0,0,0.15); }
.password-header { text-align: center; margin-bottom: 25px; }
.password-header h3 { margin: 0 0 10px; color: #333; font-size: 1.3em; }
.password-desc { color: #666; margin: 0; }
.password-form-group { margin-bottom: 20px; }
.password-form-group label { display: block; margin-bottom: 8px; font-weight: 500; color: #444; }
.password-input { width: 100%; padding: 12px 15px; border: 1px solid #ddd; border-radius: 4px; font-size: 1em; box-sizing: border-box; }
.password-input:focus { outline: none; border-color: #007bff; box-shadow: 0 0 0 2px rgba(0,123,255,0.25); }
.password-error { color: #dc3545; font-size: 0.9em; margin-top: 5px; display: none; }
.password-error.active { display: block; }
.password-actions { display: flex; gap: 10px; margin-top: 30px; }
.password-btn { flex: 1; padding: 12px; border-radius: 4px; font-size: 1em; cursor: pointer; transition: all 0.2s; }
.cancel-password { background-color: #f8f9fa; border: 1px solid #ddd; color: #444; }
.cancel-password:hover { background-color: #e9ecef; }
.submit-password { background-color: #007bff; border: none; color: white; }
.submit-password:hover { background-color: #0069d9; }
.access-denied { display: none; position: fixed; top: 40px; left: 0; width: 100%; height: calc(100% - 40px); background-color: rgba(0,0,0,0.5); z-index: 1000; align-items: center; justify-content: center; }
.access-denied.active { display: flex; }
.denied-content { background-color: white; padding: 30px; border-radius: 8px; text-align: center; width: 90%; max-width: 400px; }
.denied-icon { font-size: 3em; color: #dc3545; margin-bottom: 20px; }
.denied-content h3 { margin: 0 0 15px; color: #333; }
.denied-message { color: #666; margin: 0 0 25px; font-size: 1em; line-height: 1.5; }
.denied-btn { padding: 12px 25px; background-color: #007bff; border: none; color: white; border-radius: 4px; cursor: pointer; font-size: 1em; }
.share-modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background-color: rgba(0,0,0,0.5); z-index: 10000; align-items: center; justify-content: center; overflow-y: auto; padding: 20px; }
.share-modal.active { display: flex; }
.share-content { background-color: white; padding: 25px; border-radius: 8px; width: 90%; max-width: 500px; box-shadow: 0 4px 20px rgba(0,0,0,0.15); position: relative; z-index: 10001; }
.share-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; padding-bottom: 15px; border-bottom: 1px solid #eee; }
.share-header h3 { margin: 0; font-size: 1.2em; color: #333; }
.close-share { background: none; border: none; font-size: 1.5em; cursor: pointer; color: #666; line-height: 1; }
.close-share:hover { color: #333; }
.share-form-group { margin-bottom: 20px; }
.share-form-group label { display: block; margin-bottom: 8px; font-weight: 500; color: #444; }
.access-type-options { display: flex; gap: 15px; margin-bottom: 15px; }
.access-type-option { display: flex; align-items: center; gap: 5px; }
.share-input { width: 100%; padding: 10px 12px; border: 1px solid #ddd; border-radius: 4px; font-size: 0.95em; box-sizing: border-box; }
.share-input:focus { outline: none; border-color: #007bff; box-shadow: 0 0 0 2px rgba(0,123,255,0.25); }
.validity-options { display: flex; align-items: center; gap: 10px; }
.validity-select { padding: 10px 12px; border: 1px solid #ddd; border-radius: 4px; font-size: 0.95em; flex: 1; }
.validity-checkbox { margin-top: 10px; display: flex; align-items: center; gap: 8px; }
.inherit-option { display: flex; align-items: center; gap: 8px; margin-top: 10px; }
.inherit-desc { font-size: 0.85em; color: #666; margin-top: 5px; padding-left: 24px; }
.share-url-container { display: flex; gap: 10px; margin: 25px 0 15px; }
.share-url { flex: 1; padding: 10px 12px; border: 1px solid #ddd; border-radius: 4px; font-size: 0.9em; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.copy-btn { padding: 10px 15px; background-color: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; transition: background-color 0.2s; }
.copy-btn:hover { background-color: #0056b3; }
.copy-btn.copied { background-color: #28a745; }
.share-tip { color: #666; font-size: 0.85em; text-align: center; margin: 5px 0 0; }
.password-section, .validity-section { display: none; margin-top: 15px; padding-top: 15px; border-top: 1px dashed #eee; }
.password-section.active, .validity-section.active { display: block; }
.loading-overlay { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background-color: rgba(255,255,255,0.7); z-index: 300; align-items: center; justify-content: center; }
.loading-overlay.active { display: flex; }
.loading-spinner { width: 50px; height: 50px; border: 5px solid #f3f3f3; border-top: 5px solid #007bff; border-radius: 50%; animation: spin 1s linear infinite; }
@keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }

/* 美观的登录提示卡片 */
.login-tip-card {
    margin: 20px 10px;
    padding: 20px;
    background: linear-gradient(135deg, #f8f9ff 0%, #eef5ff 100%);
    border-radius: 10px;
    border: 1px solid #d1e0ff;
    text-align: center;
    box-shadow: 0 2px 8px rgba(0,123,255,0.08);
}
.login-tip-card h4 {
    font-size: 16px;
    color: #2c3e50;
    margin-bottom: 8px;
    font-weight: 600;
}
.login-tip-card p {
    font-size: 14px;
    color: #555;
    margin: 0;
    line-height: 1.5;
}
.login-tip-card .tip-highlight {
    color: #007bff;
    font-weight: 600;
}

.login-modal-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background-color: rgba(0, 0, 0, 0.5); display: none; align-items: center; justify-content: center; z-index: 9999; backdrop-filter: blur(4px); }
.login-modal-overlay.active { display: flex; }
.login-modal-box { background: #fff; width: 400px; max-width: 95%; padding: 30px; border-radius: 8px; box-shadow: 0 5px 20px rgba(0, 0, 0, 0.15); position: relative; }
.login-modal-close { position: absolute; top: 15px; right: 15px; background: none; border: none; font-size: 20px; cursor: pointer; color: #666; line-height: 1; }
.login-modal-close:hover { color: #333; }
.login-modal-title { text-align: center; margin-bottom: 20px; color: #333; font-size: 1.5em; }
.login-form-group { margin-bottom: 20px; }
.login-form-group label { display: block; margin-bottom: 8px; font-weight: 500; color: #444; }
.login-form-control { width: 100%; padding: 10px 12px; border: 1px solid #ddd; border-radius: 4px; font-size: 1em; box-sizing: border-box; }
.login-form-control:focus { outline: none; border-color: #007bff; box-shadow: 0 0 0 2px rgba(0,123,255,0.25); }
.login-btn { width: 100%; padding: 12px; background-color: #007bff; color: white; border: none; border-radius: 4px; font-size: 1em; cursor: pointer; transition: background-color 0.2s; }
.login-btn:hover { background-color: #0069d9; }
.login-btn:disabled { background-color: #6c757d; cursor: not-allowed; }
.login-error { color: #dc3545; text-align: center; margin-bottom: 15px; display: none; }
.login-error.active { display: block; }
.login-loading { display: inline-block; width: 16px; height: 16px; border: 2px solid #fff; border-radius: 50%; border-top-color: transparent; animation: spin 1s linear infinite; margin-right: 8px; }
    </style>
</head>
<body class="my-body">
    <div class="header">
        <h1>
            <?php echo htmlspecialchars($wiki['title']); ?>
            <?php if (!empty($wiki['subtitle'])): ?>
                <small style="font-size: 0.8em; color: #666; font-weight: normal;">▪ <?php echo htmlspecialchars($wiki['subtitle']); ?></small>
            <?php endif; ?>
            ▪ 文档列表
        </h1>
        <div class="btn-group">
            <a href="wiki.php" class="btn" style="padding: 6px 8px;">
                <img src="/home.png" style="width:16px;height:16px;vertical-align:middle;">
            </a> 
            
            <!-- 自定义美化下拉列表 (已修复默认显示) -->
            <?php include 'quick_nav.php'; ?>
            
            
            <!-- 自定义美化下拉列表 (已修复默认显示) -->
            <?php if (!empty($knowledge_bases)): ?>
                <div class="custom-dropdown" id="kbDropdown">
                    <div class="dropdown-trigger" id="dropdownTrigger">
                        <i class="fas fa-book trigger-icon"></i>
                        <!-- PHP 直接输出当前知识库名称，确保默认不为空 -->
                        <span class="trigger-text" title="<?php echo htmlspecialchars($current_kb_title . ($current_kb_subtitle ? ' - ' . $current_kb_subtitle : '')); ?>">
                            <?php echo htmlspecialchars($current_kb_title); ?>
                        </span>
                        <i class="fas fa-chevron-down arrow-icon"></i>
                    </div>
                    <div class="dropdown-menu" id="dropdownMenu">
                        <?php foreach ($knowledge_bases as $kb): ?>
                            <div class="dropdown-item <?php echo ($kb['random_code'] === $wiki_code) ? 'active' : ''; ?>" 
                                 data-code="<?php echo htmlspecialchars($kb['random_code']); ?>">
                                <i class="fas fa-book-open"></i>
                                <span>
                                    <?php echo htmlspecialchars($kb['title']); ?>
                                    <?php if (!empty($kb['subtitle'])): ?>
                                        <span style="color:#888; font-weight:normal;"> - <?php echo htmlspecialchars($kb['subtitle']); ?></span>
                                    <?php endif; ?>
                                </span>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>
            <!-- 结束自定义下拉列表 -->


            
            <?php if ($is_logged_in): ?>
                <span class="username">你好，<?php echo htmlspecialchars($current_user['username']); ?></span>
                <a href="logout.php?return=<?php echo urlencode($_SERVER['REQUEST_URI']); ?>" class="btn btn-logout" id="logoutBtn">
                    <i class="fas fa-sign-out-alt"></i> 退出
                </a>
            <?php else: ?>
                <button type="button" class="btn btn-login" id="headerLoginBtn">
                    <i class="fas fa-sign-in-alt"></i> 登录
                </button>
            <?php endif; ?>
            
            <?php if ($is_owner): ?>
                <a href="doc_list_edit.php?id=<?php echo htmlspecialchars($wiki_code); ?>" class="btn btn-edit">
                    <i class="fas fa-edit"></i> 编辑
                </a>
                <button class="btn btn-share" id="shareBtn">
                    <i class="fas fa-share-alt"></i> 分享
                </button>
            <?php else: ?>
                <button class="btn btn-share btn-disabled share-tooltip" id="shareBtn" data-tooltip="只有文档所有者才能修改分享设置">
                    <i class="fas fa-share-alt"></i> 分享
                </button>
            <?php endif; ?>
        </div>
    </div>
    
    <!-- 登录模态框 -->
    <div class="login-modal-overlay" id="loginModal">
        <div class="login-modal-box">
            <button class="login-modal-close" id="closeLoginModal">&times;</button>
            <h3 class="login-modal-title">用户登录</h3>
            <div class="login-error" id="loginErrorMsg"></div>
            <form id="modalLoginForm">
                <div class="login-form-group"><label for="modalUsername">用户名或邮箱</label><input type="text" class="login-form-control" id="modalUsername" name="username" required autocomplete="off"></div>
                <div class="login-form-group"><label for="modalPassword">密码</label><input type="password" class="login-form-control" id="modalPassword" name="password" required autocomplete="new-password"></div>
                
                <!-- 谷歌验证码（和 login.php 完全一样） -->
                <div class="login-form-group">
                    <label for="modalGaCode">谷歌6位验证码</label>
                    <input type="text" class="login-form-control" id="modalGaCode" name="ga_code" maxlength="6" placeholder="请输入6位数字" required>
                </div>
                
                <button type="submit" class="login-btn" id="modalLoginSubmit"><i class="fas fa-sign-in-alt"></i> 登录</button>
            </form>
            <div style="text-align: center; margin-top: 15px; font-size: 0.9em;">
                <a href="register.php" style="color: #007bff; text-decoration: none;">注册账号</a> | 
                <a href="forgot_password.php" style="color: #007bff; text-decoration: none;">忘记密码</a>
            </div>
        </div>
    </div>

    <div class="loading-overlay" id="loadingOverlay"><div class="loading-spinner"></div></div>

    <!-- 分享弹窗 -->
    <div class="share-modal" id="shareModal">
        <div class="share-content">
            <div class="share-header"><h3>分享文档设置</h3><button class="close-share" id="closeShare">&times;</button></div>
            <form id="shareForm">
                <input type="hidden" name="action" value="save_share_settings">
                <input type="hidden" name="wiki_code" value="<?php echo htmlspecialchars($wiki_code); ?>">
                <input type="hidden" name="doc_id" value="<?php echo htmlspecialchars($current_doc_id); ?>">
                <div class="share-form-group">
                    <label>访问权限</label>
                    <div class="access-type-options">
                        <div class="access-type-option"><input type="radio" name="access_type" id="accessPublic" value="public" <?php echo $current_doc && $current_doc['access_type'] == 'public' ? 'checked' : ''; ?>><label for="accessPublic">所有人可访问</label></div>
                        <div class="access-type-option"><input type="radio" name="access_password" id="accessPassword" value="password" <?php echo $current_doc && $current_doc['access_type'] == 'password' ? 'checked' : ''; ?>><label for="accessPassword">密码访问</label></div>
                    </div>
                </div>
                <div class="password-section" id="passwordSection"><div class="share-form-group"><label for="accessPasswordInput">访问密码</label><input type="password" class="share-input" id="accessPasswordInput" name="access_password" placeholder="设置访问密码"></div></div>
                <div class="validity-section" id="validitySection">
                    <div class="share-form-group">
                        <label>有效期</label>
                        <div class="validity-options"><select class="validity-select" id="validityDays" name="validity_days"><option value="7">7 天</option><option value="30">30 天</option><option value="90">90 天</option><option value="180">180 天</option><option value="365">1 年</option><option value="0">长期有效</option></select></div>
                        <div class="validity-checkbox"><input type="checkbox" id="validityForever" name="validity_forever" value="1"><label for="validityForever">忽略有效期（始终有效）</label></div>
                    </div>
                </div>
                <div class="share-form-group">
                    <div class="inherit-option"><input type="checkbox" id="inheritPermission" name="inherit_permission" value="1" <?php echo $current_doc && $current_doc['inherit_permission'] == 1 ? 'checked' : ''; ?>><label for="inheritPermission">子文档继承此权限设置</label></div>
                    <p class="inherit-desc">勾选后，当前文档的所有子文档将应用相同的访问权限</p>
                </div>
                <div class="share-url-container"><input type="text" class="share-url" id="shareUrl" value="<?php echo htmlspecialchars($current_page_url); ?>" readonly><button type="button" class="copy-btn" id="copyBtn">复制</button></div>
                <p class="share-tip">复制链接后可分享给他人，权限设置将影响访问规则</p>
                <div class="share-actions"><button type="button" class="share-btn cancel-btn" id="cancelShare">取消</button><button type="submit" class="share-btn confirm-btn">保存设置</button></div>
            </form>
        </div>
    </div>

    <div class="main-content-container<?php echo (!$requires_password && !$accessDenied || $is_admin) ? ' visible' : ''; ?>" id="mainContentContainer">
        <div class="container sidebar-visible" id="mainContainer">
            <button class="sidebar-toggle" id="sidebarToggle"><i class="fas fa-chevron-left"></i></button>
            <div class="sidebar">
                <ul class="doc-tree">
                    <?php 
                    function getAccessIcon($permission) {
                        switch ($permission['access_type']) {
                            case 'public': return '<i class="fas fa-unlock access-icon access-public" title="公开访问"></i>';
                            case 'password': return '<i class="fas fa-lock access-icon access-password" title="密码保护"></i>';
                            default: return '<i class="fas fa-user-secret access-icon access-private" title="私有文档"></i>';
                        }
                    }
                    function printDocTree($docs, $current_doc_id, $wiki_code, $pdo, $level = 0) {
                        foreach ($docs as $doc) {
                            $hasChildren = !empty($doc['children']);
                            $activeClass = ($doc['doc_id'] == $current_doc_id) ? ' active' : '';
                            $levelClass = 'level-' . min($level, 4);
                            $childrenClass = $hasChildren ? ' has-children expanded' : '';
                            $permission = getDocumentPermission($pdo, $wiki_code, $doc['doc_id']);
                            $accessIcon = getAccessIcon($permission);
                            $docUrl = htmlspecialchars($doc['url']);
                            echo '<li class="doc-branch' . ($hasChildren ? ' expanded' : '') . '">';
                            echo '<a class="doc-item ' . $levelClass . $activeClass . $childrenClass . '" data-id="' . $doc['doc_id'] . '" data-url="' . $docUrl . '" style="--original-padding-left: ' . (10 + $level * 20) . 'px;">';
                            echo $accessIcon;
                            echo '<span class="doc-title">' . htmlspecialchars($doc['title']) . '</span>';
                            echo '<span class="open-new-window" data-url="' . $docUrl . '" title="在新窗口打开"><i class="fas fa-external-link-alt"></i></span>';
                            echo '</a>';
                            if ($hasChildren) { echo '<ul class="doc-children">'; printDocTree($doc['children'], $current_doc_id, $wiki_code, $pdo, $level + 1); echo '</ul>'; }
                            echo '</li>';
                        }
                    }
                    printDocTree($documents, $current_doc_id, $wiki_code, $pdo);
                    ?>
                </ul>
                <?php if (empty($documents)): ?><div class="edit-hint">该知识库暂无文档，点击上方"编辑"按钮添加文档。</div><?php endif; ?>
                
                <!-- 美观的登录提示（已删除旧登录框，替换为提示卡片） -->
                <?php if (!$is_logged_in): ?>
                <div class="login-tip-card">
                    <h4>🔒 请先登录账号</h4>
                    <p>请点击页面 <span class="tip-highlight">右上角【登录】按钮</span> 进行操作</p>
                    <p>登录后即可管理、编辑和查看完整内容</p>
                </div>
                <?php endif; ?>

                <div style="position: sticky; bottom: 10px; margin: 0 auto; width: 90%; z-index: 100;">
                    <button class="btn" id="toggleAllDocs" style="background-color: #007bff; color: white; padding: 6px 10px; border-radius: 4px; border: none; cursor: pointer; width: 100%; font-size: 13px;"><i class="fas fa-expand"></i> 全部折叠</button>
                </div>
            </div>
            <div class="main-content"><iframe id="docFrame" src="<?php echo htmlspecialchars($default_url ?: 'about:blank'); ?>"></iframe></div>
        </div>
    </div>

    <?php if ($showPasswordForm && !$is_admin): ?>
    <div class="password-modal active" id="passwordModal">
        <div class="password-content">
            <div class="password-header"><h3>该文档受密码保护</h3><p class="password-desc">请输入访问密码以查看文档内容</p></div>
            <form id="passwordForm" method="post">
                <input type="hidden" name="doc_id" value="<?php echo htmlspecialchars($current_doc_id); ?>">
                <input type="hidden" name="wiki_code" value="<?php echo htmlspecialchars($wiki_code); ?>">
                <div class="password-form-group">
                    <label for="passwordInput">访问密码</label>
                    <input type="password" class="password-input" id="passwordInput" name="password" placeholder="请输入密码" required>
                    <div class="password-error <?php echo $accessDenied ? 'active' : ''; ?>"><?php echo $accessDeniedReason; ?></div>
                </div>
                <div class="password-actions">
                    <button type="button" class="password-btn cancel-password" id="cancelPassword">取消</button>
                    <button type="submit" class="password-btn submit-password">确认访问</button>
                </div>
            </form>
        </div>
    </div>
    <?php endif; ?>

    <div class="access-denied <?php echo $accessDenied ? 'active' : ''; ?>" id="accessDeniedModal">
        <div class="denied-content">
            <div class="denied-icon"><i class="fas fa-exclamation-circle"></i></div>
            <h3>访问被拒绝</h3>
            <p class="denied-message"><?php echo $accessDeniedReason; ?></p>
            <button class="denied-btn" id="closeDenied">关闭</button>
        </div>
    </div>
    
    <?php if ($is_owner): ?><?php include 'share_modal.php'; ?><?php endif; ?>

    <script>
document.addEventListener('DOMContentLoaded', function() {
    // --- 自定义下拉列表逻辑 ---
    const dropdownTrigger = document.getElementById('dropdownTrigger');
    const dropdownMenu = document.getElementById('dropdownMenu');
    const kbDropdown = document.getElementById('kbDropdown');
    const dropdownItems = document.querySelectorAll('.dropdown-item');
    // 快捷导航下拉（最小化实现）
    const quickNavTrigger = document.querySelector('#quickNavDropdown .dropdown-trigger');
    const quickNavMenu = document.querySelector('#quickNavDropdown .dropdown-menu');
    if(quickNavTrigger){
      quickNavTrigger.addEventListener('click',function(e){
        e.stopPropagation();
        quickNavTrigger.classList.toggle('active');
        quickNavMenu.classList.toggle('show');
      });
    }

    // 点击触发器切换显示
    if (dropdownTrigger) {
        dropdownTrigger.addEventListener('click', function(e) {
            e.stopPropagation();
            const isActive = dropdownTrigger.classList.contains('active');
            
            // 关闭其他可能打开的下拉
            document.querySelectorAll('.dropdown-trigger.active').forEach(el => {
                if(el !== dropdownTrigger) {
                    el.classList.remove('active');
                    el.nextElementSibling.classList.remove('show');
                }
            });
            
            if (isActive) {
                dropdownTrigger.classList.remove('active');
                dropdownMenu.classList.remove('show');
            } else {
                dropdownTrigger.classList.add('active');
                dropdownMenu.classList.add('show');
            }
        });
    }

    // 点击选项跳转
    dropdownItems.forEach(item => {
        item.addEventListener('click', function() {
            const code = this.getAttribute('data-code');
            if (code) {
                const newUrl = new URL(window.location.href);
                newUrl.searchParams.set('id', code);
                newUrl.searchParams.delete('doc_id');
                window.location.href = newUrl.toString();
            }
        });
    });

    // 点击外部关闭所有下拉（修复新导航无法关闭问题）
    document.addEventListener('click', function(e) {
        // 关闭原有知识库下拉
        if (kbDropdown && !kbDropdown.contains(e.target)) {
            if(dropdownTrigger) dropdownTrigger.classList.remove('active');
            if(dropdownMenu) dropdownMenu.classList.remove('show');
        }
        // 关闭快捷导航下拉
        const quickNav = document.getElementById('quickNavDropdown');
        if(quickNav && !quickNav.contains(e.target)) {
            const trigger = quickNav.querySelector('.dropdown-trigger');
            const menu = quickNav.querySelector('.dropdown-menu');
            if(trigger) trigger.classList.remove('active');
            if(menu) menu.classList.remove('show');
        }
    });
    // --------------------------

    // 初始化当前文档
    const initialDocId = '<?php echo htmlspecialchars($current_doc_id); ?>';
    if (initialDocId) {
        const initialDocItem = document.querySelector(`.doc-item[data-id="${initialDocId}"]`);
        if (initialDocItem) initialDocItem.classList.add('active');
    }

    // 文档树点击事件
    const docTree = document.querySelector('.doc-tree');
    if(docTree) {
        docTree.addEventListener('click', function(e) {
            const newWindowLink = e.target.closest('.open-new-window');
            if (newWindowLink) {
                const url = newWindowLink.getAttribute('data-url');
                if (url) window.open(url, '_blank');
                e.stopPropagation(); return;
            }
            const docItem = e.target.closest('.doc-item');
            if (!docItem) return;
            e.preventDefault();
            const docId = docItem.getAttribute('data-id');
            const docUrl = docItem.getAttribute('data-url');
            if (!docId || !docUrl) return;
            
            document.querySelectorAll('.doc-item').forEach(el => el.classList.remove('active'));
            docItem.classList.add('active');
            
            const branch = docItem.closest('.doc-branch');
            if (branch && docItem.classList.contains('has-children')) {
                if (branch.classList.contains('expanded')) { branch.classList.remove('expanded'); branch.classList.add('collapsed'); }
                else { branch.classList.remove('collapsed'); branch.classList.add('expanded'); }
            }
            
            showLoading();
            checkDocumentPermission(docId, function(permission) {
                if (permission.access_denied) { hideLoading(); showAccessDenied(permission.reason || '该文档无法访问'); return; }
                if (permission.requires_password) { hideLoading(); showPasswordModal(docId); return; }
                loadDocument(docUrl); hideLoading(); updateBrowserUrl(docId);
            });
        });
    }
    
    // 侧边栏切换
    const sidebarToggle = document.getElementById('sidebarToggle');
    const mainContainer = document.getElementById('mainContainer');
    if (sidebarToggle && mainContainer) {
        sidebarToggle.addEventListener('click', function() {
            if (mainContainer.classList.contains('sidebar-visible')) {
                mainContainer.classList.remove('sidebar-visible'); mainContainer.classList.add('sidebar-hidden');
                document.querySelector('.main-content').style.transition = 'all 0.3s ease';
            } else {
                mainContainer.classList.remove('sidebar-hidden'); mainContainer.classList.add('sidebar-visible');
            }
        });
    }
    
    // 一键展开/关闭
    const toggleAllDocsBtn = document.getElementById('toggleAllDocs');
    let isAllExpanded = true;
    if (toggleAllDocsBtn) {
        toggleAllDocsBtn.addEventListener('click', function() {
            const allBranches = document.querySelectorAll('.doc-branch');
            const icon = this.querySelector('i');
            if (isAllExpanded) {
                allBranches.forEach(branch => { branch.classList.remove('expanded'); branch.classList.add('collapsed'); });
                this.innerHTML = '<i class="fas fa-compress"></i> 全部展开';
                icon.classList.remove('fa-expand'); icon.classList.add('fa-compress');
            } else {
                allBranches.forEach(branch => { branch.classList.remove('collapsed'); branch.classList.add('expanded'); });
                this.innerHTML = '<i class="fas fa-expand"></i> 全部折叠';
                icon.classList.remove('fa-compress'); icon.classList.add('expand');
            }
            isAllExpanded = !isAllExpanded;
        });
    }
    
    // 密码弹窗取消
    const cancelPasswordBtn = document.getElementById('cancelPassword');
    if (cancelPasswordBtn) cancelPasswordBtn.addEventListener('click', () => document.getElementById('passwordModal').classList.remove('active'));
    
    // 访问拒绝关闭
    const closeDeniedBtn = document.getElementById('closeDenied');
    if (closeDeniedBtn) closeDeniedBtn.addEventListener('click', () => document.getElementById('accessDeniedModal').classList.remove('active'));
    
    // 分享弹窗
    const shareBtn = document.getElementById('shareBtn');
    const shareModal = document.getElementById('shareModal');
    const closeShareBtn = document.getElementById('closeShare');
    const cancelShareBtn = document.getElementById('cancelShare');
    if (shareBtn && shareModal) shareBtn.addEventListener('click', function() { if (!this.disabled) { shareModal.classList.add('active'); initAccessTypeDisplay(); } });
    if (closeShareBtn && shareModal) closeShareBtn.addEventListener('click', () => shareModal.classList.remove('active'));
    if (cancelShareBtn && shareModal) cancelShareBtn.addEventListener('click', () => shareModal.classList.remove('active'));
    
    // 复制链接
    const copyBtn = document.getElementById('copyBtn');
    const shareUrl = document.getElementById('shareUrl');
    if (copyBtn && shareUrl) {
        copyBtn.addEventListener('click', function() {
            shareUrl.select(); document.execCommand('copy');
            this.textContent = '已复制'; this.classList.add('copied');
            setTimeout(() => { this.textContent = '复制'; this.classList.remove('copied'); }, 2000);
        });
    }
    
    // 访问类型切换
    document.querySelectorAll('input[name="access_type"]').forEach(radio => radio.addEventListener('change', initAccessTypeDisplay));
    
    // 分享表单提交
    const shareForm = document.getElementById('shareForm');
    if (shareForm) shareForm.addEventListener('submit', function(e) { e.preventDefault(); saveShareSettings(this); });
    
    // 登录模态框
    const loginModal = document.getElementById('loginModal');
    const headerLoginBtn = document.getElementById('headerLoginBtn');
    const closeLoginModal = document.getElementById('closeLoginModal');
    const modalLoginForm = document.getElementById('modalLoginForm');
    const loginErrorMsg = document.getElementById('loginErrorMsg');
    const modalLoginSubmit = document.getElementById('modalLoginSubmit');
    
    if (headerLoginBtn && loginModal) headerLoginBtn.addEventListener('click', function() {
        loginModal.classList.add('active'); loginErrorMsg.classList.remove('active'); loginErrorMsg.textContent = '';
        document.getElementById('modalUsername').value = ''; document.getElementById('modalPassword').value = '';
        document.getElementById('modalGaCode').value = '';
    });
    if (closeLoginModal && loginModal) closeLoginModal.addEventListener('click', () => loginModal.classList.remove('active'));
    if (loginModal) loginModal.addEventListener('click', function(e) { if (e.target === this) this.classList.remove('active'); });
    
    if (modalLoginForm) {
        modalLoginForm.addEventListener('submit', function(e) {
            e.preventDefault();
            const username = document.getElementById('modalUsername').value.trim();
            const password = document.getElementById('modalPassword').value;
            const ga_code  = document.getElementById('modalGaCode').value;
            
            if (!username || !password || !ga_code) { showLoginError('请填写用户名、密码、6位谷歌验证码'); return; }
            
            modalLoginSubmit.disabled = true;
            modalLoginSubmit.innerHTML = '<span class="login-loading"></span> 登录中...';
            loginErrorMsg.classList.remove('active');
            
            fetch('<?php echo htmlspecialchars($_SERVER['REQUEST_URI']); ?>', {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: `ajax_login=1&username=${encodeURIComponent(username)}&password=${encodeURIComponent(password)}&ga_code=${encodeURIComponent(ga_code)}`
            })
            .then(response => response.json())
            .then(data => {
                if (data.success) window.location.reload();
                else { showLoginError(data.message || '登录失败'); modalLoginSubmit.disabled = false; modalLoginSubmit.innerHTML = '<i class="fas fa-sign-in-alt"></i> 登录'; }
            })
            .catch(err => { showLoginError('网络错误'); modalLoginSubmit.disabled = false; modalLoginSubmit.innerHTML = '<i class="fas fa-sign-in-alt"></i> 登录'; });
        });
    }
    
    function showLoginError(message) { loginErrorMsg.textContent = message; loginErrorMsg.classList.add('active'); }
    function initAccessTypeDisplay() {
        const passwordSection = document.getElementById('passwordSection');
        const validitySection = document.getElementById('validitySection');
        const selectedType = document.querySelector('input[name="access_type"]:checked')?.value;
        if (passwordSection) {
            if (selectedType === 'password') { passwordSection.classList.add('active'); validitySection.classList.add('active'); }
            else { passwordSection.classList.remove('active'); validitySection.classList.remove('active'); }
        }
    }
    function showLoading() { const el = document.getElementById('loadingOverlay'); if (el) el.classList.add('active'); }
    function hideLoading() { const el = document.getElementById('loadingOverlay'); if (el) el.classList.remove('active'); }
    function showPasswordModal(docId) {
        const modal = document.getElementById('passwordModal');
        const input = document.querySelector('#passwordForm input[name="doc_id"]');
        if (modal && input) { input.value = docId; modal.classList.add('active'); document.getElementById('passwordInput').value = ''; document.querySelector('.password-error').classList.remove('active'); }
    }
    function showAccessDenied(reason) {
        const modal = document.getElementById('accessDeniedModal');
        const msg = document.querySelector('.denied-message');
        if (modal && msg) { msg.textContent = reason || '该文档无法访问'; modal.classList.add('active'); }
    }
    function loadDocument(url) { const frame = document.getElementById('docFrame'); if (frame) frame.src = url; }
    function updateBrowserUrl(docId) { const url = new URL(window.location.href); url.searchParams.set('doc_id', docId); window.history.pushState({}, '', url.toString()); }
    function checkDocumentPermission(docId, callback) {
        const wikiCode = '<?php echo htmlspecialchars($wiki_code); ?>';
        fetch(window.location.href, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: `check_permission=1&wiki_code=${encodeURIComponent(wikiCode)}&doc_id=${encodeURIComponent(docId)}` })
        .then(response => response.json())
        .then(data => callback({ requires_password: data.requires_password || false, access_denied: data.access_denied || false, reason: data.reason || '' }))
        .catch(error => { console.error('权限检查失败:', error); callback({ requires_password: false, access_denied: true, reason: '权限验证失败，请刷新页面重试' }); });
    }
    function saveShareSettings(form) {
        const formData = new FormData(form); showLoading();
        fetch(window.location.href, { method: 'POST', body: new URLSearchParams(formData) })
        .then(response => response.json())
        .then(data => {
            hideLoading();
            if (data.status === 'success') { alert('分享设置保存成功！'); document.getElementById('shareModal').classList.remove('active'); }
            else alert('保存失败：' + (data.message || '未知错误'));
        })
        .catch(error => { hideLoading(); console.error('保存分享设置失败:', error); alert('保存失败：网络错误，请重试'); });
    }
    initAccessTypeDisplay();
});
</script>
</body>
</html>