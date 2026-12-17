<?php

define('DB_HOST', 'localhost');
define('DB_NAME', 'h453042_DevKarimi');
define('DB_USER', '');
define('DB_PASS', '');

$AUTO_USERS = array(
    'h453042_DevKarimi',
    'h453042_devkarimi',
    'DevKarimi',
    'devkarimi',
    'h453042_dk',
    'h453042_user',
    'root',
);

$AUTO_PASSWORDS = array(
    'Developer1212!',
    'Developer1212',
    'developer1212!',
    'developer1212',
    '',
);

define('DK_DATA', __DIR__ . '/dkdata');

date_default_timezone_set('Asia/Tehran');
if(function_exists('mb_internal_encoding')) mb_internal_encoding('UTF-8');

ini_set('display_errors', '0');
ini_set('html_errors', '0');
error_reporting(E_ALL);

function respond($arr){
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('X-Robots-Tag: noindex, nofollow');
    header('Cache-Control: no-store, max-age=0');
    header('Referrer-Policy: no-referrer');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('X-Permitted-Cross-Domain-Policies: none');
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    echo json_encode($arr, JSON_UNESCAPED_UNICODE);
    exit;
}
function fail($msg, $code=''){ respond($code ? array('ok'=>false,'error'=>$msg,'code'=>$code) : array('ok'=>false,'error'=>$msg)); }

if(session_status()===PHP_SESSION_NONE){
    @ini_set('session.use_strict_mode','1');
    @ini_set('session.use_only_cookies','1');
    session_set_cookie_params(array(
        'lifetime'=>0,
        'path'=>'/',
        'domain'=>'',
        'secure'=>(!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS']!=='off'),
        'httponly'=>true,
        'samesite'=>'Lax'
    ));
    session_start();
}

if(isset($_SERVER['REQUEST_METHOD']) && !in_array($_SERVER['REQUEST_METHOD'], array('GET','POST'), true)) fail('متد درخواست مجاز نیست.');

function ulen_substr($s, $max){
    preg_match_all('/./us', $s, $m);
    return implode('', array_slice($m[0], 0, $max));
}

function input($max=20000){
    $raw = file_get_contents('php://input');
    if($raw !== '' && strlen($raw) > $max) fail('داده ارسالی خیلی بزرگ است.');
    if($raw){
        $j = json_decode($raw, true);
        if(is_array($j)) return $j;
    }
    if(!empty($_POST)) return $_POST;
    return array();
}
function val($d,$k,$def=''){ return isset($d[$k]) ? $d[$k] : $def; }
function ulen($s){ $c = preg_match_all('/./us', $s); return $c===false ? strlen($s) : $c; }
function goodEmail($e){ return (bool)preg_match('/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/', $e) && !preg_match('/[<>"\']/', $e); }
function seclog($event){
    try{
        $f = DK_DATA.'/security.log';
        if(file_exists($f) && filesize($f) > 1048576) return;
        @file_put_contents($f, date('Y-m-d H:i:s').' | '.getIP().' | '.$event."\n", FILE_APPEND|LOCK_EX);
    }catch(Exception $e){}
}
function getIP(){
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';
    if($ip==='' && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) $ip = $_SERVER['HTTP_CF_CONNECTING_IP'];
    if($ip==='' && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) $ip = trim(explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'])[0]);
    if(strlen($ip) > 45) $ip = substr($ip, 0, 45);
    return $ip ? $ip : 'unknown';
}
function sessFP(){
    $ip = getIP();
    if(strpos($ip,'.') !== false){ $p = explode('.',$ip); $ipPre = $p[0].'.'.$p[1]; }
    elseif(strpos($ip,':') !== false){ $g = explode(':',$ip); $ipPre = $g[0].':'.$g[1]; }
    else $ipPre = $ip;
    return hash('sha256', (isset($_SERVER['HTTP_USER_AGENT'])?$_SERVER['HTTP_USER_AGENT']:'').'|'.$ipPre);
}
function toMs($dt){ $t = strtotime($dt); return $t ? $t*1000 : 0; }

function dk_init(){
    if(!is_dir(DK_DATA)) @mkdir(DK_DATA, 0755, true);
    @chmod(DK_DATA, 0700);
    if(!is_dir(DK_DATA) || !is_writable(DK_DATA)) @chmod(DK_DATA, 0775);
    if(!is_dir(DK_DATA) || !is_writable(DK_DATA))
        fail('پوشه dkdata در پوشه سایت قابل ساخت/نوشتن نیست. در File Manager هاست روی پوشه‌ای که api.php داخلش است کلیک راست → Change Permissions → 755 بده، یا با پشتیبانی هاست چک کن.');
    $ht = DK_DATA.'/.htaccess';
    if(!file_exists($ht)){
        @file_put_contents($ht,
            "# DevKarimi — مسدودسازی کامل دسترسی وب به داده‌ها\n".
            "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n".
            "<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n".
            "Options -Indexes\n");
    }
    $ix = DK_DATA.'/index.html';
    if(!file_exists($ix)) @file_put_contents($ix, '');
}
function df($name){ return DK_DATA.'/'.$name.'.php'; }
function loadJson($name, $def){
    dkdata_init();
    $f = df($name);
    if(!file_exists($f)) return $def;
    $c = @file_get_contents($f);
    if(!is_string($c)) return $def;
    $c = preg_replace('/^<\?php exit;?\?>\s*/', '', $c);
    $j = json_decode($c, true);
    return is_array($j) ? $j : $def;
}
function saveJson($name, $arr){
    dkdata_init();
    $f = df($name);
    $tmp = $f.'.tmp'.getmypid();
    @file_put_contents($tmp, "<?php exit;?>\n".json_encode($arr, JSON_UNESCAPED_UNICODE), LOCK_EX);
    @chmod($tmp, 0600);
    if(!@rename($tmp, $f)){ @unlink($tmp); fail('ذخیره‌سازی روی سرور ممکن نشد؛ دسترسی نوشتن پوشه dkdata را چک کن.'); }
}
function nextId($list){
    $max = 0;
    foreach($list as $x){ if(isset($x['id']) && (int)$x['id'] > $max) $max = (int)$x['id']; }
    return $max + 1;
}

function uploads_init(){
    $dir = __DIR__.'/uploads';
    if(!is_dir($dir)) @mkdir($dir, 0755, true);
    $ht = $dir.'/.htaccess';
    if(is_dir($dir) && !file_exists($ht)){
        @file_put_contents($ht,
            "# DevKarimi — اجرای هر اسکریپتی داخل پوشه uploads ممنوع است\n".
            "<FilesMatch \"\\.(?i:php|phtml|phar|php[0-9]|cgi|pl|py|sh|asp|aspx)$\">\n".
            "<IfModule mod_authz_core.c>Require all denied</IfModule>\n".
            "<IfModule !mod_authz_core.c>Order allow,deny\nDeny from all</IfModule>\n".
            "</FilesMatch>\n".
            "<IfModule mod_headers.c>\n".
            "Header set X-Content-Type-Options \"nosniff\"\n".
            "Header set X-Robots-Tag \"noindex, nofollow\"\n".
            "</IfModule>\n");
        @file_put_contents($dir.'/index.html', '');
    }
}

function dkdata_init(){
    $dir = DK_DATA;
    if(!is_dir($dir)) @mkdir($dir, 0700, true);
    if(!is_dir($dir)) return;
    $ht = $dir.'/.htaccess';
    if(!file_exists($ht)){
        @file_put_contents($ht,
            "# DevKarimi — داده خصوصی؛ هر دسترسی وبی ممنوع است\n".
            "<IfModule mod_authz_core.c>Require all denied</IfModule>\n".
            "<IfModule !mod_authz_core.c>Order allow,deny\nDeny from all</IfModule>\n");
        @file_put_contents($dir.'/index.html', '');
        @chmod($ht, 0644);
    }
}

function page_shims(){
    $names = array('about','services','portfolio','shop','contact','login','register','dashboard','admin');
    $shimPhp = '<?php
header(\'Content-Type: text/html; charset=utf-8\');
header(\'Cache-Control: no-cache, must-revalidate, max-age=0\');
$f = __DIR__.\'/../index.html\';
if(is_file($f)){ readfile($f); } else { http_response_code(404); echo \'index.html not found\'; }
';
    $shimHtml = '<meta charset="utf-8"><script>var s=location.pathname.split("/");var p=s[1]||"home";location.replace("/#"+p)</script>';
    foreach($names as $n){
        $dir = __DIR__.'/'.$n;
        if(!is_dir($dir)) @mkdir($dir, 0755, true);
        if(is_dir($dir)){
            $f1 = $dir.'/index.php';
            $f2 = $dir.'/index.html';
            if(!file_exists($f1)) @file_put_contents($f1, $shimPhp);
            if(!file_exists($f2)) @file_put_contents($f2, $shimHtml);
        }
    }
}
function root_protect(){
    $ht = __DIR__.'/.htaccess';
    $old = file_exists($ht) ? (string)@file_get_contents($ht) : '';
    if(strpos($old, 'DevKarimi-Security v4') !== false) return;
    $rules = <<<'DKTXT'
<FilesMatch "^\.ht">
<IfModule mod_authz_core.c>Require all denied</IfModule>
<IfModule !mod_authz_core.c>Order allow,deny
Deny from all</IfModule>
</FilesMatch>
<FilesMatch "\.(?i:(?<!robots\.)txt|(?<!sitemap\.)xml|sql|sqlite|db|log|bak|old|save|ini|env|yml|yaml|md|json|dist|phps|swp|conf|org|tmp)$">
<IfModule mod_authz_core.c>Require all denied</IfModule>
<IfModule !mod_authz_core.c>Order allow,deny
Deny from all</IfModule>
</FilesMatch>
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteCond %{REQUEST_FILENAME} -f [OR]
RewriteCond %{REQUEST_FILENAME} -d
RewriteRule ^ - [L]
RewriteRule ^ index.html [L]
</IfModule>
<IfModule mod_headers.c>
<FilesMatch "\.(?i:html)$">
Header set Cache-Control "no-cache, must-revalidate, max-age=0"
</FilesMatch>
<FilesMatch "\.(?i:png|jpe?g|webp|gif|ico|svg)$">
Header set Cache-Control "public, max-age=604800"
</FilesMatch>
Header set X-Content-Type-Options "nosniff"
Header set X-Frame-Options "SAMEORIGIN"
Header set Referrer-Policy "strict-origin-when-cross-origin"
Header set Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
Header set Cross-Origin-Opener-Policy "same-origin"
Header set X-Permitted-Cross-Domain-Policies "none"
Header set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header unset X-Powered-By
Header set Content-Security-Policy "default-src 'self'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; script-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data: https://cdn.jsdelivr.net; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'; upgrade-insecure-requests"
</IfModule>
DKTXT;
    if(strpos($old, 'DevKarimi-Security v3') !== false){
        $cut = strpos($old, "\n\n# DevKarimi-Security v3");
        $base = ($cut !== false) ? substr($old, 0, $cut) : '';
        @file_put_contents($ht, ($base !== '' ? $base."\n\n" : '')."# DevKarimi-Security v4 — توسط api.php ساخته شد\n".$rules);
        return;
    }
    if($old === '' || strpos($old, 'DevKarimi-Security') !== false){
        @file_put_contents($ht, "# DevKarimi-Security v4 — توسط api.php ساخته شد\n".$rules);
    } else {
        @file_put_contents($ht, $old."\n\n# DevKarimi-Security v4 — توسط api.php ساخته شد\n".$rules);
    }
}

function save_dataurl_image($dataurl){
    $dataurl = (string)$dataurl;
    if($dataurl === '') return '';
    if(!preg_match('#^data:image/(png|jpe?g|webp|gif);base64,#i', $dataurl)) fail('فرمت عکس مجاز نیست؛ فقط JPG/PNG/WebP/GIF.');
    $pos = strpos($dataurl, ',');
    if($pos === false) fail('فایل عکس خراب است.');
    $bin = base64_decode(substr($dataurl, $pos+1), true);
    if($bin === false || strlen($bin) < 8) fail('فایل عکس خراب است.');
    if(strlen($bin) > 3*1024*1024) fail('حجم عکس حداکثر 3 مگابایت است.');
    $info = @getimagesizefromstring($bin);
    if(!$info || empty($info['mime'])) fail('این فایل یک عکس معتبر نیست.');
    $map = array('image/jpeg'=>'jpg','image/png'=>'png','image/webp'=>'webp','image/gif'=>'gif');
    if(!isset($map[$info['mime']])) fail('فرمت عکس مجاز نیست.');
    if(function_exists('imagecreatefromstring')){
        $im = @imagecreatefromstring($bin);
        if($im !== false){
            $re = null;
            try{
                if($info['mime']==='image/jpeg' && function_exists('imagejpeg')){ ob_start(); imagejpeg($im,null,90); $re=ob_get_clean(); }
                elseif($info['mime']==='image/png' && function_exists('imagepng')){ if(function_exists('imagesavealpha')) imagesavealpha($im,true); ob_start(); imagepng($im,null,8); $re=ob_get_clean(); }
                elseif($info['mime']==='image/webp' && function_exists('imagewebp')){ if(function_exists('imagesavealpha')) imagesavealpha($im,true); ob_start(); imagewebp($im,null,90); $re=ob_get_clean(); }
            }catch(Exception $e){ $re=null; }
            if(is_string($re) && strlen($re)>8){
                $chk = @getimagesizefromstring($re);
                if($chk && isset($chk['mime']) && $chk['mime']===$info['mime']){ $bin=$re; }
            }
            if(function_exists('imagedestroy')) @imagedestroy($im);
        } else {
            seclog('IMG-DECODE-FAIL mime='.$info['mime']);
        }
    }
    uploads_init();
    $name = 'dkw-'.bin2hex(random_bytes(6)).'.'.$map[$info['mime']];
    if(!@file_put_contents(__DIR__.'/uploads/'.$name, $bin)) fail('ذخیره عکس روی سرور ممکن نشد؛ دسترسی نوشتن پوشه uploads را چک کن.');
    @chmod(__DIR__.'/uploads/'.$name, 0644);
    return 'uploads/'.$name;
}

function works_all(){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $out = array();
        foreach($pdo->query('SELECT id, title, descr, tags, cat, img, created_at FROM works ORDER BY id DESC') as $r){
            $out[] = array('id'=>(int)$r['id'],'title'=>$r['title'],'descr'=>$r['descr'],'tags'=>$r['tags'],'cat'=>$r['cat'],'img'=>$r['img'],'date'=>toMs($r['created_at']));
        }
        return $out;
    }
    $w = loadJson('works', array());
    usort($w, function($a,$b){ return (int)$b['id'] - (int)$a['id']; });
    foreach($w as &$x){ $x['date'] = (int)$x['created_at']; }
    unset($x);
    return $w;
}
function works_by_id($id){
    foreach(works_all() as $w){ if((int)$w['id'] === (int)$id) return $w; }
    return null;
}
function works_insert($title, $descr, $tags, $cat, $img){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('INSERT INTO works (title, descr, tags, cat, img) VALUES (?,?,?,?,?)');
        $st->execute(array($title, $descr, $tags, $cat, $img));
        return;
    }
    $w = loadJson('works', array());
    $w[] = array('id'=>nextId($w),'title'=>$title,'descr'=>$descr,'tags'=>$tags,'cat'=>$cat,'img'=>$img,'created_at'=>time()*1000);
    saveJson('works', $w);
}
function reviews_all($onlyApproved){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $out = array();
        $q = 'SELECT id, name, rating, text, approved, created_at FROM reviews'.($onlyApproved ? ' WHERE approved = 1' : '').' ORDER BY id DESC';
        foreach($pdo->query($q) as $r){
            $out[] = array('id'=>(int)$r['id'],'name'=>$r['name'],'rating'=>(int)$r['rating'],'text'=>$r['text'],'approved'=>(int)$r['approved'],'date'=>toMs($r['created_at']));
        }
        return $out;
    }
    $w = loadJson('reviews', array());
    usort($w, function($a,$b){ return (int)$b['id'] - (int)$a['id']; });
    $out = array();
    foreach($w as $r){
        if($onlyApproved && !(int)$r['approved']) continue;
        $out[] = array('id'=>(int)$r['id'],'name'=>$r['name'],'rating'=>(int)$r['rating'],'text'=>$r['text'],'approved'=>(int)$r['approved'],'date'=>(int)$r['created_at']);
    }
    return $out;
}
function reviews_insert($userId, $name, $email, $rating, $text, $approved){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('INSERT INTO reviews (user_id, name, email, rating, text, approved) VALUES (?,?,?,?,?,?)');
        $st->execute(array($userId ? (int)$userId : null, $name, $email, $rating, $text, $approved ? 1 : 0));
        return;
    }
    $w = loadJson('reviews', array());
    $w[] = array('id'=>nextId($w),'user_id'=>$userId?(int)$userId:0,'name'=>$name,'email'=>$email,'rating'=>$rating,'text'=>$text,'approved'=>$approved?1:0,'created_at'=>time()*1000);
    saveJson('reviews', $w);
}
function reviews_set_approved($id, $approved){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('UPDATE reviews SET approved = ? WHERE id = ?');
        $st->execute(array($approved ? 1 : 0, (int)$id));
        return;
    }
    $w = loadJson('reviews', array());
    foreach($w as &$r){ if((int)$r['id'] === (int)$id) $r['approved'] = $approved ? 1 : 0; }
    unset($r);
    saveJson('reviews', $w);
}
function reviews_delete($id){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('DELETE FROM reviews WHERE id = ?');
        $st->execute(array((int)$id));
        return;
    }
    $out = array();
    foreach(loadJson('reviews', array()) as $r){ if((int)$r['id'] !== (int)$id) $out[] = $r; }
    saveJson('reviews', $out);
}
function products_all(){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $out = array();
        $q = 'SELECT id, title, descr, price, img, cat, pay, created_at FROM products ORDER BY id DESC';
        foreach($pdo->query($q) as $r){
            $out[] = array('id'=>(int)$r['id'],'title'=>$r['title'],'descr'=>$r['descr'],'price'=>$r['price'],'img'=>$r['img'],'cat'=>$r['cat'],'pay'=>$r['pay'],'date'=>toMs($r['created_at']));
        }
        return $out;
    }
    $w = loadJson('products', array());
    usort($w, function($a,$b){ return (int)$b['id'] - (int)$a['id']; });
    $out = array();
    foreach($w as $r){
        $out[] = array('id'=>(int)$r['id'],'title'=>$r['title'],'descr'=>$r['descr'],'price'=>$r['price'],'img'=>$r['img'],'cat'=>isset($r['cat'])?$r['cat']:'lua','pay'=>isset($r['pay'])?$r['pay']:'order','date'=>(int)$r['created_at']);
    }
    return $out;
}
function products_insert($title, $descr, $price, $img, $cat, $pay){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('INSERT INTO products (title, descr, price, img, cat, pay) VALUES (?,?,?,?,?,?)');
        $st->execute(array($title, $descr, $price, $img, $cat, $pay));
        return;
    }
    $w = loadJson('products', array());
    $w[] = array('id'=>nextId($w),'title'=>$title,'descr'=>$descr,'price'=>$price,'img'=>$img,'cat'=>$cat,'pay'=>$pay,'created_at'=>time()*1000);
    saveJson('products', $w);
}
function products_delete($id){
    global $STORE, $pdo;
    $img = '';
    if($STORE === 'db'){
        $st = $pdo->prepare('SELECT img FROM products WHERE id = ?');
        $st->execute(array((int)$id));
        $img = (string)$st->fetchColumn();
        $pdo->prepare('DELETE FROM products WHERE id = ?')->execute(array((int)$id));
    } else {
        $keep = array();
        foreach(loadJson('products', array()) as $r){
            if((int)$r['id'] === (int)$id){ $img = (string)$r['img']; continue; }
            $keep[] = $r;
        }
        saveJson('products', $keep);
    }
    if($img !== ''){
        $base = basename($img);
        if(preg_match('/^dkw-[a-f0-9]{12}\.(jpg|png|webp|gif)$/', $base) && file_exists(__DIR__.'/uploads/'.$base)) @unlink(__DIR__.'/uploads/'.$base);
    }
}
function orders_all($uid, $side){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $out = array();
        $cond = ($side === 'user') ? 'm.sender = \'admin\' AND m.read_user = 0' : 'm.sender = \'buyer\' AND m.read_admin = 0';
        $sql = 'SELECT o.id, o.title, o.price, o.status, o.created_at, o.user_name, (SELECT COUNT(*) FROM order_msgs m WHERE m.order_id = o.id AND '.$cond.') AS unread FROM orders o'.($uid ? ' WHERE o.user_id = '.(int)$uid : '').' ORDER BY o.id DESC';
        foreach($pdo->query($sql) as $r){
            $out[] = array('id'=>(int)$r['id'],'title'=>$r['title'],'price'=>$r['price'],'status'=>$r['status'],'user_name'=>$r['user_name'],'unread'=>(int)$r['unread'],'date'=>toMs($r['created_at']));
        }
        return $out;
    }
    $list = loadJson('orders', array());
    usort($list, function($a,$b){ return (int)$b['id'] - (int)$a['id']; });
    $out = array();
    foreach($list as $r){
        if($uid && (int)$r['user_id'] !== (int)$uid) continue;
        $unread = 0;
        foreach(loadJson('order_msgs', array()) as $m){
            if((int)$m['order_id'] !== (int)$r['id']) continue;
            if($side === 'user' && $m['sender'] === 'admin' && empty($m['read_user'])) $unread++;
            if($side !== 'user' && $m['sender'] === 'buyer' && empty($m['read_admin'])) $unread++;
        }
        $out[] = array('id'=>(int)$r['id'],'title'=>$r['title'],'price'=>$r['price'],'status'=>$r['status'],'user_name'=>$r['user_name'],'unread'=>$unread,'date'=>(int)$r['created_at']);
    }
    return $out;
}
function orders_open_count($uid, $pid){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('SELECT COUNT(*) FROM orders WHERE user_id = ? AND product_id = ? AND status IN (\'new\',\'doing\')');
        $st->execute(array((int)$uid, (int)$pid));
        return (int)$st->fetchColumn();
    }
    $c = 0;
    foreach(loadJson('orders', array()) as $r){
        if((int)$r['user_id'] === (int)$uid && (int)$r['product_id'] === (int)$pid && in_array($r['status'], array('new','doing'), true)) $c++;
    }
    return $c;
}
function orders_insert($pid, $title, $price, $uid, $uname){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('INSERT INTO orders (product_id, title, price, user_id, user_name) VALUES (?,?,?,?,?)');
        $st->execute(array($pid ? (int)$pid : null, $title, $price, (int)$uid, $uname));
        return (int)$pdo->lastInsertId();
    }
    $list = loadJson('orders', array());
    $id = nextId($list);
    $list[] = array('id'=>$id,'product_id'=>(int)$pid,'title'=>$title,'price'=>$price,'user_id'=>(int)$uid,'user_name'=>$uname,'status'=>'new','created_at'=>time()*1000);
    saveJson('orders', $list);
    return $id;
}
function order_find($id){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('SELECT id, product_id, title, price, user_id, user_name, status FROM orders WHERE id = ?');
        $st->execute(array((int)$id));
        $r = $st->fetch();
        return $r ? array('id'=>(int)$r['id'],'product_id'=>(int)$r['product_id'],'title'=>$r['title'],'price'=>$r['price'],'user_id'=>(int)$r['user_id'],'user_name'=>$r['user_name'],'status'=>$r['status']) : null;
    }
    foreach(loadJson('orders', array()) as $r){
        if((int)$r['id'] === (int)$id) return $r;
    }
    return null;
}
function orders_set_status($id, $status){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('UPDATE orders SET status = ? WHERE id = ?');
        $st->execute(array($status, (int)$id));
        return;
    }
    $list = loadJson('orders', array());
    foreach($list as &$r){ if((int)$r['id'] === (int)$id) $r['status'] = $status; }
    unset($r);
    saveJson('orders', $list);
}
function order_msgs($oid, $markSide){
    global $STORE, $pdo;
    if($STORE === 'db'){
        if($markSide === 'user'){
            $pdo->prepare("UPDATE order_msgs SET read_user = 1 WHERE order_id = ? AND sender = 'admin'")->execute(array((int)$oid));
        } else if($markSide === 'admin'){
            $pdo->prepare("UPDATE order_msgs SET read_admin = 1 WHERE order_id = ? AND sender = 'buyer'")->execute(array((int)$oid));
        }
        $st = $pdo->prepare('SELECT sender, text, created_at FROM order_msgs WHERE order_id = ? ORDER BY id ASC');
        $st->execute(array((int)$oid));
        $out = array();
        foreach($st->fetchAll() as $m){
            $out[] = array('sender'=>$m['sender'],'text'=>$m['text'],'date'=>toMs($m['created_at']));
        }
        return $out;
    }
    $list = loadJson('order_msgs', array());
    usort($list, function($a,$b){ return (int)$a['id'] - (int)$b['id']; });
    $out = array();
    $dirty = false;
    foreach($list as &$m){
        if((int)$m['order_id'] !== (int)$oid) continue;
        if($markSide === 'user' && $m['sender'] === 'admin'){ $m['read_user'] = 1; $dirty = true; }
        if($markSide === 'admin' && $m['sender'] === 'buyer'){ $m['read_admin'] = 1; $dirty = true; }
        $out[] = array('sender'=>$m['sender'],'text'=>$m['text'],'date'=>(int)$m['created_at']);
    }
    unset($m);
    if($dirty) saveJson('order_msgs', $list);
    return $out;
}
function order_msg_insert($oid, $sender, $text){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('INSERT INTO order_msgs (order_id, sender, text, read_admin, read_user) VALUES (?,?,?,?,?)');
        $st->execute(array((int)$oid, $sender, $text, $sender === 'admin' ? 1 : 0, $sender === 'buyer' ? 1 : 0));
        return;
    }
    $list = loadJson('order_msgs', array());
    $list[] = array('id'=>nextId($list),'order_id'=>(int)$oid,'sender'=>$sender,'text'=>$text,'read_admin'=>$sender === 'admin' ? 1 : 0,'read_user'=>$sender === 'buyer' ? 1 : 0,'created_at'=>time()*1000);
    saveJson('order_msgs', $list);
}
function works_delete($id){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('DELETE FROM works WHERE id = ?');
        $st->execute(array((int)$id));
        return;
    }
    $out = array();
    foreach(loadJson('works', array()) as $w){ if((int)$w['id'] !== (int)$id) $out[] = $w; }
    saveJson('works', $out);
}
function dataLock(){
    static $h = null;
    if($h === null){
        $h = @fopen(DK_DATA.'/.lock', 'c');
        if($h) @flock($h, LOCK_EX);
    }
    return $h;
}

function rl_hit($key, $max, $windowSec, $lockSec){
    $now = time();
    $rl = loadJson('rl', array());
    foreach($rl as $k=>$e){ if((isset($e['t'])?$e['t']:0) < $now-86400) unset($rl[$k]); }
    $e = isset($rl[$key]) ? $rl[$key] : null;
    if($e && isset($e['until']) && $e['until'] > $now){
        $min = (int)ceil(($e['until']-$now)/60);
        seclog('BLOCKED key='.$key.' remain='.$min.'m');
        fail('به‌دلیل تلاش‌های زیاد، این بخش برای '.$min.' دقیقه قفل شد. کمی بعد دوباره امتحان کن.', 'ratelimit');
    }
    if(!$e || ($now - $e['t']) > $windowSec){ $e = array('n'=>0,'t'=>$now,'until'=>0); }
    $e['n']++;
    if($e['n'] > $max){ $e['until'] = $now + $lockSec; seclog('LOCK key='.$key.' n='.$e['n']); }
    $e['t'] = $now;
    $rl[$key] = $e;
    saveJson('rl', $rl);
    return $e['until'] > $now;
}
function rl_clear($key){
    $rl = loadJson('rl', array());
    if(isset($rl[$key])){ unset($rl[$key]); saveJson('rl', $rl); }
}

function csrf_ok(){
    $t = isset($_SERVER['HTTP_X_CSRF_TOKEN']) ? $_SERVER['HTTP_X_CSRF_TOKEN'] : '';
    $s = isset($_SESSION['csrf']) ? $_SESSION['csrf'] : '';
    return $s !== '' && $t !== '' && hash_equals($s, $t);
}
function csrf_fail(){ fail('نشست امنیتی منقضی شده؛ صفحه را یک‌بار رفرش کن و دوباره تلاش کن.', 'csrf'); }

function weakPass($p){
    static $bad = array('12345678','123456789','1234567890','password','password1','password123',
        'qwerty123','abc12345','abc123456','11111111','00000000','iloveyou','letmein1','asdf1234');
    return in_array(strtolower($p), $bad, true);
}

function connectSmart(){
    global $AUTO_USERS, $AUTO_PASSWORDS;
    if(!extension_loaded('pdo_mysql')) return null;

    $hosts = array(DB_HOST);
    if(DB_HOST !== '127.0.0.1') $hosts[] = '127.0.0.1';
    if(DB_USER !== '' && DB_PASS !== ''){ $users = array(DB_USER); $passes = array(DB_PASS); }
    else{ $users = $AUTO_USERS; $passes = $AUTO_PASSWORDS; }

    foreach($hosts as $host){
        foreach($users as $u){
            foreach($passes as $p){

                try{
                    new PDO('mysql:host='.$host.';charset=utf8mb4', $u, $p, array(
                        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                        PDO::ATTR_TIMEOUT => 5
                    ));
                }catch(PDOException $ex){ continue; }

                try{
                    $pdo = new PDO('mysql:host='.$host.';dbname='.DB_NAME.';charset=utf8mb4', $u, $p, array(
                        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                        PDO::ATTR_EMULATE_PREPARES   => false
                    ));
                    return array($pdo, $u, $host);
                }catch(PDOException $ex){
                    return null;
                }
            }
        }
    }
    return null;
}

function ensureTables($pdo){
    $pdo->exec("CREATE TABLE IF NOT EXISTS `users` (
      `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      `name` VARCHAR(100) NOT NULL,
      `email` VARCHAR(190) NOT NULL,
      `pass_hash` VARCHAR(255) NOT NULL,
      `role` ENUM('user','admin') NOT NULL DEFAULT 'user',
      `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`id`),
      UNIQUE KEY `uq_users_email` (`email`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS `messages` (
      `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      `user_id` INT UNSIGNED NULL,
      `name` VARCHAR(100) NOT NULL,
      `email` VARCHAR(190) NOT NULL,
      `subject` VARCHAR(190) NOT NULL DEFAULT '',
      `message` TEXT NOT NULL,
      `is_read` TINYINT(1) NOT NULL DEFAULT 0,
      `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`id`),
      KEY `idx_messages_email` (`email`),
      KEY `idx_messages_user` (`user_id`),
      CONSTRAINT `fk_messages_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL ON UPDATE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS `works` (
      `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      `title` VARCHAR(120) NOT NULL,
      `descr` VARCHAR(1000) NOT NULL,
      `tags` VARCHAR(200) NOT NULL DEFAULT '',
      `cat` VARCHAR(10) NOT NULL DEFAULT 'web',
      `img` VARCHAR(255) NOT NULL DEFAULT '',
      `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`id`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS `reviews` (
      `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      `user_id` INT UNSIGNED NULL,
      `name` VARCHAR(100) NOT NULL,
      `email` VARCHAR(190) NOT NULL DEFAULT '',
      `rating` TINYINT NOT NULL DEFAULT 5,
      `text` VARCHAR(600) NOT NULL,
      `approved` TINYINT(1) NOT NULL DEFAULT 0,
      `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`id`),
      KEY `idx_reviews_approved` (`approved`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS `products` (
      `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      `title` VARCHAR(120) NOT NULL,
      `descr` VARCHAR(1000) NOT NULL,
      `price` VARCHAR(60) NOT NULL DEFAULT '',
      `img` VARCHAR(255) NOT NULL DEFAULT '',
      `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`id`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    foreach(array(array('cat',"ALTER TABLE products ADD COLUMN cat VARCHAR(20) NOT NULL DEFAULT 'lua'"),array('pay',"ALTER TABLE products ADD COLUMN pay VARCHAR(20) NOT NULL DEFAULT 'order'")) as $col){
        try{ $pdo->query('SELECT '.$col[0].' FROM products LIMIT 1'); }catch(Exception $e){ try{ $pdo->exec($col[1]); }catch(Exception $e2){} }
    }
    $pdo->exec("CREATE TABLE IF NOT EXISTS `orders` (
      `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      `product_id` INT UNSIGNED NULL,
      `title` VARCHAR(120) NOT NULL,
      `price` VARCHAR(60) NOT NULL DEFAULT '',
      `user_id` INT UNSIGNED NULL,
      `user_name` VARCHAR(100) NOT NULL DEFAULT '',
      `status` VARCHAR(20) NOT NULL DEFAULT 'new',
      `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`id`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $pdo->exec("CREATE TABLE IF NOT EXISTS `order_msgs` (
      `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
      `order_id` INT UNSIGNED NOT NULL,
      `sender` VARCHAR(10) NOT NULL DEFAULT 'buyer',
      `text` VARCHAR(600) NOT NULL,
      `read_admin` TINYINT(1) NOT NULL DEFAULT 0,
      `read_user` TINYINT(1) NOT NULL DEFAULT 0,
      `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (`id`),
      KEY `idx_ordermsgs_order` (`order_id`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}

function maybeMigrate($pdo){
    try{
        $fu = loadJson('users', array());
        $fm = loadJson('messages', array());
        if(!count($fu) && !count($fm)) return;
        $pdo->beginTransaction();

        $map = array();
        $stI = $pdo->prepare('INSERT INTO users (name, email, pass_hash, role, created_at) VALUES (?,?,?,?,FROM_UNIXTIME(?/1000))');
        $stE = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
        foreach($fu as $u){
            $stE->execute(array($u['email']));
            $ex = $stE->fetch();
            if($ex){ $map[(int)$u['id']] = (int)$ex['id']; continue; }
            $stI->execute(array($u['name'], $u['email'], $u['pass_hash'], $u['role'], (int)$u['created_at']));
            $map[(int)$u['id']] = (int)$pdo->lastInsertId();
        }

        $stMI = $pdo->prepare('INSERT INTO messages (user_id, name, email, subject, message, is_read, created_at) VALUES (?,?,?,?,?,?,FROM_UNIXTIME(?/1000))');
        $stMC = $pdo->prepare('SELECT COUNT(*) FROM messages WHERE email = ? AND created_at = FROM_UNIXTIME(?/1000) AND message = ?');
        foreach($fm as $m){
            $stMC->execute(array($m['email'], (int)$m['created_at'], $m['message']));
            if((int)$stMC->fetchColumn() > 0) continue;
            $newUid = null;
            $oldUid = (int)$m['user_id'];
            if($oldUid > 0 && isset($map[$oldUid])) $newUid = $map[$oldUid];
            $stMI->execute(array($newUid, $m['name'], $m['email'], $m['subject'], $m['message'], (int)$m['is_read'], (int)$m['created_at']));
        }
        $fr = loadJson('reviews', array());
        if(count($fr) && (int)$pdo->query('SELECT COUNT(*) FROM reviews')->fetchColumn() === 0){
            $stR = $pdo->prepare('INSERT INTO reviews (user_id, name, email, rating, text, approved, created_at) VALUES (?,?,?,?,?,?,FROM_UNIXTIME(?/1000))');
            foreach($fr as $r){ $stR->execute(array(((int)$r['user_id']>0?(int)$r['user_id']:null), $r['name'], $r['email'], (int)$r['rating'], $r['text'], (int)$r['approved'], (int)$r['created_at'])); }
        }
        $fp = loadJson('products', array());
        if(count($fp) && (int)$pdo->query('SELECT COUNT(*) FROM products')->fetchColumn() === 0){
            $stP = $pdo->prepare('INSERT INTO products (title, descr, price, img, created_at) VALUES (?,?,?,?,FROM_UNIXTIME(?/1000))');
            foreach($fp as $p){ $stP->execute(array($p['title'], $p['descr'], $p['price'], $p['img'], (int)$p['created_at'])); }
        }
        $fw = loadJson('works', array());
        if(count($fw) && (int)$pdo->query('SELECT COUNT(*) FROM works')->fetchColumn() === 0){
            $stW = $pdo->prepare('INSERT INTO works (title, descr, tags, cat, img, created_at) VALUES (?,?,?,?,?,FROM_UNIXTIME(?/1000))');
            foreach($fw as $w){ $stW->execute(array($w['title'], $w['descr'], $w['tags'], $w['cat'], $w['img'], (int)$w['created_at'])); }
        }
        $pdo->commit();
        @rename(df('users'), DK_DATA.'/users.migrated-'.date('Ymd-His').'.php');
        @rename(df('messages'), DK_DATA.'/messages.migrated-'.date('Ymd-His').'.php');
    }catch(Exception $ex){
        if($pdo->inTransaction()) $pdo->rollBack();
        @file_put_contents(DK_DATA.'/migrate-error.log', date('Y-m-d H:i:s').' '.$ex->getMessage()."\n", FILE_APPEND);

    }
}

$STORE = 'file'; $pdo = null; $dbWho = '';

$USERS_COLS = 'id,name,email,pass_hash,role,created_at';
$MSGS_COLS  = 'id,user_id,name,email,subject,message,is_read,created_at';

function users_all(){
    global $STORE, $pdo, $USERS_COLS;
    if($STORE === 'db'){
        $out = array();
        foreach($pdo->query('SELECT '.$USERS_COLS.' FROM users ORDER BY id ASC') as $r){
            $out[] = array('id'=>(int)$r['id'],'name'=>$r['name'],'email'=>$r['email'],'pass_hash'=>$r['pass_hash'],'role'=>$r['role'],'created_at'=>toMs($r['created_at']));
        }
        return $out;
    }
    return loadJson('users', array());
}
function users_count(){
    global $STORE, $pdo;
    if($STORE === 'db') return (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
    return count(loadJson('users', array()));
}
function users_by_email($email){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('SELECT '.$GLOBALS['USERS_COLS'].' FROM users WHERE email = ? LIMIT 1');
        $st->execute(array($email));
        $r = $st->fetch();
        if(!$r) return null;
        return array('id'=>(int)$r['id'],'name'=>$r['name'],'email'=>$r['email'],'pass_hash'=>$r['pass_hash'],'role'=>$r['role'],'created_at'=>toMs($r['created_at']));
    }
    foreach(loadJson('users', array()) as $u){ if($u['email'] === $email) return $u; }
    return null;
}
function users_set_hash($id, $hash){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('UPDATE users SET pass_hash = ? WHERE id = ?');
        $st->execute(array($hash, (int)$id));
        return;
    }
    $list = loadJson('users', array());
    foreach($list as &$u){ if((int)$u['id'] === (int)$id) $u['pass_hash'] = $hash; }
    unset($u);
    saveJson('users', $list);
}
function users_by_id($id){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('SELECT '.$GLOBALS['USERS_COLS'].' FROM users WHERE id = ? LIMIT 1');
        $st->execute(array((int)$id));
        $r = $st->fetch();
        if(!$r) return null;
        return array('id'=>(int)$r['id'],'name'=>$r['name'],'email'=>$r['email'],'pass_hash'=>$r['pass_hash'],'role'=>$r['role'],'created_at'=>toMs($r['created_at']));
    }
    foreach(loadJson('users', array()) as $u){ if((int)$u['id'] === (int)$id) return $u; }
    return null;
}
function users_insert($name, $email, $hash, $role){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('INSERT INTO users (name, email, pass_hash, role) VALUES (?,?,?,?)');
        $st->execute(array($name, $email, $hash, $role));
        return users_by_id((int)$pdo->lastInsertId());
    }
    $users = loadJson('users', array());
    $u = array('id'=>nextId($users),'name'=>$name,'email'=>$email,'pass_hash'=>$hash,'role'=>$role,'created_at'=>time()*1000);
    $users[] = $u;
    saveJson('users', $users);
    return $u;
}
function users_update($id, $fields){
    global $STORE, $pdo;
    $allowed = array('name','email','pass_hash','role');
    $set = array();
    foreach($allowed as $k){ if(isset($fields[$k])) $set[$k] = $fields[$k]; }
    if($STORE === 'db'){
        if(!$set) return;
        $parts = array(); $params = array();
        foreach($set as $k=>$v){ $parts[] = "$k = ?"; $params[] = $v; }
        $params[] = (int)$id;
        $st = $pdo->prepare('UPDATE users SET '.implode(', ', $parts).' WHERE id = ?');
        $st->execute($params);
        return;
    }
    $users = loadJson('users', array());
    foreach($users as &$u){
        if((int)$u['id'] === (int)$id){ foreach($set as $k=>$v){ $u[$k] = $v; } }
    }
    unset($u);
    saveJson('users', $users);
}
function users_delete($id){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('DELETE FROM users WHERE id = ?');
        $st->execute(array((int)$id));
        return;
    }
    $out = array();
    foreach(loadJson('users', array()) as $u){ if((int)$u['id'] !== (int)$id) $out[] = $u; }
    saveJson('users', $out);
}

function msgs_all(){
    global $STORE, $pdo, $MSGS_COLS;
    if($STORE === 'db'){
        $out = array();
        foreach($pdo->query('SELECT '.$MSGS_COLS.' FROM messages ORDER BY id DESC') as $r){
            $out[] = array('id'=>(int)$r['id'],'user_id'=>($r['user_id']?(int)$r['user_id']:0),'name'=>$r['name'],'email'=>$r['email'],'subject'=>$r['subject'],'message'=>$r['message'],'is_read'=>(int)$r['is_read'],'created_at'=>toMs($r['created_at']));
        }
        return $out;
    }
    $m = loadJson('messages', array());
    usort($m, function($a,$b){ return (int)$b['id'] - (int)$a['id']; });
    return $m;
}
function msgs_insert($name, $email, $subject, $message, $userId){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('INSERT INTO messages (user_id, name, email, subject, message) VALUES (?,?,?,?,?)');
        $st->execute(array($userId ? (int)$userId : null, $name, $email, $subject, $message));
        return;
    }
    $msgs = loadJson('messages', array());
    $msgs[] = array('id'=>nextId($msgs),'user_id'=>$userId?(int)$userId:0,'name'=>$name,'email'=>$email,'subject'=>$subject,'message'=>$message,'is_read'=>0,'created_at'=>time()*1000);
    saveJson('messages', $msgs);
}
function msgs_update($id, $fields){
    global $STORE, $pdo;
    $allowed = array('is_read','email');
    $set = array();
    foreach($allowed as $k){ if(isset($fields[$k])) $set[$k] = $fields[$k]; }
    if($STORE === 'db'){
        if(!$set) return;
        $parts = array(); $params = array();
        foreach($set as $k=>$v){ $parts[] = "$k = ?"; $params[] = $v; }
        $params[] = (int)$id;
        $st = $pdo->prepare('UPDATE messages SET '.implode(', ', $parts).' WHERE id = ?');
        $st->execute($params);
        return;
    }
    $msgs = loadJson('messages', array());
    foreach($msgs as &$m){ if((int)$m['id'] === (int)$id){ foreach($set as $k=>$v){ $m[$k] = $v; } } }
    unset($m);
    saveJson('messages', $msgs);
}
function msgs_delete($id){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('DELETE FROM messages WHERE id = ?');
        $st->execute(array((int)$id));
        return;
    }
    $out = array();
    foreach(loadJson('messages', array()) as $m){ if((int)$m['id'] !== (int)$id) $out[] = $m; }
    saveJson('messages', $out);
}
function msgs_of_user($uid, $email){
    global $STORE, $pdo, $MSGS_COLS;
    if($STORE === 'db'){
        $out = array();
        $st = $pdo->prepare('SELECT '.$MSGS_COLS.' FROM messages WHERE user_id = ? OR email = ? ORDER BY id DESC');
        $st->execute(array((int)$uid, $email));
        foreach($st->fetchAll() as $r){
            $out[] = array('id'=>(int)$r['id'],'user_id'=>($r['user_id']?(int)$r['user_id']:0),'name'=>$r['name'],'email'=>$r['email'],'subject'=>$r['subject'],'message'=>$r['message'],'is_read'=>(int)$r['is_read'],'created_at'=>toMs($r['created_at']));
        }
        return $out;
    }
    $out = array();
    foreach(loadJson('messages', array()) as $m){
        if((int)$m['user_id'] === (int)$uid || $m['email'] === $email) $out[] = $m;
    }
    usort($out, function($a,$b){ return (int)$b['id'] - (int)$a['id']; });
    return $out;
}
function msgs_relink_user_email($uid, $newEmail){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('UPDATE messages SET email = ? WHERE user_id = ?');
        $st->execute(array($newEmail, (int)$uid));
        return;
    }
    $msgs = loadJson('messages', array());
    $ch = false;
    foreach($msgs as &$m){ if((int)$m['user_id'] === (int)$uid && $m['email'] !== $newEmail){ $m['email'] = $newEmail; $ch = true; } }
    unset($m);
    if($ch) saveJson('messages', $msgs);
}
function msgs_clear_user($uid){
    global $STORE, $pdo;
    if($STORE === 'db'){
        $st = $pdo->prepare('UPDATE messages SET user_id = NULL WHERE user_id = ?');
        $st->execute(array((int)$uid));
        return;
    }
    $msgs = loadJson('messages', array());
    foreach($msgs as &$m){ if((int)$m['user_id'] === (int)$uid) $m['user_id'] = 0; }
    unset($m);
    saveJson('messages', $msgs);
}

function pubUser($u){
    return array('id'=>(int)$u['id'],'name'=>$u['name'],'email'=>$u['email'],'role'=>$u['role'],'date'=>(int)$u['created_at']);
}

if(!function_exists('password_hash')) fail('نسخه PHP هاست خیلی قدیمی است؛ از پشتیبانی هاست بخواه PHP 7.4+ فعال شود.');
dk_init();
uploads_init();
root_protect();
page_shims();

$conn = connectSmart();
if($conn){
    $pdo = $conn[0]; $dbWho = $conn[1].'@'.$conn[2];
    $STORE = 'db';
    ensureTables($pdo);
    maybeMigrate($pdo);
}

if(empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));

$me = null; $meId = 0;
if(!empty($_SESSION['uid'])){
    $ok = true;
    if(!isset($_SESSION['fp'])) $_SESSION['fp'] = sessFP();
    elseif(!hash_equals($_SESSION['fp'], sessFP())) $ok = false;
    if($ok && isset($_SESSION['last']) && (time()-$_SESSION['last']) > 7200) $ok = false;
    if($ok && isset($_SESSION['born']) && (time()-$_SESSION['born']) > 86400) $ok = false;
    if($ok) $me = users_by_id((int)$_SESSION['uid']);
    if(!$me){ unset($_SESSION['uid']); }
    else{
        $meId = (int)$me['id'];
        $_SESSION['last'] = time();
        if(!isset($_SESSION['born'])) $_SESSION['born'] = time();
    }
}

$action = isset($_GET['action']) ? $_GET['action'] : '';
$d = ($action !== '') ? ((in_array($action, array('admin_work_save','admin_product_save'), true)) ? input(6500000) : input()) : array();

if($action === ''){
    header('Content-Type: text/html; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('X-Permitted-Cross-Domain-Policies: none');
    $nU = users_count();
    $nM = count(msgs_all());
    $nW = count(works_all());
    if($STORE === 'db'){
        echo '<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="UTF-8"><title>وضعیت API — DevKarimi</title>'
            .'<style>body{font-family:Tahoma,sans-serif;background:#0a0a0a;color:#eee;display:grid;place-items:center;min-height:90vh}div{background:#141414;border:1px solid #2a2a2a;border-radius:14px;padding:28px 34px;max-width:560px;line-height:2}h1{font-size:1.2rem;margin:0 0 12px}b{color:#7ee787}i{color:#ff7b72;font-style:normal}</style></head><body><div>'
            .'<h1>وضعیت API دِوکریمی</h1>'
            .'<p>حالت ذخیره‌سازی: <b style="color:#3fb950">دیتابیس MySQL («'.DB_NAME.'»)</b></p>'
            .'<p>اکانت‌ها الان داخل جدول <b>users</b> ذخیره می‌شوند و در phpMyAdmin دیده می‌شوند.</p>'
            .'<p>اتصال با کاربر: <b>'.htmlspecialchars($dbWho, ENT_QUOTES, 'UTF-8').'</b></p>'
            .'<p>تعداد کاربران: <b>'.$nU.'</b> — پیام‌ها: <b>'.$nM.'</b> — نمونه‌کارها: <b>'.$nW.'</b></p>'
            .'<p>همه‌چیز آماده است — سایت را باز کن و اولین ثبت‌نام را بزن تا مدیر شوی.</p>'
            .'</div></body></html>';
    }else{
        echo '<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="UTF-8"><title>وضعیت API — DevKarimi</title>'
            .'<style>body{font-family:Tahoma,sans-serif;background:#0a0a0a;color:#eee;display:grid;place-items:center;min-height:90vh}div{background:#141414;border:1px solid #2a2a2a;border-radius:14px;padding:28px 34px;max-width:600px;line-height:2}h1{font-size:1.2rem;margin:0 0 12px}b{color:#7ee787}i{color:#ff7b72;font-style:normal}</style></head><body><div>'
            .'<h1>وضعیت API دِوکریمی</h1>'
            .'<p>حالت ذخیره‌سازی: <b style="color:#d29922">فایل امن</b> — سایت کامل کار می‌کند و اکانت‌ها ذخیره می‌شوند، <i>ولی داخل دیتابیس نیستند.</i></p>'
            .'<p>چرا؟ اتصال به دیتابیس «'.DB_NAME.'» برقرار نشد (اسم کاربر یا رمز با هاستت جور درنیامد).</p>'
            .'<p><b>راه‌حل:</b> در cPanel → MySQL® Databases اسم دقیق کاربر و رمزش را ببین؛ رمز را اول لیست $AUTO_PASSWORDS در api.php بگذار (یا DB_USER و DB_PASS را دستی پر کن) و فایل را دوباره آپلود کن. اکانت‌های فعلی بعد از وصل‌شدن، خودکار به دیتابیس منتقل می‌شوند.</p>'
            .'<p>تعداد کاربران (فایل): <b>'.$nU.'</b> — پیام‌ها: <b>'.$nM.'</b></p>'
            .'</div></body></html>';
    }
    exit;
}

$LH = dataLock();

try{
if($action !== '' && rl_hit('G|'.getIP(), 300, 300, 600))
    fail('ترافیک غیرعادی؛ چند دقیقه دیگر دوباره تلاش کن.', 'ratelimit');
switch($action){

    case 'session': {
        respond(array('ok'=>true, 'user'=>$me ? pubUser($me) : null, 'csrf'=>$_SESSION['csrf'], 'store'=>$STORE));
    }

    case 'register': {
        if(!csrf_ok()) csrf_fail();
        if(trim(val($d,'website')) !== '') fail('ثبت‌نام ممکن نشد؛ دوباره تلاش کن.');
        if($me) respond(array('ok'=>true, 'user'=>pubUser($me)));

        $name  = trim(preg_replace('/\s+/u', ' ', val($d,'name')));
        $email = trim(strtolower(val($d,'email')));
        $pass  = (string)val($d,'pass');
        if(ulen($name) < 2)  fail('نام باید حداقل 2 حرف باشد.');
        if(ulen($name) > 60) fail('نام خیلی طولانی است.');
        if($name !== strip_tags($name) || preg_match('/[<>"\']/', $name)) fail('نام شامل کاراکترهای غیرمجاز است.');
        if(!goodEmail($email)) fail('ایمیل معتبر نیست.');
        if(strlen($email) > 190) fail('ایمیل خیلی طولانی است.');
        if(strlen($pass) < 8)  fail('رمز عبور باید حداقل 8 کاراکتر باشد.');
        if(strlen($pass) > 72)  fail('رمز عبور خیلی طولانی است.');
        if(weakPass($pass)) fail('این رمز خیلی ساده است؛ رمز قوی‌تری انتخاب کن.');
        if(strtolower($pass) === $email || strtolower($pass) === substr($email, 0, strpos($email,'@')))
            fail('رمز عبور نمی‌تواند همان ایمیل یا بخشی از آن باشد.');
        if(rl_hit('R|'.getIP(), 5, 3600, 3600))
            fail('از این آی‌پی ثبت‌نام‌های زیادی انجام شده؛ یک ساعت دیگر دوباره تلاش کن.', 'ratelimit');

        usleep(200000);
        if(users_by_email($email)) fail('این ایمیل قبلاً ثبت شده است. وارد شوید.');
        $role = (users_count() === 0) ? 'admin' : 'user';
        $u = users_insert($name, $email, password_hash($pass, PASSWORD_DEFAULT), $role);

        session_regenerate_id(true);
        $_SESSION['uid'] = (int)$u['id'];
        $_SESSION['fp'] = sessFP();
        $_SESSION['born'] = time();
        $_SESSION['last'] = time();
        respond(array('ok'=>true, 'user'=>pubUser($u), 'store'=>$STORE));
    }

    case 'login': {
        if(!csrf_ok()) csrf_fail();
        $email = trim(strtolower(val($d,'email')));
        $pass  = (string)val($d,'pass');
        if(!goodEmail($email) || $pass==='') fail('ایمیل یا رمز عبور اشتباه است.');
        if(rl_hit('L|'.getIP().'|'.$email, 5, 900, 900))
            fail('تلاش‌های ناموفق زیاد بود؛ 15 دقیقه صبر کن و دوباره امتحان کن.', 'ratelimit');

        if(rl_hit('LA|'.md5($email), 8, 900, 1800))
            fail('این حساب موقتاً قفل شد؛ نیم ساعت دیگر دوباره امتحان کن.', 'ratelimit');
        $found = users_by_email($email);
        if(!$found || !password_verify($pass, $found['pass_hash'])){
            usleep(random_int(300000, 600000));
            seclog('LOGIN-FAIL '.$email);
            fail('ایمیل یا رمز عبور اشتباه است.');
        }
        rl_clear('L|'.getIP().'|'.$email);
        if(password_needs_rehash($found['pass_hash'], PASSWORD_DEFAULT)){
            try{ users_set_hash((int)$found['id'], password_hash($pass, PASSWORD_DEFAULT)); }catch(Exception $e){}
        }
        session_regenerate_id(true);
        $_SESSION['uid'] = (int)$found['id'];
        $_SESSION['fp'] = sessFP();
        $_SESSION['born'] = time();
        $_SESSION['last'] = time();
        respond(array('ok'=>true, 'user'=>pubUser($found), 'store'=>$STORE));
    }

    case 'logout': {
        if(!csrf_ok()) csrf_fail();
        $_SESSION = array();
        if(ini_get('session.use_cookies')){ @setcookie(session_name(), '', time()-42000, '/'); }
        session_destroy();
        respond(array('ok'=>true));
    }

    case 'update_profile': {
        if(!csrf_ok()) csrf_fail();
        if(!$me) fail('اول وارد حساب شوید.');
        $name  = trim(preg_replace('/\s+/u',' ', val($d,'name')));
        $email = trim(strtolower(val($d,'email')));
        if(ulen($name) < 2)  fail('نام باید حداقل 2 حرف باشد.');
        if(ulen($name) > 60) fail('نام خیلی طولانی است.');
        if($name !== strip_tags($name) || preg_match('/[<>"\']/', $name)) fail('نام شامل کاراکترهای غیرمجاز است.');
        if(!goodEmail($email)) fail('ایمیل معتبر نیست.');
        if(strlen($email) > 190) fail('ایمیل خیلی طولانی است.');
        $other = users_by_email($email);
        if($other && (int)$other['id'] !== $meId) fail('این ایمیل متعلق به کاربر دیگری است.');
        users_update($meId, array('name'=>$name, 'email'=>$email));
        msgs_relink_user_email($meId, $email);
        $me = users_by_id($meId);
        respond(array('ok'=>true, 'user'=>pubUser($me)));
    }

    case 'change_password': {
        if(!csrf_ok()) csrf_fail();
        if(!$me) fail('اول وارد حساب شوید.');
        $cur  = (string)val($d,'cur');
        $next = (string)val($d,'next');
        if(!password_verify($cur, $me['pass_hash'])) fail('رمز فعلی اشتباه است.');
        if(strlen($next) < 8) fail('رمز جدید باید حداقل 8 کاراکتر باشد.');
        if(strlen($next) > 100) fail('رمز عبور خیلی طولانی است.');
        if(weakPass($next)) fail('این رمز خیلی ساده است؛ رمز قوی‌تری انتخاب کن.');
        if(password_verify($next, $me['pass_hash'])) fail('رمز جدید نباید با رمز فعلی یکسان باشد.');
        users_update($meId, array('pass_hash'=>password_hash($next, PASSWORD_DEFAULT)));
        respond(array('ok'=>true));
    }

    case 'send_message': {
        if(!csrf_ok()) csrf_fail();
        if(trim(val($d,'website')) !== '') respond(array('ok'=>true));
        if(!$me) fail('برای ارسال درخواست باید اول وارد حساب کاربری شوید.');
        $name    = trim(preg_replace('/\s+/u',' ', $me['name']));
        $email   = $me['email'];
        $subject = trim(val($d,'subject'));
        $message = trim(val($d,'message'));
        if(ulen($name) < 2)  fail('نام باید حداقل 2 حرف باشد.');
        if(ulen($name) > 60) fail('نام خیلی طولانی است.');
        if($name !== strip_tags($name) || preg_match('/[<>"\']/', $name)) fail('نام شامل کاراکترهای غیرمجاز است.');
        if(!goodEmail($email)) fail('ایمیل معتبر نیست.');
        if(ulen($message) < 10) fail('متن پیام باید حداقل 10 حرف باشد.');
        if(ulen($message) > 5000) fail('متن پیام خیلی طولانی است.');
        if(ulen($subject) > 190) $subject = ulen_substr($subject, 190);
        if(rl_hit('C|'.getIP(), 10, 3600, 3600))
            fail('پیام‌های زیادی ارسال شده؛ یک ساعت دیگر دوباره تلاش کن.', 'ratelimit');
        msgs_insert($name, $email, $subject, $message, $meId);
        respond(array('ok'=>true));
    }

    case 'my_messages': {
        if(!$me) fail('اول وارد حساب شوید.');
        $out = array();
        foreach(msgs_of_user($meId, $me['email']) as $m){
            $out[] = array('id'=>(int)$m['id'],'subject'=>$m['subject'],'message'=>$m['message'],'read'=>(int)$m['is_read'],'date'=>(int)$m['created_at']);
        }
        respond(array('ok'=>true, 'messages'=>$out));
    }

    case 'admin_data': {
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        $users = array();
        foreach(users_all() as $u){ $users[] = pubUser($u); }
        $msgs = array();
        foreach(msgs_all() as $m){
            $msgs[] = array('id'=>(int)$m['id'],'name'=>$m['name'],'email'=>$m['email'],'subject'=>$m['subject'],'message'=>$m['message'],'read'=>(int)$m['is_read'],'date'=>(int)$m['created_at']);
        }
        $works = works_all();
        $revs = array();
        foreach(reviews_all(false) as $r){ $revs[] = array('id'=>$r['id'],'name'=>$r['name'],'rating'=>$r['rating'],'text'=>$r['text'],'approved'=>$r['approved'],'date'=>$r['date']); }
        respond(array('ok'=>true, 'users'=>$users, 'messages'=>$msgs, 'works'=>$works, 'reviews'=>$revs, 'products'=>products_all(), 'orders'=>orders_all(null, 'admin'), 'store'=>$STORE));
    }

    case 'admin_message_read': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        msgs_update((int)val($d,'id',0), array('is_read'=>1));
        respond(array('ok'=>true));
    }

    case 'admin_message_delete': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        msgs_delete((int)val($d,'id',0));
        respond(array('ok'=>true));
    }

    case 'admin_user_delete': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        $id = (int)val($d,'id',0);
        if($id === $meId) fail('حذف حساب خودت از پنل ممکن نیست.');
        $target = users_by_id($id);
        if(!$target) fail('کاربر پیدا نشد.');
        if($target['role'] === 'admin'){
            $nAdmin = 0;
            foreach(users_all() as $u){ if($u['role'] === 'admin' && (int)$u['id'] !== $id) $nAdmin++; }
            if($nAdmin === 0) fail('حداقل یک مدیر باید در سایت باقی بماند.');
        }
        users_delete($id);
        msgs_clear_user($id);
        respond(array('ok'=>true));
    }

    case 'works': {
        respond(array('ok'=>true, 'works'=>works_all()));
    }

    case 'admin_work_save': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        $title = trim(preg_replace('/\s+/u',' ', val($d,'title')));
        $descr = trim(val($d,'descr'));
        $tags  = trim(str_replace(array('<','>','"',"'"), '', val($d,'tags')));
        $cat   = trim(val($d,'cat'));
        if(ulen($title) < 3) fail('عنوان نمونه‌کار حداقل 3 حرف است.');
        if(ulen($title) > 120) fail('عنوان خیلی طولانی است.');
        if(ulen($descr) < 10) fail('توضیح نمونه‌کار حداقل 10 حرف است.');
        if(ulen($descr) > 1000) fail('توضیح خیلی طولانی است.');
        if(!in_array($cat, array('web','shop','app'), true)) fail('دسته‌بندی معتبر نیست.');
        if(ulen($tags) > 200) fail('برچسب‌ها خیلی طولانی است.');
        if(rl_hit('U|'.getIP(), 20, 3600, 3600)) fail('آپلودهای زیادی انجام شده؛ یک ساعت دیگر تلاش کن.', 'ratelimit');
        $img = save_dataurl_image(val($d,'image'));
        works_insert($title, $descr, $tags, $cat, $img);
        respond(array('ok'=>true, 'works'=>works_all()));
    }

    case 'admin_work_delete': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        $id = (int)val($d,'id',0);
        $w = works_by_id($id);
        if(!$w) fail('نمونه‌کار پیدا نشد.');
        if($w['img'] !== ''){
            $base = basename($w['img']);
            if(preg_match('/^dkw-[a-f0-9]{12}\.(jpg|png|webp|gif)$/', $base) && file_exists(__DIR__.'/uploads/'.$base)) @unlink(__DIR__.'/uploads/'.$base);
        }
        works_delete($id);
        respond(array('ok'=>true, 'works'=>works_all()));
    }

    case 'products': {
        respond(array('ok'=>true, 'products'=>products_all()));
    }

    case 'admin_product_save': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        $title = trim(preg_replace('/\s+/u',' ', val($d,'title')));
        $descr = trim(val($d,'descr'));
        $price = trim(str_replace(array('<','>','"',"'"), '', val($d,'price')));
        $cat = trim((string)val($d,'cat','lua'));
        $pay = trim((string)val($d,'pay','order'));
        if(!in_array($cat, array('lua','game','design','site'), true)) $cat = 'lua';
        if(!in_array($pay, array('order','negotiable'), true)) $pay = 'order';
        if(ulen($title) < 3) fail('نام محصول حداقل 3 حرف است.');
        if(ulen($title) > 120) fail('عنوان خیلی طولانی است.');
        if(ulen($descr) < 10) fail('توضیح محصول حداقل 10 حرف است.');
        if(ulen($descr) > 1000) fail('توضیح خیلی طولانی است.');
        if(ulen($price) < 1) fail('قیمت را بنویس؛ مثلاً: 490 هزار تومان.');
        if(ulen($price) > 60) fail('قیمت خیلی طولانی است.');
        if(rl_hit('P|'.getIP(), 20, 3600, 3600)) fail('آپلودهای زیادی انجام شده؛ یک ساعت دیگر تلاش کن.', 'ratelimit');
        $img = save_dataurl_image(val($d,'image'));
        products_insert($title, $descr, $price, $img, $cat, $pay);
        respond(array('ok'=>true, 'products'=>products_all()));
    }

    case 'admin_product_delete': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        products_delete((int)val($d,'id',0));
        respond(array('ok'=>true));
    }

    case 'order_create': {
        if(!csrf_ok()) csrf_fail();
        if(!$me) fail('برای ثبت سفارش اول وارد حساب کاربری شوید.');
        $pid = (int)val($d,'id',0);
        $prod = null;
        foreach(products_all() as $pp){ if((int)$pp['id'] === $pid){ $prod = $pp; break; } }
        if(!$prod) fail('این محصول پیدا نشد؛ شاید حذف شده باشد.');
        if(orders_open_count($meId, $pid) > 0) fail('برای این محصول یک سفارش باز داری؛ از داشبورد پیگیرش کن.');
        if(rl_hit('O|'.$meId, 5, 3600, 3600)) fail('سفارش‌های زیادی ثبت شده؛ یک ساعت دیگر تلاش کن.', 'ratelimit');
        $oid = orders_insert($pid, $prod['title'], $prod['price'], $meId, $me['name']);
        order_msg_insert($oid, 'buyer', 'سلام! این محصول را سفارش دادم؛ لطفاً برای هماهنگی پرداخت و تحویل پیام بدهید.');
        respond(array('ok'=>true, 'order_id'=>$oid));
    }

    case 'my_orders': {
        if(!$me) fail('اول وارد حساب شوید.');
        respond(array('ok'=>true, 'orders'=>orders_all($meId, 'user')));
    }

    case 'order_msgs': {
        if(!$me) fail('اول وارد حساب شوید.');
        $o = order_find((int)val($d,'id',0));
        if(!$o) fail('سفارش پیدا نشد.');
        $isAdm = $me['role'] === 'admin';
        if(!$isAdm && (int)$o['user_id'] !== $meId) fail('این سفارش متعلق به تو نیست.');
        respond(array('ok'=>true, 'messages'=>order_msgs((int)$o['id'], $isAdm ? 'admin' : 'user'), 'status'=>$o['status']));
    }

    case 'order_msg_send': {
        if(!csrf_ok()) csrf_fail();
        if(!$me) fail('اول وارد حساب شوید.');
        $o = order_find((int)val($d,'id',0));
        if(!$o) fail('سفارش پیدا نشد.');
        $isAdm = $me['role'] === 'admin';
        if(!$isAdm && (int)$o['user_id'] !== $meId) fail('این سفارش متعلق به تو نیست.');
        if($o['status'] === 'canceled') fail('این سفارش لغو شده؛ گفتگو ممکن نیست.');
        $text = trim(val($d,'text'));
        if(ulen($text) < 1) fail('پیام خالی است.');
        if(ulen($text) > 600) fail('پیام حداکثر 600 حرف است.');
        if(!$isAdm && rl_hit('M|'.$meId, 40, 3600, 3600)) fail('پیام‌های زیادی فرستادی؛ کمی صبر کن.', 'ratelimit');
        order_msg_insert((int)$o['id'], $isAdm ? 'admin' : 'buyer', $text);
        respond(array('ok'=>true));
    }

    case 'admin_order_status': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        $stt = (string)val($d,'status');
        if(!in_array($stt, array('new','doing','done','canceled'), true)) fail('وضعیت نامعتبر است.');
        orders_set_status((int)val($d,'id',0), $stt);
        respond(array('ok'=>true));
    }

    case 'reviews': {
        respond(array('ok'=>true, 'reviews'=>reviews_all(true)));
    }

    case 'send_review': {
        if(!csrf_ok()) csrf_fail();
        if(trim(val($d,'website')) !== '') respond(array('ok'=>true));
        if(!$me) fail('برای ثبت نظر باید اول وارد حساب کاربری شوید.');
        $name  = trim(preg_replace('/\s+/u',' ', $me['name']));
        if(ulen($name) < 2) $name = 'کاربر سایت';
        $text  = trim(val($d,'text'));
        $rating = (int)val($d,'rating',5);
        if($rating < 1 || $rating > 5) $rating = 5;
        if(ulen($text) < 10) fail('متن نظر باید حداقل 10 حرف باشد.');
        if(ulen($text) > 600) fail('متن نظر حداکثر 600 حرف است.');
        if(rl_hit('V|'.getIP(), 5, 3600, 3600)) fail('نظرهای زیادی ثبت شده؛ یک ساعت دیگر تلاش کن.', 'ratelimit');
        $approved = ($me && $me['role'] === 'admin') ? 1 : 0;
        reviews_insert($meId, $name, $me ? $me['email'] : '', $rating, $text, $approved);
        respond(array('ok'=>true, 'approved'=>$approved));
    }

    case 'admin_review_approve': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        reviews_set_approved((int)val($d,'id',0), true);
        respond(array('ok'=>true));
    }

    case 'admin_review_delete': {
        if(!csrf_ok()) csrf_fail();
        if(!$me || $me['role'] !== 'admin') fail('این بخش فقط برای مدیر سایت است.');
        reviews_delete((int)val($d,'id',0));
        respond(array('ok'=>true));
    }

    default:
        fail('درخواست نامعتبر است.');
}
}catch(PDOException $ex){
    if($ex->getCode() === '23000') fail('این ایمیل قبلاً ثبت شده است. وارد شوید.');
    fail('خطا در ذخیره‌سازی؛ لطفاً دوباره تلاش کنید.');
}catch(Throwable $ex){
    fail('خطای غیرمنتظره سرور؛ لطفاً دوباره تلاش کنید.');
}
