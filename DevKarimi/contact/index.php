<?php
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-cache, must-revalidate, max-age=0');
$f = __DIR__.'/../index.html';
if(is_file($f)){ readfile($f); } else { http_response_code(404); echo 'index.html not found'; }
