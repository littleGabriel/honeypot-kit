# ===== 蜜罐 HTTP 部分（由 honeypot-kit 生成，请勿手改：重装会覆盖）=====
# 命中即写 @@HP_LOG@@，返回诱饵登录页；不执行任何脚本，封禁由 guard 定时判定。

# 经典后台/配置/备份探测
location ~* ^/(?:\.env(?:\..*)?|\.git/(?:config|HEAD|index)|\.svn/|\.aws/credentials|\.DS_Store|wp-login\.php|wp-admin(?:/.*)?|xmlrpc\.php|phpmyadmin(?:/.*)?|pma(?:/.*)?|mysqladmin(?:/.*)?|adminer\.php|shell\.php|webshell\.php|cmd\.php|upload\.php|eval\.php|server-status|actuator(?:/.*)?|old-admin(?:/.*)?|db\.sql|backup\.(?:zip|sql|tar\.gz)|config\.php\.bak|\.user\.ini)$ {
    access_log @@HP_LOG@@ @@HONEY_LOGNAME@@;
    client_body_buffer_size 16k;
    root @@DECOY_ROOT@@;
    try_files /fake-login.html =404;
    error_page 405 =200 /hp-kit-decoy-@@INST_SLUG@@.html;
    default_type text/html;
    add_header X-Robots-Tag "noindex, nofollow" always;
    add_header Cache-Control "no-store" always;
}

# 任何脚本类后缀：静态站不可能有
location ~* \.(php|php[0-9]|phtml|asp|aspx|jsp|jspx|cgi|pl)$ {
    access_log @@HP_LOG@@ @@HONEY_LOGNAME@@;
    client_body_buffer_size 16k;
    root @@DECOY_ROOT@@;
    try_files /fake-login.html =404;
    error_page 405 =200 /hp-kit-decoy-@@INST_SLUG@@.html;
    default_type text/html;
    add_header X-Robots-Tag "noindex, nofollow" always;
    add_header Cache-Control "no-store" always;
}

# 临时/备份文件探测
location ~* (\.bak|\.old|\.orig|\.swp|\.swo|~)$ {
    access_log @@HP_LOG@@ @@HONEY_LOGNAME@@;
    return 404;
}

# 内部诱饵（把 POST 转成 200，让扫描器以为打到了后台）
location = /hp-kit-decoy-@@INST_SLUG@@.html {
    internal;
    root @@DECOY_ROOT@@;
    try_files /fake-login.html =404;
    default_type text/html;
    access_log off;
}

# ===== 蜜罐控制台 =====（页面 + API 一起反代到本地面板）
location = @@PANEL_PATH@@ {
    return 301 @@PANEL_PATH@@/;
}
location ^~ @@PANEL_PATH@@/ {
    proxy_pass http://127.0.0.1:@@PANEL_PORT@@/;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Cookie $http_cookie;
    proxy_read_timeout 30;
    client_max_body_size 1m;
}
