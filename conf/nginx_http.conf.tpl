# ===== 蜜罐日志格式（由 honeypot-kit 生成，必须放在 nginx http{} 里）=====
log_format @@HONEY_LOGNAME@@ '$time_iso8601|$remote_addr|$http_x_forwarded_for|$host|$request_method|$request_uri|$status|$body_bytes_sent|"$http_user_agent"|"$http_referer"|$request_body';
