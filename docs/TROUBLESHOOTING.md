# 故障排查

| 现象 | 检查项 |
|---|---|
| 登录页打不开 | 检查 `systemctl status private-file-browser nginx`，确认 DNS、TCP 443 和证书状态 |
| 502 Bad Gateway | 检查服务日志及本机 `127.0.0.1:18081` 监听；确认环境变量有效 |
| 上传或新建返回 403 | 检查登录会话、CSRF、`/work/files` 和当前目录 ACL |
| 上传返回 413 | Nginx 和应用上限约 520 MiB；检查代理限制和请求总大小 |
| 上传时连接中断 | 查看 `journalctl -u private-file-browser` 和 Nginx 错误日志；检查磁盘空间、连接稳定性及服务是否重启。Nginx 请求缓冲已关闭，长上传超时延长至 15 分钟 |
| 目录无法列出 | 检查 `privatefiles` 对目录的读取和执行权限；确认目录内没有被排除的隐藏项 |
| 证书申请失败 | 检查域名 A/AAAA、TCP 80 入站规则、Nginx 和 Certbot 日志 |
| 分享链接失效 | 检查是否到期/撤销、数据库是否恢复、文件是否被替换（inode 绑定） |

常用命令：

```bash
sudo journalctl -u private-file-browser -n 100 --no-pager
sudo nginx -t
sudo systemctl status certbot.timer
```
