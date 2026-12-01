# 升级与回滚

升级前备份配置、共享文件、状态数据库、编辑备份和 Nginx 自定义配置：

```bash
sudo cp -a /etc/private-file-browser.env /etc/private-file-browser.env.bak
sudo cp -a /var/lib/private-file-browser /var/lib/private-file-browser.bak
sudo cp -a /work/files /work/files.backup
sudo cp -a /etc/nginx/sites-available/private-file-browser /etc/nginx/sites-available/private-file-browser.bak
```

将新版源码放到 `/work/private-file-browser`，然后运行 `sudo bash setup.sh update`。安装脚本会保留已有管理员凭据和密钥，但会覆盖本项目的 Nginx 站点配置。完成后检查服务、HTTPS 和文件访问。

若升级失败，先查看 `journalctl -u private-file-browser` 和 Nginx 错误日志；恢复备份源码/配置后重启服务。恢复数据库时应先停止服务，并一起恢复同一时间点的状态目录。
