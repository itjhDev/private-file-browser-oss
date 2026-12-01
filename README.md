# Private File Browser 3.0

Ubuntu 私人文件管理器，提供账号登录、文件上传与整理、文本预览和编辑、回收站，以及带独立随机密钥和有效期的只读文件分享。

| 项目 | 配置 |
|---|---|
| 域名 | `files.example.com` |
| 文件目录 | `/work/files` |
| 后端监听 | `127.0.0.1:18081`（仅本机，不应直接暴露公网）|
| HTTPS | Nginx + Certbot |
| 状态及数据库 | `/var/lib/private-file-browser` |
| 主配置 | `/etc/private-file-browser.env` |

## 部署

准备 Ubuntu 主机，确保域名 DNS 指向服务器并允许 TCP 80/443。共享目录 `/work/files` 必须已存在。将项目放入 `/work/private-file-browser` 后执行：

```bash
cd /work/private-file-browser
sudo bash setup.sh install
```

脚本安装 Python、Flask、Gunicorn、Nginx 和 Certbot，创建 systemd 服务并申请 HTTPS 证书。**首次安装生成的管理员密码只在终端显示一次**，请立即保存。登录地址为 `https://files.example.com/_login`，用户名默认为 `admin`。不要开放公网 18081 端口。

## 功能

- 管理员登录和 12 小时会话；登录失败限速、CSRF 防护。
- 多文件上传显示实时进度和完成状态。
- 列表内可直接重命名、移动和复制；其他分享与回收站操作保留在单文件管理页。
- 浏览、搜索、上传、新建文件夹/文件、下载和安全文本预览。
- 重命名、移动、复制单文件、回收站恢复及永久删除。
- 单文件只读分享：随机独立密钥、可选有效期（含永久有效）、撤销；分享不提供目录访问。
- 可选在线文本编辑，保存前备份并检查并发修改。
- HTML 沙箱预览；回收站和历史编辑备份不直接提供下载路由。

上传限制为每次最多 50 个文件、每个文件 512 MiB、单次请求约 520 MiB；同名文件不会覆盖。在线编辑限制为 1 MiB。目录分享、批量文件操作、多用户和两步验证尚未实现。

## 配置与运维

主配置位于 `/etc/private-file-browser.env`，其中密码使用 Werkzeug 哈希保存。修改配置后运行：

```bash
sudo systemctl restart private-file-browser
```

改管理员密码：

```bash
cd /work/private-file-browser
sudo bash reset-password.sh
```

运行状态和日志：

```bash
sudo systemctl status private-file-browser nginx
sudo journalctl -u private-file-browser -f
sudo certbot renew --dry-run
```

备份 `/etc/private-file-browser.env`、`/work/files`、`/var/lib/private-file-browser` 和 Nginx 自定义配置。回收站与编辑备份不会自动清理，应监控磁盘空间。

## 安全说明

- `.env.example` 仅是配置格式示例，不能直接作为生产密钥使用。
- 不要提交真实配置、密码、访问密钥、数据库、文件或 TLS 私钥。
- 默认关闭旧版全目录密钥兼容。将 `LEGACY_ACCESS=true` 会让持有旧密钥者访问整个文件树，不建议启用。
- 安装脚本会重写项目的 Nginx 站点配置；升级前先备份自定义站点设置。
- 默认只给服务账号共享根目录访问权限；已有子目录可能需要管理员单独设置 ACL。
- 仅建议部署在可信维护者管理的主机上，并通过 HTTPS 使用。

更多说明见 [`docs/`](docs/)：安装、升级、配置、安全、用户操作和故障排查。

## 验证范围

当前源码已进行 Python 和 Shell 静态语法检查。运行中的 Flask 接口及 Ubuntu 实机部署需要安装依赖并在目标环境验证；本仓库不包含真实服务器凭据。

## 从 GitHub 安装或更新

在 Ubuntu 终端执行以下命令。安装时会提示输入域名和已有的共享目录。

```bash
curl -fsSLo /tmp/pfb-bootstrap.sh https://raw.githubusercontent.com/itjhDev/private-file-browser-oss/main/bootstrap.sh && sudo bash /tmp/pfb-bootstrap.sh install
```

更新时将末尾的 `install` 改为 `update`。更新默认沿用当前部署配置。
