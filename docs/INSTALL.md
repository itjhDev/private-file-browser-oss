# 安装部署

## 环境准备

- Ubuntu 主机，域名 `files.example.com` 的 A/AAAA 记录指向该主机。
- 防火墙允许 TCP 80/443；不要向公网开放 18081。
- 已创建专用共享目录，例如 `/work/files` 或 `/srv/private-files`。
- 确认服务器可访问 Ubuntu 软件源和 Certbot ACME 服务。

## 安装

把源码解压到 `/work/private-file-browser`，执行：

```bash
cd /work/private-file-browser
sudo bash setup.sh install
```

脚本会提示输入域名和共享目录。安装脚本会安装系统包和 Python 依赖，创建 `privatefiles` 服务账号、虚拟环境、systemd 服务、Nginx 配置和 HTTPS 证书。初次安装会在终端打印随机管理员密码，终端关闭后无法再次查看；请使用密码管理器保存。

登录：`https://files.example.com/_login`。服务仅绑定 `127.0.0.1:18081`。

## 文件权限

脚本会授权服务账号访问共享根目录。对已有子目录，按需授权：

```bash
sudo setfacl -m u:privatefiles:rwx /work/files/子目录
```

不要将系统密钥、证书或不可信用户可写的脚本放入共享目录。
