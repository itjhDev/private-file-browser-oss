# 配置参考

生产配置文件：`/etc/private-file-browser.env`。不要将该文件提交到版本控制。

| 变量 | 用途 |
|---|---|
| `ROOT_DIR` | 文件树根目录，默认 `/work/files` |
| `STATE_DIRECTORY` | 数据库、登录限速、预览设置和编辑备份，默认 `/var/lib/private-file-browser` |
| `ADMIN_USER` | 管理员用户名，默认 `admin` |
| `ADMIN_PASSWORD_HASH` | Werkzeug 密码哈希，不是明文密码 |
| `SESSION_SECRET` | Flask 会话签名密钥，必须随机且长期保密 |
| `ACCESS_KEY` | 旧版兼容密钥，至少 32 字符；默认不启用旧全目录访问 |
| `WRITE_KEY` | 内部表单令牌 HMAC 密钥，至少 32 字符且不得与 `ACCESS_KEY` 相同 |
| `LEGACY_ACCESS` | 是否启用旧版全目录密钥访问，默认 `false` |
| `EDIT_ENABLED` | 是否启用在线编辑；首次安装默认关闭 |
| `EDIT_EXTENSIONS` | 可编辑扩展名逗号分隔列表 |

`.env.example` 中的占位值不能用于生产。重置密码请运行 `reset-password.sh`；修改配置后重启服务。
