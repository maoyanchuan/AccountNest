# AccountNest

轻量、内网优先的账号与凭据管理器。支持邮箱、密码、TOTP、恢复邮箱、接码网站、代理 IP、自定义字段，以及 JSON 导入导出。

## 启动

```bash
cp .env.example .env
docker compose up -d --build
```

打开 `http://服务器IP:8080`。敏感字段使用 Fernet 加密后写入 SQLite。

## Sub2API JSON

导入器兼容常见的顶层 `accounts` 数组、数组本身，以及 `credentials` 嵌套对象。未识别字段会保存在 `raw` 和 `extra` 中，方便后续扩展。
