# AegisWOL Server

[English](README.md) | 简体中文

使用 Python 编写的高安全性 **Wake-on-LAN 唤醒中继服务端**。管理员通过 HTTPS 提交唤醒任务；位于目标局域网内的客户端通过 HTTP 长轮询领取任务，并在本地发出 UDP 广播唤醒包。

FastAPI · 单进程 Uvicorn · 持久化 SQLite。

`ACKED` 仅表示你的 WOL 请求已由客户端成功发出，并不保证目标设备真的已开机。因此还需要查看目标设备自身的状态（例如 ping、SSH 或 HTTP）来确认它确实被唤醒。

## 环境要求

Linux · Python 3.11+（需 `venv`、`pip`）· `make`

## 快速开始

### 推荐：Docker Compose

```sh
./scripts/compose-init.sh
docker compose run --rm aegiswol addclient --name home-router-01
docker compose up -d --build --wait
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

详见[入门指南](docs/getting-started.md)与[部署文档](docs/deployment.md#docker-compose-recommended-on-linux)（英文）。

### 本地开发

```sh
make dev
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

`make dev` 会安装锁定的依赖、创建权限为 `0600` 的开发配置文件和一个随机的 Admin Token，然后在 `127.0.0.1:8080` 上启动服务。代理请求头默认不被信任，管理端接口要求使用 HTTPS。

## 文档

| 文档 | 内容 |
|---|---|
| [入门指南](docs/getting-started.md) | 安装、配对、反向代理、首次唤醒 |
| [子目录反向代理](docs/reverse-proxy-subpath.md) | 挂载在 `/aegiswol-server/` 等子目录下 |
| [部署](docs/deployment.md) | 配置、运维、备份、密钥轮换、容器 |
| [协议与 API](docs/protocol.md) | 线路格式、接口、错误码、安全限制 |
| [故障排查](docs/troubleshooting.md) | 按症状诊断与审计事件 |
| [开发](docs/development.md) | 静态检查、测试、构建 |

注：以上文档为英文。

## 参考

[Compose 文件](docker-compose.yml) · [Docker 配置模板](deploy/docker/config.example.yaml) · [互操作性测试向量](aegiswol-v1-test-vectors.json) · [配置示例](config.example.yaml) · [Nginx 参考配置](deploy/nginx/aegiswol.conf) · [协议实现](aegiswol/protocol.py)

`aegiswol/protocol.py` 定义了 v1 协议的字段与校验规则；测试向量文件则是固定的互操作性契约。

## 许可证

MIT © 2026 Remik1r3n。详见 [LICENSE](LICENSE)。
