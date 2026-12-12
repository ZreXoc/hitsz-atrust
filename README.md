# hitsz-atrust

哈工大（深圳）安校通命令行客户端与 Go 库，支持终端扫码登录、WebVPN 地址转换和访问测试。

## 安装

从 GitHub Release 下载 Linux amd64 或 arm64 二进制，核对 `SHA256SUMS` 后添加执行权限。也可以用 Go 1.26+ 构建：

```sh
go build -o hitsz-atrust .
```

## 登录与会话

```sh
./hitsz-atrust login          # 复用有效会话，或用哈工大 APP 扫码登录
./hitsz-atrust login --force  # 重新扫码
./hitsz-atrust status         # 通过 www.python.org/robots.txt 检查会话
./hitsz-atrust session-path   # 查看会话文件路径
./hitsz-atrust logout         # 清除本地会话
```

会话保存在 `$XDG_STATE_HOME/hitsz-atrust/session`，默认路径为 `~/.local/state/hitsz-atrust/session`。可用 `HITSZ_WEBVPN_SESSION` 指定文件的绝对路径。

## 转换地址

`webvpn url` 离线转换网址，`--host` 只输出域名。裸域名默认使用 HTTPS。

```sh
./hitsz-atrust webvpn url 'https://example.org/docs/?page=2'
# https://example-org-s.hitsz.edu.cn/docs/?page=2
./hitsz-atrust webvpn url --host example.org
# example-org-s.hitsz.edu.cn
./hitsz-atrust webvpn url --host http://example.org
# example-org.hitsz.edu.cn
```

## 测试访问

传入原始网址或 WebVPN 链接：

```sh
./hitsz-atrust webvpn test https://example.org/
./hitsz-atrust webvpn test https://example-org-s.hitsz.edu.cn/
```

命令先显示 WebVPN 地址，再显示首次响应的 HTTP 状态码。已有会话时自动携带 Cookie，否则匿名访问。收到 2xx 时退出码为 `0`，其余情况为 `1`。

## 在请求中使用会话

将会话文件的内容作为 `Cookie` 请求头的值：

```sh
cookie=$(cat "$(./hitsz-atrust session-path)")
curl -H "Cookie: $cookie" "$(./hitsz-atrust webvpn url https://example.org/)"
```

## 开发与发布

```sh
go vet ./...
go test -race ./...
make dist
(cd dist && sha256sum -c SHA256SUMS)
```

GitHub Actions 在推送和 PR 时运行检查与交叉编译。推送 `v*` 标签后，检查通过即发布 Linux 二进制、源码包和 `SHA256SUMS`。

终端二维码渲染改编自 [hitsz-srun-login](https://github.com/DustinChen04/hitsz-srun-login)，见[上游许可](LICENSE.hitsz-srun-login)。登录流程参考 [mihomo-for-hitsz](https://github.com/MingxuanGame/mihomo-for-hitsz/tree/Meta/transport/atrust)。
