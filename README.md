# CFOptimizer Windows — 属于你的 IP 优选软件

双击运行的 Windows 单文件 EXE：扫描 Cloudflare 官方段、真实测速、
筛选、导出。**每一个测速结果都有依据**——探测样本、trace 原文、
测速源、实收字节、分片速度全部可展开核查，不报裸数字。

## 下载

到 [Releases](https://github.com/huiyang3395/cf-optimizer-windows/releases)
下载 `CFOptimizer-Windows.exe`，双击运行，浏览器自动打开界面。
无需安装任何运行时。首次运行 SmartScreen 提示时选
“更多信息 → 仍要运行”（未签名程序的正常提示；Release 附 SHA256 可核对）。

**使用前关掉代理/VPN**，否则测到的是代理线路，不是你的宽带。

## 功能

- **scan 扫描**：官方段直扫（扫描前刷新官网 ips-v4，失败回退内置段）、
  自定义 IP/CIDR/CSV/导出 txt 粘贴、13 个 CF 端口、多端口同扫、
  并发可调、每 IP 多次探测取中位数、`/cdn-cgi/trace` 确认机房
- **speed 测速**：粗测并行只排序，精测串行独占带宽才是真数；
  按运营商自动选测速源（移动 cf.090227.xyz / 电信联通
  speed.cloudflare.com，备用 speed.okl.abrdns.com），失败自动换源；
  自定义大文件 URL；可选上传测速
- **筛选**：机房 / 延迟 / 速度 / 丢包 / 精测阶段组合筛选；
  综合分构成透明（速度≤50 + 延迟≤30 + 稳定性≤20）
- **export 导出**：TXT（`IP:端口#机房 速度`）、CSV（含证据列）、
  JSON（全证据）、Clash YAML、sing-box JSON、复制前 20
- **node 节点**：vless/vmess/trojan/ss/hysteria2/tuic 链接与订阅解析、
  端点 TCP/TLS 探测、把地址换成优选 IP（保留 SNI/Host/凭据）复制新链接
- **telegram 频道**：拉取 t.me/s/C_CFly（频道可改）最新 IP，
  带发布时间，一键送去本机实测
- **carrier 运营商**：Cloudflare trace + ip-api + ipwho.is 三源交叉，
  每源原始回答全列，结论注明依据；代理出口会明确警告
- **history 历史**：每次扫描自动保存（最近 50 次），可载入、删除；
  断点 checkpoint 防意外关闭丢结果。数据在 EXE 同目录
  `CFOptimizer-data/`，只存本机

## 命令行

```
CFOptimizer-Windows.exe                          打开界面
CFOptimizer-Windows.exe scan --count 1000 --port 443 --out result.csv
CFOptimizer-Windows.exe carrier                  检测运营商（带依据）
CFOptimizer-Windows.exe version
```

## 测速为什么可信

1. 直连候选 IP，TLS SNI/Host 用测速域名——测的就是这个 IP 的线路。
2. 先 trace 确认机房，TCP 通但 trace 不通的明确标注，不混进可用列表。
3. 精测串行独占带宽；头条速度是去首片（慢启动）后的分片 EWMA，
   平均/峰值/实收字节/耗时/250ms 分片全保留，可交叉核对。
4. 延迟是多次探测中位数，抖动与丢包单独列，不用单次 ping 充数。
5. 测速源失败就换备源并记录，全部失败就写失败，不编造速度。

## 开发

Go 标准库 only，零第三方依赖。

```
go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o CFOptimizer-Windows.exe .
```

实施方案、原 iOS 项目分析、复用/重写清单、阶段计划见
[docs/实施方案.md](docs/实施方案.md)。

## 说明

- 扫描范围限于 Cloudflare 官方公布 IP 段与用户自备列表。
- 节点隧道内全程测速在第二阶段（见实施方案），本版不冒充。
- MIT License。
