# 校园数字证书管理平台

平台在 Mac 上独立运行，由校内 HTTPS 入口提供服务。终端管理服务器每分钟推送一份签名报告，包含服务证书的 SHA-256 指纹、终端名称、版本、信任状态和更新结果。报告只保留最近一份。原有 Windows 客户端无需为此更新。

## 管理员使用

1. 在管理 Mac 上用 Safari 访问 `https://localhost:8443/` 或 `https://127.0.0.1:8443/` 可免密进入运行概览。也可双击桌面上的「学校证书管理」。其他受信任的校内设备请使用内网地址，输入 Mac 桌面「证书平台临时口令」生成的 12 位一次性口令。口令 3 分钟有效，持有人可获得完整证书管理权限，切勿发到群里。
2. 「运行概览」显示监测时间、HTTPS 握手验证、终端信任和吊销列表。超过 3 分钟没有收到报告时，先检查监测任务。概览在前台每分钟刷新。终端状态以客户端最近一次上报为准。
3. 「证书库」可按 SHA-256 指纹核对和下载 DER、PEM 和服务器证书链。先通过可信渠道核对根证书指纹。私钥留在生成它的设备上。
4. 「签发申请」选择已授权的 IP，在目标服务器生成 RSA 2048 位或更高的密钥和 CSR，通用名称填该 IP。仅粘贴 PEM 格式的 CSR，再次输入地址后确认签发。新 IP 或域名只登记，需由维护人员另行审核 CA 约束与续签配置。
5. 下载证书链并在目标服务器部署。保留回滚副本，在概览核对新证书指纹。若换了密钥，需同步更新原续签作业绑定的 CSR 和校验信息，否则自动续签会停止。
6. 需要吊销时，确认旧证书在全部服务和端口均已替换，等待监测通过，展开旧证书，按页面提示二次确认。吊销不可撤销，客户端获取吊销列表后才可能生效。发布失败时检查 Mac 的吊销列表任务，保留吊销登记并重新发布。
7. 「操作记录」显示最近 200 条记录，含时间、来源地址及操作。会话绑定来源 IP，1 小时到期，离开前请安全退出。

### 本机免密的范围

- 免密入口按本机回环连接识别，不区分 Mac 用户。本机其他用户及程序也可能取得管理权限。结束会话后重新打开即可进入，离开电脑时请锁屏。
- 不要把本机端口转发给其他设备，不要添加反向代理或公网隧道到这两个地址。本机入口复用 Mac 的本地 HTTPS 证书，独立于学校 CA。若其他浏览器未信任本地证书，请使用 Safari 或通过内网地址正常登录。

## 部署与维护

这是已有学校 CA 的管理界面。生产签发程序、认证材料与地址配置由站点单独管理，不包含在代码库中。

- Mac 端使用 Flask、cryptography 和 Waitress。将 console.py 和 console.html 同步到独立应用目录，通过用户级 LaunchAgent 设置 PKI_HOME 并启动 console.py。Mac 登录后启动，退出账户后服务会停止。工作目录只允许管理员本人访问。
- 在 PKI_HOME 下提供 school.png、随机生成且至少 32 字节的 feed.key 和 site.json。site.json 包含 network、origin、mac、sender、ca、crls、root、issuer 和 targets。origin 是带端口的 HTTPS 地址，不加末尾斜杠。root 与 issuer 是 DER 证书的小写 SHA-256。targets 按已授权 IP 映射到 name 和 port。
- 签发目录需提供 root.pem、ip-issuer.pem、数字批次和主机编号命名的 PEM 文件，以及本机受控工具 school_ca.py 与 publish_crl.py。签发使用 sign、主机编号和数字批次作为参数。签发工具必须独立校验地址和请求，只能生成批准用途的证书。发布工具从 issuer2.revoked 读取十六进制序列号，更新 root.crl 和 issuer.crl。原有自动续签作业与每日吊销列表作业独立运行。概览展示续签计划，实际执行结果以作业日志和服务指纹为准。
- Nginx 仅在指定内网地址监听，限制网段和 Host，使用现有站点证书。反向代理至 PKI_HOME/web.sock，覆盖 X-Real-IP 为实际连接地址，保留带端口的 Host，清空转发来源和 Cookie。禁止通过公网隧道发布。命令行参数 open 供本机 Safari 登录，code 生成跨设备临时口令。
- 本机免密需要独立配置。先在内网入口的代理 location 中加入 `proxy_set_header X-Console-Loopback "";`，并确认 X-Real-IP 由代理覆盖。仅在管理员专用 Mac 上启用 nginx-loopback.conf。核对本机证书路径、端口和 school_console 上游后测试 Nginx 配置并重载。本机入口只监听 IPv4 和 IPv6 回环地址，校验 Host、本机来源及同源请求。会话只在原入口有效，管理接口仍需会话令牌。
- 管理服务器安装 report.py 为 /opt/wolpanel/pki-report.py。配置 /etc/wolpanel/pki-report.json，含 url（HTTPS 的 /ingest）、targets（IP 对应端口）、state（终端状态目录）、seats（原始设备清单路径）、root（学校根证书路径）和 secret（同一份上报密钥的路径）。仅允许服务账号读取必要文件。启用 pki-report.timer，使用 journalctl -u pki-report.service 检查结果。
- 保持两端时钟同步。监测只允许来源地址正确、时间有效、签名匹配且时间戳递增的报告。服务证书须匹配目标 IP、学校证书链和本机签发记录。报告中不传 MAC、终端 IP 或客户端凭据。

## 测试

在项目根目录运行 `python3 -B pki_console/test_console.py`。测试使用临时目录和测试密钥，模拟签发及吊销适配器，不调用正式 CA。原管理服务的回归测试为 `python3 deploy/test.py`。
