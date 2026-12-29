# Class Manager · 机房电源控制台

面向同一 IPv4 局域网的 Windows 机房管理工具。服务端使用 Python、Flask 和 Cheroot，客户端使用 Go，安装程序使用 NSIS。

- **分组管理**：学生电脑、教师电脑、未分组。新网卡首次通过局域网核对后进入未分组。所有机位均可在控制台改名和换组。
- **电源管理**：单台及整组唤醒、重启、关机。ARP 和 Ping 核对网络响应，客户端心跳确认接入。批量重启、关机前重新核对名单。
- **壁纸库**：多图上传、去重、连续编号、预览、单机或按组下发，用户登录后拉伸应用。
- **客户端更新**：已接入的兼容版本可接收签名更新，离线电脑下次接入时检查。按版本区分待更新、疑似未安装、更新中和最新状态。

## 软件控制（客户端 1.4.0 起）

内网控制台在「软件控制」页操作。手机用户需在「微信授权」中获得全部电脑、四项电源权限并单独勾选「超级管理员」，才能查看和操作软件控制。仅授予全部电脑不会自动获得此角色。角色与已审核的浏览器绑定，不按姓名判断。

- 保留原有客户端更新流程。安装新版本后，用户登录 Windows，打开软件页等待「桌面在线」。只上架安装包不会触发自动更新，由受信任的管理电脑或已授权的手机超级管理员在「软件控制 → 客户端更新」选择学生、教师、未分组或「所有电脑」并确认下发。更新分组与桌面控制范围相互独立。每次下发前重新核对版本及目标名单，已登记等待接入的设备不重复登记。
- 「控制范围」可选择单台、跨组自选多台、学生、教师、未分组或所有电脑。启动软件、方向键和音量共用选择。可以打开 Chrome、画图、金山打字通等已安装应用。方向键发给范围内桌面在线电脑的前台窗口。批量方向键首次确认后，同一名单可在 30 秒内连续操作。更换范围、桌面名单变化或离开页面后需重新确认。应用启动成功仅说明进程创建成功，按键反馈表示系统已接收输入。
- 音量仅作用于所选范围内可用的客户端。静音保留原音量，50% 和最大音量会解除静音。批量操作在确认后重新比对可用名单。离线、忙碌、停用和旧版客户端不参与。方向键等待最多 2 秒，启动及音量等待最多 22 秒。未登录桌面可能超时，不保留离线指令。
- 路径管理支持覆盖内置路径、恢复自动查找或添加应用。只使用客户端上受管理员保护的本地安装目录，例如 `D:\教学软件\TypeEasy.exe`。不支持命令行参数、脚本、共享路径和系统工具目录。客户端使用现有低权限交互桌面任务运行操作，启动程序时不经命令解释器。软件列表保存于 StateDirectory 下的 programs.json，运行期队列不写磁盘。
- 服务端只接受已登记的软件编号、四个方向或三个音量档位。操作记录可在「微信授权」中查看，执行反馈显示在软件页。升级后建议先在一台已登录的测试电脑核对软件路径、音频输出及前台窗口。

## 源码布局

| 文件 | 用途 |
| --- | --- |
| panel.py、index.html | 登录、设备分组、电源控制和网页 |
| software.py、software.html、controls_windows.go、programs.go | 应用目录、桌面操作及执行反馈 |
| walls.py、rollout.py | 图片库、客户端升级、任务记录 |
| power.go、update.go | Windows 心跳、电源操作及验证更新 |
| desktop_windows.go、wallpaper.go | 登录用户桌面设置及图片校验 |
| installer/ | 四种客户端构建、计划任务、NSIS 安装和发布签名 |
| deploy/ | systemd 单元、示例配置、密码生成和测试工具 |
| client/ | 早期批处理安装方式，仅供历史参考，不含现行桌面与自动升级任务 |

## 先运行测试

在 Linux 下使用 Python 3.11 或更高版本，从仓库根目录执行：

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 deploy/test.py
```

测试在临时目录内创建 53 个虚拟机位、测试用发布清单和临时密钥。网络唤醒使用模拟函数，不向真实电脑下发指令。测试不能代替在目标 Windows 上的安装验收。

## 准备站点配置

示例使用文档地址段 192.0.2.0/24，部署前替换为本地地址。本版按同一 /24 子网设计，需要服务端能直接看到接入设备的网卡地址。服务端准备 Linux、systemd、iproute2、iputils-ping、arp-scan 及上述 Python 依赖。

1. 将 deploy/panel.env.example 复制到 /etc/wolpanel/panel.env，填写 WOL_HOST 和 WOL_INTERFACE。免密例外默认关闭，只有同时设置指定 IP 和 MAC 才生效。IP 与 MAC 可被冒用，仅在受控网络启用。
2. 准备含服务器 IP 的 TLS 证书 cert.pem 及私钥 key.pem，放入 /etc/wolpanel/。构建客户端时将同一份公开证书复制到源码根目录，私钥只保留在服务器。更新证书前先安排客户端信任迁移。
3. 在安全目录运行 python3 /path/to/class-manager/deploy/password.py，将生成的 password.hash 放入 /etc/wolpanel/。确保只有管理员和服务账户可读取必要配置。
4. 参考 deploy/mac_list.example 创建本地 mac_list.txt。每行一个名称和一列 MAC，多网卡用英文分号连接。示例全部为合成地址。可从空文件开始接入。预置机位的地址推算和例外值见 panel.py，按实际座位表调整。
5. 在 /etc/wolpanel/targets 中每行填写一个需要做 ARP 在线检查的已管理设备地址。同步修改 wolpanel-arp@.service 中的网卡名。网络响应仅表示设备可达，关机后的失联也可能是网络原因。

## 构建客户端

准备近期 Go 工具链、Go 1.20.14、NSIS 3、Python 和 cryptography。所有命令从仓库根目录执行。Windows 7 的 32 位和 64 位程序保留旧版 Go 构建路径，较新系统使用当前工具链。旧系统和旧工具链存在维护风险，建议仅在隔离的机房网络中使用。

```sh
export WOL_HOST=192.0.2.5
export CLASSPOWER_KEY="$HOME/.classpower/release.key"
python3 installer/release.py init
sh installer/build-agents.sh
sh installer/package.sh
go test programs.go programs_test.go
go test update.go update_test.go
```

首次部署生成独立的 Ed25519 签名密钥。后续发版复用同一把密钥和 release.pub；妥善离线备份私钥。已有部署请指定原签名密钥，避免旧客户端无法验证更新。更新版本时同步修改 VERSION 和 installer/setup.nsi 内的版本及启动标记。签名覆盖版本与安装包摘要，和 Windows 代码签名分别处理。

## 部署与使用

可在配置目录 WOL_CONFIG 中放入 brand.json，使用 title、owner、email 字段分别设置平台名称、版权方和联系邮箱。同目录可放入小尺寸 PNG 校徽 school.png，重启服务后内网和手机端同步生效。站点资料仅保留在部署环境。

- 创建无登录权限的 wolpanel 系统用户和组。将 panel.py、rollout.py、walls.py、wechat_bridge.py、wechat.html、mobile.py、mobile.html、software.py、software.html、index.html、mac_list.txt、ClassPowerSetup.exe、release.json、release.pub 部署到 /opt/wolpanel/。程序文件仅管理员可写。
- 将 deploy/ 下三个 systemd 单元复制到 /etc/systemd/system/。默认使用 /usr/bin/python3，若使用虚拟环境请修改 ExecStart，确保服务账户可访问依赖。
- 执行以下命令。服务状态、分组变更、壁纸和下发记录保存在 /var/lib/wolpanel/，升级前请备份。

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now wolpanel-arp.socket wolpanel.service
sudo systemctl status wolpanel.service
```

管理页使用 HTTPS 5443，HTTP 5000 提供入口。登录页允许直接下载客户端。仅向受管局域网开放端口，部署时确认 TLS 信任关系和系统时间。Windows 以管理员身份运行 ClassPowerSetup.exe，教学软件可执行 ClassPowerSetup.exe /S 静默安装。在有还原卡的电脑上先进入保存模式。

原生 Wake-on-LAN 需要目标电脑固件和网卡支持。重启、关机和壁纸下发需要相应版本的客户端。整组操作包括被筛选隐藏的机位。首次部署建议先在测试机确认接入及更新流程。

## 维护者的自动推送

原仓库维护者可在独立工作副本内选用 `deploy/post-commit`。确认没有自定义 hooks 路径或已有同名钩子后，用 `install -m 755 deploy/post-commit .git/hooks/post-commit` 安装。每次在 main 提交时，钩子仅向 jarodlee/class-manager 的 main 普通推送。未提交的改动不会上传。推送失败时本地提交仍保留，请核对远端后重试。

## 微信内网页控制（可选）

在公众号保留原菜单与自动回复，新增全匹配关键词「电脑控制」，回复独立 HTTPS 控制页的完整链接。网页无需公众号消息推送，也不使用微信 OAuth。任何人都能打开申请页。管理员须通过其他可信渠道核对本人和本次申请编号，不能以申请人自填姓名作为身份依据。

- 在 WOL_CONFIG 目录放置 mobile.origin 文件，内容为独立 HTTPS 来源，例如 `https://control.example.org`，不带端口、路径或结尾斜杠。仅管理员可写。重启服务生效。移除该文件并重启可关闭网页模式。网页模式启用时同一监听器的消息回调停用，内网微信授权页只管理当前来源的浏览器。
- 更换域名后，浏览器必须重新申请。可将原 HTTPS 来源写入同目录的 mobile.previous，保留原入口的转发，重启后仅跳转原首页。旧域名不能访问控制接口，也不会传递原凭据或查询参数。
- 给手机版分配独立域名，使用可信反代或隧道，只将根路径和 /control 转到 127.0.0.1:5444。原样传递 Host 和 Origin，禁止缓存，在边缘强制 HTTPS 并由代理设置 X-Forwarded-Proto。可由 CDN 设置可信 CF-Connecting-IP 以便限制申请频率。不要转发管理端口。建议对申请接口增加边缘速率限制。
- 首次在本人手机上申请，在内网控制台「微信授权」页刷新，核对 8 位编号（24 小时有效），选择单台、一个分组或全部电脑，再分别勾选状态、开机、重启和关机。全部电脑包含学生电脑、教师电脑、未分组及以后新增的可用设备。手机上可切换分组，批量操作只针对当前选中的范围。审核成功后原页面自动刷新。授权凭据为 Secure、HttpOnly、SameSite=Strict 的浏览器 Cookie，数据库仅保存其摘要。自申请起最长 366 天有效，修改授权范围或权限不会延长有效期，清除浏览数据或换浏览器需重新申请。它不能识别微信账号，退出微信或取消关注不会自动撤销权限。管理员可随时撤销，用户也可以在页面底部主动解除绑定。
- 单台和整组电源操作均需在 60 秒内再次确认，服务端重新核对授权、任务和目标清单，提交后通过状态页核实结果。整组范围不受搜索框影响。此方式复用原有唤醒和客户端逻辑。

## 公众号加密消息回调（另一种可选方式）

启用消息推送前请核对平台提示。原公众号后台配置的菜单和自动回复可能失效。需要保留这些功能时请选择上面的网页模式。

在内网控制台的「微信授权」页管理权限。微信用户向服务号发送「申请授权 姓名」，管理员当面核对微信中收到的 8 位编号，再指定一个分组或单台电脑，并单独授予查询、开机、重启、关机权限。每次申请有效期 24 小时。分组授权随成员变化，单机授权跟随设备。授权修改、撤销、取消关注均会使待确认操作失效。未识别的消息返回 success。

- 先确认公众号没有正在使用的消息接收服务，并检查现有菜单和自动回复。如已有回调，请在原服务中进行消息分流，避免直接替换。此实现只处理加密 XML，不使用 AppSecret。
- 服务端配置为 WOL_CONFIG 目录下的 wechat.json（默认目录 /etc/wolpanel），仅 root 可写，wolpanel 组可读，权限 0640。三个字符串字段为 appid、token 和 encoding_aes_key。使用该公众号的 AppID、随机 32 位字母数字 Token 和微信安全模式的 43 位 EncodingAESKey。禁止把真实配置加入版本库。缺失或无效时入口返回 503。修改配置后下一次请求即生效。
- 只把 HTTPS 上的 /class-manager/wechat 精确反代至 127.0.0.1:5444 的同一路径。禁止缓存，保持原有查询参数和请求体，校准服务器时钟。不要映射内网面板或客户端端口。公众号消息配置选安全模式、XML。先完成 URL 校验，再用「机房帮助」核验被动回复和「申请授权」核验绑定。移除反代并移走配置即可停用接入。
- 指令示例有「我的权限」「电脑状态」「A1 状态」「开机 A1」「教师机重启」「学生电脑关机」「全部开机」。全部仅指获准范围，关闭及重启需要客户端。关机、重启、整组操作须在 60 秒内按提示确认，亦可回复「取消」。待处理清单变化时要重新发起。已提交只代表进入控制台队列。
- 授权和最近 500 条记录保存在服务的 StateDirectory 下的 wechat.sqlite，控制台显示最新 40 条。按公众号隔离用户，持久化使用 OpenID 与 AppID 的组合摘要。请限制本地备份访问。确认码只在进程内有效，重启会取消待确认操作。
