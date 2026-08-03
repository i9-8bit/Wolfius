# Wolfius
[English](README.md) / [русский](README.ru.md) / **简体中文**

Wolfius 是一个适用于 **Android 1.5+** 的本地 TLS 代理，可将 TLS 1.0 连接透明升级至现代 TLS 1.3。这能让老旧 Android 设备重新访问现代互联网。
* **更新 Telegram 频道**：[@AppDataApps](https://t.me/AppDataApps)
* 加入我们的 **[复古安卓群组](https://t.me/retroandroidgroup)**（Telegram）！
* Discord 社区：[Android Afterlife](https://discord.gg/2JqfEkQyck)

Wolfius 利用 wolfSSL 库在系统全局范围内为所有应用提供 TLS 1.3 访问，从而解决现代证书的兼容性问题。

<img src="img/logo.png" alt="为老旧 Android 提供现代 SSL 证书" width="301"/>

<img src="img/scr1.png" alt="截图" width="200"/> <img src="img/scr2.png" alt="截图" width="200"/> <img src="img/scr3.png" alt="截图" width="200"/> <img src="img/scr4.png" alt="截图" width="200"/> <img src="img/scr5.png" alt="截图" width="200"/>

> [!WARNING]  
> 本项目处于早期开发阶段，可能运行缓慢或不稳定。如有问题，请附上完整的 logcat 日志进行反馈。

> [!IMPORTANT]  
> 为了正确安装 CA 并确保 TLS 代理在系统全局范围内工作，建议获取 root 权限。但这不是必须的：即使没有 root 权限，您仍然可以在浏览器中使用 TLS 1.3。

> [!NOTE]  
> 本项目仅适用于 Android 1.5–4.4。

## 📥 下载
* [GitHub Releases](https://github.com/gohoski/Wolfius/releases)
* [Oldpods](http://2012rs.oldpods.cn/app.php?id=1575)
* [4PDA](https://4pda.to/forum/index.php?showtopic=1124459)
* [MyIntCountry](http://myintcountry.ru/index.php?board=android&action=display&num=2350)
* Telegram（见 README 顶部链接）

直接安装 APK 并按照屏幕提示操作即可。

## 根 CA 安装
有时，仅仅在系统中安装根 CA 是不够的——例如 Opera 浏览器有自己的可信证书存储。在这类应用中，请通过以下链接安装根证书：http://144.31.189.129/ca_cert.der

## 原理与动机
如今，绝大多数现代网站强制要求至少 TLS 1.2 或 1.3。这完全将老旧 Android 设备挡在了现代互联网之外，因为这些早期版本原生只支持 TLS 1.0。
虽然 TLS 1.2 支持在技术层面上存在于 Android 4.1–4.3 中，但它明确依赖于 Google 移动服务（GMS）。对于老旧的资源受限 CPU 而言，运行 GMS 后台服务会引入大量专有臃肿软件，导致设备运行极为缓慢。原生且不受管理的 TLS 1.2 支持直到 Android 5.0 Lollipop 才完全集成到 AOSP 中。

由此产生了向旧版 Android 中引入 TLS 1.2 的想法。然而，解决这个问题并不像替换系统旧版 OpenSSL 库那么简单。Android 对系统库有严格校验，即使绕过了这些校验，普通应用也不会自动知道如何使用更新后的库。另一种选择是手动修补每个应用以强制使用 TLS 1.2——这是一项不可能完成的任务，尤其是许多应用自带自己的 TLS 库或拒绝自定义证书颁发机构。修改 `core.jar` 和 `framework.jar` 等核心系统文件同样存在问题；这些文件因设备而异，意味着为某款手机制作的系统补丁可能会完全搞坏另一款。最终，这会导致大量不兼容问题。

然而，本项目不会做以上任何操作。Wolfius 通过在设备上充当本地、系统全局的 TLS 1.0 中间人（MITM）代理来避免所有这些冲突。当应用尝试连接现代网站时，Wolfius 在本地拦截流量。然后它与远程服务器建立全新的、安全的 TLS 1.3 连接，获取数据，并使用本地受信的根证书通过 TLS 1.0 将数据传回给应用。对于旧应用来说，连接看起来完全正常；对于现代互联网而言，该设备看起来就像一个安全、现代的客户端。这实现了无缝的、系统全局的兼容性，而无需修改任何一行应用或系统代码。

### 为什么是 Android 1.5？为什么是 TLS 1.3？
这种架构得益于 wolfSSL 库，它针对嵌入式系统和缺乏现代 C 库的环境进行了高度优化。由于其轻量级设计，它能够在 Android 1.5 上顺利编译，不会遇到 NDK 兼容性障碍。此外，对于某些网站来说，TLS 1.2 已经不够用了；通过利用 wolfSSL，Wolfius 完全跳过了老化的 TLS 1.2 标准，直接跃升至完整的 TLS 1.3 支持，为在这些安全标准问世之前很久就制造的硬件带来了现代加密性能。

### 为什么有这么多连接方式？
在 4.2 版本之前，Android 没有提供合适的接口来代理流量。根据设备不同，需要使用 iptables 重定向、HTTP 代理、PPTP VPN 或 VpnService。iptables 在 1.5–2.3 中的支持很大程度上取决于 ROM，HTTP 代理也是如此，这就是为什么实现了 PPTP VPN 连接方式。虽然 VpnService 是 Android 4.0+ 的官方 VPN API，不需要 root，但并非所有 Android 4.0–4.1 设备的制造商都提供了所需的 tun.ko 模块——因此这些设备需要使用 iptables 重定向。最佳方式会在应用设置过程中自动选择。

## 报告 Bug
**请在 [Issues](https://github.com/gohoski/Wolfius/issues) 标签页报告 Bug！** 请务必注明您遇到 Bug 时的 Android 版本、CPU 架构（ARMv5/v6/v7）以及连接方式。

## 构建
本项目在以下构建环境下开发。
* Android Studio 2.3.2 [`下载`](https://developer.android.com/studio/archive)
* SDK 25
* NDK r10e [`下载`](https://github.com/android/ndk/wiki/Unsupported-Downloads#r10e)

为使 PPTP VPN 和 VpnService 正常工作，请通过 git 对 lwip 目录应用 lwip.patch 补丁。

## 致谢
* 本项目广泛使用了开源的 [wolfSSL](https://www.wolfssl.com/products/wolfssl/) 库。没有这个库，本项目无法实现。
* [lwIP](https://www.nongnu.org/lwip/) TCP/IP 协议栈用于 PPTP VPN 和 VpnService 连接方式。

## 许可证
Wolfius 包含第三方软件：wolfSSL（基于 GNU GPLv3 许可）和 lwIP（基于 3-Clause BSD 许可）。

Wolfius 是自由软件：您可以在自由软件基金会发布的 GNU 通用公共许可证（GPLv3 或更高版本）的条款下重新分发和/或修改它。

本程序分发时希望它有用，但没有任何担保；甚至没有适销性或特定用途适用性的暗示担保。详情请参阅 [LICENSE](LICENSE)。

lwIP 项目的 3-Clause BSD 许可条款见 [LICENSE-lwIP](LICENSE-lwIP)。