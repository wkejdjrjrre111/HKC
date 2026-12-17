# HKC 电脑安全中心 · 源码

HKC 是一款 Windows 用户态安全防护工具，全部源码在此公开。

## 目录结构

- `src/main.cpp` — 主程序入口（HKC.exe），加载三个 DLL，全部就绪后才显示窗口
- `src/ui.cpp` — 界面模块（PagUI.dll）：主页、白名单/黑名单、权限设置、软件更新、高级选项、个性化、隔离区等
- `src/engine.cpp` — 核心防护引擎（HKC Protection Engine Core.dll）：实时防护、黑白名单、病毒库、云查杀、开机自启动、自动检查更新
- `src/scan.cpp` — 扫描模块（Malware Scan.dll）：快速查杀（引导扇区、系统进程、服务与驱动、系统关键位置）
- `src/hkc_api.h` — 四个模块共用的接口与数据结构
- `src/hkc_shared.h` — 引擎与界面共用的实现辅助
- `src/hkc_anim.h` — 增强细节动画（动画弹出效果）
- `src/app.ico` / `src/app.rc` — 应用图标资源
- `installer/HKC.wxs` — WiX 5 的 MSI 安装程序定义（许可协议、安装目录、安装进度、修复/卸载维护界面）
- `installer/license.rtf` — 安装向导中展示的许可协议
- `build.ps1` — 一键编译脚本（MinGW-w64 g++，三个 DLL + 一个 exe）

## 构建

需要 MinGW-w64（g++、windres）与 WiX 5（wix.exe）。

1. 按 `build.ps1` 中的路径调整编译器位置，运行 `build.ps1` 生成 `build/` 下的 `HKC.exe`、`PagUI.dll`、`HKC Protection Engine Core.dll`、`Malware Scan.dll`
2. 生成 MSI：在 `installer` 目录执行
   `wix.exe build .\HKC.wxs -ext WixToolset.UI.wixext -culture zh-CN -o ..\build\HKC-Setup-1.0.0.msi`

## 说明

- 所有程序均为 C++17 / Win32 编写，无第三方运行库依赖（静态链接）
- 不注入内核、不改系统文件；仅“拦截网站访问（写 hosts）”需要管理员权限
- 本源码按原样公开，仅用于学习与交流
