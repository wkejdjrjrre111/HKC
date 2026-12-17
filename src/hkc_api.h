// HKC 共享接口定义：exe / PagUI / 引擎核 / 扫描 三个模块共用
#pragma once
#include <windows.h>

#define HKC_APP_VER L"1.0.0"
#define HKC_DB_VER  L"1.0.0.1"

#define HKC_ENGINE_DLL L"HKC Protection Engine Core.dll"
#define HKC_SCAN_DLL   L"Malware Scan.dll"
#define HKC_UI_DLL     L"PagUI.dll"

// 引擎向界面窗口投递的告警消息
#define HKC_WM_ALERT (WM_APP + 101)

// 威胁分类
enum {
    HKC_KIND_NONE = 0,
    HKC_KIND_SILVERFOX = 1,  // 银狐木马
    HKC_KIND_TROJAN = 2,     // 木马病毒
    HKC_KIND_RANSOM = 3,     // 勒索病毒
    HKC_KIND_INFECTOR = 4,   // 文件感染型病毒
    HKC_KIND_WORM = 5,       // 蠕虫病毒
    HKC_KIND_DRIVER = 6,     // 风险驱动
    HKC_KIND_SITE = 7        // 可疑网站
};

typedef struct HKC_ALERT {
    int kind;
    unsigned long pid;
    wchar_t path[520];
    wchar_t extra[260];
} HKC_ALERT;

typedef struct HKC_ITEM {
    int kind;
    int level;              // 云端分级：-1 未查 / 0 安全 / 1 可疑 / 2 高风险 / 3 恶意
    wchar_t path[520];
    wchar_t name[128];
    wchar_t reason[260];
} HKC_ITEM;

typedef void (*HKC_SCAN_CB)(int stage, int percent, const HKC_ITEM* item, void* ud);

typedef struct HKC_HOST {
    int size;
    int  (*ProtectStatus)();
    const wchar_t* (*Version)(int which);   // 0 程序 / 1 病毒库
    int  (*WlCount)();
    const wchar_t* (*WlGet)(int i);
    int  (*WlAdd)(const wchar_t* path);
    int  (*WlRemove)(const wchar_t* path);
    int  (*BlCount)();
    const wchar_t* (*BlGet)(int i);
    int  (*BlRemove)(const wchar_t* path);
    int  (*SiteCount)();
    const wchar_t* (*SiteGet)(int i);
    int  (*SiteRemove)(const wchar_t* domain);
    int  (*HasAdmin)();
    int  (*Quarantine)(const wchar_t* path);
    int  (*BlockProcess)(unsigned long pid, const wchar_t* path);
    int  (*BlockDriver)(const wchar_t* path);
    int  (*BlockSite)(const wchar_t* domain);
    int  (*CheckUpdate)(wchar_t* out, int cap);
    int  (*UpdateApply)(wchar_t* out, int cap);   // 返回 1 病毒库已更新 / 2 已打开程序下载页 / 0 无需更新 / -1 失败
    int  (*CloudCheck)(const wchar_t* path);
    void (*Refresh)();
} HKC_HOST;
