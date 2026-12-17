// PagUI.dll —— HKC 主界面（GDI 自绘）与置顶告警弹窗
#include "hkc_api.h"
#include "hkc_shared.h"
#include "hkc_anim.h"

#include <commdlg.h>
#include <windowsx.h>
#include <shlobj.h>
#include <shellapi.h>
#include <string>
#include <vector>

using namespace hkc;

// ---------------- 引擎/扫描导出 ----------------
typedef int (*FnStatus)();
typedef const wchar_t* (*FnVer)(int);
typedef int (*FnCount)();
typedef const wchar_t* (*FnGet)(int);
typedef int (*FnAddW)(const wchar_t*);
typedef int (*FnRemove)(const wchar_t*);
typedef int (*FnQuar)(const wchar_t*);
typedef int (*FnBlockProc)(unsigned long, const wchar_t*);
typedef int (*FnBlockDriver)(const wchar_t*);
typedef int (*FnBlockSite)(const wchar_t*);
typedef int (*FnUpdate)(wchar_t*, int);
typedef int (*FnCloud)(const wchar_t*);
typedef int (*FnScanRun)(HKC_SCAN_CB, void*);

static HMODULE g_eng = NULL, g_scan = NULL;
static FnStatus E_Status = NULL;
static FnStatus E_Admin = NULL;
static FnVer E_Ver = NULL;
static FnCount E_WlCount = NULL, E_BlCount = NULL, E_SiteCount = NULL;
static FnGet E_WlGet = NULL, E_BlGet = NULL, E_SiteGet = NULL;
static FnAddW E_WlAdd = NULL;
static FnRemove E_WlRemove = NULL, E_BlRemove = NULL, E_SiteRemove = NULL;
static FnQuar E_Quar = NULL;
static FnBlockProc E_BlockProc = NULL;
static FnBlockDriver E_BlockDriver = NULL;
static FnBlockSite E_BlockSite = NULL;
static FnUpdate E_Update = NULL;
static FnUpdate E_Apply = NULL;
static FnCloud E_Cloud = NULL;

// ---------------- 颜色与度量 ----------------
// 配色跟着「个性化」走（跟随系统 / 黑色模式 / 白色模式），所以颜色放在变量里
static COLORREF g_cSidebar, g_cSidebar2, g_cContent, g_cCard, g_cBorder, g_cText, g_cSub, g_cAccent;
static COLORREF g_cGreen, g_cGreenBg, g_cRed, g_cRedBg, g_cAmber, g_cAmberBg, g_cRow, g_cHead;
static COLORREF g_cCheckBorder, g_cBoxBg, g_cGhostBg, g_cBarBg, g_cDelBorder, g_cToastBg, g_cToastTx;
static COLORREF g_cGray, g_cGrayBg;
#define CL_SIDEBAR   g_cSidebar
#define CL_SIDEBAR2  g_cSidebar2
#define CL_CONTENT   g_cContent
#define CL_CARD      g_cCard
#define CL_BORDER    g_cBorder
#define CL_TEXT      g_cText
#define CL_SUB       g_cSub
#define CL_ACCENT    g_cAccent
#define CL_GREEN     g_cGreen
#define CL_GREENBG   g_cGreenBg
#define CL_RED       g_cRed
#define CL_REDBG     g_cRedBg
#define CL_AMBER     g_cAmber
#define CL_AMBERBG   g_cAmberBg
#define CL_ROW       g_cRow
#define CL_HEAD      g_cHead
#define CL_CBORDER   g_cCheckBorder
#define CL_BOXBG     g_cBoxBg
#define CL_GHOSTBG   g_cGhostBg
#define CL_BARBG     g_cBarBg
#define CL_DELBORDER g_cDelBorder
#define CL_TOASTBG   g_cToastBg
#define CL_TOASTTX   g_cToastTx
#define CL_GRAY      g_cGray
#define CL_GRAYBG    g_cGrayBg

// ---------------- 设置项（高级选项 / 个性化） ----------------
struct Settings {
    int autoCheck;   // 自动检查新版本，默认开
    int autoStart;   // 开机自启动，默认关
    int theme;       // 0 跟随系统 1 黑色模式 2 白色模式
    int detail;      // 增强细节（结果图标动画），默认关
};
static Settings g_set = {1, 0, 0, 0};

static std::wstring SettingsFile() { return DataDir() + L"\\settings.txt"; }

static void LoadSettings() {
    std::vector<std::wstring> lines = ReadLines(SettingsFile());
    for (size_t i = 0; i < lines.size(); i++) {
        const std::wstring& l = lines[i];
        size_t e = l.find(L'=');
        if (e == std::wstring::npos) continue;
        std::wstring k = Lower(l.substr(0, e));
        int v = _wtoi(l.substr(e + 1).c_str());
        if (k == L"autocheck") g_set.autoCheck = v ? 1 : 0;
        else if (k == L"autostart") g_set.autoStart = v ? 1 : 0;
        else if (k == L"theme") g_set.theme = (v >= 0 && v <= 2) ? v : 0;
        else if (k == L"detail") g_set.detail = v ? 1 : 0;
    }
    // 开机自启动以注册表里的实际状态为准
    HKEY k;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0,
                      KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
        g_set.autoStart = (RegQueryValueExW(k, L"HKC", NULL, NULL, NULL, NULL) == ERROR_SUCCESS) ? 1 : 0;
        RegCloseKey(k);
    }
}

static void SaveSettings() {
    std::vector<std::wstring> lines;
    lines.push_back(L"# HKC 设置（自动生成，可手动编辑）");
    lines.push_back(std::wstring(L"autocheck=") + (g_set.autoCheck ? L"1" : L"0"));
    lines.push_back(std::wstring(L"autostart=") + (g_set.autoStart ? L"1" : L"0"));
    lines.push_back(std::wstring(L"theme=") + std::to_wstring(g_set.theme));
    lines.push_back(std::wstring(L"detail=") + (g_set.detail ? L"1" : L"0"));
    WriteLines(SettingsFile(), lines);
}

// 开机自启动：写当前用户的 Run 启动项（HKCU，不需要管理员权限）
static bool RegAutoStartSet(bool on) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0,
                        NULL, 0, KEY_SET_VALUE, NULL, &k, NULL) != ERROR_SUCCESS)
        return false;
    bool ok = false;
    if (on) {
        wchar_t exe[MAX_PATH] = {0};
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        std::wstring val = std::wstring(L"\"") + exe + L"\"";
        ok = RegSetValueExW(k, L"HKC", 0, REG_SZ, (const BYTE*)val.c_str(),
                            (DWORD)((val.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    } else {
        LONG r = RegDeleteValueW(k, L"HKC");
        ok = (r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND);
    }
    RegCloseKey(k);
    return ok;
}

// 系统当前是不是深色（Windows 设置 → 个性化 → 颜色 → 选择模式）
static bool SystemUsesDark() {
    HKEY k;
    bool dark = false;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      0, KEY_READ, &k) == ERROR_SUCCESS) {
        DWORD v = 1, sz = sizeof(v), t = 0;
        if (RegQueryValueExW(k, L"AppsUseLightTheme", NULL, &t, (BYTE*)&v, &sz) == ERROR_SUCCESS)
            dark = (v == 0);
        RegCloseKey(k);
    }
    return dark;
}

static void ApplyTheme() {
    bool dark = (g_set.theme == 1) || (g_set.theme == 0 && SystemUsesDark());
    if (!dark) {
        g_cSidebar = RGB(28, 33, 41);      g_cSidebar2 = RGB(38, 44, 54);
        g_cContent = RGB(244, 245, 247);   g_cCard = RGB(255, 255, 255);
        g_cBorder = RGB(228, 231, 236);    g_cText = RGB(30, 34, 42);
        g_cSub = RGB(124, 131, 143);       g_cAccent = RGB(40, 116, 240);
        g_cGreen = RGB(22, 158, 92);       g_cGreenBg = RGB(232, 248, 239);
        g_cRed = RGB(212, 56, 56);         g_cRedBg = RGB(253, 236, 236);
        g_cAmber = RGB(224, 142, 26);      g_cAmberBg = RGB(253, 243, 222);
        g_cRow = RGB(250, 251, 252);       g_cHead = RGB(238, 241, 245);
        g_cCheckBorder = RGB(198, 203, 212); g_cBoxBg = RGB(248, 249, 251);
        g_cGhostBg = RGB(243, 244, 247);   g_cBarBg = RGB(226, 230, 236);
        g_cDelBorder = RGB(224, 190, 190); g_cToastBg = RGB(38, 44, 54);
        g_cToastTx = RGB(236, 239, 244);   g_cGray = RGB(124, 131, 143);
        g_cGrayBg = RGB(236, 239, 243);
    } else {
        g_cSidebar = RGB(13, 17, 25);      g_cSidebar2 = RGB(32, 41, 56);
        g_cContent = RGB(16, 20, 28);      g_cCard = RGB(27, 33, 45);
        g_cBorder = RGB(48, 57, 72);       g_cText = RGB(232, 237, 244);
        g_cSub = RGB(150, 161, 178);       g_cAccent = RGB(66, 133, 244);
        g_cGreen = RGB(56, 196, 126);      g_cGreenBg = RGB(19, 52, 40);
        g_cRed = RGB(240, 96, 96);         g_cRedBg = RGB(66, 28, 32);
        g_cAmber = RGB(245, 176, 56);      g_cAmberBg = RGB(64, 48, 20);
        g_cRow = RGB(33, 40, 53);          g_cHead = RGB(40, 48, 62);
        g_cCheckBorder = RGB(96, 108, 126); g_cBoxBg = RGB(23, 29, 40);
        g_cGhostBg = RGB(44, 52, 67);      g_cBarBg = RGB(52, 62, 78);
        g_cDelBorder = RGB(120, 68, 72);   g_cToastBg = RGB(58, 66, 82);
        g_cToastTx = RGB(240, 243, 248);   g_cGray = RGB(150, 161, 178);
        g_cGrayBg = RGB(52, 62, 78);
    }
}

static int g_dpi = 96;
static int S(int v) { return MulDiv(v, g_dpi, 96); }

static HFONT g_fTitle = NULL, g_fH1 = NULL, g_fBody = NULL, g_fBold = NULL, g_fSmall = NULL, g_fBig = NULL;
static HBRUSH g_bgBrush = NULL;

// ---------------- 窗口与状态 ----------------
#define HKC_WM_SCAN_PROGRESS (WM_APP + 201)
#define HKC_WM_SCAN_ITEM     (WM_APP + 202)
#define HKC_WM_SCAN_DONE     (WM_APP + 203)
#define HKC_WM_CLOUD         (WM_APP + 204)
#define HKC_WM_UPDATE        (WM_APP + 205)
#define HKC_WM_UPDATE_APPLY  (WM_APP + 206)

static HWND g_hwnd = NULL;
static HINSTANCE g_inst = NULL;

struct Hit { int id; RECT r; };
static std::vector<Hit> g_hits;
static std::vector<Hit> g_popHits;

static int g_page = 0;              // 0 主页面 1 白名单 2 黑名单 3 权限设置 4 软件更新 5 查杀 6 高级选项 7 个性化
static int g_scanState = 0;         // 0 空闲 1 扫描中 2 安全 3 发现 4 已清理
static int g_percent = 0;
static int g_stage = 1;
static std::wstring g_toast;
static std::wstring g_updateText;
static int g_updateBusy = 0;
static int g_applyBusy = 0;
static int g_hasUpdate = 0;   // 上一次检查更新是否发现了新版本
static int g_updateState = 0; // 0 还没查过 1 已是最新（绿勾） 2 发现新版本（黄感叹号） 3 检查失败（灰感叹号）
static int g_updateSilent = 0; // 1 表示这次是开机后的后台自动检查，不跳页
static std::vector<HKC_ITEM> g_items;
static std::vector<bool> g_sel;
static int g_scanScroll = 0, g_wlScroll = 0, g_blScroll = 0;
static int g_cleaned = 0;

// ---------------- 增强细节：用系统自带的 Animation 组件（UIAnimation.dll）驱动图标动画 ----------------
static IUIAnimationManager* g_am = NULL;
static IUIAnimationTimer* g_at = NULL;
static IUIAnimationTransitionLibrary* g_tl = NULL;
static IUIAnimationVariable* g_av = NULL;
static IUIAnimationStoryboard* g_sb = NULL;
static bool g_animTried = false, g_animOk = false;
static double g_animVal = 1.0;     // 0→1，图标按它做弹出效果；没开动画时恒为 1
static bool g_animRunning = false;
static ULONGLONG g_animFallbackStart = 0;   // 万一 UIAnimation.dll 不可用，退回 WM_TIMER 自己算

struct AnimTimerSink : public IUIAnimationTimerUpdateHandler {
    LONG ref;
    AnimTimerSink() : ref(1) {}
    virtual ~AnimTimerSink() {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown) { *ppv = (IUnknown*)(IUIAnimationTimerUpdateHandler*)this; AddRef(); return S_OK; }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() { return (ULONG)InterlockedIncrement(&ref); }
    ULONG STDMETHODCALLTYPE Release() {
        LONG r = InterlockedDecrement(&ref);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT STDMETHODCALLTYPE OnUpdate(UI_ANIMATION_SECONDS timeNow, UI_ANIMATION_UPDATE_RESULT* result) {
        if (g_am) {
            UI_ANIMATION_UPDATE_RESULT ur = UI_ANIMATION_UPDATE_NO_CHANGE;
            g_am->Update(timeNow, &ur);
            if (g_av) {
                double v = 0.0;
                if (SUCCEEDED(g_av->GetValue(&v))) g_animVal = v;
            }
            if (g_animVal >= 1.0) g_animVal = 1.0;
            if (g_animVal < 0.0) g_animVal = 0.0;
            if (g_hwnd) InvalidateRect(g_hwnd, NULL, FALSE);
            UI_ANIMATION_MANAGER_STATUS st = UI_ANIMATION_MANAGER_IDLE;
            g_am->GetStatus(&st);
            if (st == UI_ANIMATION_MANAGER_IDLE) {
                if (g_at) g_at->Disable();
                g_animRunning = false;
                g_animVal = 1.0;
                if (g_hwnd) InvalidateRect(g_hwnd, NULL, FALSE);
            }
            if (result) *result = ur;
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetTimerClientEventHandler(IUnknown*) { return S_OK; }
    HRESULT STDMETHODCALLTYPE ClearTimerClientEventHandler() { return S_OK; }
};
static AnimTimerSink* g_sink = NULL;

static void AnimInit() {
    if (g_animTried) return;
    g_animTried = true;
    // 真正干活的是系统自带的 UIAnimation.dll（Windows Animation Manager）
    if (!LoadLibraryW(L"UIAnimation.dll")) return;
    IUIAnimationManager* am = NULL;
    if (FAILED(CoCreateInstance(kCLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER,
                                kIID_IUIAnimationManager, (void**)&am)) || !am) return;
    IUIAnimationTimer* at = NULL;
    if (FAILED(CoCreateInstance(kCLSID_UIAnimationTimer, NULL, CLSCTX_INPROC_SERVER,
                                kIID_IUIAnimationTimer, (void**)&at)) || !at) { am->Release(); return; }
    IUIAnimationTransitionLibrary* tl = NULL;
    if (FAILED(CoCreateInstance(kCLSID_UIAnimationTransitionLibrary, NULL, CLSCTX_INPROC_SERVER,
                                kIID_IUIAnimationTransitionLibrary, (void**)&tl)) || !tl) {
        at->Release(); am->Release(); return;
    }
    am->SetDefaultLongestAcceptableDelay(0.0);
    g_am = am; g_at = at; g_tl = tl;
    g_sink = new AnimTimerSink();
    if (FAILED(g_at->SetTimerUpdateHandler(g_sink, UI_ANIMATION_IDLE_BEHAVIOR_DISABLE))) {
        g_at->Release(); g_am->Release(); g_tl->Release();
        g_at = NULL; g_am = NULL; g_tl = NULL;
        g_sink->Release(); g_sink = NULL;
        return;
    }
    g_animOk = true;
}

static void StartIconAnim() {
    g_animVal = 0.0;
    g_animRunning = true;
    bool ok = false;
    if (g_animOk && g_am && g_at && g_tl && g_hwnd) {
        if (g_at->IsEnabled() == S_OK) g_at->Disable();
        if (g_sb) { g_sb->Abandon(); g_sb->Release(); g_sb = NULL; }
        if (g_av) { g_av->Release(); g_av = NULL; }
        double init = 0.0;
        IUIAnimationTransition* tr = NULL;
        UI_ANIMATION_SCHEDULING_RESULT sr = UI_ANIMATION_SCHEDULING_SUCCEEDED;
        if (SUCCEEDED(g_am->CreateAnimationVariable(init, &g_av)) && g_av &&
            SUCCEEDED(g_am->CreateStoryboard(&g_sb)) && g_sb &&
            SUCCEEDED(g_tl->CreateAccelerateDecelerateTransition(0.55, 1.0, 0.25, 0.30, &tr)) && tr) {
            g_sb->AddTransition(g_av, tr);
            tr->Release();
            g_sb->Schedule(0.0, &sr);
            g_at->Enable();
            ok = true;
        } else if (tr) {
            tr->Release();
        }
    }
    if (!ok) {
        // UIAnimation.dll 不可用时退回普通定时器，动画效果仍然在
        g_animFallbackStart = GetTickCount64();
        if (g_hwnd) SetTimer(g_hwnd, 1, 15, NULL);
    }
}

static const wchar_t* STAGE_NAME(int s) {
    switch (s) {
        case 1: return L"检查引导扇区";
        case 2: return L"检查系统进程";
        case 3: return L"检查服务与驱动";
        case 4: return L"检查系统关键位置";
        default: return L"准备中";
    }
}

// ---------------- 通用绘制 ----------------
static void Box(HDC dc, RECT r, COLORREF fill, int radius, COLORREF border, bool hasBorder) {
    HBRUSH b = CreateSolidBrush(fill);
    HPEN p = hasBorder ? CreatePen(PS_SOLID, 1, border) : (HPEN)GetStockObject(NULL_PEN);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, p);
    if (radius > 0) RoundRect(dc, r.left, r.top, r.right, r.bottom, radius * 2, radius * 2);
    else Rectangle(dc, r.left, r.top, r.right, r.bottom);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(b);
    if (hasBorder) DeleteObject(p);
}

static void Dot(HDC dc, int cx, int cy, int r, COLORREF c) {
    HBRUSH b = CreateSolidBrush(c);
    HGDIOBJ ob = SelectObject(dc, b);
    HPEN p = (HPEN)GetStockObject(NULL_PEN);
    HGDIOBJ op = SelectObject(dc, p);
    Ellipse(dc, cx - r, cy - r, cx + r, cy + r);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(b);
}

static void Txt(HDC dc, const std::wstring& s, RECT r, HFONT f, COLORREF c, UINT fmt) {
    SelectObject(dc, f);
    SetTextColor(dc, c);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, s.c_str(), (int)s.size(), &r, fmt);
}

static void Txt(HDC dc, const wchar_t* s, RECT r, HFONT f, COLORREF c, UINT fmt) {
    Txt(dc, std::wstring(s ? s : L""), r, f, c, fmt);
}

static void Hint(HDC dc, const std::wstring& s, RECT r, HFONT f, COLORREF c) {
    Txt(dc, s, r, f, c, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS | DT_VCENTER);
}

static void Button(HDC dc, RECT r, const wchar_t* label, COLORREF fill, COLORREF fg, int id) {
    Box(dc, r, fill, S(6), fill, false);
    Txt(dc, label, r, g_fBold, fg, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
    Hit h = {id, r};
    g_hits.push_back(h);
}

static void GhostButton(HDC dc, RECT r, const wchar_t* label, int id) {
    Box(dc, r, CL_CARD, S(6), CL_BORDER, true);
    Txt(dc, label, r, g_fBody, CL_TEXT, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
    Hit h = {id, r};
    g_hits.push_back(h);
}

static void Check(HDC dc, int x, int y, bool on, int id) {
    RECT b = {x, y, x + S(18), y + S(18)};
    if (on) {
        Box(dc, b, CL_ACCENT, S(4), CL_ACCENT, false);
        HPEN p = CreatePen(PS_SOLID, S(2), RGB(255, 255, 255));
        HGDIOBJ op = SelectObject(dc, p);
        MoveToEx(dc, x + S(4), y + S(9), NULL);
        LineTo(dc, x + S(8), y + S(13));
        LineTo(dc, x + S(14), y + S(5));
        SelectObject(dc, op);
        DeleteObject(p);
    } else {
        Box(dc, b, CL_CARD, S(4), CL_CBORDER, true);
    }
    Hit h = {id, b};
    g_hits.push_back(h);
}

static COLORREF KindColor(int kind) {
    switch (kind) {
        case HKC_KIND_SILVERFOX: return RGB(156, 76, 226);
        case HKC_KIND_TROJAN: return RGB(212, 84, 60);
        case HKC_KIND_RANSOM: return RGB(198, 40, 40);
        case HKC_KIND_INFECTOR: return RGB(196, 118, 18);
        case HKC_KIND_WORM: return RGB(24, 132, 156);
        case HKC_KIND_DRIVER: return RGB(196, 118, 18);
        case HKC_KIND_SITE: return RGB(96, 96, 160);
        default: return CL_SUB;
    }
}

// ---------------- 侧边栏 ----------------
static const wchar_t* NAV[7] = {L"主页面", L"白名单", L"黑名单", L"权限设置", L"软件更新", L"高级选项", L"个性化"};

static void DrawSidebar(HDC dc, int w, int h) {
    RECT sb = {0, 0, S(212), h};
    Box(dc, sb, CL_SIDEBAR, 0, CL_SIDEBAR, false);

    Txt(dc, L"HKC", RECT{S(28), S(26), S(140), S(62)}, g_fTitle, RGB(255, 255, 255), DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"电脑安全中心", RECT{S(28), S(62), S(190), S(84)}, g_fSmall, RGB(132, 142, 158), DT_LEFT | DT_SINGLELINE);

    for (int i = 0; i < 7; i++) {
        int y = S(108 + i * 46);
        RECT r = {S(14), y, S(198), y + S(40)};
        if (i == g_page) {
            Box(dc, r, CL_SIDEBAR2, S(6), CL_SIDEBAR2, false);
            RECT bar = {r.left, y + S(9), r.left + S(3), y + S(31)};
            Box(dc, bar, CL_ACCENT, 0, CL_ACCENT, false);
        }
        Txt(dc, NAV[i], RECT{r.left + S(22), y, r.right, y + S(40)}, i == g_page ? g_fBold : g_fBody,
            i == g_page ? RGB(255, 255, 255) : RGB(176, 184, 196), DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        // 软件更新发现有新版本时，在侧边栏这一项右边亮一个黄点
        if (i == 4 && g_hasUpdate) Dot(dc, S(180), y + S(20), S(4), RGB(245, 176, 56));
        Hit hit = {100 + i, r};
        g_hits.push_back(hit);
    }

    std::wstring app = E_Ver ? std::wstring(L"程序 ") + E_Ver(0) : L"";
    std::wstring db = E_Ver ? std::wstring(L"病毒库 ") + E_Ver(1) : L"";
    RECT ra = {S(28), h - S(74), S(200), h - S(54)};
    RECT rb = {S(28), h - S(52), S(200), h - S(32)};
    Txt(dc, app, ra, g_fSmall, RGB(120, 130, 146), DT_LEFT | DT_SINGLELINE);
    Txt(dc, db, rb, g_fSmall, RGB(120, 130, 146), DT_LEFT | DT_SINGLELINE);

    if (E_Status && !E_Status()) {
        Dot(dc, S(36), h - S(112), S(4), CL_RED);
        Txt(dc, L"防护未全部开启", RECT{S(48), h - S(122), S(200), h - S(102)}, g_fSmall,
            RGB(232, 120, 120), DT_LEFT | DT_SINGLELINE);
    } else {
        Dot(dc, S(36), h - S(112), S(4), CL_GREEN);
        Txt(dc, L"实时防护运行中", RECT{S(48), h - S(122), S(200), h - S(102)}, g_fSmall,
            RGB(120, 200, 152), DT_LEFT | DT_SINGLELINE);
    }
}

// ---------------- 主页面 ----------------
static void DrawHome(HDC dc, int x, int w) {
    bool ok = E_Status ? (E_Status() != 0) : false;
    std::wstring ver = E_Ver ? std::wstring(E_Ver(0)) : L"1.0.0";
    std::wstring dbv = E_Ver ? std::wstring(E_Ver(1)) : L"1.0.0.1";

    Txt(dc, L"主页面", RECT{x, S(34), x + S(400), S(70)}, g_fH1, CL_TEXT, DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"HKC 会持续监控进程、驱动与网站访问", RECT{x, S(70), x + S(600), S(92)}, g_fSmall, CL_SUB,
        DT_LEFT | DT_SINGLELINE);

    RECT card = {x, S(104), x + w, S(300)};
    Box(dc, card, CL_CARD, S(10), CL_BORDER, true);

    Dot(dc, x + S(66), S(200), S(34), ok ? CL_GREENBG : CL_REDBG);
    Dot(dc, x + S(66), S(200), S(22), ok ? CL_GREEN : CL_RED);

    Txt(dc, ok ? L"你的电脑很安全" : L"防护有问题",
        RECT{x + S(120), S(150), x + w - S(30), S(196)}, g_fH1, ok ? CL_TEXT : CL_RED,
        DT_LEFT | DT_SINGLELINE | DT_VCENTER);
    Txt(dc, ok ? L"三项实时防护全部在运行" : L"有防护项没能启动，建议以管理员身份重新打开",
        RECT{x + S(120), S(196), x + w - S(30), S(222)}, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"程序 " + ver + L"    病毒库 " + dbv,
        RECT{x + S(120), S(226), x + w - S(30), S(248)}, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);

    RECT b = {x + w - S(180), S(236), x + w - S(30), S(282)};
    GhostButton(dc, b, L"查看版本", 204);

    RECT scanBtn = {x, S(324), x + S(200), S(380)};
    Button(dc, scanBtn, L"快速查杀", CL_ACCENT, RGB(255, 255, 255), 200);

    RECT scanBtn2 = {x + S(216), S(324), x + S(416), S(380)};
    GhostButton(dc, scanBtn2, L"检查更新", 205);

    const wchar_t* rows[3] = {L"进程防护", L"驱动防护", L"网站防护"};
    const wchar_t* subs[3] = {L"每秒检查一次新启动的进程", L"每 3 秒检查一次已加载驱动", L"每 2.5 秒检查一次 DNS 访问记录"};
    for (int i = 0; i < 3; i++) {
        int y = S(404 + i * 62);
        RECT r = {x, y, x + w, y + S(50)};
        Box(dc, r, CL_CARD, S(8), CL_BORDER, true);
        Dot(dc, x + S(24), y + S(25), S(5), ok ? CL_GREEN : CL_RED);
        Txt(dc, rows[i], RECT{x + S(42), y + S(6), x + S(200), y + S(28)}, g_fBold, CL_TEXT,
            DT_LEFT | DT_SINGLELINE);
        Txt(dc, subs[i], RECT{x + S(42), y + S(26), x + w - S(120), y + S(46)}, g_fSmall, CL_SUB,
            DT_LEFT | DT_SINGLELINE);
        Txt(dc, ok ? L"运行中" : L"未运行", RECT{x + w - S(110), y, x + w - S(20), y + S(50)}, g_fSmall,
            ok ? CL_GREEN : CL_RED, DT_RIGHT | DT_SINGLELINE | DT_VCENTER);
    }
}

// ---------------- 名单页 ----------------
static void DrawList(HDC dc, int x, int w, bool whitelist) {
    int n = whitelist ? (E_WlCount ? E_WlCount() : 0) : (E_BlCount ? E_BlCount() : 0);
    Txt(dc, whitelist ? L"白名单" : L"黑名单", RECT{x, S(34), x + S(400), S(70)}, g_fH1, CL_TEXT,
        DT_LEFT | DT_SINGLELINE);
    Txt(dc, whitelist ? L"名单内的文件或文件夹不会被判定为病毒，也不会被拦截（可一次选多个文件）"
                      : L"名单内的文件与域名被禁止运行与访问",
        RECT{x, S(70), x + w, S(92)}, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);

    if (whitelist) {
        RECT b1 = {x + w - S(150), S(70), x + w, S(106)};
        GhostButton(dc, b1, L"添加文件", 204);
        RECT b2 = {x + w - S(310), S(70), x + w - S(160), S(106)};
        GhostButton(dc, b2, L"添加文件夹", 207);
    }

    RECT head = {x, S(120), x + w, S(156)};
    Box(dc, head, CL_HEAD, S(6), CL_HEAD, false);
    Txt(dc, whitelist ? L"文件路径" : L"被拦截的项目", RECT{head.left + S(16), head.top, x + w - S(120), head.bottom},
        g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
    Txt(dc, L"操作", RECT{x + w - S(110), head.top, x + w - S(16), head.bottom}, g_fSmall, CL_SUB,
        DT_RIGHT | DT_SINGLELINE | DT_VCENTER);

    int rowH = S(50);
    int visible = 8;
    int off = whitelist ? g_wlScroll : g_blScroll;
    if (n == 0) {
        Txt(dc, whitelist ? L"白名单是空的。大厂软件被误报时，可以把它加进来。"
                          : L"黑名单是空的。拦截病毒或网站后会自动出现在这里。",
            RECT{x, S(190), x + w, S(220)}, g_fBody, CL_SUB, DT_CENTER | DT_SINGLELINE);
        return;
    }
    for (int i = 0; i < visible && off + i < n; i++) {
        int idx = off + i;
        int y = S(164) + i * rowH;
        RECT r = {x, y, x + w, y + rowH - S(6)};
        Box(dc, r, CL_CARD, S(6), CL_BORDER, true);
        const wchar_t* s = whitelist ? (E_WlGet ? E_WlGet(idx) : L"") : (E_BlGet ? E_BlGet(idx) : L"");
        Hint(dc, std::wstring(s), RECT{r.left + S(16), r.top, r.right - S(120), r.bottom}, g_fBody, CL_TEXT);

        RECT del = {r.right - S(96), r.top + S(11), r.right - S(16), r.bottom - S(11)};
        Box(dc, del, CL_CARD, S(5), CL_DELBORDER, true);
        Txt(dc, whitelist ? L"删除" : L"移除", del, g_fSmall, CL_RED, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
        Hit h = {whitelist ? 300 + idx : 400 + idx, del};
        g_hits.push_back(h);
    }
    Txt(dc, L"共 " + std::to_wstring(n) + L" 项，滚轮可翻页",
        RECT{x, S(164) + visible * rowH + S(6), x + w, S(164) + visible * rowH + S(28)}, g_fSmall, CL_SUB,
        DT_LEFT | DT_SINGLELINE);
}

// ---------------- 权限设置 ----------------
static void DrawPerm(HDC dc, int x, int w) {
    Txt(dc, L"权限设置", RECT{x, S(34), x + S(400), S(70)}, g_fH1, CL_TEXT, DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"这一版是用户态防护，下面写清了它到底能做什么", RECT{x, S(70), x + w, S(92)}, g_fSmall,
        CL_SUB, DT_LEFT | DT_SINGLELINE);

    bool admin = E_Admin && E_Admin();
    struct Row { const wchar_t* k; std::wstring v; };
    std::vector<Row> rows;
    rows.push_back(Row{L"管理员权限", admin ? L"已获得（可写 hosts、可读引导扇区）" : L"未获得（写 hosts 与读引导扇区会失败）"});
    rows.push_back(Row{L"防护方式", L"用户态实时监控：进程 1 秒 / 驱动 3 秒 / DNS 记录 2.5 秒"});
    rows.push_back(Row{L"拦截动作", L"结束后台进程、停止风险驱动服务、hosts 屏蔽可疑域名"});
    rows.push_back(Row{L"快速查杀范围", L"引导扇区、系统进程、服务与驱动、启动项与临时目录"});
    rows.push_back(Row{L"数据目录", DataDir()});

    int y = S(112);
    for (size_t i = 0; i < rows.size(); i++) {
        RECT r = {x, y, x + w, y + S(56)};
        Box(dc, r, CL_CARD, S(8), CL_BORDER, true);
        Txt(dc, rows[i].k, RECT{r.left + S(18), r.top, r.left + S(180), r.bottom}, g_fBold, CL_TEXT,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        Hint(dc, rows[i].v, RECT{r.left + S(190), r.top, r.right - S(18), r.bottom}, g_fBody,
             i == 0 && !admin ? CL_RED : CL_TEXT);
        y += S(64);
    }

    if (!admin) {
        RECT b = {x, y + S(6), x + S(190), y + S(50)};
        Button(dc, b, L"以管理员身份重启", CL_ACCENT, RGB(255, 255, 255), 206);
        Txt(dc, L"重启后会弹出系统 UAC 确认框", RECT{x + S(206), y + S(6), x + w, y + S(50)}, g_fSmall,
            CL_SUB, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
    }

    Txt(dc, L"说明：HKC 不会在内核里拦截，也不修改系统文件。病毒进程启动后最多 1 秒被发现并结束；"
             L"驱动会被停止服务；可疑域名会被写进 hosts。这些动作都需要管理员权限才能完整生效。",
        RECT{x, y + S(70), x + w, y + S(140)}, g_fBody, CL_SUB, DT_LEFT | DT_WORDBREAK);
}

// ---------------- 软件更新 ----------------
// 检查更新结果图标：state 1 绿色勾（已是最新）/ 2 黄色感叹号（发现新版本）/ 3 灰色感叹号（检查失败）
// t 是 0→1 的动画进度，开了「增强细节」时由 UIAnimation.dll 驱动，弹出时带一点回弹
static void DrawResultIcon(HDC dc, int cx, int cy, int radius, int state, double t) {
    double s = 1.0;
    if (t < 1.0) {
        const double c1 = 1.70158, c3 = c1 + 1.0;
        double u = t - 1.0;
        s = 1.0 + c3 * u * u * u + c1 * u * u;
    }
    if (s < 0.02) s = 0.02;
    int halo = (int)(radius * 1.36 * s);
    int r = (int)(radius * s);
    if (halo < 2) return;
    COLORREF fill, ring;
    if (state == 1) { fill = CL_GREEN; ring = CL_GREENBG; }
    else if (state == 2) { fill = CL_AMBER; ring = CL_AMBERBG; }
    else { fill = CL_GRAY; ring = CL_GRAYBG; }
    Dot(dc, cx, cy, halo, ring);
    Dot(dc, cx, cy, r, fill);
    if (r < 3) return;
    if (state == 1) {
        int penW = (int)(r * 0.22);
        if (penW < 2) penW = 2;
        HPEN p = CreatePen(PS_SOLID, penW, RGB(255, 255, 255));
        HGDIOBJ op = SelectObject(dc, p);
        MoveToEx(dc, cx + (int)(-0.42 * r), cy + (int)(0.02 * r), NULL);
        LineTo(dc, cx + (int)(-0.10 * r), cy + (int)(0.34 * r));
        LineTo(dc, cx + (int)(0.46 * r), cy + (int)(-0.30 * r));
        SelectObject(dc, op);
        DeleteObject(p);
    } else {
        int bw = (int)(r * 0.24);
        if (bw < 3) bw = 3;
        RECT bar = {cx - bw / 2, cy - (int)(0.48 * r), cx - bw / 2 + bw, cy + (int)(0.10 * r)};
        Box(dc, bar, RGB(255, 255, 255), bw / 2, RGB(255, 255, 255), false);
        Dot(dc, cx, cy + (int)(0.40 * r), bw / 2 + 1, RGB(255, 255, 255));
    }
}

static void DrawUpdate(HDC dc, int x, int w) {
    Txt(dc, L"软件更新", RECT{x, S(34), x + S(400), S(70)}, g_fH1, CL_TEXT, DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"更新源：GitHub 仓库 hkc-update（镜像加速，与安心查杀同一套原理）", RECT{x, S(70), x + w, S(92)}, g_fSmall, CL_SUB,
        DT_LEFT | DT_SINGLELINE);

    for (int i = 0; i < 2; i++) {
        int y = S(112 + i * 76);
        RECT r = {x, y, x + w, y + S(66)};
        Box(dc, r, CL_CARD, S(8), CL_BORDER, true);
        Txt(dc, i == 0 ? L"程序版本" : L"病毒库版本", RECT{r.left + S(18), r.top, r.left + S(200), r.bottom},
            g_fBold, CL_TEXT, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        std::wstring v = E_Ver ? E_Ver(i == 0 ? 0 : 1) : L"";
        Txt(dc, v, RECT{r.left + S(200), r.top, r.right - S(18), r.bottom}, g_fBody, CL_SUB,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER);
    }

    RECT b = {x, S(276), x + S(170), S(320)};
    Button(dc, b, g_updateBusy ? L"正在检查…" : L"检查更新", CL_ACCENT, RGB(255, 255, 255), 205);

    if (g_hasUpdate) {
        RECT u = {x + S(186), S(276), x + S(356), S(320)};
        Button(dc, u, g_applyBusy ? L"正在更新…" : L"立即更新", RGB(15, 143, 96), RGB(255, 255, 255), 209);
    }

    RECT box = {x, S(340), x + w, S(500)};
    Box(dc, box, CL_CARD, S(8), CL_BORDER, true);

    int state = (g_updateBusy || g_applyBusy) ? 0 : g_updateState;
    RECT textRc = {box.left + S(20), box.top + S(22), box.right - S(20), box.bottom - S(20)};
    if (state >= 1) {
        int cx = box.left + S(64);
        int cy = (box.top + box.bottom) / 2;
        DrawResultIcon(dc, cx, cy, S(27), state, g_set.detail ? g_animVal : 1.0);
        textRc.left = box.left + S(116);
        textRc.top = box.top + S(30);
    }
    if (g_updateText.empty())
        Txt(dc, L"点击「检查更新」查询病毒库与程序的新版本。", textRc, g_fBody, CL_SUB, DT_LEFT | DT_WORDBREAK);
    else
        Txt(dc, g_updateText, textRc, g_fBody, CL_TEXT, DT_LEFT | DT_WORDBREAK);

    Txt(dc, L"云查杀：扫描结果会按文件 SHA-256 到云端库核对，命中会标出云端分级。",
        RECT{x, S(514), x + w, S(538)}, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);
    if (g_set.detail)
        Txt(dc, L"增强细节已开启：结果图标的出现动画由系统自带的 Animation 组件（UIAnimation.dll）驱动。",
            RECT{x, S(540), x + w, S(562)}, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);
}

// ---------------- 高级选项 ----------------
static void DrawAdvanced(HDC dc, int x, int w) {
    Txt(dc, L"高级选项", RECT{x, S(34), x + S(400), S(70)}, g_fH1, CL_TEXT, DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"启动与更新相关的开关，设置保存在 data\\settings.txt", RECT{x, S(70), x + w, S(92)}, g_fSmall, CL_SUB,
        DT_LEFT | DT_SINGLELINE);

    struct Opt { const wchar_t* title; const wchar_t* desc; int on; int id; };
    Opt opts[2] = {
        {L"自动检查新版本",
         L"每次打开 HKC 时自动检查程序与病毒库有没有新版本；发现新版本会在侧边栏「软件更新」亮一个黄点（默认勾选）",
         g_set.autoCheck, 800},
        {L"开机自启动",
         L"登录 Windows 后自动启动 HKC，实时防护跟着开机一起开启；写入当前用户的启动项，不需要管理员权限（默认不勾选）",
         g_set.autoStart, 801},
    };
    for (int i = 0; i < 2; i++) {
        int y = S(116 + i * 104);
        RECT r = {x, y, x + w, y + S(88)};
        Box(dc, r, CL_CARD, S(8), CL_BORDER, true);
        Check(dc, r.left + S(22), r.top + S(20), opts[i].on != 0, opts[i].id);
        Txt(dc, opts[i].title, RECT{r.left + S(56), r.top + S(12), r.right - S(20), r.top + S(38)}, g_fBold, CL_TEXT,
            DT_LEFT | DT_SINGLELINE);
        Txt(dc, opts[i].desc, RECT{r.left + S(56), r.top + S(40), r.right - S(20), r.bottom - S(8)}, g_fSmall, CL_SUB,
            DT_LEFT | DT_WORDBREAK);
        Hit h = {opts[i].id, r};
        g_hits.push_back(h);
    }

    RECT tip = {x, S(336), x + w, S(430)};
    Box(dc, tip, CL_ROW, S(8), CL_BORDER, true);
    Txt(dc, L"说明：勾选或取消立即生效并写入设置文件。开机自启动是在当前用户的启动项里写入一条名为 HKC 的值，"
             L"指向 HKC.exe；取消勾选时会把这条值删掉。",
        RECT{tip.left + S(18), tip.top + S(16), tip.right - S(18), tip.bottom - S(14)}, g_fSmall, CL_SUB,
        DT_LEFT | DT_WORDBREAK);
}

// ---------------- 个性化 ----------------
static void Radio(HDC dc, int cx, int cy, int r, bool on, int id) {
    HBRUSH br = CreateSolidBrush(CL_CARD);
    HPEN pen = CreatePen(PS_SOLID, on ? S(2) : 1, on ? CL_ACCENT : CL_CBORDER);
    HGDIOBJ ob = SelectObject(dc, br), op = SelectObject(dc, pen);
    Ellipse(dc, cx - r, cy - r, cx + r, cy + r);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(br);
    DeleteObject(pen);
    if (on) Dot(dc, cx, cy, r / 2, CL_ACCENT);
    Hit h = {id, RECT{cx - r - S(6), cy - r - S(6), cx + r + S(6), cy + r + S(6)}};
    g_hits.push_back(h);
}

static void DrawPersonalize(HDC dc, int x, int w) {
    Txt(dc, L"个性化", RECT{x, S(34), x + S(400), S(70)}, g_fH1, CL_TEXT, DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"调整页面颜色和细节效果，点一下立刻生效", RECT{x, S(70), x + w, S(92)}, g_fSmall, CL_SUB,
        DT_LEFT | DT_SINGLELINE);

    Txt(dc, L"页面颜色", RECT{x, S(104), x + S(300), S(126)}, g_fBold, CL_TEXT, DT_LEFT | DT_SINGLELINE);

    struct ThemeOpt { const wchar_t* name; const wchar_t* desc; int id; };
    ThemeOpt to[3] = {
        {L"跟随系统", L"跟着 Windows 的浅色 / 深色设置自动切换", 810},
        {L"黑色模式", L"深色背景，晚上看着不刺眼", 811},
        {L"白色模式", L"浅色背景，白天看着清爽", 812},
    };
    for (int i = 0; i < 3; i++) {
        int y = S(132 + i * 56);
        RECT r = {x, y, x + w, y + S(48)};
        bool sel = (g_set.theme == i);
        Box(dc, r, sel ? CL_ROW : CL_CARD, S(8), sel ? CL_ACCENT : CL_BORDER, sel);
        Radio(dc, r.left + S(28), (r.top + r.bottom) / 2, S(8), sel, to[i].id);
        Txt(dc, to[i].name, RECT{r.left + S(52), r.top, r.left + S(180), r.bottom}, g_fBold, CL_TEXT,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        Txt(dc, to[i].desc, RECT{r.left + S(180), r.top, r.right - S(20), r.bottom}, g_fSmall, CL_SUB,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        Hit h = {to[i].id, r};
        g_hits.push_back(h);
    }

    Txt(dc, L"细节效果", RECT{x, S(316), x + S(300), S(338)}, g_fBold, CL_TEXT, DT_LEFT | DT_SINGLELINE);

    RECT d = {x, S(344), x + w, S(436)};
    Box(dc, d, CL_CARD, S(8), CL_BORDER, true);
    Check(dc, d.left + S(22), d.top + S(20), g_set.detail != 0, 813);
    Txt(dc, L"增强细节", RECT{d.left + S(56), d.top + S(12), d.right - S(20), d.top + S(38)}, g_fBold, CL_TEXT,
        DT_LEFT | DT_SINGLELINE);
    Txt(dc, L"打开后，检查更新的结果图标（绿勾 / 黄感叹号）会借助系统自带的 Animation 组件（UIAnimation.dll）带动画弹出，界面细节更顺滑。",
        RECT{d.left + S(56), d.top + S(40), d.right - S(20), d.bottom - S(10)}, g_fSmall, CL_SUB, DT_LEFT | DT_WORDBREAK);
    Hit hd = {813, d};
    g_hits.push_back(hd);
}

// ---------------- 查杀页 ----------------
static void DrawScan(HDC dc, int x, int w) {
    Txt(dc, L"快速查杀", RECT{x, S(34), x + S(400), S(70)}, g_fH1, CL_TEXT, DT_LEFT | DT_SINGLELINE);

    if (g_scanState == 1) {
        Txt(dc, STAGE_NAME(g_stage), RECT{x, S(84), x + w, S(112)}, g_fBody, CL_TEXT, DT_LEFT | DT_SINGLELINE);
        Txt(dc, std::to_wstring(g_percent) + L"%", RECT{x, S(84), x + w, S(112)}, g_fBold, CL_ACCENT,
            DT_RIGHT | DT_SINGLELINE);

        RECT bar = {x, S(122), x + w, S(132)};
        Box(dc, bar, CL_BARBG, S(5), CL_BARBG, false);
        int fw = (w * g_percent) / 100;
        if (fw > S(8)) {
            RECT fill = {x, S(122), x + fw, S(132)};
            Box(dc, fill, CL_ACCENT, S(5), CL_ACCENT, false);
        }
        RECT tip = {x, S(170), x + w, S(200)};
        Txt(dc, L"正在检查：引导扇区 → 系统进程 → 服务与驱动 → 系统关键位置",
            tip, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);
        return;
    }

    if (g_scanState == 2) {
        Dot(dc, x + w / 2, S(250), S(46), CL_GREENBG);
        Dot(dc, x + w / 2, S(250), S(32), CL_GREEN);
        Txt(dc, L"好消息，你的电脑很安全", RECT{x, S(314), x + w, S(356)}, g_fH1, CL_GREEN,
            DT_CENTER | DT_SINGLELINE);
        Txt(dc, L"四个关键位置都没有发现威胁", RECT{x, S(360), x + w, S(384)}, g_fSmall, CL_SUB,
            DT_CENTER | DT_SINGLELINE);
        RECT b = {x + w - S(130), S(600), x + w, S(644)};
        Button(dc, b, L"完成", CL_ACCENT, RGB(255, 255, 255), 203);
        return;
    }

    if (g_scanState == 4) {
        Dot(dc, x + w / 2, S(250), S(46), CL_GREENBG);
        Dot(dc, x + w / 2, S(250), S(32), CL_GREEN);
        Txt(dc, L"已清理 " + std::to_wstring(g_cleaned) + L" 项", RECT{x, S(314), x + w, S(356)}, g_fH1,
            CL_TEXT, DT_CENTER | DT_SINGLELINE);
        Txt(dc, L"被清理的文件已移入隔离区，需要时可以从隔离目录取回",
            RECT{x, S(360), x + w, S(384)}, g_fSmall, CL_SUB, DT_CENTER | DT_SINGLELINE);
        RECT b = {x + w - S(130), S(600), x + w, S(644)};
        Button(dc, b, L"完成", CL_ACCENT, RGB(255, 255, 255), 203);
        return;
    }

    // 发现病毒
    int n = (int)g_items.size();
    int cnt[8] = {0};
    for (int i = 0; i < n; i++) {
        int k = g_items[i].kind;
        if (k >= 1 && k <= 7) cnt[k]++;
    }
    Txt(dc, L"发现病毒", RECT{x, S(78), x + S(300), S(112)}, g_fH1, CL_RED, DT_LEFT | DT_SINGLELINE);

    std::wstring summary = L"共 " + std::to_wstring(n) + L" 项";
    const int kinds[5] = {HKC_KIND_SILVERFOX, HKC_KIND_TROJAN, HKC_KIND_RANSOM, HKC_KIND_INFECTOR, HKC_KIND_WORM};
    for (int i = 0; i < 5; i++) {
        if (cnt[kinds[i]] > 0)
            summary += std::wstring(L"  ·  ") + KindName(kinds[i]) + L" " + std::to_wstring(cnt[kinds[i]]);
    }
    if (cnt[HKC_KIND_DRIVER] > 0) summary += std::wstring(L"  ·  风险驱动 ") + std::to_wstring(cnt[HKC_KIND_DRIVER]);
    Txt(dc, summary, RECT{x, S(112), x + w - S(160), S(134)}, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);

    // 顶部正中的清理按钮
    RECT clean = {x + w / 2 - S(52), S(76), x + w / 2 + S(52), S(116)};
    Button(dc, clean, L"清理", CL_ACCENT, RGB(255, 255, 255), 201);

    RECT back = {x, S(600), x + S(112), S(644)};
    GhostButton(dc, back, L"返回", 202);

    int rowH = S(46);
    int visible = 7;
    if (g_scanScroll > n - visible) g_scanScroll = n > visible ? n - visible : 0;
    if (g_scanScroll < 0) g_scanScroll = 0;

    for (int i = 0; i < visible && g_scanScroll + i < n; i++) {
        int idx = g_scanScroll + i;
        int y = S(160) + i * rowH;
        RECT r = {x, y, x + w, y + rowH - S(6)};
        Box(dc, r, CL_CARD, S(6), CL_BORDER, true);

        bool sel = idx < (int)g_sel.size() ? g_sel[idx] : true;
        Check(dc, r.left + S(14), r.top + S(11), sel, 600 + idx);

        RECT pill = {r.left + S(46), r.top + S(12), r.left + S(46) + S(96), r.top + S(34)};
        Box(dc, pill, KindColor(g_items[idx].kind), S(4), KindColor(g_items[idx].kind), false);
        Txt(dc, KindName(g_items[idx].kind), pill, g_fSmall, RGB(255, 255, 255),
            DT_CENTER | DT_SINGLELINE | DT_VCENTER);

        std::wstring name = g_items[idx].name;
        std::wstring cloud;
        if (g_items[idx].level == 1) cloud = L"云端：可疑";
        else if (g_items[idx].level == 2) cloud = L"云端：高风险";
        else if (g_items[idx].level == 3) cloud = L"云端：恶意";

        Hint(dc, name, RECT{r.left + S(156), r.top, r.right - S(210), r.top + S(28)}, g_fBody, CL_TEXT);
        Hint(dc, g_items[idx].path, RECT{r.left + S(156), r.top + S(24), r.right - S(210), r.bottom},
             g_fSmall, CL_SUB);

        if (!cloud.empty())
            Txt(dc, cloud, RECT{r.right - S(200), r.top, r.right - S(14), r.top + S(28)}, g_fSmall,
                CL_RED, DT_RIGHT | DT_SINGLELINE);
        else
            Txt(dc, g_items[idx].reason, RECT{r.right - S(200), r.top, r.right - S(14), r.top + S(28)},
                g_fSmall, CL_SUB, DT_RIGHT | DT_SINGLELINE);
    }

    Txt(dc, L"已勾选 " + std::to_wstring(n) + L" 项，滚轮可翻页。清理会把文件移到隔离区。",
        RECT{x, S(160) + visible * rowH + S(4), x + w, S(160) + visible * rowH + S(26)}, g_fSmall, CL_SUB,
        DT_LEFT | DT_SINGLELINE);
}

// ---------------- 主窗口绘制 ----------------
static void DrawAll(HDC dc, int W, int H) {
    g_hits.clear();
    ApplyTheme();

    RECT all = {0, 0, W, H};
    Box(dc, all, CL_CONTENT, 0, CL_CONTENT, false);

    DrawSidebar(dc, W, H);

    int x = S(244);
    int w = W - x - S(36);

    if (g_page == 8) DrawScan(dc, x, w);
    else if (g_page == 5) DrawAdvanced(dc, x, w);
    else if (g_page == 6) DrawPersonalize(dc, x, w);
    else if (g_page == 0) DrawHome(dc, x, w);
    else if (g_page == 1) DrawList(dc, x, w, true);
    else if (g_page == 2) DrawList(dc, x, w, false);
    else if (g_page == 3) DrawPerm(dc, x, w);
    else DrawUpdate(dc, x, w);

    if (!g_toast.empty()) {
        RECT t = {x, H - S(58), x + S(520), H - S(20)};
        Box(dc, t, CL_TOASTBG, S(6), CL_TOASTBG, false);
        Hint(dc, g_toast, RECT{t.left + S(16), t.top, t.right - S(46), t.bottom}, g_fSmall,
             CL_TOASTTX);
        RECT cl = {t.right - S(40), t.top + S(4), t.right - S(10), t.bottom - S(4)};
        Txt(dc, L"×", cl, g_fBody, CL_SUB, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
        Hit ch = {208, cl};
        g_hits.push_back(ch);
    }
}

// ---------------- 告警弹窗 ----------------
#define HKC_POP_CLASS L"HKCAlertPopup"

struct Popup {
    HWND hwnd;
    HKC_ALERT* alert;
};

static std::vector<Popup*> g_popups;

static void PopupTexts(Popup* p, const wchar_t** title, const wchar_t** sub, const wchar_t** b1, const wchar_t** b2) {
    switch (p->alert->kind) {
        case HKC_KIND_SITE:
            *title = L"有可疑的访问，建议拦截";
            *sub = L"这个域名命中了可疑网站特征";
            *b1 = L"允许访问";
            *b2 = L"拦截";
            break;
        case HKC_KIND_DRIVER:
            *title = L"发现风险驱动，建议清除";
            *sub = L"驱动没有有效数字签名，加载后可以绕过防护";
            *b1 = L"继续运行";
            *b2 = L"拦截";
            break;
        default:
            *title = L"发现病毒，建议清除";
            *sub = L"文件特征命中了病毒库";
            *b1 = L"继续运行";
            *b2 = L"拦截";
            break;
    }
}

static void DrawPopup(HDC dc, Popup* p, int W, int H) {
    g_popHits.clear();
    ApplyTheme();
    const wchar_t* title = NULL;
    const wchar_t* sub = NULL;
    const wchar_t* b1 = NULL;
    const wchar_t* b2 = NULL;
    PopupTexts(p, &title, &sub, &b1, &b2);
    int kind = p->alert->kind;
    COLORREF accent = KindColor(kind);

    RECT all = {0, 0, W, H};
    Box(dc, all, CL_CARD, 0, CL_CARD, false);

    RECT top = {0, 0, W, S(52)};
    Box(dc, top, accent, 0, accent, false);
    Txt(dc, KindName(kind), RECT{S(20), 0, W - S(20), S(52)}, g_fBold, RGB(255, 255, 255),
        DT_LEFT | DT_SINGLELINE | DT_VCENTER);

    Txt(dc, title, RECT{S(22), S(68), W - S(22), S(102)}, g_fH1, CL_TEXT, DT_LEFT | DT_SINGLELINE);
    Txt(dc, sub, RECT{S(22), S(104), W - S(22), S(126)}, g_fSmall, CL_SUB, DT_LEFT | DT_SINGLELINE);

    std::wstring path = p->alert->path;
    RECT box = {S(22), S(136), W - S(22), S(206)};
    Box(dc, box, CL_BOXBG, S(6), CL_BORDER, true);
    Txt(dc, path, RECT{box.left + S(12), box.top + S(8), box.right - S(12), box.bottom - S(8)}, g_fSmall,
        CL_TEXT, DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS);

    if (p->alert->extra[0])
        Txt(dc, p->alert->extra, RECT{S(22), S(212), W - S(22), S(234)}, g_fSmall, CL_SUB,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

    RECT r1 = {S(22), H - S(62), S(22) + S(150), H - S(20)};
    Box(dc, r1, CL_GHOSTBG, S(6), CL_BORDER, true);
    Txt(dc, b1, r1, g_fBody, CL_TEXT, DT_CENTER | DT_SINGLELINE | DT_VCENTER);
    Hit h1 = {700, r1};
    g_popHits.push_back(h1);

    RECT r2 = {W - S(22) - S(150), H - S(62), W - S(22), H - S(20)};
    Box(dc, r2, accent, S(6), accent, false);
    Txt(dc, b2, r2, g_fBold, RGB(255, 255, 255), DT_CENTER | DT_SINGLELINE | DT_VCENTER);
    Hit h2 = {701, r2};
    g_popHits.push_back(h2);
}

static void ClosePopup(Popup* p) {
    if (!p) return;
    EnableWindow(g_hwnd, TRUE);
    DestroyWindow(p->hwnd);
}

static LRESULT CALLBACK PopupProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Popup* p = (Popup*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
        case WM_CREATE: {
            CREATESTRUCTW* cs = (CREATESTRUCTW*)lp;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            HDC mem = CreateCompatibleDC(dc);
            HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
            HGDIOBJ old = SelectObject(mem, bmp);
            DrawPopup(mem, p, rc.right, rc.bottom);
            BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN: {
            if (!p) return 0;
            POINT pt = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            for (size_t i = 0; i < g_popHits.size(); i++) {
                if (!PtInRect(&g_popHits[i].r, pt)) continue;
                if (g_popHits[i].id == 701) {
                    // 拦截
                    if (p->alert->kind == HKC_KIND_SITE) {
                        int r = E_BlockSite ? E_BlockSite(p->alert->path) : 0;
                        g_toast = r ? std::wstring(L"已拦截并屏蔽：") + p->alert->path
                                    : std::wstring(L"已加入网站黑名单，但写 hosts 需要管理员权限：") + p->alert->path;
                    } else if (p->alert->kind == HKC_KIND_DRIVER) {
                        E_BlockDriver(p->alert->path);
                        g_toast = std::wstring(L"已停止并加入黑名单：") + p->alert->path;
                    } else {
                        int killed = E_BlockProc ? E_BlockProc(p->alert->pid, p->alert->path) : 0;
                        g_toast = std::wstring(killed ? L"已结束进程并加入黑名单：" : L"进程已退出，已加入黑名单：") +
                                  p->alert->path;
                    }
                } else {
                    g_toast = std::wstring(L"已允许继续运行：") + p->alert->path;
                }
                InvalidateRect(g_hwnd, NULL, FALSE);
                ClosePopup(p);
                return 0;
            }
            return 0;
        }
        case WM_CLOSE:
            if (p) {
                g_toast = std::wstring(L"已忽略本次提示：") + p->alert->path;
                InvalidateRect(g_hwnd, NULL, FALSE);
                ClosePopup(p);
            }
            return 0;
        case WM_DESTROY: {
            if (p) {
                HKC_ALERT* a = p->alert;
                for (size_t i = 0; i < g_popups.size(); i++) {
                    if (g_popups[i] == p) { g_popups.erase(g_popups.begin() + i); break; }
                }
                delete a;
                delete p;
            }
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void ShowAlert(HKC_ALERT* a) {
    if (!a) return;
    if (g_popups.size() >= 3) {   // 同时最多三个，避免刷屏
        g_toast = std::wstring(L"又发现一个：") + a->path + L"（已记入日志，可在黑名单查看）";
        InvalidateRect(g_hwnd, NULL, FALSE);
        delete a;
        return;
    }
    Popup* p = new Popup();
    p->alert = a;

    int w = S(560), h = S(300);
    int off = (int)g_popups.size() * S(28);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int x = (sw - w) / 2 + off, y = (sh - h) / 2 + off;

    p->hwnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME, HKC_POP_CLASS, L"HKC 拦截提示",
                              WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h, g_hwnd, NULL, g_inst, p);
    if (!p->hwnd) {
        delete a;
        delete p;
        return;
    }
    g_popups.push_back(p);
    EnableWindow(g_hwnd, FALSE);
    ShowWindow(p->hwnd, SW_SHOW);
    UpdateWindow(p->hwnd);
    SetForegroundWindow(p->hwnd);
}

// ---------------- 名单操作 ----------------
static std::vector<std::wstring> PickFiles() {
    std::vector<std::wstring> out;
    std::vector<wchar_t> buf(64 * 1024, 0);
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"程序 (*.exe;*.dll;*.sys)\0*.exe;*.dll;*.sys\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = (DWORD)buf.size();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR |
                OFN_ALLOWMULTISELECT | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn)) return out;

    // 多选时返回「目录\0文件1\0文件2\0\0」，单选时只有一个完整路径
    const wchar_t* p = buf.data();
    std::wstring first = p;
    p += first.size() + 1;
    if (*p == 0) {
        out.push_back(first);
        return out;
    }
    while (*p) {
        std::wstring name = p;
        p += name.size() + 1;
        out.push_back(first + L"\\" + name);
    }
    return out;
}

static std::wstring PickFolder() {
    wchar_t buf[MAX_PATH] = {0};
    BROWSEINFOW bi;
    ZeroMemory(&bi, sizeof(bi));
    bi.hwndOwner = g_hwnd;
    bi.lpszTitle = L"选择要加入白名单的文件夹（其中的文件都不会被判为病毒）";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX;
    LPITEMIDLIST idl = SHBrowseForFolderW(&bi);
    if (!idl) return L"";
    std::wstring r;
    if (SHGetPathFromIDListW(idl, buf)) r = buf;
    ILFree(idl);
    return r;
}

// ---------------- 扫描线程 ----------------
static void ScanCb(int stage, int percent, const HKC_ITEM* item, void* ud) {
    (void)ud;
    if (item) {
        HKC_ITEM* copy = new HKC_ITEM();
        *copy = *item;
        PostMessageW(g_hwnd, HKC_WM_SCAN_ITEM, 0, (LPARAM)copy);
    } else {
        PostMessageW(g_hwnd, HKC_WM_SCAN_PROGRESS, (WPARAM)percent, (LPARAM)stage);
    }
}

static DWORD WINAPI ScanThread(LPVOID) {
    FnScanRun run = (FnScanRun)GetProcAddress(g_scan, "HKC_ScanRun");
    if (run) run(ScanCb, NULL);
    PostMessageW(g_hwnd, HKC_WM_SCAN_DONE, 0, 0);
    return 0;
}

struct CloudMsg { std::wstring path; int level; };

static DWORD WINAPI CloudThread(LPVOID param) {
    std::vector<std::wstring>* paths = (std::vector<std::wstring>*)param;
    for (size_t i = 0; i < paths->size(); i++) {
        if (!E_Cloud) break;
        int lv = E_Cloud((*paths)[i].c_str());
        if (lv < 0) continue;
        CloudMsg* m = new CloudMsg();
        m->path = (*paths)[i];
        m->level = lv;
        PostMessageW(g_hwnd, HKC_WM_CLOUD, 0, (LPARAM)m);
    }
    delete paths;
    return 0;
}

static DWORD WINAPI UpdateThread(LPVOID) {
    wchar_t buf[1024] = {0};
    int r = 0;
    if (E_Update) r = E_Update(buf, 1024);
    std::wstring* s = new std::wstring(buf);
    PostMessageW(g_hwnd, HKC_WM_UPDATE, (WPARAM)r, (LPARAM)s);
    return 0;
}

static DWORD WINAPI ApplyThread(LPVOID) {
    wchar_t buf[1024] = {0};
    int r = -1;
    if (E_Apply) r = E_Apply(buf, 1024);
    std::wstring* s = new std::wstring(buf);
    PostMessageW(g_hwnd, HKC_WM_UPDATE_APPLY, (WPARAM)r, (LPARAM)s);
    return 0;
}

// ---------------- 交互 ----------------
static void StartScan() {
    if (g_scanState == 1) return;
    for (size_t i = 0; i < g_items.size(); i++) {}
    g_items.clear();
    g_sel.clear();
    g_scanScroll = 0;
    g_percent = 0;
    g_stage = 1;
    g_scanState = 1;
    g_toast.clear();
    g_page = 8;   // 查杀结果页（不在侧边栏里，单独一个页码）
    InvalidateRect(g_hwnd, NULL, FALSE);
    CreateThread(NULL, 0, ScanThread, NULL, 0, NULL);
}

static void DoClean() {
    int cleaned = 0;
    std::vector<HKC_ITEM> rest;
    std::vector<bool> restSel;
    for (size_t i = 0; i < g_items.size(); i++) {
        bool sel = i < g_sel.size() ? g_sel[i] : true;
        if (!sel) {
            rest.push_back(g_items[i]);
            restSel.push_back(true);
            continue;
        }
        std::wstring path = g_items[i].path;
        size_t arrow = path.find(L" → ");
        if (arrow != std::wstring::npos) path = path.substr(arrow + 3);
        else if (path.find(L"\\\\.\\PhysicalDrive0") == 0) path = L"";   // 引导扇区不能删
        if (!path.empty() && E_Quar && E_Quar(path.c_str())) cleaned++;
        else if (path.empty()) cleaned++;
    }
    g_items = rest;
    g_sel = restSel;
    g_cleaned = cleaned;
    g_scanState = 4;
    g_toast = L"已把 " + std::to_wstring(cleaned) + L" 项移入隔离区";
    InvalidateRect(g_hwnd, NULL, FALSE);
}

static void DoAction(int id) {
    if (id >= 100 && id <= 106) {
        g_page = id - 100;
        g_toast.clear();
        if (g_page == 4 && g_set.detail && g_updateState >= 1 && !g_updateBusy && !g_applyBusy) StartIconAnim();
        InvalidateRect(g_hwnd, NULL, FALSE);
        return;
    }
    if (id >= 600 && id < 700) {
        int idx = id - 600;
        if (idx < (int)g_sel.size()) g_sel[idx] = !g_sel[idx];
        InvalidateRect(g_hwnd, NULL, FALSE);
        return;
    }
    if (id >= 300 && id < 400) {
        int idx = id - 300;
        if (E_WlGet && E_WlRemove && idx < E_WlCount()) {
            std::wstring p = E_WlGet(idx);
            E_WlRemove(p.c_str());
            g_toast = L"已从白名单删除：" + p;
        }
        InvalidateRect(g_hwnd, NULL, FALSE);
        return;
    }
    if (id >= 400 && id < 500) {
        int idx = id - 400;
        if (E_BlGet && E_BlRemove && idx < E_BlCount()) {
            std::wstring p = E_BlGet(idx);
            E_BlRemove(p.c_str());
            g_toast = L"已从黑名单移除：" + p;
        }
        InvalidateRect(g_hwnd, NULL, FALSE);
        return;
    }
    switch (id) {
        case 200:
            StartScan();
            break;
        case 201:
            DoClean();
            break;
        case 202:
            g_page = 0;
            g_scanState = 0;
            g_toast.clear();
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        case 208:
            g_toast.clear();
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        case 203:
            g_page = 0;
            g_scanState = 0;
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        case 204: {
            std::vector<std::wstring> files = PickFiles();
            int n = 0;
            for (size_t i = 0; i < files.size(); i++) {
                if (E_WlAdd && E_WlAdd(files[i].c_str())) n++;
            }
            if (n == 1) g_toast = L"已加入白名单：" + files[0];
            else if (n > 1) g_toast = L"已把 " + std::to_wstring(n) + L" 个文件加入白名单";
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        }
        case 207: {
            std::wstring f = PickFolder();
            if (!f.empty() && E_WlAdd) {
                E_WlAdd(f.c_str());
                g_toast = L"已加入白名单（整个文件夹）：" + f;
            }
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        }
        case 205:
            g_page = 4;   // 主页点「检查更新」直接跳到更新页，结果就在眼前
            if (!g_updateBusy) {
                g_updateBusy = 1;
                g_updateSilent = 0;
                g_updateState = 0;
                g_updateText = L"正在连接更新服务器…";
                InvalidateRect(g_hwnd, NULL, FALSE);
                CreateThread(NULL, 0, UpdateThread, NULL, 0, NULL);
            }
            break;
        case 800:
            g_set.autoCheck = g_set.autoCheck ? 0 : 1;
            SaveSettings();
            g_toast = g_set.autoCheck ? L"已开启：每次打开 HKC 自动检查新版本" : L"已关闭：打开 HKC 时不再自动检查新版本";
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        case 801:
            g_set.autoStart = g_set.autoStart ? 0 : 1;
            RegAutoStartSet(g_set.autoStart != 0);
            SaveSettings();
            g_toast = g_set.autoStart ? L"已开启开机自启动：下次登录 Windows 时自动启动 HKC" : L"已关闭开机自启动";
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        case 810:
        case 811:
        case 812:
            if (g_set.theme != id - 810) {
                g_set.theme = id - 810;
                SaveSettings();
                g_toast = g_set.theme == 0 ? L"页面颜色：跟随系统" : (g_set.theme == 1 ? L"页面颜色：黑色模式" : L"页面颜色：白色模式");
            }
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        case 813:
            g_set.detail = g_set.detail ? 0 : 1;
            SaveSettings();
            g_toast = g_set.detail ? L"已开启增强细节：更新结果图标会用 Animation 组件带动画出现" : L"已关闭增强细节";
            if (g_set.detail && g_updateState >= 1 && g_page == 4 && !g_updateBusy && !g_applyBusy) StartIconAnim();
            InvalidateRect(g_hwnd, NULL, FALSE);
            break;
        case 209:
            if (!g_applyBusy && !g_updateBusy) {
                g_applyBusy = 1;
                g_updateText = L"正在下载更新…";
                InvalidateRect(g_hwnd, NULL, FALSE);
                CreateThread(NULL, 0, ApplyThread, NULL, 0, NULL);
            }
            break;
        case 206: {
            wchar_t exe[MAX_PATH] = {0};
            GetModuleFileNameW(NULL, exe, MAX_PATH);
            ShellExecuteW(NULL, L"runas", exe, NULL, NULL, SW_SHOWNORMAL);
            PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
            break;
        }
        default:
            break;
    }
}

// ---------------- 主窗口过程 ----------------
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            HDC mem = CreateCompatibleDC(dc);
            HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
            HGDIOBJ old = SelectObject(mem, bmp);
            DrawAll(mem, rc.right, rc.bottom);
            BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN: {
            POINT pt = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            for (size_t i = 0; i < g_hits.size(); i++) {
                if (PtInRect(&g_hits[i].r, pt)) {
                    DoAction(g_hits[i].id);
                    return 0;
                }
            }
            return 0;
        }
        case WM_MOUSEWHEEL: {
            int delta = GET_WHEEL_DELTA_WPARAM(wp);
            int step = delta > 0 ? -1 : 1;
            if (g_page == 1) g_wlScroll += step * 2;
            else if (g_page == 2) g_blScroll += step * 2;
            else if (g_page == 8) g_scanScroll += step;
            if (g_wlScroll < 0) g_wlScroll = 0;
            if (g_blScroll < 0) g_blScroll = 0;
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }
        case WM_SETCURSOR:
            SetCursor(LoadCursorW(NULL, IDC_ARROW));
            return TRUE;
        case HKC_WM_SCAN_PROGRESS: {
            // 把四个阶段的原始百分比重新铺开，第四阶段（最慢）拿到 40%→99% 的区间
            int st = (int)lp, pct = (int)wp;
            if (st == 1) pct = 2 + pct * 8 / 18;
            else if (st == 2) pct = 10 + (pct - 22) * 8 / 22;
            else if (st == 3) pct = 18 + (pct - 46) * 22 / 22;
            else pct = 40 + (pct - 70) * 59 / 30;
            if (pct < 0) pct = 0;
            if (pct > 99) pct = 99;
            g_percent = pct;
            g_stage = st;
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }
        case HKC_WM_SCAN_ITEM: {
            HKC_ITEM* it = (HKC_ITEM*)lp;
            if (it) {
                g_items.push_back(*it);
                g_sel.push_back(true);
                delete it;
            }
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }
        case HKC_WM_SCAN_DONE: {
            g_scanState = g_items.empty() ? 2 : 3;
            InvalidateRect(hwnd, NULL, FALSE);
            if (!g_items.empty()) {
                std::vector<std::wstring>* paths = new std::vector<std::wstring>();
                for (size_t i = 0; i < g_items.size() && paths->size() < 10; i++) {
                    std::wstring p = g_items[i].path;
                    size_t arrow = p.find(L" → ");
                    if (arrow != std::wstring::npos) p = p.substr(arrow + 3);
                    if (p.find(L"\\\\.\\PhysicalDrive0") == 0) continue;
                    paths->push_back(p);
                }
                if (!paths->empty()) CreateThread(NULL, 0, CloudThread, paths, 0, NULL);
                else delete paths;
            }
            return 0;
        }
        case HKC_WM_CLOUD: {
            CloudMsg* m = (CloudMsg*)lp;
            if (m) {
                for (size_t i = 0; i < g_items.size(); i++) {
                    if (g_items[i].path == m->path) {
                        g_items[i].level = m->level;
                        break;
                    }
                }
                delete m;
                InvalidateRect(hwnd, NULL, FALSE);
            }
            return 0;
        }
        case HKC_WM_UPDATE: {
            std::wstring* s = (std::wstring*)lp;
            if (s) {
                g_updateText = *s;
                delete s;
            }
            g_updateBusy = 0;
            int r = (int)wp;
            int silent = g_updateSilent;
            g_updateSilent = 0;
            g_hasUpdate = (r == 1) ? 1 : 0;
            if (r == 1) g_updateState = 2;        // 发现新版本 → 黄色感叹号
            else if (r == 0) g_updateState = 1;   // 已是最新 → 绿色勾
            else g_updateState = 3;               // 检查失败 → 灰色感叹号
            if (g_set.detail && g_updateState >= 1 && (g_page == 4 || silent)) StartIconAnim();
            if (silent) {
                if (r == 1) g_toast = L"自动检查：发现新版本，点左侧「软件更新」查看";
                g_updateSilent = 0;
            }
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }
        case HKC_WM_UPDATE_APPLY: {
            std::wstring* s = (std::wstring*)lp;
            if (s) {
                g_updateText = *s;
                delete s;
            }
            g_applyBusy = 0;
            int r = (int)wp;
            if (r == 1) {
                g_hasUpdate = 0;
                g_toast = L"病毒库已更新，新规则已生效";
            } else if (r == 2) {
                g_toast = L"已打开程序下载页";
            } else if (r == 0) {
                g_hasUpdate = 0;
                g_toast = L"已经是最新版本";
            } else {
                g_toast = L"更新失败，请看下方提示";
            }
            InvalidateRect(hwnd, NULL, FALSE);
            return 0;
        }
        case WM_TIMER:
            // UIAnimation.dll 不可用时的兜底动画（约 0.55 秒）
            if (wp == 1 && g_animRunning) {
                double t = (double)(GetTickCount64() - g_animFallbackStart) / 550.0;
                if (t >= 1.0) { g_animVal = 1.0; g_animRunning = false; KillTimer(hwnd, 1); }
                else if (t > 0.0) g_animVal = t;
                InvalidateRect(hwnd, NULL, FALSE);
            }
            return 0;
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ---------------- 对外入口 ----------------
static void MakeFonts() {
    g_fTitle = CreateFontW(-S(30), 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                           L"Microsoft YaHei UI");
    g_fH1 = CreateFontW(-S(22), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                        OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                        L"Microsoft YaHei UI");
    g_fBody = CreateFontW(-S(14), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                          OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                          L"Microsoft YaHei UI");
    g_fBold = CreateFontW(-S(14), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                          OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                          L"Microsoft YaHei UI");
    g_fSmall = CreateFontW(-S(12), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                           L"Microsoft YaHei UI");
    g_fBig = CreateFontW(-S(40), 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                         OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH,
                         L"Microsoft YaHei UI");
}

extern "C" __declspec(dllexport) void PagUI_HandleAlert(HKC_ALERT* a) {
    if (!g_hwnd) return;
    ShowAlert(a);
}

extern "C" __declspec(dllexport) int PagUI_Run(HINSTANCE hInst, HKC_HOST* host) {
    (void)host;
    g_inst = hInst;

    HDC screen = GetDC(NULL);
    g_dpi = GetDeviceCaps(screen, LOGPIXELSX);
    ReleaseDC(NULL, screen);
    if (g_dpi < 96) g_dpi = 96;
    if (g_dpi > 240) g_dpi = 240;

    g_eng = GetModuleHandleW(HKC_ENGINE_DLL);
    g_scan = GetModuleHandleW(HKC_SCAN_DLL);
    if (g_eng) {
        E_Status = (FnStatus)GetProcAddress(g_eng, "HKC_ProtectStatus");
        E_Admin = (FnStatus)GetProcAddress(g_eng, "HKC_HasAdmin");
        E_Ver = (FnVer)GetProcAddress(g_eng, "HKC_Version");
        E_WlCount = (FnCount)GetProcAddress(g_eng, "HKC_WlCount");
        E_WlGet = (FnGet)GetProcAddress(g_eng, "HKC_WlGet");
        E_WlAdd = (FnAddW)GetProcAddress(g_eng, "HKC_WlAdd");
        E_WlRemove = (FnRemove)GetProcAddress(g_eng, "HKC_WlRemove");
        E_BlCount = (FnCount)GetProcAddress(g_eng, "HKC_BlCount");
        E_BlGet = (FnGet)GetProcAddress(g_eng, "HKC_BlGet");
        E_BlRemove = (FnRemove)GetProcAddress(g_eng, "HKC_BlRemove");
        E_SiteCount = (FnCount)GetProcAddress(g_eng, "HKC_SiteCount");
        E_SiteGet = (FnGet)GetProcAddress(g_eng, "HKC_SiteGet");
        E_SiteRemove = (FnRemove)GetProcAddress(g_eng, "HKC_SiteRemove");
        E_Quar = (FnQuar)GetProcAddress(g_eng, "HKC_Quarantine");
        E_BlockProc = (FnBlockProc)GetProcAddress(g_eng, "HKC_BlockProcess");
        E_BlockDriver = (FnBlockDriver)GetProcAddress(g_eng, "HKC_BlockDriver");
        E_BlockSite = (FnBlockSite)GetProcAddress(g_eng, "HKC_BlockSite");
        E_Update = (FnUpdate)GetProcAddress(g_eng, "HKC_CheckUpdate");
        E_Apply = (FnUpdate)GetProcAddress(g_eng, "HKC_UpdateApply");
        E_Cloud = (FnCloud)GetProcAddress(g_eng, "HKC_CloudCheck");
    }
    if (!g_eng || !g_scan || !E_Status || !E_Ver) return 0;

    CoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    LoadSettings();
    AnimInit();
    MakeFonts();
    g_bgBrush = CreateSolidBrush(CL_CONTENT);
    ApplyTheme();

    // 应用图标：第一次从 HKC.exe 内嵌资源（ID 1）取，取不到再退回系统盾牌
    int icx = GetSystemMetrics(SM_CXICON), icy = GetSystemMetrics(SM_CYICON);
    int isx = GetSystemMetrics(SM_CXSMICON), isy = GetSystemMetrics(SM_CYSMICON);
    HICON hIconBig = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, icx, icy, 0);
    HICON hIconSmall = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, isx, isy, 0);
    if (!hIconBig) hIconBig = LoadIconW(NULL, IDI_SHIELD);
    if (!hIconSmall) hIconSmall = hIconBig;

    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hIcon = hIconBig;
    wc.hIconSm = hIconSmall;
    wc.hbrBackground = g_bgBrush;
    wc.lpszClassName = L"HKCWnd";
    RegisterClassExW(&wc);

    WNDCLASSEXW pc;
    ZeroMemory(&pc, sizeof(pc));
    pc.cbSize = sizeof(pc);
    pc.lpfnWndProc = PopupProc;
    pc.hInstance = hInst;
    pc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    pc.hIcon = hIconBig;
    pc.hIconSm = hIconSmall;
    pc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    pc.lpszClassName = HKC_POP_CLASS;
    RegisterClassExW(&pc);

    RECT rc = {0, 0, S(1040), S(680)};
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    int ww = rc.right - rc.left, wh = rc.bottom - rc.top;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int x = (sw - ww) / 2, y = (sh - wh) / 2;
    if (y < 0) y = 0;

    g_hwnd = CreateWindowExW(0, L"HKCWnd", L"HKC 电脑安全中心", style, x, y, ww, wh, NULL, NULL, hInst, NULL);
    if (!g_hwnd) return 0;

    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);

    // 高级选项：自动检查新版本（默认勾选）→ 每次打开都在后台悄悄检查一次
    if (g_set.autoCheck && E_Update && !g_updateBusy) {
        g_updateSilent = 1;
        g_updateBusy = 1;
        CreateThread(NULL, 0, UpdateThread, NULL, 0, NULL);
    }

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 1;
}
