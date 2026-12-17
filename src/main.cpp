// HKC.exe —— 先加载核心，全部就绪后才让窗口出现
#include "hkc_api.h"
#include <shellapi.h>
#include <string>

typedef int (*FnUI)(HINSTANCE, HKC_HOST*);
typedef void (*FnAlert)(HKC_ALERT*);

static HMODULE g_eng = NULL, g_scan = NULL, g_ui = NULL;
static FnUI g_run = NULL;
static FnAlert g_alert = NULL;
static HWND g_notify = NULL;

static LRESULT CALLBACK NotifyProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == HKC_WM_ALERT) {
        HKC_ALERT* a = (HKC_ALERT*)lp;
        if (a) {
            if (g_alert) {
                g_alert(a);           // 界面接管所有权并负责释放
            } else {
                typedef void (*FreeFn)(HKC_ALERT*);
                FreeFn f = g_eng ? (FreeFn)GetProcAddress(g_eng, "HKC_AlertFree") : NULL;
                if (f) f(a);
            }
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static std::wstring DirOf(const wchar_t* path) {
    std::wstring s = path;
    size_t k = s.find_last_of(L"\\/");
    return k == std::wstring::npos ? L"." : s.substr(0, k);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    // 声明进程 DPI 感知，界面按真实像素绘制，字才不糊
    {
        HMODULE u = LoadLibraryW(L"user32.dll");
        if (u) {
            typedef BOOL (WINAPI *PFn)(HANDLE);
            PFn setCtx = (PFn)GetProcAddress(u, "SetProcessDpiAwarenessContext");
            if (setCtx) setCtx((HANDLE)-4);      // PER_MONITOR_AWARE_V2
            else SetProcessDPIAware();
        }
    }

    // 单实例
    HANDLE once = CreateMutexW(NULL, TRUE, L"Global\\HKC_SingleInstance");
    if (once && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND old = FindWindowW(L"HKCWnd", NULL);
        if (old) {
            ShowWindow(old, SW_RESTORE);
            SetForegroundWindow(old);
        } else {
            MessageBoxW(NULL, L"HKC 已经在运行了。", L"HKC", MB_OK | MB_ICONINFORMATION);
        }
        return 0;
    }

    wchar_t exe[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    std::wstring dir = DirOf(exe);
    SetCurrentDirectoryW(dir.c_str());

    // 1. 先加载核心引擎，还没到界面
    std::wstring engPath = dir + L"\\" + HKC_ENGINE_DLL;
    g_eng = LoadLibraryExW(engPath.c_str(), NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!g_eng) {
        std::wstring m = L"核心文件加载失败：\n" + engPath +
                         L"\n\n请确认 HKC.exe 与三个 DLL 在同一个文件夹里。\n错误码 " +
                         std::to_wstring(GetLastError());
        MessageBoxW(NULL, m.c_str(), L"HKC 启动失败", MB_OK | MB_ICONERROR);
        return 1;
    }

    // 隐藏的通知窗口：引擎发现威胁时往这里投消息
    WNDCLASSEXW nc;
    ZeroMemory(&nc, sizeof(nc));
    nc.cbSize = sizeof(nc);
    nc.lpfnWndProc = NotifyProc;
    nc.hInstance = hInst;
    nc.lpszClassName = L"HKCNotify";
    RegisterClassExW(&nc);
    g_notify = CreateWindowExW(0, L"HKCNotify", L"HKCNotify", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hInst, NULL);

    typedef int (*FnInit)(HWND);
    FnInit init = (FnInit)GetProcAddress(g_eng, "HKC_EngineInit");
    if (!init || !init(g_notify)) {
        MessageBoxW(NULL, L"核心防护初始化失败，HKC 不会在无防护的状态下打开界面。",
                    L"HKC 启动失败", MB_OK | MB_ICONERROR);
        FreeLibrary(g_eng);
        return 1;
    }

    // 2. 加载扫描模块
    std::wstring scanPath = dir + L"\\" + HKC_SCAN_DLL;
    g_scan = LoadLibraryExW(scanPath.c_str(), NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!g_scan) {
        std::wstring m = L"扫描模块加载失败：\n" + scanPath;
        MessageBoxW(NULL, m.c_str(), L"HKC 启动失败", MB_OK | MB_ICONERROR);
        return 1;
    }

    // 3. 加载界面
    std::wstring uiPath = dir + L"\\" + HKC_UI_DLL;
    g_ui = LoadLibraryExW(uiPath.c_str(), NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!g_ui) {
        std::wstring m = L"界面模块加载失败：\n" + uiPath;
        MessageBoxW(NULL, m.c_str(), L"HKC 启动失败", MB_OK | MB_ICONERROR);
        return 1;
    }
    g_run = (FnUI)GetProcAddress(g_ui, "PagUI_Run");
    g_alert = (FnAlert)GetProcAddress(g_ui, "PagUI_HandleAlert");
    if (!g_run) {
        MessageBoxW(NULL, L"界面模块缺少入口 PagUI_Run，无法启动。", L"HKC 启动失败", MB_OK | MB_ICONERROR);
        return 1;
    }

    // 4. 到这里核心、扫描、界面都就绪，窗口才出现
    int r = g_run(hInst, NULL);

    typedef void (*FnShut)();
    FnShut shut = (FnShut)GetProcAddress(g_eng, "HKC_EngineShutdown");
    if (shut) shut();
    if (g_notify) DestroyWindow(g_notify);
    return r ? 0 : 1;
}
