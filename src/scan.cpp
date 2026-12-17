// Malware Scan.dll —— 快速查杀：引导扇区、系统进程、服务与驱动、系统关键位置
#include "hkc_api.h"
#include "hkc_shared.h"

#include <tlhelp32.h>
#include <shlobj.h>
#include <string>
#include <vector>

using namespace hkc;

static volatile LONG g_stop = 0;

static bool SkipPath(const std::wstring& path, const std::vector<std::wstring>& wl) {
    if (path.empty()) return true;
    std::wstring low = Lower(path);
    std::wstring dir = Lower(ExeDir());
    if (low.find(dir) == 0) return true;
    return IsWhitelisted(wl, path);
}

static void Emit(HKC_SCAN_CB cb, void* ud, int stage, int percent, const HKC_ITEM& it) {
    if (cb) cb(stage, percent, &it, ud);
}
static void Tick(HKC_SCAN_CB cb, void* ud, int stage, int percent) {
    if (cb) cb(stage, percent, NULL, ud);
}

static HKC_ITEM MakeItem(int kind, const std::wstring& path, const std::wstring& reason, int level) {
    HKC_ITEM it;
    ZeroMemory(&it, sizeof(it));
    it.kind = kind;
    it.level = level;
    wcsncpy(it.path, path.c_str(), 519);
    std::wstring name = path;
    size_t k = name.find_last_of(L'\\');
    if (k != std::wstring::npos) name = name.substr(k + 1);
    wcsncpy(it.name, name.c_str(), 127);
    wcsncpy(it.reason, reason.c_str(), 259);
    return it;
}

// 引导扇区
static void ScanBoot(HKC_SCAN_CB cb, void* ud, const std::vector<Rule>& rules) {
    Tick(cb, ud, 1, 2);
    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        Tick(cb, ud, 1, 18);   // 没有管理员权限时跳过，不编造结果
        return;
    }
    unsigned char sec[512];
    DWORD got = 0;
    bool ok = ReadFile(h, sec, 512, &got, NULL) && got == 512;
    CloseHandle(h);
    if (!ok) { Tick(cb, ud, 1, 18); return; }

    if (!(sec[510] == 0x55 && sec[511] == 0xAA)) {
        Emit(cb, ud, 1, 12, MakeItem(HKC_KIND_TROJAN, L"\\\\.\\PhysicalDrive0 主引导扇区",
                                     L"引导扇区缺少 0x55AA 结束标志，可能被篡改", -1));
    } else {
        // 引导代码里没有分区表项也异常
        int nonZero = 0;
        for (int i = 446; i < 510; i++) if (sec[i] != 0) nonZero++;
        if (nonZero == 0) {
            Emit(cb, ud, 1, 12, MakeItem(HKC_KIND_TROJAN, L"\\\\.\\PhysicalDrive0 主引导扇区",
                                         L"分区表为空，引导扇区可能被破坏", -1));
        }
    }
    (void)rules;
    Tick(cb, ud, 1, 18);
}

// 系统进程
static void ScanProcesses(HKC_SCAN_CB cb, void* ud, const std::vector<Rule>& rules,
                          const std::vector<std::wstring>& wl) {
    Tick(cb, ud, 2, 22);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) { Tick(cb, ud, 2, 44); return; }
    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    int total = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) break;
            total++;
            if (total % 40 == 0) Tick(cb, ud, 2, 22 + (total > 400 ? 20 : total / 20));
            std::wstring path;
            HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (p) {
                wchar_t buf[MAX_PATH * 2];
                DWORD n = MAX_PATH * 2;
                if (QueryFullProcessImageNameW(p, 0, buf, &n)) path.assign(buf, n);
                CloseHandle(p);
            }
            if (SkipPath(path, wl)) continue;
            std::wstring reason;
            int kind = MatchPath(rules, path, &reason);
            if (kind == 0 && DoubleExtension(path)) { kind = HKC_KIND_TROJAN; reason = L"双扩展名伪装"; }
            if (kind > 0) Emit(cb, ud, 2, 30, MakeItem(kind, path, reason + L"（进程运行中）", -1));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    (void)total;
    Tick(cb, ud, 2, 44);
}

// 服务与驱动
static void ScanServices(HKC_SCAN_CB cb, void* ud, const std::vector<Rule>& rules,
                         const std::vector<std::wstring>& wl) {
    Tick(cb, ud, 3, 46);
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) { Tick(cb, ud, 3, 68); return; }

    DWORD need = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                          NULL, 0, &need, &count, &resume, NULL);
    std::vector<unsigned char> buf(need ? need : 64 * 1024);
    if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                               buf.data(), (DWORD)buf.size(), &need, &count, &resume, NULL)) {
        CloseServiceHandle(scm);
        Tick(cb, ud, 3, 68);
        return;
    }
    ENUM_SERVICE_STATUS_PROCESSW* arr = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
    for (DWORD i = 0; i < count; i++) {
        if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) break;
        // 驱动逐个验签很慢，按条目数推进度，避免进度条卡住
        if (count > 0 && i % 20 == 0) Tick(cb, ud, 3, 46 + (int)(i * 22 / count));
        SC_HANDLE sv = OpenServiceW(scm, arr[i].lpServiceName, SERVICE_QUERY_CONFIG);
        if (!sv) continue;
        DWORD cbNeed = 0;
        QueryServiceConfigW(sv, NULL, 0, &cbNeed);
        std::vector<unsigned char> cfg(cbNeed ? cbNeed : 4096);
        if (QueryServiceConfigW(sv, (LPQUERY_SERVICE_CONFIGW)cfg.data(), (DWORD)cfg.size(), &cbNeed)) {
            LPQUERY_SERVICE_CONFIGW qc = (LPQUERY_SERVICE_CONFIGW)cfg.data();
            std::wstring path = qc->lpBinaryPathName ? qc->lpBinaryPathName : L"";
            std::wstring low = Lower(path);
            if (low.find(L"\\systemroot\\") == 0)
                path = std::wstring(L"C:\\Windows") + path.substr(11);
            if (path.size() > 1 && path[0] == L'"') path = path.substr(1, path.find(L'"', 1) - 1);
            std::wstring exePath = path;
            size_t sp = exePath.find(L" -");
            if (sp != std::wstring::npos) exePath = exePath.substr(0, sp);
            if (SkipPath(exePath, wl)) { CloseServiceHandle(sv); continue; }

            std::wstring reason;
            int kind = MatchPath(rules, exePath, &reason);
            if (kind == 0 && FileExists(exePath)) {
                std::wstring el = Lower(exePath);
                if (el.size() > 4 && el.substr(el.size() - 4) == L".sys" && !VerifySigned(exePath) &&
                    !IsUnderWindowsDir(exePath)) {
                    kind = HKC_KIND_DRIVER;
                    reason = L"驱动没有有效数字签名";
                }
            }
            if (kind > 0) {
                std::wstring label = std::wstring(arr[i].lpServiceName) + L" → " + exePath;
                Emit(cb, ud, 3, 55, MakeItem(kind, label, reason, -1));
            }
        }
        CloseServiceHandle(sv);
    }
    CloseServiceHandle(scm);
    Tick(cb, ud, 3, 68);
}

static bool HasBadExt(const std::wstring& p) {
    std::wstring low = Lower(p);
    static const wchar_t* exts[] = {L".exe", L".scr", L".pif", L".bat", L".cmd", L".js", L".vbs", L".dll"};
    for (int i = 0; i < 8; i++)
        if (low.size() > wcslen(exts[i]) && low.substr(low.size() - wcslen(exts[i])) == exts[i]) return true;
    return false;
}

// 第三段进度：每个目录占 8% 的固定配额，按「本目录已看多少文件」平滑推进
struct ProgCtx {
    HKC_SCAN_CB cb;
    void* ud;
    size_t di;      // 当前第几个目录
    size_t dn;      // 一共几个目录
    int    total;   // 本目录预算，用来算百分比
};

// 先扫本层文件，再钻子目录：预算不够时至少把「直接扔在目录里的」都看完
static void ScanDir(const std::wstring& dir, int depth, HKC_SCAN_CB cb, void* ud,
                    const std::vector<Rule>& rules, const std::vector<std::wstring>& wl, int* budget,
                    ProgCtx* prog) {
    if (*budget <= 0 || depth < 0) return;

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;

    std::vector<std::wstring> subdirs;
    do {
        if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) break;
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring full = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (depth > 0) subdirs.push_back(full);
            continue;
        }
        if (*budget <= 0) continue;
        (*budget)--;
        if (prog && prog->dn > 0 && (prog->total - *budget) % 100 == 0) {
            double inside = (double)(prog->total - *budget) / (double)prog->total;
            if (inside > 0.99) inside = 0.99;
            int pct = 70 + (int)((prog->di + inside) * 18.0 / prog->dn);
            Tick(cb, ud, 4, pct);
        }
        if (SkipPath(full, wl)) continue;
        std::wstring reason;
        int kind = MatchPath(rules, full, &reason);
        if (kind == 0 && HasBadExt(full) && DoubleExtension(full)) {
            kind = HKC_KIND_TROJAN;
            reason = L"双扩展名伪装";
        }
        if (kind == 0) continue;
        if (kind == HKC_KIND_WORM && fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN)
            reason += L"（隐藏属性）";
        Emit(cb, ud, 4, 80, MakeItem(kind, full, reason, -1));
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    for (size_t i = 0; i < subdirs.size() && *budget > 0; i++) {
        if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) break;
        ScanDir(subdirs[i], depth - 1, cb, ud, rules, wl, budget, prog);
    }
}

static void ScanKeyLocations(HKC_SCAN_CB cb, void* ud, const std::vector<Rule>& rules,
                             const std::vector<std::wstring>& wl) {
    Tick(cb, ud, 4, 70);

    wchar_t buf[MAX_PATH];
    std::vector<std::wstring> dirs;
    // 临时目录排第一：病毒最常扔在这里，也最容易被别的目录挤掉额度
    if (GetEnvironmentVariableW(L"TEMP", buf, MAX_PATH)) dirs.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_STARTUP, NULL, 0, buf))) dirs.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_STARTUP, NULL, 0, buf))) dirs.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, buf))) dirs.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, 0, buf))) dirs.push_back(buf);

    for (size_t i = 0; i < dirs.size(); i++) {
        if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) break;
        bool startup = dirs[i].find(L"Startup") != std::wstring::npos ||
                       dirs[i].find(L"启动") != std::wstring::npos;
        // 启动目录通常只有一层；临时目录和 AppData 要往下钻，病毒常藏在子目录里
        int depth = startup ? 1 : 2;
        int budget = 1500;   // 每个目录单独算，互不挤占
        ProgCtx prog = {cb, ud, i, dirs.size(), budget};
        ScanDir(dirs[i], depth, cb, ud, rules, wl, &budget, &prog);
        Tick(cb, ud, 4, 70 + (int)((i + 1) * 18 / dirs.size()));
    }

    // 注册表自启动项指向的文件
    HKEY roots[2] = {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    const wchar_t* keys[2] = {
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"};
    for (int r = 0; r < 2; r++) {
        for (int k = 0; k < 2; k++) {
            HKEY hk = NULL;
            if (RegOpenKeyExW(roots[r], keys[k], 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
            wchar_t name[256], data[1024];
            DWORD ni = 0;
            while (true) {
                DWORD cn = 256, cd = sizeof(data), type = 0;
                LONG rr = RegEnumValueW(hk, ni++, name, &cn, NULL, &type, (LPBYTE)data, &cd);
                if (rr != ERROR_SUCCESS) break;
                if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
                std::wstring t = data;
                wchar_t exp[MAX_PATH * 2];
                if (type == REG_EXPAND_SZ && ExpandEnvironmentStringsW(t.c_str(), exp, MAX_PATH * 2))
                    t = exp;
                if (t.size() > 1 && t[0] == L'"') t = t.substr(1, t.find(L'"', 1) - 1);
                if (SkipPath(t, wl)) continue;
                std::wstring reason;
                int kind = MatchPath(rules, t, &reason);
                if (kind == 0 && HasBadExt(t) && !FileExists(t)) {
                    kind = HKC_KIND_TROJAN;
                    reason = L"自启动项指向不存在的程序（常见于残留/伪装）";
                }
                if (kind > 0) {
                    std::wstring label = std::wstring(L"自启动项 ") + name + L" → " + t;
                    Emit(cb, ud, 4, 88, MakeItem(kind, label, reason, -1));
                }
            }
            RegCloseKey(hk);
        }
    }
    Tick(cb, ud, 4, 96);
}

extern "C" {

__declspec(dllexport) void HKC_ScanStop() { InterlockedExchange(&g_stop, 1); }

__declspec(dllexport) int HKC_ScanRun(HKC_SCAN_CB cb, void* ud) {
    InterlockedExchange(&g_stop, 0);
    std::vector<Rule> rules = LoadVirusRules();
    std::vector<std::wstring> wl = ReadLines(DataDir() + L"\\wl.txt");

    Tick(cb, ud, 1, 0);
    ScanBoot(cb, ud, rules);
    if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) return 0;

    ScanProcesses(cb, ud, rules, wl);
    if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) return 0;

    ScanServices(cb, ud, rules, wl);
    if (InterlockedCompareExchange(&g_stop, 0, 0) != 0) return 0;

    ScanKeyLocations(cb, ud, rules, wl);
    Tick(cb, ud, 4, 100);
    return 1;
}

}  // extern "C"
