// HKC Protection Engine Core.dll —— 防护状态、名单库、三类实时监控、隔离与拦截、云查杀
#include "hkc_api.h"
#include "hkc_shared.h"

#include <tlhelp32.h>
#include <psapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <set>
#include <map>
#include <string>
#include <vector>

using namespace hkc;

extern "C" void HKC_Refresh();   // 定义在文件末尾，更新病毒库后要调用它重载规则

static HWND g_notify = NULL;
static CRITICAL_SECTION g_cs;
static bool g_ok = false;
static volatile LONG g_stop = 0;
static DWORD g_tidProc = 0, g_tidDrv = 0, g_tidSite = 0;

static std::vector<std::wstring> g_wl;
static std::vector<std::wstring> g_bl;
static std::vector<std::wstring> g_sites;
static std::vector<Rule> g_rules;
static std::vector<std::wstring> g_siteRules;

static std::set<std::wstring> g_alertedProc;
static std::set<std::wstring> g_alertedDrv;
static std::set<std::wstring> g_alertedSite;
static std::map<std::wstring, bool> g_drvTrusted;
static std::map<std::wstring, int> g_cloudCache;

static std::wstring ListFile(const wchar_t* name) { return DataDir() + L"\\" + name; }

static void LoadAll() {
    g_wl = ReadLines(ListFile(L"wl.txt"));
    g_bl = ReadLines(ListFile(L"bl.txt"));
    g_sites = ReadLines(ListFile(L"site.txt"));
    g_rules = LoadVirusRules();
    g_siteRules = LoadSiteRules();

    if (!FileExists(RuleFile())) {
        std::vector<std::wstring> lines;
        std::vector<Rule> def = DefaultVirusRules();
        lines.push_back(L"# 格式：分类|特征（文件名或路径片段，不区分大小写）|说明");
        lines.push_back(L"# 分类 1 银狐 2 木马 3 勒索 4 感染型 5 蠕虫");
        for (size_t i = 0; i < def.size(); i++) {
            wchar_t buf[512];
            swprintf(buf, 512, L"%d|%ls|%ls", def[i].kind, def[i].pattern.c_str(), def[i].reason.c_str());
            lines.push_back(buf);
        }
        WriteLines(RuleFile(), lines);
    }
    if (!FileExists(SiteRuleFile())) {
        std::vector<std::wstring> lines;
        lines.push_back(L"# 每行一个可疑域名特征（子串匹配）");
        lines.push_back(L"phishing");
        lines.push_back(L"malware-host");
        lines.push_back(L"hkc-test-bad.com");
        WriteLines(SiteRuleFile(), lines);
    }
}

static bool InList(const std::vector<std::wstring>& v, const std::wstring& s) {
    std::wstring a = Lower(s);
    for (size_t i = 0; i < v.size(); i++)
        if (Lower(v[i]) == a) return true;
    return false;
}

static void AddUnique(std::vector<std::wstring>& v, const std::wstring& s) {
    if (s.empty() || InList(v, s)) return;
    v.push_back(s);
}

static void PostAlert(int kind, DWORD pid, const std::wstring& path, const std::wstring& extra) {
    if (!g_notify) return;
    HKC_ALERT* a = new HKC_ALERT();
    ZeroMemory(a, sizeof(HKC_ALERT));
    a->kind = kind;
    a->pid = pid;
    wcsncpy(a->path, path.c_str(), 519);
    wcsncpy(a->extra, extra.c_str(), 259);
    PostMessageW(g_notify, HKC_WM_ALERT, 0, (LPARAM)a);
}

static bool SelfPath(const std::wstring& path) {
    std::wstring dir = Lower(ExeDir());
    return Lower(path).find(dir) == 0;
}

// ---------- 驱动签名 ----------
static bool TrustedFile(const std::wstring& path) {
    std::map<std::wstring, bool>::iterator it = g_drvTrusted.find(path);
    if (it != g_drvTrusted.end()) return it->second;
    bool ok = VerifySigned(path);
    g_drvTrusted[path] = ok;
    return ok;
}

// ---------- 进程监控 ----------
static std::wstring ProcPath(DWORD pid) {
    std::wstring out;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return out;
    wchar_t buf[MAX_PATH * 2];
    DWORD n = MAX_PATH * 2;
    if (QueryFullProcessImageNameW(h, 0, buf, &n)) out.assign(buf, n);
    CloseHandle(h);
    return out;
}

static DWORD WINAPI ProcThread(LPVOID) {
    std::set<DWORD> seen;
    while (InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe;
            ZeroMemory(&pe, sizeof(pe));
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    DWORD pid = pe.th32ProcessID;
                    if (seen.find(pid) != seen.end()) continue;
                    seen.insert(pid);
                    if (pid == GetCurrentProcessId()) continue;
                    std::wstring path = ProcPath(pid);
                    if (path.empty() || SelfPath(path)) continue;
                    if (IsWhitelisted(g_wl, path)) continue;
                    std::wstring reason;
                    int kind = MatchPath(g_rules, path, &reason);
                    if (kind == 0 && DoubleExtension(path)) {
                        kind = HKC_KIND_TROJAN;
                        reason = L"双扩展名伪装";
                    }
                    if (kind == 0) continue;
                    std::wstring key = Lower(path);
                    if (g_alertedProc.find(key) != g_alertedProc.end()) continue;
                    g_alertedProc.insert(key);
                    PostAlert(kind, pid, path, reason);
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        if (seen.size() > 4000) seen.clear();
        Sleep(1000);
    }
    return 0;
}

// ---------- 驱动监控 ----------
static DWORD WINAPI DrvThread(LPVOID) {
    while (InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
        LPVOID bases[1024];
        DWORD need = 0;
        if (EnumDeviceDrivers(bases, sizeof(bases), &need)) {
            int n = (int)(need / sizeof(LPVOID));
            if (n > 1024) n = 1024;
            for (int i = 0; i < n; i++) {
                wchar_t raw[MAX_PATH * 2] = {0};
                if (!GetDeviceDriverFileNameW(bases[i], raw, MAX_PATH * 2)) continue;
                std::wstring path = raw;
                if (path.find(L"\\SystemRoot\\") == 0)
                    path = std::wstring(L"C:\\Windows") + path.substr(11);
                else if (path.find(L"\\??\\") == 0)
                    path = path.substr(4);
                std::wstring low = Lower(path);
                if (low.size() < 4 || low.substr(low.size() - 4) != L".sys") continue;
                if (SelfPath(path)) continue;
                if (IsWhitelisted(g_wl, path)) continue;
                std::wstring key = low;
                if (g_alertedDrv.find(key) != g_alertedDrv.end()) continue;
                std::wstring reason;
                int kind = MatchPath(g_rules, path, &reason);
                if (kind == 0) {
                    if (!FileExists(path)) continue;
                    if (TrustedFile(path)) continue;          // 有合法签名的驱动不算风险
                    if (IsUnderWindowsDir(path)) continue;    // 系统目录内的驱动不喊风险，避免误报
                    kind = HKC_KIND_DRIVER;
                    reason = L"驱动没有有效数字签名";
                }
                g_alertedDrv.insert(key);
                PostAlert(kind, 0, path, reason);
            }
        }
        Sleep(3000);
    }
    return 0;
}

// ---------- 网站监控：读 DNS 缓存 ----------
static void CollectDnsDomains(std::vector<std::wstring>& out) {
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    wchar_t cmd[] = L"ipconfig /displaydns";
    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return;
    }
    CloseHandle(wr);
    std::string all;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(rd, buf, sizeof(buf), &got, NULL) && got > 0) all.append(buf, got);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 1500);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    // 中文/英文输出都按「最后一个冒号」取域名
    int n = MultiByteToWideChar(CP_ACP, 0, all.c_str(), (int)all.size(), NULL, 0);
    if (n <= 0) return;
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_ACP, 0, all.c_str(), (int)all.size(), &w[0], n);

    size_t pos = 0;
    while (pos < w.size()) {
        size_t e = w.find(L'\n', pos);
        std::wstring line = w.substr(pos, e == std::wstring::npos ? std::wstring::npos : e - pos);
        pos = (e == std::wstring::npos) ? w.size() : e + 1;
        size_t c = line.find_last_of(L':');
        if (c == std::wstring::npos) continue;
        std::wstring dom = line.substr(c + 1);
        while (!dom.empty() && (dom[0] == L' ' || dom[0] == L'\t' || dom[0] == L'.')) dom.erase(dom.begin());
        while (!dom.empty() && (dom.back() == L' ' || dom.back() == L'\r' || dom.back() == L'\t')) dom.pop_back();
        if (dom.size() < 6 || dom.find(L' ') != std::wstring::npos) continue;
        if (dom.find(L'.') == std::wstring::npos) continue;
        out.push_back(Lower(dom));
    }
}

static DWORD WINAPI SiteThread(LPVOID) {
    while (InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
        std::vector<std::wstring> doms;
        CollectDnsDomains(doms);
        for (size_t i = 0; i < doms.size(); i++) {
            const std::wstring& d = doms[i];
            for (size_t k = 0; k < g_siteRules.size(); k++) {
                if (d.find(Lower(g_siteRules[k])) == std::wstring::npos) continue;
                if (g_alertedSite.find(d) != g_alertedSite.end()) break;
                g_alertedSite.insert(d);
                PostAlert(HKC_KIND_SITE, 0, d, L"命中网站黑名单特征");
                break;
            }
        }
        Sleep(2500);
    }
    return 0;
}

// ---------- 对外接口 ----------
extern "C" {

__declspec(dllexport) void HKC_AlertFree(HKC_ALERT* a) { delete a; }

__declspec(dllexport) int HKC_EngineInit(HWND notify) {
    InitializeCriticalSection(&g_cs);
    g_notify = notify;
    LoadAll();
    g_ok = true;
    HANDLE h1 = CreateThread(NULL, 0, ProcThread, NULL, 0, NULL);
    HANDLE h2 = CreateThread(NULL, 0, DrvThread, NULL, 0, NULL);
    HANDLE h3 = CreateThread(NULL, 0, SiteThread, NULL, 0, NULL);
    if (!h1 || !h2 || !h3) g_ok = false;
    if (h1) CloseHandle(h1);
    if (h2) CloseHandle(h2);
    if (h3) CloseHandle(h3);
    return g_ok ? 1 : 0;
}

__declspec(dllexport) void HKC_EngineShutdown() {
    InterlockedExchange(&g_stop, 1);
    Sleep(200);
}

__declspec(dllexport) int HKC_ProtectStatus() { return g_ok ? 1 : 0; }

// 本地病毒库版本：data\db_ver.txt 优先（在线更新后写入），否则用编译期常量
static std::wstring g_dbVer;
static const std::wstring& LocalDbVer() {
    if (!g_dbVer.empty()) return g_dbVer;
    std::vector<std::wstring> v = ReadLines(DataDir() + L"\\db_ver.txt");
    g_dbVer = (!v.empty() && !v[0].empty()) ? v[0] : std::wstring(HKC_DB_VER);
    return g_dbVer;
}

__declspec(dllexport) const wchar_t* HKC_Version(int which) {
    return which == 1 ? LocalDbVer().c_str() : HKC_APP_VER;
}

__declspec(dllexport) int HKC_WlCount() { return (int)g_wl.size(); }
__declspec(dllexport) const wchar_t* HKC_WlGet(int i) {
    if (i < 0 || i >= (int)g_wl.size()) return L"";
    return g_wl[i].c_str();
}
__declspec(dllexport) int HKC_WlAdd(const wchar_t* path) {
    if (!path || !*path) return 0;
    AddUnique(g_wl, path);
    WriteLines(ListFile(L"wl.txt"), g_wl);
    return 1;
}
__declspec(dllexport) int HKC_WlRemove(const wchar_t* path) {
    std::wstring a = Lower(path ? path : L"");
    for (size_t i = 0; i < g_wl.size(); i++) {
        if (Lower(g_wl[i]) == a) { g_wl.erase(g_wl.begin() + i); break; }
    }
    WriteLines(ListFile(L"wl.txt"), g_wl);
    return 1;
}

__declspec(dllexport) int HKC_BlCount() { return (int)g_bl.size(); }
__declspec(dllexport) const wchar_t* HKC_BlGet(int i) {
    if (i < 0 || i >= (int)g_bl.size()) return L"";
    return g_bl[i].c_str();
}
__declspec(dllexport) int HKC_BlRemove(const wchar_t* path) {
    std::wstring a = Lower(path ? path : L"");
    for (size_t i = 0; i < g_bl.size(); i++) {
        if (Lower(g_bl[i]) == a) { g_bl.erase(g_bl.begin() + i); break; }
    }
    WriteLines(ListFile(L"bl.txt"), g_bl);
    return 1;
}

__declspec(dllexport) int HKC_SiteCount() { return (int)g_sites.size(); }
__declspec(dllexport) const wchar_t* HKC_SiteGet(int i) {
    if (i < 0 || i >= (int)g_sites.size()) return L"";
    return g_sites[i].c_str();
}
__declspec(dllexport) int HKC_SiteRemove(const wchar_t* d) {
    std::wstring a = Lower(d ? d : L"");
    for (size_t i = 0; i < g_sites.size(); i++) {
        if (Lower(g_sites[i]) == a) { g_sites.erase(g_sites.begin() + i); break; }
    }
    WriteLines(ListFile(L"site.txt"), g_sites);
    return 1;
}

__declspec(dllexport) int HKC_HasAdmin() {
    BOOL admin = FALSE;
    PSID grp = NULL;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &grp)) {
        CheckTokenMembership(NULL, grp, &admin);
        FreeSid(grp);
    }
    return admin ? 1 : 0;
}

__declspec(dllexport) int HKC_Quarantine(const wchar_t* path) {
    if (!path || !FileExists(path)) return 0;
    std::wstring src = path;
    size_t k = src.find_last_of(L'\\');
    std::wstring name = k == std::wstring::npos ? src : src.substr(k + 1);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t stamp[64];
    swprintf(stamp, 64, L"%04d%02d%02d-%02d%02d%02d", st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond);
    std::wstring dst = QuarantineDir() + L"\\" + stamp + L"_" + name + L".q";

    if (!MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED)) {
        // 跨盘失败就复制后删除
        if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) return 0;
        DeleteFileW(src.c_str());
    }
    std::vector<std::wstring> meta;
    meta.push_back(std::wstring(L"原路径: ") + src);
    meta.push_back(std::wstring(L"隔离时间: ") + stamp);
    meta.push_back(std::wstring(L"SHA256: ") + Sha256File(dst));
    WriteLines(dst + L".meta.txt", meta);

    AddUnique(g_bl, src);
    WriteLines(ListFile(L"bl.txt"), g_bl);
    return 1;
}

__declspec(dllexport) int HKC_BlockProcess(unsigned long pid, const wchar_t* path) {
    bool killed = false;
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
    if (h) {
        if (TerminateProcess(h, 0)) killed = true;
        CloseHandle(h);
    }
    if (path && *path) {
        AddUnique(g_bl, path);
        WriteLines(ListFile(L"bl.txt"), g_bl);
    }
    return killed ? 1 : 0;
}

__declspec(dllexport) int HKC_BlockDriver(const wchar_t* path) {
    if (!path || !*path) return 0;
    AddUnique(g_bl, path);
    WriteLines(ListFile(L"bl.txt"), g_bl);

    std::wstring p = path;
    size_t k = p.find_last_of(L"\\/");
    std::wstring base = k == std::wstring::npos ? p : p.substr(k + 1);
    size_t dot = base.rfind(L'.');
    if (dot != std::wstring::npos) base = base.substr(0, dot);

    std::wstring cmd = L"sc.exe stop \"" + base + L"\"";
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    if (CreateProcessW(NULL, (wchar_t*)cmd.c_str(), NULL, NULL, FALSE, CREATE_NO_WINDOW,
                       NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    return 1;
}

__declspec(dllexport) int HKC_BlockSite(const wchar_t* domain) {
    if (!domain || !*domain) return 0;
    AddUnique(g_sites, domain);
    WriteLines(ListFile(L"site.txt"), g_sites);

    if (!HKC_HasAdmin()) return 0;   // 写 hosts 需要管理员，不假装拦住了

    wchar_t win[MAX_PATH] = {0};
    GetWindowsDirectoryW(win, MAX_PATH);
    std::wstring hosts = std::wstring(win) + L"\\System32\\drivers\\etc\\hosts";
    HANDLE f = CreateFileW(hosts.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    std::wstring line = L"\r\n127.0.0.1 " + std::wstring(domain) + L" # HKC block\r\n";
    DWORD wrote = 0;
    WriteFile(f, line.c_str(), (DWORD)(line.size() * sizeof(wchar_t)), &wrote, NULL);
    CloseHandle(f);

    std::wstring cmd = L"ipconfig /flushdns";
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    if (CreateProcessW(NULL, (wchar_t*)cmd.c_str(), NULL, NULL, FALSE, CREATE_NO_WINDOW,
                       NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    return 1;
}

__declspec(dllexport) int HKC_CloudCheck(const wchar_t* path) {
    if (!path || !FileExists(path)) return -1;
    std::wstring hash = Sha256File(path);
    if (hash.empty()) return -1;
    std::string hex;
    for (size_t i = 0; i < hash.size(); i++) hex.push_back((char)hash[i]);

    std::map<std::wstring, int>::iterator it = g_cloudCache.find(hash);
    if (it != g_cloudCache.end()) return it->second;

    std::string body;
    int level = -1;
    for (int i = 0; i < 4 && level < 0; i++) {
        if (!HttpGet(CloudUrlsBeta(i), body, 4000)) continue;
        level = CloudLevelFromJson(body, hex);
        if (level < 0) level = -2;   // 拿到了库但没收录
    }
    if (level < 0 && level != -2) {
        for (int i = 0; i < 3; i++) {
            if (!HttpGet(CloudUrlsStable(i), body, 4000)) continue;
            int v = CloudLevelFromJson(body, hex);
            level = v < 0 ? -2 : v;
            break;
        }
    }
    if (level == -2) level = -1;
    if (level >= 0) g_cloudCache[hash] = level;
    return level;
}

// 从 JSON 片里取 "key":"value"
static std::string JsonStr(const std::string& body, const char* key) {
    std::string k = std::string("\"") + key + "\"";
    size_t p = body.find(k);
    if (p == std::string::npos) return "";
    size_t q1 = body.find('"', body.find(':', p));
    if (q1 == std::string::npos) return "";
    size_t q2 = body.find('"', q1 + 1);
    if (q2 == std::string::npos) return "";
    return body.substr(q1 + 1, q2 - q1 - 1);
}

static const wchar_t* kUpdateUrls[4] = {
    L"https://gh-proxy.com/https://raw.githubusercontent.com/wkejdjrjrre111/hkc-update/main/hkc-version.json",
    L"https://ghproxy.net/https://raw.githubusercontent.com/wkejdjrjrre111/hkc-update/main/hkc-version.json",
    L"https://fastly.jsdelivr.net/gh/wkejdjrjrre111/hkc-update@main/hkc-version.json",
    L"https://gcore.jsdelivr.net/gh/wkejdjrjrre111/hkc-update@main/hkc-version.json",
};

// 四个镜像的缓存时间不一样，谁先回不一定是新的：全问一遍，取版本最高的那份清单
static bool FetchManifest(std::string& ver, std::string& db, std::string& dbUrl, std::string& pageUrl) {
    bool any = false;
    for (int i = 0; i < 4; i++) {
        std::string got;
        if (!HttpGet(kUpdateUrls[i], got, 5000)) continue;
        std::string v = JsonStr(got, "version");
        std::string d = JsonStr(got, "db");
        if (v.empty() && d.empty()) continue;
        any = true;
        if (d > db) {   // 以病毒库版本更高的那份为准，连带取它的下载地址
            db = d;
            dbUrl = JsonStr(got, "db_url");
            pageUrl = JsonStr(got, "url");
            if (!pageUrl.empty() && pageUrl.find("http") != 0)
                pageUrl = "https://raw.githubusercontent.com/wkejdjrjrre111/hkc-update/main/" + pageUrl;
        }
        if (v > ver) ver = v;
    }
    return any;
}

__declspec(dllexport) int HKC_CheckUpdate(wchar_t* out, int cap) {
    if (!out || cap <= 0) return 0;
    std::string ver, db, dbUrl, pageUrl;
    if (!FetchManifest(ver, db, dbUrl, pageUrl)) {
        swprintf(out, cap, L"暂时连不上更新服务器。\n当前：程序 %ls / 病毒库 %ls", HKC_APP_VER,
                 LocalDbVer().c_str());
        return -1;
    }

    wchar_t wver[64] = L"", wdb[64] = L"";
    if (!ver.empty()) MultiByteToWideChar(CP_UTF8, 0, ver.c_str(), -1, wver, 64);
    if (!db.empty()) MultiByteToWideChar(CP_UTF8, 0, db.c_str(), -1, wdb, 64);

    bool newer = false;
    if (wver[0] && wcscmp(wver, HKC_APP_VER) != 0) newer = true;
    if (wdb[0] && wcscmp(wdb, LocalDbVer().c_str()) != 0) newer = true;

    if (newer) {
        std::wstring tail = dbUrl.empty() ? L"" : L"\n点「立即更新」可以直接升级病毒库。";
        swprintf(out, cap, L"发现新版本：程序 %ls / 病毒库 %ls\n当前：程序 %ls / 病毒库 %ls%ls",
                 wver, wdb, HKC_APP_VER, LocalDbVer().c_str(), tail.c_str());
    } else {
        swprintf(out, cap, L"已是最新版本。\n当前：程序 %ls / 病毒库 %ls", HKC_APP_VER,
                 LocalDbVer().c_str());
    }
    return newer ? 1 : 0;
}

// 「立即更新」：病毒库能自己换（纯文本规则，落地后立刻生效）；
// 程序本体没法自己覆盖正在运行的文件，改为打开下载页让用户装。
__declspec(dllexport) int HKC_UpdateApply(wchar_t* out, int cap) {
    if (!out || cap <= 0) return -1;
    std::string ver, db, dbUrl, pageUrl;
    if (!FetchManifest(ver, db, dbUrl, pageUrl)) {
        swprintf(out, cap, L"更新失败：连不上更新服务器，请稍后再试。");
        return -1;
    }

    wchar_t wdb[64] = L"";
    if (!db.empty()) MultiByteToWideChar(CP_UTF8, 0, db.c_str(), -1, wdb, 64);
    wchar_t wver[64] = L"";
    if (!ver.empty()) MultiByteToWideChar(CP_UTF8, 0, ver.c_str(), -1, wver, 64);

    bool dbNewer = wdb[0] && wcscmp(wdb, LocalDbVer().c_str()) != 0;
    bool appNewer = wver[0] && wcscmp(wver, HKC_APP_VER) != 0;

    if (dbNewer && !dbUrl.empty()) {
        std::string body;
        bool ok = false;
        std::wstring name;
        int n = MultiByteToWideChar(CP_UTF8, 0, dbUrl.c_str(), -1, NULL, 0);
        name.resize(n > 0 ? n - 1 : 0);
        if (n > 0) MultiByteToWideChar(CP_UTF8, 0, dbUrl.c_str(), -1, &name[0], n);

        // 相对路径就走和清单一样的四个镜像；直连 raw.githubusercontent 在国内基本不通
        std::vector<std::wstring> cands;
        if (name.find(L"http") == 0) {
            cands.push_back(name);
        } else {
            std::wstring raw = L"https://raw.githubusercontent.com/wkejdjrjrre111/hkc-update/main/" + name;
            cands.push_back(L"https://gh-proxy.com/" + raw);
            cands.push_back(L"https://ghproxy.net/" + raw);
            cands.push_back(L"https://fastly.jsdelivr.net/gh/wkejdjrjrre111/hkc-update@main/" + name);
            cands.push_back(L"https://gcore.jsdelivr.net/gh/wkejdjrjrre111/hkc-update@main/" + name);
            cands.push_back(raw);
        }
        for (size_t c = 0; c < cands.size() && !ok; c++) {
            body.clear();
            if (!HttpGet(cands[c], body, 8000)) continue;
            if (body.find('|') == std::string::npos) continue;
            // UTF-8 正文 → 宽字符行，按程序自己的 UTF-16 格式落盘
            int wl = MultiByteToWideChar(CP_UTF8, 0, body.c_str(), (int)body.size(), NULL, 0);
            std::wstring all(wl, L'\0');
            if (wl > 0) MultiByteToWideChar(CP_UTF8, 0, body.c_str(), (int)body.size(), &all[0], wl);
            if (!all.empty() && all[0] == 0xFEFF) all.erase(all.begin());
            std::vector<std::wstring> lines;
            size_t pos = 0;
            while (pos <= all.size()) {
                size_t e = all.find(L'\n', pos);
                std::wstring line = all.substr(pos, e == std::wstring::npos ? std::wstring::npos : e - pos);
                if (!line.empty() && line.back() == L'\r') line.pop_back();
                if (!line.empty()) lines.push_back(line);
                if (e == std::wstring::npos) break;
                pos = e + 1;
            }
            if (!lines.empty()) {
                WriteLines(RuleFile(), lines);
                std::vector<std::wstring> one;
                one.push_back(wdb);
                WriteLines(DataDir() + L"\\db_ver.txt", one);
                g_dbVer = wdb;
                HKC_Refresh();
                ok = true;
            }
        }
        if (ok) {
            swprintf(out, cap, L"病毒库已更新到 %ls，新规则已经生效。\n当前：程序 %ls / 病毒库 %ls",
                     wdb, HKC_APP_VER, LocalDbVer().c_str());
            return 1;
        }
        if (appNewer) {
            // 病毒库拿不下来，至少把程序下载页打开
        } else {
            swprintf(out, cap, L"病毒库下载失败，请检查网络后重试。\n当前：病毒库 %ls", LocalDbVer().c_str());
            return -1;
        }
    }

    if (appNewer) {
        std::wstring page;
        if (!pageUrl.empty()) {
            int pn = MultiByteToWideChar(CP_UTF8, 0, pageUrl.c_str(), -1, NULL, 0);
            page.resize(pn > 0 ? pn - 1 : 0);
            if (pn > 0) MultiByteToWideChar(CP_UTF8, 0, pageUrl.c_str(), -1, &page[0], pn);
        }
        if (page.empty()) page = L"https://github.com/wkejdjrjrre111/hkc-update/releases";
        ShellExecuteW(NULL, L"open", page.c_str(), NULL, NULL, SW_SHOWNORMAL);
        swprintf(out, cap,
                 L"程序新版本 %ls 已打开下载页。\n正在运行的程序文件不能自己覆盖自己，装完新版本再启动即可。",
                 wver);
        return 2;
    }

    swprintf(out, cap, L"已经是最新版本，不需要更新。\n当前：程序 %ls / 病毒库 %ls", HKC_APP_VER,
             LocalDbVer().c_str());
    return 0;
}

__declspec(dllexport) void HKC_Refresh() {
    // 名单与规则随时可能被外部编辑，刷新内存副本
    std::vector<std::wstring> wl = ReadLines(ListFile(L"wl.txt"));
    std::vector<std::wstring> bl = ReadLines(ListFile(L"bl.txt"));
    std::vector<std::wstring> st = ReadLines(ListFile(L"site.txt"));
    EnterCriticalSection(&g_cs);
    g_wl = wl; g_bl = bl; g_sites = st;
    g_rules = LoadVirusRules();
    g_siteRules = LoadSiteRules();
    LeaveCriticalSection(&g_cs);
}

}  // extern "C"
