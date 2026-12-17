// HKC 内部公共设施：SHA-256、WinHTTP 拉取、云端分级、规则库读取、路径工具
#pragma once
#include <windows.h>
#include <winhttp.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <mscat.h>
#include <string>
#include <vector>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>

// ---------------- SHA-256 ----------------
namespace hkc {

struct Sha256 {
    unsigned int h[8];
    unsigned char buf[64];
    unsigned long long len;
    int idx;

    static unsigned int ror(unsigned int x, int n) { return (x >> n) | (x << (32 - n)); }

    void init() {
        static const unsigned int iv[8] = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        for (int i = 0; i < 8; i++) h[i] = iv[i];
        len = 0; idx = 0;
    }

    void block(const unsigned char* p) {
        static const unsigned int k[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        unsigned int w[64];
        for (int i = 0; i < 16; i++)
            w[i] = (p[i*4] << 24) | (p[i*4+1] << 16) | (p[i*4+2] << 8) | p[i*4+3];
        for (int i = 16; i < 64; i++) {
            unsigned int s0 = ror(w[i-15], 7) ^ ror(w[i-15], 18) ^ (w[i-15] >> 3);
            unsigned int s1 = ror(w[i-2], 17) ^ ror(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        unsigned int a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            unsigned int S1 = ror(e,6) ^ ror(e,11) ^ ror(e,25);
            unsigned int ch = (e & f) ^ (~e & g);
            unsigned int t1 = hh + S1 + ch + k[i] + w[i];
            unsigned int S0 = ror(a,2) ^ ror(a,13) ^ ror(a,22);
            unsigned int mj = (a & b) ^ (a & c) ^ (b & c);
            unsigned int t2 = S0 + mj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    void update(const unsigned char* data, size_t n) {
        len += n;
        while (n > 0) {
            size_t take = 64 - idx;
            if (take > n) take = n;
            memcpy(buf + idx, data, take);
            idx += (int)take;
            data += take; n -= take;
            if (idx == 64) { block(buf); idx = 0; }
        }
    }

    void finish(unsigned char out[32]) {
        unsigned long long bits = len * 8;
        unsigned char pad = 0x80;
        update(&pad, 1);
        unsigned char zero = 0;
        while (idx != 56) update(&zero, 1);
        unsigned char lb[8];
        for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - i*8));
        update(lb, 8);
        for (int i = 0; i < 8; i++) {
            out[i*4]   = (unsigned char)(h[i] >> 24);
            out[i*4+1] = (unsigned char)(h[i] >> 16);
            out[i*4+2] = (unsigned char)(h[i] >> 8);
            out[i*4+3] = (unsigned char)(h[i]);
        }
    }
};

inline std::wstring Sha256File(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return L"";
    Sha256 s; s.init();
    std::vector<unsigned char> buf(1 << 16);
    DWORD got = 0;
    while (ReadFile(f, buf.data(), (DWORD)buf.size(), &got, NULL) && got > 0)
        s.update(buf.data(), got);
    CloseHandle(f);
    unsigned char d[32]; s.finish(d);
    wchar_t hex[65];
    for (int i = 0; i < 32; i++) swprintf(hex + i*2, 3, L"%02x", d[i]);
    hex[64] = 0;
    return std::wstring(hex);
}

// ---------------- WinHTTP ----------------
inline bool HttpGet(const std::wstring& url, std::string& out, int timeoutMs = 5000) {
    out.clear();
    URL_COMPONENTS uc; ZeroMemory(&uc, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {0}, path[2048] = {0};
    uc.lpszHostName = host; uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;  uc.dwUrlPathLength = 2047;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) return false;

    HINTERNET ses = WinHttpOpen(L"HKC/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) return false;
    WinHttpSetTimeouts(ses, timeoutMs, timeoutMs, timeoutMs, timeoutMs);

    bool ok = false;
    HINTERNET con = WinHttpConnect(ses, host, uc.nPort, 0);
    if (con) {
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET req = WinHttpOpenRequest(con, L"GET", path, NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (req) {
            if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(req, NULL)) {
                DWORD code = 0, cb = sizeof(code);
                WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &code, &cb, WINHTTP_NO_HEADER_INDEX);
                if (code == 200) {
                    ok = true;
                    char tmp[8192];
                    DWORD got = 0;
                    while (WinHttpReadData(req, tmp, sizeof(tmp), &got) && got > 0) {
                        out.append(tmp, got);
                        if (out.size() > 512 * 1024) break;
                    }
                }
            }
            WinHttpCloseHandle(req);
        }
        WinHttpCloseHandle(con);
    }
    WinHttpCloseHandle(ses);
    return ok;
}

// 云端库地址：与安心查杀同源
inline const wchar_t* CloudUrlsBeta(int i) {
    static const wchar_t* u[] = {
        L"https://gh-proxy.com/https://raw.githubusercontent.com/wkejdjrjrre111/anxin-scan-update/main/cloud-hashes-beta.json",
        L"https://ghproxy.net/https://raw.githubusercontent.com/wkejdjrjrre111/anxin-scan-update/main/cloud-hashes-beta.json",
        L"https://fastly.jsdelivr.net/gh/wkejdjrjrre111/anxin-scan-update@main/cloud-hashes-beta.json",
        L"https://gcore.jsdelivr.net/gh/wkejdjrjrre111/anxin-scan-update@main/cloud-hashes-beta.json",
    };
    return u[i];
}
inline const wchar_t* CloudUrlsStable(int i) {
    static const wchar_t* u[] = {
        L"https://gh-proxy.com/https://raw.githubusercontent.com/wkejdjrjrre111/anxin-scan-update/main/cloud-hashes.json",
        L"https://ghproxy.net/https://raw.githubusercontent.com/wkejdjrjrre111/anxin-scan-update/main/cloud-hashes.json",
        L"https://fastly.jsdelivr.net/gh/wkejdjrjrre111/anxin-scan-update@main/cloud-hashes.json",
    };
    return u[i];
}

inline int CloudLevelFromJson(const std::string& js, const std::string& hexLower) {
    std::string key = "\"" + hexLower + "\"";
    size_t p = js.find(key);
    if (p == std::string::npos) return -1;
    size_t v = js.find("\"v\":", p);
    if (v == std::string::npos) return -1;
    return atoi(js.c_str() + v + 4);
}

// ---------------- 路径 / 数据目录 ----------------
inline std::wstring ExeDir();

inline std::wstring DataDir() {
    // 数据跟着程序走，不占系统盘；程序在 E 盘就落在 E:\...\data
    std::wstring dir = ExeDir() + L"\\data";
    CreateDirectoryW(dir.c_str(), NULL);
    return dir;
}

inline std::wstring QuarantineDir() {
    std::wstring d = DataDir() + L"\\quarantine";
    CreateDirectoryW(d.c_str(), NULL);
    return d;
}

inline std::wstring ExeDir() {
    wchar_t p[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, p, MAX_PATH);
    std::wstring s = p;
    size_t k = s.find_last_of(L"\\/");
    return k == std::wstring::npos ? L"." : s.substr(0, k);
}

inline bool FileExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool DirExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

inline std::wstring Lower(std::wstring s) {
    for (size_t i = 0; i < s.size(); i++) s[i] = (wchar_t)towlower(s[i]);
    return s;
}

// ---------------- UTF-16 文本行 ----------------
inline std::vector<std::wstring> ReadLines(const std::wstring& path) {
    std::vector<std::wstring> out;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return out;
    std::vector<char> raw;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(f, buf, sizeof(buf), &got, NULL) && got > 0)
        raw.insert(raw.end(), buf, buf + got);
    CloseHandle(f);
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
        raw.erase(raw.begin(), raw.begin() + 2);
    } else if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF &&
               (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
        // UTF-8：转成宽字符
        std::string s(raw.begin() + 3, raw.end());
        int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
        std::wstring w(n, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
        size_t pos = 0;
        while (pos <= w.size()) {
            size_t e = w.find(L'\n', pos);
            std::wstring line = w.substr(pos, e == std::wstring::npos ? std::wstring::npos : e - pos);
            if (!line.empty() && line.back() == L'\r') line.pop_back();
            if (!line.empty()) out.push_back(line);
            if (e == std::wstring::npos) break;
            pos = e + 1;
        }
        return out;
    }
    size_t count = raw.size() / 2;
    const wchar_t* w = (const wchar_t*)raw.data();
    std::wstring all(w, count);
    size_t pos = 0;
    while (pos <= all.size()) {
        size_t e = all.find(L'\n', pos);
        std::wstring line = all.substr(pos, e == std::wstring::npos ? std::wstring::npos : e - pos);
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        if (!line.empty()) out.push_back(line);
        if (e == std::wstring::npos) break;
        pos = e + 1;
    }
    return out;
}

inline void WriteLines(const std::wstring& path, const std::vector<std::wstring>& lines) {
    std::wstring all;
    for (size_t i = 0; i < lines.size(); i++) { all += lines[i]; all += L"\r\n"; }
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    unsigned short bom = 0xFEFF;
    DWORD wrote = 0;
    WriteFile(f, &bom, 2, &wrote, NULL);
    WriteFile(f, all.c_str(), (DWORD)(all.size() * sizeof(wchar_t)), &wrote, NULL);
    CloseHandle(f);
}

// ---------------- 数字签名校验 ----------------
inline bool FileExists(const std::wstring& p);
inline bool DirExists(const std::wstring& p);

// 内嵌签名：PE 文件里直接带的 Authenticode 签名
inline bool VerifyEmbedded(const std::wstring& path) {
    WINTRUST_FILE_INFO fi;
    ZeroMemory(&fi, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();

    WINTRUST_DATA wd;
    ZeroMemory(&wd, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;

    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG r = WinVerifyTrust(NULL, &act, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &act, &wd);
    return r == ERROR_SUCCESS;
}

// 目录签名：系统驱动多数是这种，签名放在 .cat 里而不是 PE 内
// Win10/11 新目录用 SHA256，老目录还是 SHA1，两种哈希都要试
inline bool VerifyCatalogWithHash(const std::wstring& path, bool sha256) {
    typedef BOOL (WINAPI *PFnAcquire2)(HCATADMIN*, LPCWSTR, LPCWSTR, const void*, DWORD);
    typedef BOOL (WINAPI *PFnCalc2)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);

    static PFnAcquire2 acq2 = (PFnAcquire2)GetProcAddress(LoadLibraryW(L"wintrust.dll"),
                                                          "CryptCATAdminAcquireContext2");
    static PFnCalc2 calc2 = (PFnCalc2)GetProcAddress(LoadLibraryW(L"wintrust.dll"),
                                                     "CryptCATAdminCalcHashFromFileHandle2");

    HCATADMIN hCat = NULL;
    if (sha256 && acq2 && calc2) {
        if (!acq2(&hCat, NULL, L"SHA256", NULL, 0)) return false;
    } else {
        if (!CryptCATAdminAcquireContext(&hCat, NULL, 0)) return false;
    }

    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        CryptCATAdminReleaseContext(hCat, 0);
        return false;
    }

    BYTE hash[64];
    DWORD hashLen = sizeof(hash);
    bool ok = false;
    bool hashed = (sha256 && calc2) ? (calc2(hCat, f, &hashLen, hash, 0) != FALSE)
                                    : (CryptCATAdminCalcHashFromFileHandle(f, &hashLen, hash, 0) != FALSE);
    if (hashed) {
        HCATINFO hInfo = CryptCATAdminEnumCatalogFromHash(hCat, hash, hashLen, 0, NULL);
        if (hInfo) {
            CATALOG_INFO ci;
            ZeroMemory(&ci, sizeof(ci));
            ci.cbStruct = sizeof(ci);
            if (CryptCATCatalogInfoFromContext(hInfo, &ci, 0)) {
                wchar_t tag[160] = {0};
                for (DWORD i = 0; i < hashLen && i < 64; i++)
                    swprintf(tag + i * 2, 3, L"%02X", hash[i]);

                WINTRUST_CATALOG_INFO wci;
                ZeroMemory(&wci, sizeof(wci));
                wci.cbStruct = sizeof(wci);
                wci.pcwszCatalogFilePath = ci.wszCatalogFile;
                wci.pcwszMemberTag = tag;
                wci.pcwszMemberFilePath = path.c_str();
                wci.hMemberFile = f;

                WINTRUST_DATA wd;
                ZeroMemory(&wd, sizeof(wd));
                wd.cbStruct = sizeof(wd);
                wd.dwUIChoice = WTD_UI_NONE;
                wd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                wd.pCatalog = &wci;
                wd.dwStateAction = WTD_STATEACTION_VERIFY;
                wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;

                GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                LONG r = WinVerifyTrust(NULL, &act, &wd);
                wd.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(NULL, &act, &wd);
                ok = (r == ERROR_SUCCESS);
            }
            CryptCATAdminReleaseCatalogContext(hCat, hInfo, 0);
        }
    }
    CloseHandle(f);
    CryptCATAdminReleaseContext(hCat, 0);
    return ok;
}

// 文件带有效签名（内嵌或目录签名）返回 true
inline bool VerifySigned(const std::wstring& path) {
    if (!FileExists(path)) return false;
    if (VerifyEmbedded(path)) return true;
    if (VerifyCatalogWithHash(path, true)) return true;    // 新目录：SHA256
    return VerifyCatalogWithHash(path, false);             // 老目录：SHA1
}

// 文件是否在 Windows 目录下（系统自带文件居多，不能当第三方驱动喊风险）
inline bool IsUnderWindowsDir(const std::wstring& path) {
    wchar_t win[MAX_PATH] = {0};
    if (!GetWindowsDirectoryW(win, MAX_PATH)) return false;
    std::wstring a = Lower(path);
    std::wstring b = Lower(std::wstring(win) + L"\\");
    return a.find(b) == 0;
}

// 白名单匹配：支持「单个文件」和「整个文件夹」两种条目
inline bool IsWhitelisted(const std::vector<std::wstring>& wl, const std::wstring& path) {
    std::wstring p = Lower(path);
    for (size_t i = 0; i < wl.size(); i++) {
        if (wl[i].empty()) continue;
        std::wstring w = Lower(wl[i]);
        if (w == p) return true;
        bool isDir = (!w.empty() && w[w.size() - 1] == L'\\') || DirExists(wl[i]);
        if (!isDir) continue;
        if (!w.empty() && w[w.size() - 1] != L'\\') w += L'\\';
        if (p.size() > w.size() && p.compare(0, w.size(), w) == 0) return true;
    }
    return false;
}
// ---------------- 规则库 ----------------
struct Rule { int kind; std::wstring pattern; std::wstring reason; };

inline const wchar_t* KindName(int kind) {
    switch (kind) {
        case HKC_KIND_SILVERFOX: return L"银狐木马";
        case HKC_KIND_TROJAN: return L"木马病毒";
        case HKC_KIND_RANSOM: return L"勒索病毒";
        case HKC_KIND_INFECTOR: return L"文件感染型病毒";
        case HKC_KIND_WORM: return L"蠕虫病毒";
        case HKC_KIND_DRIVER: return L"风险驱动";
        case HKC_KIND_SITE: return L"可疑网站";
        default: return L"未知";
    }
}

inline std::vector<Rule> DefaultVirusRules() {
    return {
        {HKC_KIND_SILVERFOX, L"yinhui", L"银狐远控命名特征"},
        {HKC_KIND_SILVERFOX, L"silverfox", L"银狐远控命名特征"},
        {HKC_KIND_SILVERFOX, L"gh0st", L"远控木马特征名"},
        {HKC_KIND_TROJAN, L"svch0st", L"仿冒系统进程名"},
        {HKC_KIND_TROJAN, L"scvhost", L"仿冒系统进程名"},
        {HKC_KIND_TROJAN, L"trojan", L"木马命名特征"},
        {HKC_KIND_TROJAN, L"hacktool", L"黑客工具命名特征"},
        {HKC_KIND_RANSOM, L"ransom", L"勒索命名特征"},
        {HKC_KIND_RANSOM, L"wannacry", L"勒索家族名"},
        {HKC_KIND_RANSOM, L"lockbit", L"勒索家族名"},
        {HKC_KIND_INFECTOR, L"infected", L"感染型命名特征"},
        {HKC_KIND_INFECTOR, L"virut", L"感染型家族名"},
        {HKC_KIND_WORM, L"autorun.inf", L"U 盘蠕虫自启动载体"},
        {HKC_KIND_WORM, L"worm", L"蠕虫命名特征"},
        {HKC_KIND_TROJAN, L"mimikatz", L"凭据窃取工具"},
        {HKC_KIND_TROJAN, L"keylog", L"键盘记录特征"},
        {HKC_KIND_TROJAN, L"miner", L"挖矿木马命名特征"},
        {HKC_KIND_TROJAN, L"xmrig", L"挖矿程序名"},
        {HKC_KIND_RANSOM, L"phobos", L"勒索家族名"},
    };
}

inline const wchar_t* RuleFile() {
    static std::wstring p = DataDir() + L"\\virusdb.txt";
    return p.c_str();
}

inline std::vector<Rule> LoadVirusRules() {
    std::vector<Rule> rules;
    std::vector<std::wstring> lines = ReadLines(RuleFile());
    for (size_t i = 0; i < lines.size(); i++) {
        const std::wstring& l = lines[i];
        if (l.empty() || l[0] == L'#') continue;
        size_t a = l.find(L'|');
        if (a == std::wstring::npos) continue;
        size_t b = l.find(L'|', a + 1);
        if (b == std::wstring::npos) continue;
        Rule r;
        r.kind = _wtoi(l.substr(0, a).c_str());
        r.pattern = Lower(l.substr(a + 1, b - a - 1));
        r.reason = l.substr(b + 1);
        if (r.kind > 0 && !r.pattern.empty()) rules.push_back(r);
    }
    if (rules.empty()) rules = DefaultVirusRules();
    return rules;
}

// 用规则库判断一个文件是否命中；命中返回分类，未命中返回 0
inline int MatchPath(const std::vector<Rule>& rules, const std::wstring& path, std::wstring* reason) {
    std::wstring low = Lower(path);
    std::wstring name = low;
    size_t k = name.find_last_of(L'\\');
    if (k != std::wstring::npos) name = name.substr(k + 1);
    for (size_t i = 0; i < rules.size(); i++) {
        if (name.find(rules[i].pattern) != std::wstring::npos ||
            low.find(rules[i].pattern) != std::wstring::npos) {
            if (reason) *reason = rules[i].reason;
            return rules[i].kind;
        }
    }
    return 0;
}

// 双扩展名 / 伪装扩展名（如 a.jpg.exe、b.txt.scr）
inline bool DoubleExtension(const std::wstring& path) {
    std::wstring low = Lower(path);
    size_t k = low.find_last_of(L'\\');
    std::wstring name = (k == std::wstring::npos) ? low : low.substr(k + 1);
    static const wchar_t* exts[] = {L".exe", L".scr", L".pif", L".com", L".bat", L".cmd", L".js", L".vbs"};
    for (int i = 0; i < 8; i++) {
        size_t p = name.rfind(exts[i]);
        if (p == std::wstring::npos || p + wcslen(exts[i]) != name.size()) continue;
        std::wstring head = name.substr(0, p);
        static const wchar_t* cover[] = {L".jpg", L".jpeg", L".png", L".gif", L".txt", L".pdf",
                                         L".doc", L".docx", L".mp3", L".mp4", L".zip", L".rar"};
        for (int j = 0; j < 12; j++)
            if (head.size() > wcslen(cover[j]) &&
                head.compare(head.size() - wcslen(cover[j]), wcslen(cover[j]), cover[j]) == 0)
                return true;
    }
    return false;
}

// 网站规则库
inline const wchar_t* SiteRuleFile() {
    static std::wstring p = DataDir() + L"\\sitedb.txt";
    return p.c_str();
}

inline std::vector<std::wstring> LoadSiteRules() {
    std::vector<std::wstring> all = ReadLines(SiteRuleFile());
    std::vector<std::wstring> v;
    for (size_t i = 0; i < all.size(); i++) {
        if (all[i].empty() || all[i][0] == L'#') continue;
        v.push_back(all[i]);
    }
    if (v.empty()) {
        v.push_back(L"phishing");
        v.push_back(L"malware-host");
        v.push_back(L"hkc-test-bad.com");
    }
    return v;
}

}  // namespace hkc
